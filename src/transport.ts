/**
 * Transport safety for ChatGPT requests:
 * - strips Responses fields unsupported by the SIWC plan route (including `prompt_cache_retention`)
 *   and `configuration_update` input items,
 * - enforces store:false and stream:true,
 * - moves top-level `instructions` and `role: "system"` input items into leading `role: "developer"`
 *   items in `input` so GPT-6.2+/6.3 prompt caching hits,
 * - ensures hyphenated `session-id` / `thread-id` affinity headers and echoes `x-codex-turn-state`
 *   per (session, credential) across same-session continuations,
 * - rewrites pre-stream error bodies with classified, actionable messages,
 * - retries subscription_unavailable responses with bounded backoff.
 */

import { createHash } from "node:crypto";
import {
  classifyHttpFailure,
  DIAGNOSTIC_RESPONSE_HEADERS,
  redactSecrets,
  UNAVAILABLE_BACKOFF_MS,
  type ClassifiedError,
} from "./errors.js";

const UNSUPPORTED_RESPONSE_FIELDS = [
  "temperature",
  "top_p",
  "max_output_tokens",
  "metadata",
  "truncation",
  "user",
  "previous_response_id",
  "conversation",
  "prompt_cache_retention",
] as const;

const MAX_TURN_STATE_ENTRIES = 64;
const turnStateBySession = new Map<string, string>();

export function clearTurnStateCache(): void {
  turnStateBySession.clear();
}

function turnStateCacheKey(sessionId: string, authorization: string | null): string {
  const authHash = authorization
    ? createHash("sha256").update(authorization).digest("hex").slice(0, 16)
    : "anon";
  return `${sessionId}\0${authHash}`;
}

function setTurnState(key: string, value: string): void {
  turnStateBySession.delete(key);
  turnStateBySession.set(key, value);
  if (turnStateBySession.size > MAX_TURN_STATE_ENTRIES) {
    const oldest = turnStateBySession.keys().next().value;
    if (oldest !== undefined) turnStateBySession.delete(oldest);
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Sanitize a Responses API request body for the ChatGPT plan route.
 * Moves top-level `instructions` and any `role: "system"` input items into
 * leading `role: "developer"` input items so GPT-6.2+/6.3 caches the prefix,
 * and strips `configuration_update` items rejected by SIWC.
 */
export function sanitizeResponsesPayload(payload: unknown): unknown {
  const rec = asRecord(payload);
  if (!rec) return payload;
  const body: Record<string, unknown> = { ...rec };
  for (const field of UNSUPPORTED_RESPONSE_FIELDS) {
    delete body[field];
  }
  body.store = false;
  body.stream = true;

  const rawInstructions = typeof body.instructions === "string" ? body.instructions.trim() : "";
  delete body.instructions;

  if (Array.isArray(rec.input)) {
    const nextInput: unknown[] = [];
    if (rawInstructions.length > 0) {
      nextInput.push({ role: "developer", content: rawInstructions });
    }
    for (const item of rec.input) {
      const itemRec = asRecord(item);
      if (itemRec && itemRec.type === "configuration_update") {
        continue;
      }
      if (itemRec && itemRec.role === "system") {
        nextInput.push({ ...itemRec, role: "developer" });
      } else {
        nextInput.push(item);
      }
    }
    body.input = nextInput;
  } else if (typeof rec.input === "string" && rawInstructions.length > 0) {
    body.input = [
      { role: "developer", content: rawInstructions },
      { role: "user", content: rec.input },
    ];
  }
  return body;
}

export interface PlanFetchOptions {
  fetch?: typeof fetch;
  maxRetries?: number;
  backoffMs?: number[];
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** Conversation session ID used as fallback for `session-id` / `thread-id` headers. */
  sessionId?: string;
  /** Prompt-cache affinity session ID (e.g. parent session on forks); wins over `sessionId` for `session-id`. */
  affinitySessionId?: string;
  /** Observe the final classified non-2xx failure for the stream wrapper. */
  onFailure?: (failure: ClassifiedError) => void;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  const { promise, resolve } = Promise.withResolvers<void>();
  let settled = false;
  const finish = () => {
    if (settled) return;
    settled = true;
    signal?.removeEventListener("abort", onAbort);
    resolve();
  };
  const onAbort = () => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    resolve();
  };
  const timer = setTimeout(finish, ms);
  signal?.addEventListener("abort", onAbort, { once: true });
  return promise;
}

function abortReason(signal: AbortSignal): unknown {
  const reason = signal.reason;
  if (reason !== undefined) return reason;
  return new DOMException("The operation was aborted.", "AbortError");
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw abortReason(signal);
}

function isReplayableBody(body: BodyInit | null | undefined): boolean {
  return (
    body === undefined ||
    body === null ||
    typeof body === "string" ||
    body instanceof Uint8Array ||
    body instanceof ArrayBuffer ||
    body instanceof URLSearchParams
  );
}

/**
 * Wrap fetch for the OpenAI responses stream. Non-2xx responses are cloned,
 * classified, retried only for `subscription_unavailable` with bounded
 * backoff, and returned with a JSON `detail` carrying the clear message while
 * preserving the original HTTP status (so OMP still applies its own retry
 * policy for 5xx/429).
 */
export function createPlanFetch(options: PlanFetchOptions = {}): typeof fetch {
  const baseFetch = options.fetch ?? fetch;
  const maxRetries = Math.max(0, Math.min(options.maxRetries ?? 2, 3));
  const backoff = options.backoffMs && options.backoffMs.length > 0 ? options.backoffMs : UNAVAILABLE_BACKOFF_MS;
  const sleep = options.sleep ?? defaultSleep;
  const fallbackSessionId = options.sessionId?.trim() || undefined;
  const fallbackAffinityId = options.affinitySessionId?.trim() || undefined;

  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    let attempt = 0;
    const requestInput = typeof Request !== "undefined" && input instanceof Request ? input : undefined;
    const signal = init?.signal ?? requestInput?.signal ?? undefined;
    const hasInitBody = init?.body !== undefined && init?.body !== null;
    const requestReplayable = requestInput !== undefined && !requestInput.bodyUsed;
    const replayable = hasInitBody
      ? isReplayableBody(init?.body)
      : requestInput
        ? requestReplayable
        : isReplayableBody(init?.body);
    const useClonedRequest = requestInput !== undefined && !hasInitBody && requestReplayable;

    const mergedHeaders = new Headers(requestInput?.headers);
    if (init?.headers) {
      new Headers(init.headers).forEach((value, key) => {
        mergedHeaders.set(key, value);
      });
    }
    let headersChanged = false;
    const existingSessionId = mergedHeaders.get("session-id")?.trim() || undefined;
    const effectiveSessionId = existingSessionId ?? fallbackAffinityId ?? fallbackSessionId;
    if (effectiveSessionId && !existingSessionId) {
      mergedHeaders.set("session-id", effectiveSessionId);
      headersChanged = true;
    }
    if (fallbackSessionId && !mergedHeaders.has("thread-id")) {
      mergedHeaders.set("thread-id", fallbackSessionId);
      headersChanged = true;
    }
    const turnStateKey = effectiveSessionId
      ? turnStateCacheKey(effectiveSessionId, mergedHeaders.get("authorization"))
      : undefined;
    if (turnStateKey && !mergedHeaders.has("x-codex-turn-state")) {
      const cachedTurnState = turnStateBySession.get(turnStateKey);
      if (cachedTurnState) {
        mergedHeaders.set("x-codex-turn-state", cachedTurnState);
        headersChanged = true;
      }
    }
    const attemptInit = headersChanged ? { ...init, headers: mergedHeaders } : init;

    for (;;) {
      throwIfAborted(signal);
      const attemptInput = useClonedRequest ? requestInput.clone() : input;
      const response = await baseFetch(attemptInput, attemptInit);
      if (response.ok) {
        if (turnStateKey) {
          const nextTurnState = response.headers.get("x-codex-turn-state")?.trim();
          if (nextTurnState) setTurnState(turnStateKey, nextTurnState);
        }
        return response;
      }

      let text = "";
      try {
        text = await response.text();
      } catch {
        // body not readable; classify from status alone
      }
      const classified: ClassifiedError = classifyHttpFailure(response.status, text, response.headers);

      if (classified.kind === "subscription_unavailable" && attempt < maxRetries && replayable) {
        const delay = backoff[Math.min(attempt, backoff.length - 1)] ?? 1_000;
        attempt += 1;
        await sleep(delay, signal);
        throwIfAborted(signal);
        continue;
      }

      if (
        turnStateKey &&
        (classified.kind === "subscription_usage_limit" || response.status === 401 || response.status === 403)
      ) {
        turnStateBySession.delete(turnStateKey);
      }

      options.onFailure?.(classified);
      const headers = new Headers(response.headers);
      for (const name of ["content-encoding", "content-length", "transfer-encoding", "connection"]) {
        headers.delete(name);
      }
      for (const name of DIAGNOSTIC_RESPONSE_HEADERS) {
        const value = headers.get(name);
        if (value !== null) headers.set(name, redactSecrets(value));
      }
      if (classified.kind === "subscription_usage_limit") {
        // OMP 19.8.14 honors this explicit verdict before status/text heuristics.
        headers.set("x-should-retry", "false");
      }
      const nullBody = response.status === 304 || response.status === 204 || response.status === 205;
      if (nullBody) {
        return new Response(null, {
          status: response.status,
          statusText: response.statusText,
          headers,
        });
      }
      headers.set("content-type", "application/json");
      const body = JSON.stringify({
        detail: classified.message,
        status: classified.status,
        error: {
          message: classified.message,
          type: classified.kind,
          code: classified.code ?? classified.kind,
          status: classified.status,
          detail: classified.detail,
          request_id: classified.requestId,
          retry_after: classified.retryAfter,
          resets_at: classified.resetsAt,
        },
      });
      return new Response(body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    }
  }) as typeof fetch;
}
