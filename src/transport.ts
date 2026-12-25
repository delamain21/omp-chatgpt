/**
 * Transport safety for ChatGPT requests:
 * - strips Responses fields unsupported by the SIWC plan route,
 * - enforces store:false and stream:true,
 * - moves system-role input items into instructions,
 * - rewrites pre-stream error bodies with classified, actionable messages,
 * - retries subscription_unavailable responses with bounded backoff.
 */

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
] as const;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function contentText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts: string[] = [];
  for (const item of content) {
    const rec = asRecord(item);
    if (!rec) continue;
    if ((rec.type === "text" || rec.type === "input_text" || rec.type === undefined) && typeof rec.text === "string") {
      parts.push(rec.text);
    }
  }
  return parts.join("\n");
}

/**
 * Sanitize a Responses API request body for the ChatGPT plan route. Also
 * moves any system-role items out of `input` and into `instructions`.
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

  if (Array.isArray(rec.input)) {
    const extracted: string[] = [];
    const kept: unknown[] = [];
    let changed = false;
    for (const item of rec.input) {
      const itemRec = asRecord(item);
      if (itemRec && itemRec.role === "system") {
        changed = true;
        const text = contentText(itemRec.content);
        if (text) extracted.push(text);
      } else {
        kept.push(item);
      }
    }
    if (changed) {
      body.input = kept;
      if (extracted.length > 0) {
        const existing = typeof body.instructions === "string" ? body.instructions : "";
        const addition = extracted.join("\n\n");
        body.instructions = existing ? `${existing}\n\n${addition}` : addition;
      }
    }
  }
  return body;
}

export interface PlanFetchOptions {
  fetch?: typeof fetch;
  maxRetries?: number;
  backoffMs?: number[];
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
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
    for (;;) {
      throwIfAborted(signal);
      const attemptInput = useClonedRequest ? requestInput.clone() : input;
      const response = await baseFetch(attemptInput, init);
      if (response.ok) return response;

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
