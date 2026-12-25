/**
 * Error classification for the ChatGPT (SIWC) transport.
 *
 * Handles pre-stream HTTP bodies such as {"detail": "..."} and mid-stream
 * `response.failed` SSE events, including OpenAI's `subscription_sharing_*`
 * error codes. Messages never guess a usage-limit reset time.
 */

export type ErrorKind =
  | "subscription_usage_limit"
  | "subscription_not_eligible"
  | "subscription_unavailable"
  | "auth"
  | "forbidden"
  | "service_unavailable"
  | "rate_limit"
  | "invalid_request"
  | "server_error"
  | "unknown";

export interface ClassifiedError {
  kind: ErrorKind;
  code?: string;
  message: string;
  detail?: string;
  status?: number;
  retryable: boolean;
  terminal: boolean;
  preserveCredentials: boolean;
  /** Maximum retries for retryable errors (bounded). */
  maxRetries: number;
  /** Deterministic backoff schedule in milliseconds. */
  backoffMs: number[];
  raw?: string;
  /** Redacted upstream correlation and reset metadata. */
  requestId?: string;
  retryAfter?: string;
  resetsAt?: string;
}

export interface OAuthErrorInfo {
  code?: string;
  description?: string;
  detail?: string;
  type?: string;
  raw?: string;
  requestId?: string;
  retryAfter?: string;
  resetsAt?: string;
}

export interface RedactSecretsOptions {
  accessToken?: string;
}

type ErrorHeaders = Headers | Record<string, unknown> | undefined;

const REQUEST_ID_HEADER_NAMES = [
  "x-request-id",
  "x_request_id",
  "request-id",
  "request_id",
  "requestId",
] as const;
const RETRY_AFTER_HEADER_NAMES = ["retry-after", "retry_after", "retryAfter"] as const;
const RESET_AT_HEADER_NAMES = [
  "resets_at",
  "reset_at",
  "resetAt",
  "x-resets-at",
  "x-ratelimit-reset",
] as const;

/** Diagnostic response headers whose values must be redacted before rewriting. */
export const DIAGNOSTIC_RESPONSE_HEADERS = [
  ...REQUEST_ID_HEADER_NAMES,
  ...RETRY_AFTER_HEADER_NAMES,
  ...RESET_AT_HEADER_NAMES,
] as const;

const LOWERCASE_SNAKE_CASE_IDENTIFIER = /^[a-z]+(?:_[a-z]+)+$/;
const REQ_CORRELATION_ID = /^req_[A-Za-z0-9_-]+$/;

/**
 * Shared secret redaction for OAuth/API error snippets: explicit access
 * tokens, JSON/form-encoded token fields, Bearer headers, JWTs, provider
 * token prefixes, and generic long token strings.
 */
export function redactSecrets(text: string, options: RedactSecretsOptions = {}): string {
  let compact = String(text ?? "").replace(/\s+/g, " ").trim();
  if (options.accessToken) compact = compact.split(options.accessToken).join("[redacted]");
  return compact
    .replace(/\bBearer\s+[^\s"']+/gi, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g, "[redacted-jwt]")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|oaiapp_[A-Za-z0-9_-]{8,})\b/g, "[redacted]")
    .replace(/\b(access_token|refresh_token|id_token(?:_hint)?|client_secret|code|token)=([^&\s"']+)/gi, "$1=[redacted]")
    .replace(/"(access_token|refresh_token|id_token(?:_hint)?|client_secret|code|token|access|refresh|idToken)"\s*:\s*"[^"]*"/gi, '"$1":"[redacted]"')
    .replace(/\b[A-Za-z0-9_-]{40,}\b/g, (match) => {
      // Secret-specific replacers above run first; preserve only diagnostic identifiers here.
      if (LOWERCASE_SNAKE_CASE_IDENTIFIER.test(match) || REQ_CORRELATION_ID.test(match)) return match;
      return "[redacted]";
    });
}

const SUBSCRIPTION_CODES = [
  "subscription_sharing_usage_limit_exceeded",
  "subscription_sharing_user_not_eligible",
  "subscription_sharing_usage_unavailable",
  "subscription_sharing_user_unavailable",
] as const;

export type SubscriptionCode = (typeof SUBSCRIPTION_CODES)[number];

const SUBSCRIPTION_CODE_TABLE: Record<string, true> = {
  subscription_sharing_usage_limit_exceeded: true,
  subscription_sharing_user_not_eligible: true,
  subscription_sharing_usage_unavailable: true,
  subscription_sharing_user_unavailable: true,
};

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

function stringValue(value: unknown): string | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return nonEmptyString(value);
}

function headerValue(headers: ErrorHeaders, ...names: string[]): string | undefined {
  if (!headers) return undefined;
  for (const name of names) {
    if (typeof Headers !== "undefined" && headers instanceof Headers) {
      const value = stringValue(headers.get(name));
      if (value) return value;
      continue;
    }
    for (const [key, raw] of Object.entries(headers)) {
      if (key.toLowerCase() !== name.toLowerCase()) continue;
      const value = stringValue(raw);
      if (value) return value;
    }
  }
  return undefined;
}

function contextValue(
  records: Array<Record<string, unknown> | undefined>,
  names: readonly string[],
): string | undefined {
  for (const record of records) {
    for (const name of names) {
      const value = stringValue(record?.[name]);
      if (value) return value;
    }
  }
  return undefined;
}

function redactedText(value: string | undefined): string | undefined {
  return value === undefined ? undefined : nonEmptyString(redactSecrets(value));
}

function findSubscriptionCode(...texts: Array<string | undefined>): SubscriptionCode | undefined {
  for (const text of texts) {
    if (!text) continue;
    const normalized = text.trim().toLowerCase();
    if (Object.hasOwn(SUBSCRIPTION_CODE_TABLE, normalized)) return normalized as SubscriptionCode;
    for (const match of text.matchAll(/\bsubscription_sharing_[a-z0-9_]+\b/gi)) {
      const normalizedMatch = match[0].toLowerCase();
      if (Object.hasOwn(SUBSCRIPTION_CODE_TABLE, normalizedMatch)) return normalizedMatch as SubscriptionCode;
    }
  }
  return undefined;
}

function parseMaybeJson(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

/** Extract OAuth/error fields without discarding provider details. */
export function extractErrorInfo(payload: unknown, fallbackText?: string): OAuthErrorInfo {
  let value = payload;
  let raw: string | undefined;
  if (typeof value === "string") {
    raw = value.trim().slice(0, 2_000) || undefined;
    const parsed = parseMaybeJson(value);
    if (parsed !== undefined) {
      value = parsed;
      raw = undefined;
    }
  }
  if (value === undefined && fallbackText !== undefined) {
    raw = fallbackText.trim().slice(0, 2_000) || undefined;
    const parsed = parseMaybeJson(fallbackText);
    if (parsed !== undefined) value = parsed;
  }
  const rec = asRecord(value);
  if (!rec) {
    const detail = raw;
    return { detail, description: detail, code: findSubscriptionCode(detail), raw };
  }

  let code = nonEmptyString(rec.code);
  let description = nonEmptyString(rec.error_description);
  let detail = nonEmptyString(rec.detail);
  let type = nonEmptyString(rec.type);
  let message = nonEmptyString(rec.message);

  // Nested detail object/string.
  const detailRec = asRecord(rec.detail);
  if (detailRec) {
    code ??= nonEmptyString(detailRec.code);
    message ??= nonEmptyString(detailRec.message);
    description ??= nonEmptyString(detailRec.error_description);
    detail = detail ?? nonEmptyString(detailRec.detail);
  }

  // Nested OpenAI error object: {"error": {"message", "type", "code"}}.
  const errorRec = asRecord(rec.error);
  if (errorRec) {
    code ??= nonEmptyString(errorRec.code);
    type ??= nonEmptyString(errorRec.type);
    message ??= nonEmptyString(errorRec.message);
    description ??= nonEmptyString(errorRec.error_description);
    detail = detail ?? nonEmptyString(errorRec.detail);
  } else if (typeof rec.error === "string") {
    code ??= nonEmptyString(rec.error);
    description ??= nonEmptyString(rec.error);
    detail = detail ?? nonEmptyString(rec.error);
  }

  // Nested response object from SSE `response.failed`.
  const responseRec = asRecord(rec.response);
  const respErrorRec = asRecord(responseRec?.error);
  if (responseRec) {
    if (respErrorRec) {
      code ??= nonEmptyString(respErrorRec.code);
      type ??= nonEmptyString(respErrorRec.type);
      message ??= nonEmptyString(respErrorRec.message);
    }
    const respDetails = nonEmptyString(responseRec.details);
    detail = detail ?? respDetails;
  }

  const contextRecords = [rec, detailRec, errorRec, responseRec, respErrorRec];
  const requestId = contextValue(contextRecords, REQUEST_ID_HEADER_NAMES);
  const retryAfter = contextValue(contextRecords, RETRY_AFTER_HEADER_NAMES);
  const resetsAt = contextValue(contextRecords, RESET_AT_HEADER_NAMES);
  const subscriptionCode = findSubscriptionCode(code, detail, description, message, raw);
  const effectiveDetail = detail ?? message ?? description ?? raw;
  if (!code && subscriptionCode) code = subscriptionCode;
  if (!description) description = detail ?? message;

  return {
    code,
    description,
    detail: effectiveDetail,
    type,
    raw,
    ...(requestId ? { requestId } : {}),
    ...(retryAfter ? { retryAfter } : {}),
    ...(resetsAt ? { resetsAt } : {}),
  };
}

export interface ClassifyFailureInput {
  status?: number;
  payload?: unknown;
  text?: string;
  headers?: ErrorHeaders;
}

const MAX_RETRIES = 2;
export const UNAVAILABLE_BACKOFF_MS = [1_000, 3_000];

function formatFailureContext(
  status: number | undefined,
  detail: string | undefined,
  requestId: string | undefined,
  retryAfter: string | undefined,
  resetsAt: string | undefined,
): string {
  const parts = [
    status !== undefined ? `HTTP ${status}` : undefined,
    detail ? `upstream detail: ${detail}` : undefined,
    requestId ? `x-request-id: ${requestId}` : undefined,
    retryAfter ? `Retry-After: ${retryAfter}` : undefined,
    resetsAt ? `resets_at: ${resetsAt}` : undefined,
  ].filter((part): part is string => part !== undefined);
  return parts.length > 0 ? ` (${parts.join("; ")})` : "";
}

/** Classify a failed API/OAuth payload (pre-stream or response.failed). */
export function classifyFailure(input: ClassifyFailureInput): ClassifiedError {
  const info = extractErrorInfo(input.payload, input.text);
  const status = input.status;
  const code = info.code;
  const subscriptionCode = findSubscriptionCode(info.code, info.detail, info.description);
  const detail = redactedText(info.detail ?? info.description);
  const description = redactedText(info.description);
  const raw = redactedText(info.raw);
  const requestId = redactedText(
    headerValue(input.headers, ...REQUEST_ID_HEADER_NAMES) ?? info.requestId,
  );
  const retryAfter = redactedText(
    headerValue(input.headers, ...RETRY_AFTER_HEADER_NAMES) ?? info.retryAfter,
  );
  const resetsAt = redactedText(
    headerValue(input.headers, ...RESET_AT_HEADER_NAMES) ?? info.resetsAt,
  );
  const base = {
    ...(code ? { code } : {}),
    ...(detail ? { detail } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(raw ? { raw } : {}),
    ...(requestId ? { requestId } : {}),
    ...(retryAfter ? { retryAfter } : {}),
    ...(resetsAt ? { resetsAt } : {}),
  };

  if (subscriptionCode === "subscription_sharing_usage_limit_exceeded") {
    return {
      ...base,
      kind: "subscription_usage_limit",
      message: `ChatGPT plan usage limit exceeded${formatFailureContext(status, detail, requestId, retryAfter, resetsAt)}. Open ChatGPT Settings → Usage to review app-specific and plan limits; wait for the applicable reset or upgrade your plan, then try again.`,
      retryable: false,
      terminal: false,
      preserveCredentials: true,
      maxRetries: 0,
      backoffMs: [],
    };
  }

  if (subscriptionCode === "subscription_sharing_user_not_eligible") {
    return {
      ...base,
      kind: "subscription_not_eligible",
      message:
        "This OpenAI account is not eligible for ChatGPT plan usage. Sign in with an eligible ChatGPT plan account or choose another provider.",
      retryable: false,
      terminal: true,
      preserveCredentials: true,
      maxRetries: 0,
      backoffMs: [],
    };
  }

  if (
    subscriptionCode === "subscription_sharing_usage_unavailable" ||
    subscriptionCode === "subscription_sharing_user_unavailable"
  ) {
    return {
      ...base,
      kind: "subscription_unavailable",
      message: `ChatGPT plan usage is temporarily unavailable (${subscriptionCode}). Your credentials are preserved; try again shortly.`,
      retryable: true,
      terminal: false,
      preserveCredentials: true,
      maxRetries: MAX_RETRIES,
      backoffMs: UNAVAILABLE_BACKOFF_MS,
    };
  }

  if (status === 401) {
    return {
      ...base,
      kind: "auth",
      message: `ChatGPT plan credentials were rejected (401)${detail ? `: ${detail}` : ""}. Run /login chatgpt to sign in again.`,
      retryable: false,
      terminal: false,
      preserveCredentials: true,
      maxRetries: 0,
      backoffMs: [],
    };
  }

  if (status === 403) {
    return {
      ...base,
      kind: "forbidden",
      message: `ChatGPT plan request was forbidden (403)${detail ? `: ${detail}` : ""}.`,
      retryable: false,
      terminal: false,
      preserveCredentials: true,
      maxRetries: 0,
      backoffMs: [],
    };
  }

  if (status === 503) {
    return {
      ...base,
      kind: "service_unavailable",
      message: `ChatGPT plan service is temporarily unavailable (503)${detail ? `: ${detail}` : ""}. Try again shortly.`,
      retryable: true,
      terminal: false,
      preserveCredentials: true,
      maxRetries: MAX_RETRIES,
      backoffMs: UNAVAILABLE_BACKOFF_MS,
    };
  }

  if (status === 429) {
    return {
      ...base,
      kind: "rate_limit",
      message: `ChatGPT plan request was rate limited (429)${detail ? `: ${detail}` : ""}. Try again shortly.`,
      retryable: true,
      terminal: false,
      preserveCredentials: true,
      maxRetries: MAX_RETRIES,
      backoffMs: UNAVAILABLE_BACKOFF_MS,
    };
  }

  if (status === 400 || status === 422) {
    return {
      ...base,
      kind: "invalid_request",
      message: `ChatGPT plan rejected the request (${status})${detail ? `: ${detail}` : ""}.`,
      retryable: false,
      terminal: false,
      preserveCredentials: true,
      maxRetries: 0,
      backoffMs: [],
    };
  }

  if (status !== undefined && status >= 500) {
    return {
      ...base,
      kind: "server_error",
      message: `ChatGPT plan request failed (${status})${detail ? `: ${detail}` : ""}.`,
      retryable: true,
      terminal: false,
      preserveCredentials: true,
      maxRetries: MAX_RETRIES,
      backoffMs: UNAVAILABLE_BACKOFF_MS,
    };
  }

  return {
    ...base,
    kind: "unknown",
    message:
      detail ??
      description ??
      raw ??
      `ChatGPT plan request failed${status !== undefined ? ` (${status})` : ""}.`,
    retryable: false,
    terminal: false,
    preserveCredentials: true,
    maxRetries: 0,
    backoffMs: [],
  };
}

/** Classify a non-2xx HTTP response body (JSON or text). */
export function classifyHttpFailure(status: number, bodyText: string, headers?: ErrorHeaders): ClassifiedError {
  const parsed = parseMaybeJson(bodyText);
  return classifyFailure({ status, payload: parsed, text: bodyText, headers });
}

/**
 * Classify a mid-stream SSE event (`response.failed` or `error`). Returns
 * undefined for all other events.
 */
export function classifyStreamEvent(event: unknown): ClassifiedError | undefined {
  let value = event;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "[DONE]") return undefined;
    const parsed = parseMaybeJson(trimmed);
    if (parsed === undefined) return undefined;
    value = parsed;
  }
  const rec = asRecord(value);
  if (!rec) return undefined;
  const type = nonEmptyString(rec.type);
  if (type !== "response.failed" && type !== "error") return undefined;

  const responseRec = asRecord(rec.response);
  const responseStatus = typeof responseRec?.status === "number" ? responseRec.status : undefined;
  const status = typeof rec.status === "number" ? rec.status : responseStatus;

  // An `error` event can be `{type:"error", error:{...}}` or `{type:"error", code, message}`.
  const payload = asRecord(responseRec?.error) !== undefined ? { response: responseRec } : rec;
  const diagnosticContext = Object.assign(
    {},
    rec,
    responseRec,
    asRecord(rec.headers),
    asRecord(responseRec?.headers),
  );
  const classified = classifyFailure({ status, payload, headers: diagnosticContext });
  if (classified.kind === "unknown") {
    const fallback = extractErrorInfo(rec);
    const fallbackMessage = redactedText(fallback.detail ?? fallback.description);
    const fallbackRaw = redactedText(fallback.raw);
    if (fallbackMessage) {
      return {
        ...classified,
        message: fallbackMessage,
        detail: fallbackMessage,
        ...(fallbackRaw ? { raw: fallbackRaw } : {}),
      };
    }
  }
  return classified;
}
