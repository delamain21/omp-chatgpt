/**
 * Shared SIWC auth errors and small helpers used by auth.ts, loopback.ts,
 * and jwks.ts. Keeping these separate avoids circular imports between the
 * split auth modules.
 */

import { timingSafeEqual } from "node:crypto";

export interface SiwcAuthErrorDetails {
  status?: number;
  error?: string;
  errorDescription?: string;
}

export class SiwcAuthError extends Error {
  readonly code: string;
  readonly status: number | undefined;
  readonly error: string | undefined;
  readonly errorDescription: string | undefined;

  constructor(code: string, message: string, details: SiwcAuthErrorDetails = {}) {
    super(message);
    this.name = "SiwcAuthError";
    this.code = code;
    this.status = details.status;
    this.error = details.error;
    this.errorDescription = details.errorDescription;
  }
}

export interface ReauthorizeRequiredParams {
  clientId?: string;
  code?: string;
  description?: string;
  status?: number;
  message: string;
}

/** The refresh grant is dead; the issued client_id is preserved for reauth. */
export class ReauthorizeRequiredError extends SiwcAuthError {
  readonly clientId: string | undefined;

  constructor(params: ReauthorizeRequiredParams) {
    super(params.code ?? "reauthorize_required", params.message, {
      status: params.status,
      error: params.code,
      errorDescription: params.description,
    });
    this.name = "ReauthorizeRequiredError";
    this.clientId = params.clientId;
  }
}

/** invalid_client: registration/configuration issue, not an expired session. */
export class RegistrationConfigError extends SiwcAuthError {
  readonly clientId: string | undefined;

  constructor(params: ReauthorizeRequiredParams) {
    super(params.code ?? "invalid_client", params.message, {
      status: params.status,
      error: params.code,
      errorDescription: params.description,
    });
    this.name = "RegistrationConfigError";
    this.clientId = params.clientId;
  }
}

export class PlanScopeRequiredError extends Error {
  readonly code = "plan_scope_required";

  constructor(
    message = "ChatGPT plan usage is not enabled for this sign-in (missing scope chatgpt.tokens.use.direct). Run /chatgpt reconsent and approve ChatGPT plan usage, then try again.",
  ) {
    super(message);
    this.name = "PlanScopeRequiredError";
  }
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export function combineSignals(
  signal: AbortSignal | undefined,
  timeoutMs: number,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("request timed out")), timeoutMs);
  const onAbort = () => controller.abort(signal?.reason);
  if (signal) {
    if (signal.aborted) controller.abort(signal.reason);
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    },
  };
}

export function isSafeClientId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9._-]{1,256}$/.test(value.trim());
}
