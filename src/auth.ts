/**
 * OpenAI Sign in with ChatGPT (SIWC / dynamic_agent_client) OIDC flow.
 *
 * Credentials live in OMP; the local sidecar stores only the machine
 * host ID and the last issued registration (pendingClient) and never tokens.
 */

import { createHash, randomBytes } from "node:crypto";
import {
  SiwcAuthError,
  ReauthorizeRequiredError,
  RegistrationConfigError,
  PlanScopeRequiredError,
  asRecord,
  combineSignals,
  isSafeClientId,
  nonEmptyString,
} from "./auth-common.js";
import { extractErrorInfo, redactSecrets } from "./errors.js";
import { startLoopbackServer, type LoopbackCallback } from "./loopback.js";
import { verifyIdToken } from "./jwks.js";
import {
  AGENT_NAME_HINT,
  DEFAULT_AUTHORIZATION_ENDPOINT,
  DEFAULT_ISSUER,
  DEFAULT_JWKS_URI,
  DEFAULT_REVOCATION_ENDPOINT,
  DEFAULT_TOKEN_ENDPOINT,
  DYNAMIC_CLIENT_ID,
  OIDC_DISCOVERY_URL,
  PLAN_USAGE_SCOPE,
  SIWC_RESOURCE,
  SIWC_SCOPE,
} from "./protocol.js";
import {
  accountIdOf,
  getOrCreateHostId,
  persistPendingClient,
  registrationOf,
  REMOTE_REFRESH_SENTINEL,
} from "./storage.js";

export {
  AGENT_NAME_HINT,
  CALLBACK_HOST,
  CALLBACK_PATH,
  CLOCK_SKEW_SECONDS,
  DEFAULT_AUTHORIZATION_ENDPOINT,
  DEFAULT_ISSUER,
  DEFAULT_JWKS_URI,
  DEFAULT_LOGIN_TIMEOUT_MS,
  DEFAULT_REVOCATION_ENDPOINT,
  DEFAULT_TOKEN_ENDPOINT,
  DYNAMIC_CLIENT_ID,
  OIDC_DISCOVERY_URL,
  PLAN_USAGE_SCOPE,
  SIWC_RESOURCE,
  SIWC_SCOPE,
} from "./protocol.js";
export {
  PlanScopeRequiredError,
  ReauthorizeRequiredError,
  RegistrationConfigError,
  SiwcAuthError,
  isSafeClientId,
} from "./auth-common.js";
export type { ReauthorizeRequiredParams, SiwcAuthErrorDetails } from "./auth-common.js";
export { startLoopbackServer } from "./loopback.js";
export type { LoopbackCallback, LoopbackOptions, LoopbackSession } from "./loopback.js";
export { clearJwksCache, verifyIdToken } from "./jwks.js";
export type { IdTokenClaims, VerifyIdTokenOptions } from "./jwks.js";

// ---------------------------------------------------------------------------
// Errors and public credential shapes
// ---------------------------------------------------------------------------

export interface PlanCredential {
  type?: "oauth";
  access: string;
  refresh: string;
  expires: number;
  accountId: string;
  sub: string;
  clientId: string;
  email?: string;
  scope: string;
  planUsageEnabled: boolean;
}

export type CredentialLike = Partial<PlanCredential>;

export interface LoginCallbacks {
  onAuth?: (info: { url: string; instructions?: string }) => void | Promise<void>;
  onProgress?: (message: string) => void;
  onPrompt?: (prompt: { message: string; placeholder?: string }) => Promise<string>;
  signal?: AbortSignal;
}

export interface OidcMetadata {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint: string;
  jwksUri: string;
  /** Discovery id_token_signing_alg_values_supported when advertised. */
  idTokenSigningAlgValuesSupported?: string[];
}

export interface DiscoverOptions {
  discoveryUrl?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface AuthorizationUrlParams {
  authorizationEndpoint?: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  hostId: string;
  /** Issued client_id used for targeted reconsent; omitted for fresh registration. */
  clientId?: string;
}

export interface TokenResult {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  scope?: string;
  tokenType?: string;
  expiresIn?: number;
  raw: Record<string, unknown>;
}

export interface ExchangeOptions {
  tokenEndpoint: string;
  clientId: string;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface RefreshTokenRequestOptions {
  clientId: string;
  refreshToken: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface ReconsentTarget {
  sub: string;
  clientId: string;
}

export interface LoginOptions {
  /** Targeted reconsent for an existing issued (sub, client_id) registration. */
  target?: ReconsentTarget;
  callbacks?: LoginCallbacks;
  fetch?: typeof fetch;
  discoveryUrl?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
  preferredPort?: number;
  now?: () => number;
  clockSkewSec?: number;
}

export interface RefreshOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  now?: () => number;
  discoveryUrl?: string;
  timeoutMs?: number;
  clockSkewSec?: number;
}

export interface RevokeOptions {
  revocationEndpoint: string;
  clientId: string;
  token: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  maxAttempts?: number;
  backoffMs?: number[];
  timeoutMs?: number;
}

export interface RevokeResult {
  ok: boolean;
  attempts: number;
  status?: number;
  error?: string;
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

function parseJsonLoose(text: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

function bodySnippet(text: string, secrets: readonly (string | undefined)[] = []): string {
  let value = String(text ?? "");
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      value = value.split(secret).join("[redacted]");
    }
  }
  const compact = redactSecrets(value);
  return compact.length > 500 ? `${compact.slice(0, 500)}…` : compact;
}

// ---------------------------------------------------------------------------
// OIDC discovery, PKCE, authorization URL
// ---------------------------------------------------------------------------

function isLoopbackHostname(hostname: string): boolean {
  return hostname === "127.0.0.1";
}

function parseEndpointUrl(raw: string, allowHttp: boolean): URL | undefined {
  try {
    const url = new URL(raw);
    if (url.username || url.password) return undefined;
    if (url.protocol === "https:") return url;
    if (allowHttp && url.protocol === "http:" && isLoopbackHostname(url.hostname)) return url;
    return undefined;
  } catch {
    return undefined;
  }
}

function defaultMetadata(): OidcMetadata {
  return {
    issuer: DEFAULT_ISSUER,
    authorizationEndpoint: DEFAULT_AUTHORIZATION_ENDPOINT,
    tokenEndpoint: DEFAULT_TOKEN_ENDPOINT,
    revocationEndpoint: DEFAULT_REVOCATION_ENDPOINT,
    jwksUri: DEFAULT_JWKS_URI,
  };
}

function parseSigningAlgorithms(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) return undefined;
  const algorithms: string[] = [];
  for (const entry of value) {
    const algorithm = nonEmptyString(entry);
    if (!algorithm) return undefined;
    algorithms.push(algorithm);
  }
  return algorithms;
}

/** Discover endpoints, falling back to OpenAI's safe defaults on failure. */
export async function discoverOidc(options: DiscoverOptions = {}): Promise<OidcMetadata> {
  const fallback = defaultMetadata();
  if (options.signal?.aborted) {
    throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
  }
  const discoveryUrl = options.discoveryUrl ?? OIDC_DISCOVERY_URL;
  let parsedDiscovery: URL;
  try {
    parsedDiscovery = new URL(discoveryUrl);
  } catch {
    return fallback;
  }
  if (parsedDiscovery.username || parsedDiscovery.password) return fallback;
  const loopbackDiscovery =
    parsedDiscovery.protocol === "http:" && isLoopbackHostname(parsedDiscovery.hostname);
  if (parsedDiscovery.protocol !== "https:" && !loopbackDiscovery) return fallback;
  const allowHttp = loopbackDiscovery;
  const expectedOrigin = parsedDiscovery.origin;
  const fetchImpl = options.fetch ?? fetch;
  const { signal, cleanup } = combineSignals(options.signal, options.timeoutMs ?? 10_000);
  try {
    const response = await fetchImpl(discoveryUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      signal,
    });
    if (!response.ok) return fallback;
    const rec = asRecord(await response.json());
    if (!rec) return fallback;
    const pick = (key: string, fallbackValue: string): string => {
      const raw = nonEmptyString(rec[key]);
      if (!raw) return fallbackValue;
      const parsed = parseEndpointUrl(raw, allowHttp);
      if (!parsed || parsed.origin !== expectedOrigin) return fallbackValue;
      return raw;
    };
    const idTokenSigningAlgValuesSupported = parseSigningAlgorithms(rec.id_token_signing_alg_values_supported);
    return {
      issuer: pick("issuer", fallback.issuer),
      authorizationEndpoint: pick("authorization_endpoint", fallback.authorizationEndpoint),
      tokenEndpoint: pick("token_endpoint", fallback.tokenEndpoint),
      revocationEndpoint: pick("revocation_endpoint", fallback.revocationEndpoint),
      jwksUri: pick("jwks_uri", fallback.jwksUri),
      ...(idTokenSigningAlgValuesSupported !== undefined ? { idTokenSigningAlgValuesSupported } : {}),
    };
  } catch {
    if (options.signal?.aborted) {
      throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
    }
    return fallback;
  } finally {
    cleanup();
  }
}

export function createPkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(64).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** An issued client_id is any persisted non-dynamic registration id (oaiapp_…). */
export function isIssuedClientId(value: unknown): value is string {
  return isSafeClientId(value) && value.trim() !== DYNAMIC_CLIENT_ID;
}

/**
 * Build the authorization URL. Fresh registrations use dynamic_agent_client
 * plus agent_name_hint; targeted reconsent uses the issued client_id with
 * prompt=consent. Login hints are never sent.
 */
export function buildAuthorizationUrl(params: AuthorizationUrlParams): string {
  const url = new URL(params.authorizationEndpoint ?? DEFAULT_AUTHORIZATION_ENDPOINT);
  const issued = isIssuedClientId(params.clientId) ? params.clientId.trim() : undefined;
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", issued ?? DYNAMIC_CLIENT_ID);
  for (const key of ["prompt", "id_token_hint", "login_hint", "agent_name_hint"]) url.searchParams.delete(key);
  if (issued) url.searchParams.set("prompt", "consent");
  else url.searchParams.set("agent_name_hint", AGENT_NAME_HINT);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", SIWC_SCOPE);
  url.searchParams.set("resource", SIWC_RESOURCE);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("ext_agent_host_id", params.hostId);
  return url.toString();
}

// ---------------------------------------------------------------------------
// OAuth error extraction
// ---------------------------------------------------------------------------

const REAUTH_REFRESH_CODES: Record<string, true> = {
  invalid_grant: true,
  invalid_refresh_token: true,
  token_expired: true,
  expired_token: true,
  refresh_token_expired: true,
  refresh_token_invalidated: true,
  refresh_token_reused: true,
  refresh_token_not_found: true,
  refresh_token_revoked: true,
};

// OAuth uses a string `error`; OpenAI also nests codes in `error` or `detail`.
// Prefer a specific dead-grant code over an outer generic invalid_grant.
function oauthErrorFields(parsed: unknown, text: string, secrets: string[]) {
  const rec = asRecord(parsed);
  const detail = asRecord(rec?.detail);
  const error = asRecord(rec?.error);
  const info = extractErrorInfo(parsed, text);
  const codes = [detail?.code, error?.code, rec?.code, rec?.error, info.type]
    .filter((value): value is string => typeof value === "string" && /^[a-z0-9_]{1,64}$/i.test(value));
  const code = codes.find(value => Object.hasOwn(REAUTH_REFRESH_CODES, value)) ?? codes[0];
  const description = [rec?.error_description, detail?.message, error?.message, info.detail, info.description]
    .find(value => typeof value === "string" && !codes.includes(value));
  return {
    code: code ? bodySnippet(code, secrets) : undefined,
    detail: typeof description === "string" ? bodySnippet(description, secrets) : undefined,
  };
}

// ---------------------------------------------------------------------------
// Token exchange and refresh requests
// ---------------------------------------------------------------------------

function parseTokenResponse(rec: Record<string, unknown>, context: string): TokenResult {
  const accessToken = nonEmptyString(rec.access_token);
  if (!accessToken) {
    throw new SiwcAuthError("token_response", `${context} did not include access_token.`, { status: 200 });
  }
  const result: TokenResult = { accessToken, raw: rec };
  const refreshToken = nonEmptyString(rec.refresh_token);
  if (refreshToken) result.refreshToken = refreshToken;
  const idToken = nonEmptyString(rec.id_token);
  if (rec.id_token !== undefined && !idToken) throw new SiwcAuthError("token_response", "Invalid id_token.");
  if (idToken) result.idToken = idToken;
  const scope = nonEmptyString(rec.scope);
  if (scope) result.scope = scope;
  const tokenType = nonEmptyString(rec.token_type);
  if (tokenType) result.tokenType = tokenType;
  const expiresRaw = typeof rec.expires_in === "number" ? rec.expires_in : typeof rec.expires_in === "string" && rec.expires_in.trim() !== "" ? Number(rec.expires_in) : undefined;
  if (expiresRaw !== undefined && Number.isFinite(expiresRaw) && expiresRaw > 0) result.expiresIn = expiresRaw;
  return result;
}

/** Exchange an authorization code at token_endpoint (public client, no secret). */
export async function exchangeAuthorizationCode(options: ExchangeOptions): Promise<TokenResult> {
  const fetchImpl = options.fetch ?? fetch;
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: options.clientId,
    code: options.code,
    redirect_uri: options.redirectUri,
    code_verifier: options.codeVerifier,
    resource: SIWC_RESOURCE,
  });
  const { signal, cleanup } = combineSignals(options.signal, options.timeoutMs ?? 20_000);
  try {
    let response: Response;
    try {
      response = await fetchImpl(options.tokenEndpoint, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
        redirect: "error",
        signal,
      });
    } catch (error) {
      if (options.signal?.aborted) throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
      throw new SiwcAuthError("token_request_failed", "Token exchange request failed.");
    }
    const text = await response.text();
    const parsed = parseJsonLoose(text);
    if (!response.ok) {
      const { code, detail } = oauthErrorFields(parsed, text, [options.code, options.codeVerifier]);
      const parts = [`Token exchange failed (HTTP ${response.status})`];
      if (code) parts.push(code);
      if (detail) parts.push(detail);
      throw new SiwcAuthError(code ?? "token_exchange_failed", parts.join(": "), {
        status: response.status,
        error: code,
        errorDescription: detail,
      });
    }
    const rec = asRecord(parsed);
    if (!rec) {
      throw new SiwcAuthError("token_response", "Token endpoint returned invalid JSON.", {
        status: response.status,
      });
    }
    return parseTokenResponse(rec, "Token response");
  } finally {
    cleanup();
  }
}

/** Refresh using a refresh token; maps dead-grant errors clearly. */
export async function requestTokenRefresh(tokenEndpoint: string, options: RefreshTokenRequestOptions): Promise<TokenResult> {
  const fetchImpl = options.fetch ?? fetch;
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    client_id: options.clientId,
    refresh_token: options.refreshToken,
    resource: SIWC_RESOURCE,
  });
  const { signal, cleanup } = combineSignals(options.signal, options.timeoutMs ?? 20_000);
  try {
    let response: Response;
    try {
      response = await fetchImpl(tokenEndpoint, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
        redirect: "error",
        signal,
      });
    } catch (error) {
      if (options.signal?.aborted) throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
      throw new SiwcAuthError("refresh_request_failed", "Token refresh request failed.");
    }
    const text = await response.text();
    const parsed = parseJsonLoose(text);
    if (!response.ok) {
      const { code, detail } = oauthErrorFields(parsed, text, [options.refreshToken]);
      if (code && Object.hasOwn(REAUTH_REFRESH_CODES, code)) {
        // OMP 19.8.14 classifies definitive failures by message, not `error.code`.
        const codeLabel = code === "invalid_grant" ? code : `${code} / invalid_grant`;
        throw new ReauthorizeRequiredError({
          clientId: options.clientId,
          code,
          ...(detail ? { description: detail } : {}),
          status: response.status,
          message: `Reauthorization required: ChatGPT plan session cannot be refreshed (${codeLabel}${detail ? `: ${detail}` : ""}). Run /login chatgpt or /chatgpt reconsent to sign in again.`,
        });
      }
      if (code === "invalid_client") {
        throw new RegistrationConfigError({
          clientId: options.clientId,
          code: "invalid_client",
          ...(detail ? { description: detail } : {}),
          status: response.status,
          message: `ChatGPT plan client registration was rejected (invalid_client${detail ? `: ${detail}` : ""}). Run /login chatgpt to register again.`,
        });
      }
      const extra = [code, detail].filter(Boolean).join(": ");
      throw new SiwcAuthError(code ?? "refresh_failed", `ChatGPT plan token refresh failed (HTTP ${response.status})${extra ? `: ${extra}` : ""}.`, {
        status: response.status,
        error: code,
        errorDescription: detail,
      });
    }
    const rec = asRecord(parsed);
    if (!rec) {
      throw new SiwcAuthError("token_response", "Refresh endpoint returned invalid JSON.", {
        status: response.status,
      });
    }
    return parseTokenResponse(rec, "Refresh response");
  } finally {
    cleanup();
  }
}

// ---------------------------------------------------------------------------
// Scope gate
// ---------------------------------------------------------------------------

export function hasPlanUsageScope(scope: string | undefined | null): boolean {
  return typeof scope === "string" && scope.trim() !== "" && scope.split(/\s+/).includes(PLAN_USAGE_SCOPE);
}

/** Gate inference: a sign-in without chatgpt.tokens.use.direct is metadata only. */
export function assertPlanUsageEnabled(credential: Pick<CredentialLike, "scope" | "planUsageEnabled">): void {
  if (hasPlanUsageScope(credential.scope) && credential.planUsageEnabled !== false) return;
  throw new PlanScopeRequiredError();
}

// ---------------------------------------------------------------------------
// Login (fresh dynamic registration + targeted reconsent)
// ---------------------------------------------------------------------------

function normalizeReconsentTarget(target: ReconsentTarget | undefined): ReconsentTarget | undefined {
  if (!target) return undefined;
  const sub = nonEmptyString(target.sub);
  const clientId = nonEmptyString(target.clientId);
  if (!sub || !clientId || !isIssuedClientId(clientId)) {
    throw new SiwcAuthError(
      "invalid_target",
      "Targeted reconsent requires an account subject and an issued client_id.",
    );
  }
  return { sub, clientId: clientId.trim() };
}

export async function loginSiwc(options: LoginOptions = {}): Promise<PlanCredential> {
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  const target = normalizeReconsentTarget(options.target);
  if (options.signal?.aborted) throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
  const hostId = await getOrCreateHostId();
  const meta = await discoverOidc({
    discoveryUrl: options.discoveryUrl,
    fetch: fetchImpl,
    signal: options.signal,
  });
  const pkce = createPkce();
  const state = randomToken(32);
  const nonce = randomToken(32);

  const session = await startLoopbackServer({
    state,
    ...(options.preferredPort !== undefined ? { preferredPort: options.preferredPort } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
    validate: (callback) => {
      const returned = callback.clientId;
      if (target) {
        if (returned === undefined) return undefined;
        return returned === target.clientId
          ? undefined
          : "Sign-in callback returned a client_id that does not match the targeted client_id.";
      }
      if (returned === undefined) return "Sign-in callback did not include an issued client_id.";
      if (!isIssuedClientId(returned)) return "Sign-in callback did not return an issued client_id.";
      return undefined;
    },
  });

  let callback: LoopbackCallback;
  try {
    const url = buildAuthorizationUrl({
      authorizationEndpoint: meta.authorizationEndpoint,
      redirectUri: session.redirectUri,
      state,
      nonce,
      codeChallenge: pkce.challenge,
      hostId,
      clientId: target?.clientId,
    });
    const callbackPromise = session.waitForCallback();
    const authPromise = Promise.resolve().then(() =>
      options.callbacks?.onAuth?.({
        url,
        ...(target ? { instructions: "Approve ChatGPT plan usage in your browser to continue." } : {}),
      }),
    );
    // A hung onAuth callback must not block callback timeout/abort, while an
    // onAuth rejection must reject the login before the callback settles.
    const never = Promise.withResolvers<never>();
    const authFailure = authPromise.then(
      () => never.promise,
      (error) => Promise.reject(error),
    );
    callback = await Promise.race([callbackPromise, authFailure]);
  } finally {
    await session.close();
  }

  // The loopback validator requires an issued client_id for dynamic registration.
  const exchangeClientId = target?.clientId ?? callback.clientId!;
  // Persist a freshly issued registration before the exchange so a failed
  // exchange still leaves a diagnostic record; it is never reused.
  if (!target) {
    await persistPendingClient(exchangeClientId);
  }

  const tokenResponse = await exchangeAuthorizationCode({
    tokenEndpoint: meta.tokenEndpoint,
    clientId: exchangeClientId,
    code: callback.code,
    redirectUri: session.redirectUri,
    codeVerifier: pkce.verifier,
    fetch: fetchImpl,
    signal: options.signal,
  });

  if (!tokenResponse.idToken) {
    throw new SiwcAuthError("token_response", "Token response did not include an id_token; refusing to accept an unverified sign-in.", {
      status: 200,
    });
  }
  const claims = await verifyIdToken({
    idToken: tokenResponse.idToken,
    jwksUri: meta.jwksUri,
    issuer: meta.issuer,
    clientId: exchangeClientId,
    nonce,
    ...(meta.idTokenSigningAlgValuesSupported !== undefined
      ? { allowedAlgorithms: meta.idTokenSigningAlgValuesSupported }
      : {}),
    fetch: fetchImpl,
    signal: options.signal,
    now: now(),
    ...(options.clockSkewSec !== undefined ? { clockSkewSec: options.clockSkewSec } : {}),
  });

  if (target && claims.sub !== target.sub) {
    throw new SiwcAuthError(
      "subject_mismatch",
      "ID token subject mismatch: signed in with a different OpenAI account than the targeted account. OMP credentials were left unchanged. Run /login chatgpt or /chatgpt reconsent to try again.",
    );
  }

  if (!tokenResponse.refreshToken) {
    throw new SiwcAuthError("token_response", "Token response did not include a refresh_token; a refresh token is required for long-lived access.", {
      status: 200,
    });
  }

  const scope = tokenResponse.scope ?? "";
  const planUsageEnabled = hasPlanUsageScope(scope);
  const expires = now() + (tokenResponse.expiresIn ?? 3600) * 1000;
  return {
    access: tokenResponse.accessToken,
    refresh: tokenResponse.refreshToken,
    expires,
    accountId: accountIdOf(claims.sub, exchangeClientId),
    sub: claims.sub,
    clientId: exchangeClientId,
    ...(claims.email ? { email: claims.email } : {}),
    scope,
    planUsageEnabled,
  };
}

// ---------------------------------------------------------------------------
// Stateless refresh
// ---------------------------------------------------------------------------

/**
 * Refresh credentials using only the supplied credential plus OIDC discovery.
 * No sidecar JSON is read or written and no lock is taken. A rotated refresh
 * token is used when returned; otherwise the existing refresh token is reused.
 * The plan grant (scope/planUsageEnabled) is immutable until reconsent:
 * omitted scope inherits, and an explicit non-empty scope that loses
 * chatgpt.tokens.use.direct fails closed with a terminal invalid_grant.
 */
export async function refreshSiwcCredential(credential: CredentialLike, options: RefreshOptions = {}): Promise<PlanCredential> {
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const identity = registrationOf(credential);
  if (!identity || !isIssuedClientId(identity.clientId)) {
    throw new ReauthorizeRequiredError({
      ...(identity?.clientId ? { clientId: identity.clientId } : {}),
      code: "invalid_grant",
      message:
        "Reauthorization required: the stored ChatGPT plan credential is incomplete or was not registered (invalid_grant). Run /login chatgpt to sign in again.",
    });
  }
  const refreshToken = nonEmptyString(credential.refresh);
  if (refreshToken === REMOTE_REFRESH_SENTINEL) {
    throw new SiwcAuthError("broker_required", "This ChatGPT credential must be refreshed by the auth broker.");
  }
  if (!refreshToken) {
    throw new ReauthorizeRequiredError({
      clientId: identity.clientId,
      code: "invalid_grant",
      message:
        "Reauthorization required: no refresh token is available for this ChatGPT plan account (invalid_grant). Run /login chatgpt to sign in again.",
    });
  }

  const meta = await discoverOidc({
    discoveryUrl: options.discoveryUrl,
    fetch: fetchImpl,
    signal: options.signal,
  });
  const response = await requestTokenRefresh(meta.tokenEndpoint, {
    clientId: identity.clientId,
    refreshToken,
    fetch: fetchImpl,
    signal: options.signal,
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  });

  const inputScope = typeof credential.scope === "string" ? credential.scope : "";
  const hadPlanUsage = hasPlanUsageScope(inputScope) || credential.planUsageEnabled === true;
  if (response.scope !== undefined && hadPlanUsage && !hasPlanUsageScope(response.scope)) {
    throw new ReauthorizeRequiredError({
      clientId: identity.clientId,
      code: "invalid_grant",
      description: `refresh response scope lost ${PLAN_USAGE_SCOPE}`,
      message: `Reauthorization required: the refreshed ChatGPT plan grant lost ${PLAN_USAGE_SCOPE} (invalid_grant). Run /chatgpt reconsent or /login chatgpt to restore plan usage.`,
    });
  }

  let email = nonEmptyString(credential.email);
  if (response.idToken) {
    const claims = await verifyIdToken({
      idToken: response.idToken,
      jwksUri: meta.jwksUri,
      issuer: meta.issuer,
      clientId: identity.clientId,
      expectedSubject: identity.sub,
      ...(meta.idTokenSigningAlgValuesSupported !== undefined
        ? { allowedAlgorithms: meta.idTokenSigningAlgValuesSupported }
        : {}),
      fetch: fetchImpl,
      signal: options.signal,
      now: now(),
      ...(options.clockSkewSec !== undefined ? { clockSkewSec: options.clockSkewSec } : {}),
    });
    if (claims.email) email = claims.email;
  }

  const planUsageEnabled =
    typeof credential.planUsageEnabled === "boolean"
      ? credential.planUsageEnabled
      : hasPlanUsageScope(inputScope);
  const expires = now() + (response.expiresIn ?? 3600) * 1000;
  return {
    access: response.accessToken,
    refresh: response.refreshToken ?? refreshToken,
    expires,
    accountId: accountIdOf(identity.sub, identity.clientId),
    sub: identity.sub,
    clientId: identity.clientId,
    ...(email ? { email } : {}),
    // OMP's credential merge ignores refreshed scope; keep the login grant
    // immutable and only fail closed above when the direct scope is lost.
    scope: inputScope,
    planUsageEnabled,
  };
}

// ---------------------------------------------------------------------------
// Revocation helper
// ---------------------------------------------------------------------------

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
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

/** POST token + client_id to revocation_endpoint with bounded retry on network/5xx. */
export async function revokeRefreshToken(options: RevokeOptions): Promise<RevokeResult> {
  if (!options.token) return { ok: true, attempts: 0 };
  const fetchImpl = options.fetch ?? fetch;
  const maxAttempts = Math.max(1, Math.min(options.maxAttempts ?? 3, 5));
  const backoff = options.backoffMs && options.backoffMs.length > 0 ? options.backoffMs : [250, 750];
  let attempts = 0;
  let lastError: string | undefined;
  let lastStatus: number | undefined;
  const form = new URLSearchParams({
    token: options.token,
    token_type_hint: "refresh_token",
    client_id: options.clientId,
  }).toString();

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    attempts = attempt;
    if (options.signal?.aborted) {
      return { ok: false, attempts, ...(lastStatus !== undefined ? { status: lastStatus } : {}), error: "aborted" };
    }
    const { signal, cleanup } = combineSignals(options.signal, options.timeoutMs ?? 10_000);
    let retryable = false;
    try {
      const response = await fetchImpl(options.revocationEndpoint, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: form,
        redirect: "error",
        signal,
      });
      lastStatus = response.status;
      const text = await response.text().catch(() => "");
      if (response.status >= 200 && response.status < 300) {
        return { ok: true, attempts, status: response.status };
      }
      const info = extractErrorInfo(parseJsonLoose(text) ?? undefined, text);
      const extracted = info.detail ?? info.description;
      lastError = bodySnippet(extracted ?? (text.trim() || `HTTP ${response.status}`), [options.token]);
      retryable = response.status >= 500 || response.status === 429;
      if (!retryable) {
        return { ok: false, attempts, status: response.status, error: lastError };
      }
    } catch (error) {
      if (options.signal?.aborted) {
        return { ok: false, attempts, ...(lastStatus !== undefined ? { status: lastStatus } : {}), error: "aborted" };
      }
      lastError = bodySnippet(error instanceof Error ? error.message : String(error), [options.token]);
      retryable = true;
    } finally {
      cleanup();
    }
    if (retryable && attempt < maxAttempts) {
      const delay = backoff[Math.min(attempt - 1, backoff.length - 1)] ?? 250;
      await sleepWithSignal(delay, options.signal);
      if (options.signal?.aborted) {
        return { ok: false, attempts, ...(lastStatus !== undefined ? { status: lastStatus } : {}), error: "aborted" };
      }
    }
  }
  return {
    ok: false,
    attempts,
    ...(lastStatus !== undefined ? { status: lastStatus } : {}),
    ...(lastError ? { error: lastError } : {}),
  };
}
