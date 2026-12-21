/**
 * OpenAI Sign in with ChatGPT (SIWC / dynamic_agent_client) OIDC flow.
 *
 * Zero external dependencies: node:crypto for PKCE, node:fs for storage
 * helpers, and the platform fetch. Loopback and JWKS live in split modules.
 */

import { createHash, randomBytes } from "node:crypto";
import { promises as fsp } from "node:fs";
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
  authLockPath,
  findAccount,
  getActiveAccount,
  getOrCreateHostId,
  readStore,
  upsertAccount,
  withAuthLock,
  writeStoreAtomic,
  type ActiveAccountRef,
  type AuthStore,
  type StoredAccount,
  type StoredEndpoints,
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
  idToken?: string;
}

export interface CredentialLike {
  access?: string;
  refresh?: string;
  expires?: number;
  accountId?: string;
  sub?: string;
  clientId?: string;
  email?: string;
  scope?: string;
  planUsageEnabled?: boolean;
  idToken?: string;
  [key: string]: unknown;
}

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
  savedClientId?: string;
  idTokenHint?: string;
  loginHint?: string;
  promptConsent?: boolean;
  scope?: string;
  resource?: string;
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
  resource?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface RefreshTokenRequestOptions {
  clientId: string;
  refreshToken: string;
  resource?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface LoginOptions {
  mode?: "login" | "reconsent";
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
  lockTimeoutMs?: number;
  lockStaleMs?: number;
  timeoutMs?: number;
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

export interface LogoutOptions {
  forgetClient?: boolean;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  discoveryUrl?: string;
  revokeMaxAttempts?: number;
  revokeBackoffMs?: number[];
  lockTimeoutMs?: number;
}

export interface LogoutResult {
  revoked: Array<RevokeResult & { clientId: string }>;
  hostId: string;
  forgotClient: boolean;
}

export interface SignOutOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
  discoveryUrl?: string;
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

function bodySnippet(text: string): string {
  const compact = redactSecrets(text);
  return compact.length > 500 ? `${compact.slice(0, 500)}…` : compact;
}

// ---------------------------------------------------------------------------
// OIDC discovery, PKCE, authorization URL
// ---------------------------------------------------------------------------

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return normalized === "127.0.0.1" || normalized === "localhost";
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
    return {
      issuer: pick("issuer", fallback.issuer),
      authorizationEndpoint: pick("authorization_endpoint", fallback.authorizationEndpoint),
      tokenEndpoint: pick("token_endpoint", fallback.tokenEndpoint),
      revocationEndpoint: pick("revocation_endpoint", fallback.revocationEndpoint),
      jwksUri: pick("jwks_uri", fallback.jwksUri),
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
 * Build the authorization URL. First sign-in sends dynamic_agent_client plus
 * agent_name_hint; reauthorization uses the saved issued client_id, omits
 * agent_name_hint, and carries id_token_hint/login_hint when available.
 */
export function buildAuthorizationUrl(params: AuthorizationUrlParams): string {
  const url = new URL(params.authorizationEndpoint ?? DEFAULT_AUTHORIZATION_ENDPOINT);
  const issued = isIssuedClientId(params.savedClientId) ? params.savedClientId.trim() : undefined;
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", issued ?? DYNAMIC_CLIENT_ID);
  if (!issued) url.searchParams.set("agent_name_hint", AGENT_NAME_HINT);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", params.scope ?? SIWC_SCOPE);
  url.searchParams.set("resource", params.resource ?? SIWC_RESOURCE);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("ext_agent_host_id", params.hostId);
  if (issued) {
    if (params.idTokenHint) url.searchParams.set("id_token_hint", params.idTokenHint);
    if (params.loginHint) url.searchParams.set("login_hint", params.loginHint);
  }
  if (params.promptConsent) url.searchParams.set("prompt", "consent");
  return url.toString();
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
  if (idToken) result.idToken = idToken;
  if (typeof rec.scope === "string") result.scope = rec.scope;
  const tokenType = nonEmptyString(rec.token_type);
  if (tokenType) result.tokenType = tokenType;
  const expiresRaw = typeof rec.expires_in === "number" ? rec.expires_in : typeof rec.expires_in === "string" && rec.expires_in.trim() !== "" ? Number(rec.expires_in) : undefined;
  if (expiresRaw !== undefined && Number.isFinite(expiresRaw) && expiresRaw > 0) result.expiresIn = expiresRaw;
  return result;
}

function oauthErrorFields(parsed: unknown, text: string): { code?: string; description?: string; detail?: string } {
  const rec = asRecord(parsed);
  if (rec) {
    const code = nonEmptyString(rec.error) ?? nonEmptyString(rec.code);
    const description = nonEmptyString(rec.error_description) ?? nonEmptyString(rec.description);
    const detail = nonEmptyString(rec.detail) ?? nonEmptyString(rec.message);
    if (code || description || detail) {
      return {
        code,
        description: description !== undefined ? bodySnippet(description) : undefined,
        detail: detail !== undefined ? bodySnippet(detail) : undefined,
      };
    }
  }
  return { detail: text.trim() ? bodySnippet(text) : undefined };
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
    resource: options.resource ?? SIWC_RESOURCE,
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
      throw new SiwcAuthError("token_request_failed", `Token exchange request failed: ${(error as Error).message}`);
    }
    const text = await response.text();
    const parsed = parseJsonLoose(text);
    if (!response.ok) {
      const fields = oauthErrorFields(parsed, text);
      const parts = [`Token exchange failed (HTTP ${response.status})`];
      if (fields.code) parts.push(fields.code);
      if (fields.description) parts.push(fields.description);
      else if (fields.detail) parts.push(fields.detail);
      throw new SiwcAuthError(fields.code ?? "token_exchange_failed", parts.join(": "), {
        status: response.status,
        error: fields.code,
        errorDescription: fields.description,
      });
    }
    const rec = asRecord(parsed);
    if (!rec) {
      throw new SiwcAuthError("token_response", `Token endpoint returned invalid JSON: ${bodySnippet(text)}`, {
        status: response.status,
      });
    }
    return parseTokenResponse(rec, "Token response");
  } finally {
    cleanup();
  }
}

const REAUTH_REFRESH_CODES: Record<string, true> = {
  invalid_grant: true,
  invalid_refresh_token: true,
  token_expired: true,
  refresh_token_expired: true,
  refresh_token_invalidated: true,
  refresh_token_reused: true,
};

/** Refresh a rotating 30-day refresh token; maps dead-grant errors clearly. */
export async function requestTokenRefresh(tokenEndpoint: string, options: RefreshTokenRequestOptions): Promise<TokenResult> {
  const fetchImpl = options.fetch ?? fetch;
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    client_id: options.clientId,
    refresh_token: options.refreshToken,
    resource: options.resource ?? SIWC_RESOURCE,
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
      throw new SiwcAuthError("refresh_request_failed", `Token refresh request failed: ${(error as Error).message}`);
    }
    const text = await response.text();
    const parsed = parseJsonLoose(text);
    if (!response.ok) {
      const fields = oauthErrorFields(parsed, text);
      const code = fields.code;
      const description = fields.description;
      if (code && Object.hasOwn(REAUTH_REFRESH_CODES, code)) {
        throw new ReauthorizeRequiredError({
          clientId: options.clientId,
          code,
          description,
          status: response.status,
          message: `Reauthorization required: ChatGPT plan session cannot be refreshed (${code}${description ? `: ${description}` : ""}). Run /login chatgpt or /chatgpt reconsent to sign in again.`,
        });
      }
      if (code === "invalid_client") {
        throw new RegistrationConfigError({
          clientId: options.clientId,
          code,
          description,
          status: response.status,
          message: `ChatGPT plan client registration was rejected (invalid_client${description ? `: ${description}` : ""}). Run /chatgpt logout --forget-client, then /login chatgpt to register again.`,
        });
      }
      const extra = [code, description ?? fields.detail].filter(Boolean).join(": ");
      throw new SiwcAuthError(code ?? "refresh_failed", `ChatGPT plan token refresh failed (HTTP ${response.status})${extra ? `: ${extra}` : ""}.`, {
        status: response.status,
        error: code,
        errorDescription: description,
      });
    }
    const rec = asRecord(parsed);
    if (!rec) {
      throw new SiwcAuthError("token_response", `Refresh endpoint returned invalid JSON: ${bodySnippet(text)}`, {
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
// Account selection and credential mapping
// ---------------------------------------------------------------------------

function credentialFromAccount(account: StoredAccount): PlanCredential {
  return {
    access: account.accessToken ?? "",
    refresh: account.refreshToken ?? "",
    expires: account.expiresAt ?? 0,
    accountId: accountIdOf(account.sub, account.clientId),
    sub: account.sub,
    clientId: account.clientId,
    ...(account.email ? { email: account.email } : {}),
    scope: account.scope ?? "",
    planUsageEnabled: account.planUsageEnabled === true,
    ...(account.idToken ? { idToken: account.idToken } : {}),
  };
}

interface SelectedAccount {
  account?: StoredAccount;
  savedClientId?: string;
  idTokenHint?: string;
  loginHint?: string;
}

function selectAccountForAuth(store: AuthStore): SelectedAccount {
  const active = getActiveAccount(store);
  let target: StoredAccount | undefined;
  let savedClientId: string | undefined;
  if (active && isIssuedClientId(active.clientId)) {
    target = active;
    savedClientId = active.clientId;
  } else if (store.pendingClient && isIssuedClientId(store.pendingClient.clientId)) {
    savedClientId = store.pendingClient.clientId;
    target = [...store.accounts]
      .filter((account) => account.clientId === savedClientId)
      .sort((a, b) => b.updatedAt - a.updatedAt)[0];
  } else {
    target = [...store.accounts]
      .filter((account) => isIssuedClientId(account.clientId))
      .sort((a, b) => b.updatedAt - a.updatedAt)[0];
    savedClientId = target?.clientId;
  }
  if (!target && !savedClientId) target = active;
  const idTokenHint =
    target && typeof target.idToken === "string" && target.idToken.length > 0 && target.signedOutAt === undefined
      ? target.idToken
      : undefined;
  return {
    ...(target ? { account: target } : {}),
    ...(savedClientId ? { savedClientId } : {}),
    ...(idTokenHint ? { idTokenHint } : {}),
    ...(target?.email ? { loginHint: target.email } : {}),
  };
}

async function persistPendingClient(clientId: string): Promise<void> {
  await withAuthLock(async () => {
    const store = await readStore();
    store.pendingClient = { clientId, issuedAt: Date.now() };
    await writeStoreAtomic(store);
  });
}

export function findAccountForCredential(store: AuthStore, credential: CredentialLike): StoredAccount | undefined {
  const sub = typeof credential.sub === "string" && credential.sub.length > 0 ? credential.sub : undefined;
  const clientId = typeof credential.clientId === "string" && credential.clientId.length > 0 ? credential.clientId : undefined;
  const accountId = typeof credential.accountId === "string" && credential.accountId.length > 0 ? credential.accountId : undefined;
  if (!sub && !clientId && !accountId) return getActiveAccount(store);
  return store.accounts
    .filter((account) => {
      if (sub && account.sub !== sub) return false;
      if (clientId && account.clientId !== clientId) return false;
      if (accountId && accountIdOf(account.sub, account.clientId) !== accountId) return false;
      return true;
    })
    .sort((a, b) => b.updatedAt - a.updatedAt)[0];
}

function makeEndpoints(meta: OidcMetadata): StoredEndpoints {
  return {
    issuer: meta.issuer,
    authorizationEndpoint: meta.authorizationEndpoint,
    tokenEndpoint: meta.tokenEndpoint,
    revocationEndpoint: meta.revocationEndpoint,
    jwksUri: meta.jwksUri,
  };
}

// ---------------------------------------------------------------------------
// Login (initial registration + reauthorization + reconsent)
// ---------------------------------------------------------------------------

export async function loginSiwc(options: LoginOptions = {}): Promise<PlanCredential> {
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const mode = options.mode ?? "login";

  const meta = await discoverOidc({
    discoveryUrl: options.discoveryUrl,
    fetch: fetchImpl,
    signal: options.signal,
  });
  const hostId = await getOrCreateHostId();
  const storeBefore = await readStore();
  const selected = selectAccountForAuth(storeBefore);
  const savedClientId = selected.savedClientId;

  const pkce = createPkce();
  const state = randomToken(32);
  const nonce = randomToken(32);

  const session = await startLoopbackServer({
    state,
    ...(options.preferredPort !== undefined ? { preferredPort: options.preferredPort } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
    validate: (callback) => {
      if (callback.clientId === undefined) return undefined;
      if (savedClientId && callback.clientId !== savedClientId) {
        return `Sign-in callback returned a client_id that does not match the selected account's client_id (${clientIdPrefix(savedClientId)}).`;
      }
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
      ...(savedClientId ? { savedClientId } : {}),
      ...(selected.idTokenHint ? { idTokenHint: selected.idTokenHint } : {}),
      ...(selected.loginHint ? { loginHint: selected.loginHint } : {}),
      ...(mode === "reconsent" ? { promptConsent: true } : {}),
    });
    const callbackPromise = session.waitForCallback();
    const authPromise = Promise.resolve().then(() =>
      options.callbacks?.onAuth?.({
        url,
        ...(mode === "reconsent"
          ? { instructions: "Approve ChatGPT plan usage in your browser to continue." }
          : {}),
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

  const callbackClientId = callback.clientId && isIssuedClientId(callback.clientId) ? callback.clientId.trim() : undefined;
  // Persist the issued client_id immediately, before the token exchange, so a
  // failed exchange can never cause a repeat dynamic registration.
  if (callbackClientId) {
    await persistPendingClient(callbackClientId);
  }
  const exchangeClientId = callbackClientId ?? savedClientId ?? DYNAMIC_CLIENT_ID;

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
    fetch: fetchImpl,
    signal: options.signal,
    now: now(),
    ...(options.clockSkewSec !== undefined ? { clockSkewSec: options.clockSkewSec } : {}),
  });

  if (savedClientId && selected.account && claims.sub !== selected.account.sub) {
    throw new SiwcAuthError(
      "subject_mismatch",
      "ID token subject mismatch: signed in with a different OpenAI account than the account being reauthorized. Stored credentials were left unchanged. Run /chatgpt logout --forget-client to register a different account.",
    );
  }

  if (!tokenResponse.refreshToken) {
    throw new SiwcAuthError("token_response", "Token response did not include a refresh_token; a rotating refresh token is required for long-lived access.", {
      status: 200,
    });
  }

  const scope = tokenResponse.scope ?? "";
  const planUsageEnabled = hasPlanUsageScope(scope);
  const expiresAt = now() + (tokenResponse.expiresIn ?? 3600) * 1000;
  const updatedAt = now();
  const email = claims.email ?? selected.loginHint;
  const activeRef: ActiveAccountRef = { sub: claims.sub, clientId: exchangeClientId };

  const savedAccount = await withAuthLock(async () => {
    const store = await readStore();
    if (!store.hostId) store.hostId = hostId;
    store.endpoints = makeEndpoints(meta);
    const existing = findAccount(store, claims.sub, exchangeClientId);
    const account: StoredAccount = {
      sub: claims.sub,
      clientId: exchangeClientId,
      ...(email ? { email } : {}),
      planUsageEnabled,
      scope,
      accessToken: tokenResponse.accessToken,
      refreshToken: tokenResponse.refreshToken,
      ...(tokenResponse.idToken ? { idToken: tokenResponse.idToken } : {}),
      expiresAt,
      ...(tokenResponse.tokenType ? { tokenType: tokenResponse.tokenType } : {}),
      createdAt: existing?.createdAt ?? updatedAt,
      updatedAt,
    };
    upsertAccount(store, account);
    store.active = activeRef;
    delete store.pendingClient;
    await writeStoreAtomic(store);
    return account;
  });

  return credentialFromAccount(savedAccount);
}

// ---------------------------------------------------------------------------
// Serialized rotating refresh
// ---------------------------------------------------------------------------

const REFRESH_FRESH_SKEW_MS = 30_000;

async function withLockMtimeHeartbeat<T>(staleMs: number, fn: () => Promise<T>): Promise<T> {
  const lockPath = authLockPath();
  const intervalMs = Math.max(5, Math.min(5_000, Math.floor(staleMs / 3)));
  const timer = setInterval(() => {
    const nowDate = new Date();
    void fsp.utimes(lockPath, nowDate, nowDate).catch(() => {});
  }, intervalMs);
  try {
    return await fn();
  } finally {
    clearInterval(timer);
  }
}

/**
 * Refresh under the cross-process file lock. Re-reads storage inside the lock:
 * if another OMP process already rotated the token, returns the stored access
 * token without calling the token endpoint.
 */
export async function refreshSiwcCredential(credential: CredentialLike, options: RefreshOptions = {}): Promise<PlanCredential> {
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const preStore = await readStore();
  const preAccount = findAccountForCredential(preStore, credential);
  const preFresh =
    preAccount !== undefined &&
    typeof preAccount.accessToken === "string" &&
    preAccount.accessToken.length > 0 &&
    preAccount.expiresAt > now() + REFRESH_FRESH_SKEW_MS;
  const preRejectable =
    !preAccount ||
    preFresh ||
    preAccount.needsReauth === true ||
    (preAccount.signedOutAt !== undefined && !preAccount.refreshToken);
  let preDiscoveredMeta: OidcMetadata | undefined;
  if (!preRejectable && !preStore.endpoints?.tokenEndpoint) {
    preDiscoveredMeta = await discoverOidc({
      discoveryUrl: options.discoveryUrl,
      fetch: fetchImpl,
      signal: options.signal,
    });
  }
  const lockStaleMs = options.lockStaleMs ?? 60_000;
  return withAuthLock(
    async () => {
      const store = await readStore();
      const account = findAccountForCredential(store, credential);
      const fallbackClientId = typeof credential.clientId === "string" ? credential.clientId : undefined;
      if (!account) {
        throw new ReauthorizeRequiredError({
          ...(fallbackClientId ? { clientId: fallbackClientId } : {}),
          message:
            "Reauthorization required: no stored ChatGPT plan account matches these credentials. Run /login chatgpt or /chatgpt reconsent to sign in again.",
        });
      }
      const signedOut = account.signedOutAt !== undefined;
      if (signedOut && !account.refreshToken) {
        throw new ReauthorizeRequiredError({
          clientId: account.clientId,
          message:
            "Reauthorization required: this ChatGPT plan account is signed out. Run /login chatgpt or /chatgpt reconsent to sign in again.",
        });
      }
      if (account.needsReauth) {
        throw new ReauthorizeRequiredError({
          clientId: account.clientId,
          message:
            "Reauthorization required: the stored ChatGPT plan refresh token is no longer valid. Run /login chatgpt or /chatgpt reconsent to sign in again.",
        });
      }
      const nowMs = now();
      // Another process (or an earlier caller) already refreshed: reuse it.
      if (account.accessToken && account.expiresAt > nowMs + REFRESH_FRESH_SKEW_MS) {
        return credentialFromAccount(account);
      }
      const tokenToUse =
        account.refreshToken ??
        (!signedOut && typeof credential.refresh === "string" && credential.refresh.length > 0
          ? credential.refresh
          : "");
      if (!tokenToUse) {
        delete account.accessToken;
        delete account.refreshToken;
        delete account.scope;
        account.expiresAt = 0;
        account.planUsageEnabled = false;
        account.needsReauth = true;
        account.updatedAt = now();
        await writeStoreAtomic(store);
        throw new ReauthorizeRequiredError({
          clientId: account.clientId,
          message:
            "Reauthorization required: no refresh token is stored for this ChatGPT plan account. Run /login chatgpt or /chatgpt reconsent to sign in again.",
        });
      }
      let tokenEndpoint = store.endpoints?.tokenEndpoint;
      if (!tokenEndpoint) {
        const meta =
          preDiscoveredMeta ??
          (await discoverOidc({
            discoveryUrl: options.discoveryUrl,
            fetch: fetchImpl,
            signal: options.signal,
          }));
        tokenEndpoint = meta.tokenEndpoint;
        store.endpoints = makeEndpoints(meta);
      }

      let response: TokenResult;
      try {
        response = await withLockMtimeHeartbeat(lockStaleMs, () =>
          requestTokenRefresh(tokenEndpoint, {
            clientId: account.clientId,
            refreshToken: tokenToUse,
            fetch: fetchImpl,
            signal: options.signal,
            ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          }),
        );
      } catch (error) {
        if (error instanceof ReauthorizeRequiredError) {
          delete account.accessToken;
          delete account.refreshToken;
          delete account.scope;
          account.expiresAt = 0;
          account.planUsageEnabled = false;
          account.needsReauth = true;
          account.updatedAt = now();
          await writeStoreAtomic(store);
          throw new ReauthorizeRequiredError({
            clientId: account.clientId,
            ...(error.error ? { code: error.error } : {}),
            ...(error.errorDescription ? { description: error.errorDescription } : {}),
            ...(error.status !== undefined ? { status: error.status } : {}),
            message: error.message,
          });
        }
        throw error;
      }

      const newScope = response.scope !== undefined ? response.scope : account.scope ?? "";
      const updatedAt = now();
      account.accessToken = response.accessToken;
      account.refreshToken = response.refreshToken ?? account.refreshToken ?? tokenToUse;
      account.expiresAt = updatedAt + (response.expiresIn ?? 3600) * 1000;
      account.scope = newScope;
      account.planUsageEnabled = hasPlanUsageScope(newScope);
      if (response.idToken) account.idToken = response.idToken;
      if (response.tokenType) account.tokenType = response.tokenType;
      account.needsReauth = false;
      delete account.signedOutAt;
      account.updatedAt = updatedAt;
      await writeStoreAtomic(store);
      return credentialFromAccount(account);
    },
    {
      ...(options.lockTimeoutMs !== undefined ? { timeoutMs: options.lockTimeoutMs } : {}),
      ...(options.lockStaleMs !== undefined ? { staleMs: options.lockStaleMs } : {}),
    },
  );
}

// ---------------------------------------------------------------------------
// Logout, revocation, sign-out hook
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
      lastError = bodySnippet(extracted ?? (text.trim() || `HTTP ${response.status}`));
      retryable = response.status >= 500 || response.status === 429;
      if (!retryable) {
        return { ok: false, attempts, status: response.status, error: lastError };
      }
    } catch (error) {
      if (options.signal?.aborted) {
        return { ok: false, attempts, ...(lastStatus !== undefined ? { status: lastStatus } : {}), error: "aborted" };
      }
      lastError = bodySnippet(error instanceof Error ? error.message : String(error));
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

/**
 * Revoke every stored refresh token, then clear tokens and id_token while
 * preserving ext_agent_host_id. `forgetClient` also drops the issued
 * client_id mapping so the next sign-in performs a fresh dynamic registration.
 */
export async function logoutSiwc(options: LogoutOptions = {}): Promise<LogoutResult> {
  const fetchImpl = options.fetch ?? fetch;
  const snapshot = await withAuthLock(
    async () => {
      const store = await readStore();
      const hostId = store.hostId;
      const tokens: Array<{ clientId: string; refreshToken: string }> = [];
      for (const account of store.accounts) {
        if (typeof account.refreshToken === "string" && account.refreshToken.length > 0) {
          tokens.push({ clientId: account.clientId, refreshToken: account.refreshToken });
        }
      }
      const revocationEndpoint = store.endpoints?.revocationEndpoint;
      if (options.forgetClient) {
        // Preserve only the stable machine host ID.
        await writeStoreAtomic({ version: 1, hostId, accounts: [] });
      } else {
        const nowMs = Date.now();
        for (const account of store.accounts) {
          delete account.accessToken;
          delete account.refreshToken;
          delete account.idToken;
          delete account.scope;
          account.expiresAt = 0;
          account.planUsageEnabled = false;
          account.needsReauth = false;
          account.signedOutAt = nowMs;
          account.updatedAt = nowMs;
        }
        await writeStoreAtomic(store);
      }
      return { hostId, tokens, revocationEndpoint };
    },
    { ...(options.lockTimeoutMs !== undefined ? { timeoutMs: options.lockTimeoutMs } : {}) },
  );
  const revoked: Array<RevokeResult & { clientId: string }> = [];
  if (snapshot.tokens.length > 0) {
    let revocationEndpoint = snapshot.revocationEndpoint;
    if (!revocationEndpoint) {
      const meta = await discoverOidc({
        discoveryUrl: options.discoveryUrl,
        fetch: fetchImpl,
        signal: options.signal,
      });
      revocationEndpoint = meta.revocationEndpoint;
    }
    for (const token of snapshot.tokens) {
      const result = await revokeRefreshToken({
        revocationEndpoint,
        clientId: token.clientId,
        token: token.refreshToken,
        fetch: fetchImpl,
        ...(options.signal ? { signal: options.signal } : {}),
        ...(options.revokeMaxAttempts !== undefined ? { maxAttempts: options.revokeMaxAttempts } : {}),
        ...(options.revokeBackoffMs !== undefined ? { backoffMs: options.revokeBackoffMs } : {}),
      });
      revoked.push({ ...result, clientId: token.clientId });
    }
  }
  return { revoked, hostId: snapshot.hostId, forgotClient: options.forgetClient === true };
}

/** OMP OAuth signOut hook: revoke one credential and clear its stored tokens. */
export async function signOutCredential(credential: CredentialLike, options: SignOutOptions = {}): Promise<void> {
  const fetchImpl = options.fetch ?? fetch;
  const snapshot = await withAuthLock(async () => {
    const store = await readStore();
    const account = findAccountForCredential(store, credential);
    const clientId = account?.clientId ?? (typeof credential.clientId === "string" ? credential.clientId : undefined);
    const refreshToken =
      account?.refreshToken ?? (typeof credential.refresh === "string" && credential.refresh.length > 0 ? credential.refresh : undefined);
    const revocationEndpoint = store.endpoints?.revocationEndpoint;
    if (account) {
      const nowMs = Date.now();
      delete account.accessToken;
      delete account.refreshToken;
      delete account.idToken;
      delete account.scope;
      account.expiresAt = 0;
      account.planUsageEnabled = false;
      account.needsReauth = false;
      account.signedOutAt = nowMs;
      account.updatedAt = nowMs;
      await writeStoreAtomic(store);
    }
    return { clientId, refreshToken, revocationEndpoint };
  });
  if (!snapshot.refreshToken || !snapshot.clientId) return;
  let revocationEndpoint = snapshot.revocationEndpoint;
  if (!revocationEndpoint) {
    const meta = await discoverOidc({
      discoveryUrl: options.discoveryUrl,
      fetch: fetchImpl,
      signal: options.signal,
    });
    revocationEndpoint = meta.revocationEndpoint;
  }
  try {
    await revokeRefreshToken({
      revocationEndpoint,
      clientId: snapshot.clientId,
      token: snapshot.refreshToken,
      fetch: fetchImpl,
      ...(options.signal ? { signal: options.signal } : {}),
      maxAttempts: 3,
      backoffMs: [100, 300],
    });
  } catch {
    // Local cleanup already happened even when the revocation endpoint is unreachable.
  }
}

// ---------------------------------------------------------------------------
// Status reporting (never prints raw tokens)
// ---------------------------------------------------------------------------

function clientIdPrefix(clientId: string): string {
  const visible = clientId.startsWith("oaiapp_") ? 14 : 8;
  return clientId.length > visible ? `${clientId.slice(0, visible)}…` : clientId;
}

function formatDuration(ms: number): string {
  const abs = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(abs / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m`;
  return `${abs}s`;
}

/** Build the /chatgpt status report from stored metadata only. */
export async function formatPlanStatus(nowMs = Date.now()): Promise<string> {
  const store = await readStore();
  const account = getActiveAccount(store);
  const lines: string[] = ["ChatGPT (chatgpt)"];
  const hostLine = `  Host ID: ${store.hostId || "(not generated yet)"}`;
  if (!account) {
    lines.push("  Status: not signed in — run /login chatgpt");
    lines.push(hostLine);
    return lines.join("\n");
  }
  const hasAccess = typeof account.accessToken === "string" && account.accessToken.length > 0;
  const hasRefresh = typeof account.refreshToken === "string" && account.refreshToken.length > 0;
  const signedOut = account.signedOutAt !== undefined && !hasAccess && !hasRefresh;
  let statusLine = "signed out";
  if (account.needsReauth) statusLine = "reauthorization required — run /login chatgpt or /chatgpt reconsent";
  else if (hasAccess || hasRefresh) statusLine = "signed in";
  else if (signedOut) statusLine = "signed out — run /login chatgpt to sign in again";
  lines.push(`  Status: ${statusLine}`);
  lines.push(`  Account: ${account.email ? `${account.email} (sub ${account.sub})` : `sub ${account.sub}`}`);
  lines.push(
    `  Client ID: ${isIssuedClientId(account.clientId) ? `${clientIdPrefix(account.clientId)} (issued)` : `${account.clientId} (dynamic)`}`,
  );
  const scopeOk = account.planUsageEnabled === true && hasPlanUsageScope(account.scope);
  lines.push(
    `  Plan usage scope: ${scopeOk ? "enabled (chatgpt.tokens.use.direct)" : "missing chatgpt.tokens.use.direct — run /chatgpt reconsent"}`,
  );
  if (hasAccess && account.expiresAt > 0) {
    const expiry = new Date(account.expiresAt).toISOString();
    lines.push(
      account.expiresAt <= nowMs
        ? `  Access token: expired at ${expiry}`
        : `  Access token: expires ${expiry} (in ${formatDuration(account.expiresAt - nowMs)})`,
    );
  } else {
    lines.push("  Access token: none");
  }
  lines.push(`  Refresh token: ${hasRefresh ? "present" : "missing"}`);
  lines.push(`  Accounts stored: ${store.accounts.length}`);
  lines.push(hostLine);
  return lines.join("\n");
}
