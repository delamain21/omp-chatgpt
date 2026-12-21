import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { promises as fsp } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  AGENT_NAME_HINT,
  DEFAULT_AUTHORIZATION_ENDPOINT,
  DEFAULT_REVOCATION_ENDPOINT,
  DEFAULT_TOKEN_ENDPOINT,
  DYNAMIC_CLIENT_ID,
  PLAN_USAGE_SCOPE,
  PlanScopeRequiredError,
  ReauthorizeRequiredError,
  RegistrationConfigError,
  SIWC_RESOURCE,
  SIWC_SCOPE,
  assertPlanUsageEnabled,
  buildAuthorizationUrl,
  clearJwksCache,
  createPkce,
  discoverOidc,
  findAccountForCredential,
  formatPlanStatus,
  hasPlanUsageScope,
  loginSiwc,
  logoutSiwc,
  refreshSiwcCredential,
  requestTokenRefresh,
  revokeRefreshToken,
  signOutCredential,
  verifyIdToken,
  type LoginOptions,
  type LogoutResult,
  type PlanCredential,
  type RevokeResult,
} from "../src/auth.js";
import {
  accountIdOf,
  authFilePath,
  authLockPath,
  getOrCreateHostId,
  readStore,
  withAuthLock,
  writeStoreAtomic,
  type AuthStore,
} from "../src/storage.js";
import { classifyHttpFailure, classifyStreamEvent, redactSecrets } from "../src/errors.js";
import {
  PLAN_BASE_URL,
  PLAN_PROVIDER_ID,
  clearPlanModelCache,
  curatedFallbackModels,
  fetchPlanModels,
  getLastModelDiscovery,
  listPlanModels,
  modelFromApiEntry,
  planBaseUrl,
  safeDiscoveryError,
  type PlanModelConfig,
} from "../src/models.js";
import { createPlanFetch, sanitizeResponsesPayload } from "../src/transport.js";

// ---------------------------------------------------------------------------
// Environment isolation
// ---------------------------------------------------------------------------

let previousAgentDir: string | undefined;
let tempDir: string;

beforeEach(async () => {
  previousAgentDir = process.env.PI_CODING_AGENT_DIR;
  tempDir = await fsp.mkdtemp(path.join(os.tmpdir(), "omp-chatgpt-test-"));
  process.env.PI_CODING_AGENT_DIR = tempDir;
  clearJwksCache();
  clearPlanModelCache();
});

afterEach(async () => {
  if (previousAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = previousAgentDir;
  await fsp.rm(tempDir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Mock OIDC / API server
// ---------------------------------------------------------------------------

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rsaPublicJwk: Record<string, unknown> = {
  ...(rsa.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
  kid: "test-key-1",
  use: "sig",
  alg: "RS256",
};
const otherRsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

function signRs256(claims: Record<string, unknown>, key: KeyObject = rsa.privateKey, kid = "test-key-1"): string {
  const header = { alg: "RS256", typ: "JWT", kid };
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
  const encodedPayload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = cryptoSign("RSA-SHA256", Buffer.from(signingInput), key).toString("base64url");
  return `${signingInput}.${signature}`;
}

function hashChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

interface IdTokenOverrides {
  nonce?: string;
  aud?: string;
  sub?: string;
  wrongKey?: boolean;
  tamper?: boolean;
  email?: string;
}

interface MockResponseSpec {
  status: number;
  body: unknown;
}

interface MockState {
  sub: string;
  email: string;
  tokenScope: string;
  issuedClientId: string;
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  lastAuth?: URL;
  pkceVerified: boolean | null;
  tokenError?: MockResponseSpec;
  idTokenOverrides?: IdTokenOverrides;
  refreshBehavior?: (form: URLSearchParams, call: number) => MockResponseSpec | Promise<MockResponseSpec>;
  refreshCalls: number;
  revokeBehavior?: (form: URLSearchParams, call: number) => MockResponseSpec;
  modelsStatus: number;
  modelsBody: unknown;
  stateMismatchStatus: number;
  stateMismatchBody: string;
  lastCallbackStatus: number;
  lastCallbackBody: string;
  extraIdTokenClaims?: Record<string, unknown>;
}

interface MockServer {
  baseUrl: string;
  discoveryUrl: string;
  state: MockState;
  tokenRequests: URLSearchParams[];
  refreshRequests: URLSearchParams[];
  revokeRequests: URLSearchParams[];
  authUrls: URL[];
  modelRequests: string[];
  close(): Promise<void>;
}

async function readRequestBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(body));
}

async function startMockServer(): Promise<MockServer> {
  const state: MockState = {
    sub: "user-sub-1",
    email: "plan-user@example.com",
    tokenScope: SIWC_SCOPE,
    issuedClientId: "oaiapp_initial_123456",
    accessToken: "access-token-1",
    refreshToken: "refresh-token-1",
    expiresIn: 3600,
    pkceVerified: null,
    refreshCalls: 0,
    modelsStatus: 200,
    modelsBody: { object: "list", data: [] },
    stateMismatchStatus: 0,
    stateMismatchBody: "",
    lastCallbackStatus: 0,
    lastCallbackBody: "",
  };
  const tokenRequests: URLSearchParams[] = [];
  const refreshRequests: URLSearchParams[] = [];
  const revokeRequests: URLSearchParams[] = [];
  const authUrls: URL[] = [];
  const modelRequests: string[] = [];

  let baseUrl = "";

  const server = createServer((req, res) => {
    void (async () => {
      const requestUrl = new URL(req.url ?? "/", baseUrl || "http://127.0.0.1");
      const method = req.method ?? "GET";

      if (method === "GET" && requestUrl.pathname === "/.well-known/openid-configuration") {
        sendJson(res, 200, {
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/oauth/authorize`,
          token_endpoint: `${baseUrl}/oauth/token`,
          revocation_endpoint: `${baseUrl}/oauth/revoke`,
          jwks_uri: `${baseUrl}/jwks`,
        });
        return;
      }

      if (method === "GET" && requestUrl.pathname === "/jwks") {
        sendJson(res, 200, { keys: [rsaPublicJwk] });
        return;
      }

      if (method === "POST" && requestUrl.pathname === "/oauth/token") {
        const form = new URLSearchParams(await readRequestBody(req));
        const grantType = form.get("grant_type");
        if (grantType === "refresh_token") {
          tokenRequests.push(new URLSearchParams(form));
          refreshRequests.push(new URLSearchParams(form));
          state.refreshCalls += 1;
          if (state.refreshBehavior) {
            const outcome = await state.refreshBehavior(form, state.refreshCalls);
            sendJson(res, outcome.status, outcome.body);
            return;
          }
          sendJson(res, 200, {
            access_token: `${state.accessToken}-rotated-${state.refreshCalls}`,
            refresh_token: `${state.refreshToken}-rotated-${state.refreshCalls}`,
            token_type: "Bearer",
            expires_in: state.expiresIn,
            scope: state.tokenScope,
          });
          return;
        }
        tokenRequests.push(new URLSearchParams(form));
        if (state.tokenError) {
          sendJson(res, state.tokenError.status, state.tokenError.body);
          return;
        }
        const lastAuth = state.lastAuth;
        const challenge = lastAuth?.searchParams.get("code_challenge") ?? "";
        const verifier = form.get("code_verifier") ?? "";
        const redirectUri = form.get("redirect_uri") ?? "";
        state.pkceVerified =
          challenge !== "" &&
          hashChallenge(verifier) === challenge &&
          lastAuth?.searchParams.get("redirect_uri") === redirectUri;

        const clientId = form.get("client_id") ?? "";
        const overrides = state.idTokenOverrides ?? {};
        const nowSec = Math.floor(Date.now() / 1000);
        const expectedNonce = lastAuth?.searchParams.get("nonce") ?? "";
        const claims: Record<string, unknown> = {
          iss: baseUrl,
          aud: overrides.aud ?? clientId,
          sub: overrides.sub ?? state.sub,
          email: overrides.email ?? state.email,
          nonce: overrides.nonce ?? expectedNonce,
          iat: nowSec,
          exp: nowSec + 3600,
          ...(state.extraIdTokenClaims ?? {}),
        };
        let idToken = signRs256(claims, overrides.wrongKey ? otherRsa.privateKey : rsa.privateKey);
        if (overrides.tamper) {
          const parts = idToken.split(".");
          const signaturePart = parts[2] ?? "";
          const firstChar = signaturePart[0] === "A" ? "B" : "A";
          parts[2] = `${firstChar}${signaturePart.slice(1)}`;
          idToken = parts.join(".");
        }
        sendJson(res, 200, {
          access_token: state.accessToken,
          refresh_token: state.refreshToken,
          id_token: idToken,
          token_type: "Bearer",
          expires_in: state.expiresIn,
          scope: state.tokenScope,
        });
        return;
      }

      if (method === "POST" && requestUrl.pathname === "/oauth/revoke") {
        const form = new URLSearchParams(await readRequestBody(req));
        revokeRequests.push(new URLSearchParams(form));
        const call = revokeRequests.length;
        const outcome = state.revokeBehavior ? state.revokeBehavior(form, call) : { status: 200, body: {} };
        sendJson(res, outcome.status, outcome.body);
        return;
      }

      if (method === "GET" && requestUrl.pathname === "/v1/models") {
        modelRequests.push(req.headers.authorization ?? "");
        if (state.modelsStatus !== 200) {
          sendJson(res, state.modelsStatus, { error: { message: "models failure" } });
          return;
        }
        sendJson(res, 200, state.modelsBody);
        return;
      }

      sendJson(res, 404, { error: "not_found" });
    })().catch(() => {
      try {
        sendJson(res, 500, { error: "mock_failure" });
      } catch {
        // ignore
      }
    });
  });

  const listening = Promise.withResolvers<void>();
  server.listen(0, "127.0.0.1", () => listening.resolve());
  await listening.promise;
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  baseUrl = `http://127.0.0.1:${port}`;

  const close = async (): Promise<void> => {
    const closed = Promise.withResolvers<void>();
    server.close(() => closed.resolve());
    if ("closeAllConnections" in server && typeof server.closeAllConnections === "function") {
      const closeAll = server.closeAllConnections;
      closeAll.call(server);
    }
    await closed.promise;
  };

  return {
    baseUrl,
    discoveryUrl: `${baseUrl}/.well-known/openid-configuration`,
    state,
    tokenRequests,
    refreshRequests,
    revokeRequests,
    authUrls,
    modelRequests,
    close,
  };
}

interface RunLoginOptions {
  mode?: "login" | "reconsent";
  callbackClientId?: string | null;
  stateMismatchFirst?: boolean;
  timeoutMs?: number;
}

async function runLogin(mock: MockServer, options: RunLoginOptions = {}): Promise<PlanCredential> {
  const callbackClientId =
    options.callbackClientId === undefined ? mock.state.issuedClientId : options.callbackClientId;
  return loginSiwc({
    mode: options.mode ?? "login",
    discoveryUrl: mock.discoveryUrl,
    fetch,
    timeoutMs: options.timeoutMs ?? 5_000,
    callbacks: {
      onAuth: async ({ url }) => {
        const parsed = new URL(url);
        mock.authUrls.push(parsed);
        mock.state.lastAuth = parsed;
        const stateParam = parsed.searchParams.get("state") ?? "";
        const redirectUri = parsed.searchParams.get("redirect_uri") ?? "";

        if (options.stateMismatchFirst) {
          const bad = new URL(redirectUri);
          bad.searchParams.set("state", "forged-state-value");
          bad.searchParams.set("code", "forged-code");
          const badResponse = await fetch(bad.toString());
          mock.state.stateMismatchStatus = badResponse.status;
          mock.state.stateMismatchBody = await badResponse.text();
        }

        const callback = new URL(redirectUri);
        callback.searchParams.set("code", `test-code-${mock.authUrls.length}`);
        callback.searchParams.set("state", stateParam);
        if (callbackClientId !== null) callback.searchParams.set("client_id", callbackClientId);
        const response = await fetch(callback.toString());
        mock.state.lastCallbackStatus = response.status;
        mock.state.lastCallbackBody = await response.text();
      },
    },
  });
}

interface OpenAiFetchCall {
  url: string;
  method: string;
  headers: Headers;
  signal: AbortSignal | null | undefined;
  body?: string;
}

interface OpenAiFetchMockOptions {
  tokenScope?: string;
  tokenError?: MockResponseSpec;
  discoveryBody?: unknown;
}

function extractUrlFromNotify(message: string): URL {
  const match = message.match(/https?:\/\/\S+/);
  if (!match) throw new Error(`notify message did not contain a URL: ${message}`);
  return new URL(match[0]);
}

async function withOpenAiFetchMock<T>(
  options: OpenAiFetchMockOptions,
  run: (calls: OpenAiFetchCall[], realFetch: typeof fetch, authState: { lastUrl?: URL }) => Promise<T>,
): Promise<T> {
  const realFetch = globalThis.fetch;
  const calls: OpenAiFetchCall[] = [];
  const authState: { lastUrl?: URL } = {};
  const scope = options.tokenScope ?? SIWC_SCOPE;
  const discoveryBody = options.discoveryBody ?? {
    issuer: "https://auth.openai.com",
    authorization_endpoint: DEFAULT_AUTHORIZATION_ENDPOINT,
    token_endpoint: DEFAULT_TOKEN_ENDPOINT,
    revocation_endpoint: DEFAULT_REVOCATION_ENDPOINT,
    jwks_uri: "https://auth.openai.com/jwks",
  };
  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    const headers = new Headers(init?.headers);
    let bodyText: string | undefined;
    if (typeof init?.body === "string") bodyText = init.body;
    calls.push({ url, method, headers, signal: init?.signal, ...(bodyText !== undefined ? { body: bodyText } : {}) });

    if (url === "https://auth.openai.com/.well-known/openid-configuration") {
      return new Response(JSON.stringify(discoveryBody), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url === "https://auth.openai.com/jwks") {
      return new Response(JSON.stringify({ keys: [rsaPublicJwk] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url === DEFAULT_TOKEN_ENDPOINT) {
      const form = new URLSearchParams(bodyText ?? "");
      if (form.get("grant_type") === "refresh_token") {
        return new Response(
          JSON.stringify({
            access_token: "handler-refreshed-access",
            refresh_token: "handler-refreshed-refresh",
            token_type: "Bearer",
            expires_in: 3600,
            scope,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (options.tokenError) {
        return new Response(JSON.stringify(options.tokenError.body), {
          status: options.tokenError.status,
          headers: { "content-type": "application/json" },
        });
      }
      const clientId = form.get("client_id") ?? "";
      const nowSec = Math.floor(Date.now() / 1000);
      const idToken = signRs256({
        iss: "https://auth.openai.com",
        aud: clientId,
        sub: "user-sub-1",
        email: "plan-user@example.com",
        nonce: authState.lastUrl?.searchParams.get("nonce") ?? "",
        iat: nowSec,
        exp: nowSec + 3600,
      });
      return new Response(
        JSON.stringify({
          access_token: "handler-access-token",
          refresh_token: "handler-refresh-token",
          id_token: idToken,
          token_type: "Bearer",
          expires_in: 3600,
          scope,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url === DEFAULT_REVOCATION_ENDPOINT) {
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }
    if (url.startsWith("http://127.0.0.1:")) return realFetch(input, init);
    throw new Error(`unexpected fetch in OpenAI mock: ${method} ${url}`);
  }) as unknown as typeof fetch;

  globalThis.fetch = mockFetch;
  try {
    return await run(calls, realFetch, authState);
  } finally {
    globalThis.fetch = realFetch;
  }
}

function expectZeroCostNoLongContext(models: PlanModelConfig[]): void {
  for (const model of models) {
    expect(model.cost).toEqual({ input: 0, output: 0, cacheRead: 0, cacheWrite: 0 });
    expect(Object.hasOwn(model.cost, "longContext")).toBe(false);
    expect(model.api).toBe("openai-responses");
    expect(model.baseUrl).toBe(PLAN_BASE_URL);
    expect(model.remoteCompaction).toEqual({ enabled: false });
  }
}

// ---------------------------------------------------------------------------
// 1. Initial sign-in
// ---------------------------------------------------------------------------

describe("SIWC sign-in", () => {
  test("initial sign-in uses dynamic_agent_client, PKCE S256, host ID, and 127.0.0.1 loopback", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock, { stateMismatchFirst: true });

      // Mismatched state was rejected with an HTML error page and did not kill the listener.
      expect(mock.state.stateMismatchStatus).toBe(400);
      expect(mock.state.stateMismatchBody).toContain("state did not match");
      expect(mock.state.lastCallbackStatus).toBe(200);
      expect(mock.state.lastCallbackBody).toContain("Sign-in received");

      expect(mock.authUrls.length).toBe(1);
      const authUrl = mock.authUrls[0];
      const params = authUrl.searchParams;
      expect(`${authUrl.origin}${authUrl.pathname}`).toBe(`${mock.baseUrl}/oauth/authorize`);
      expect(params.get("response_type")).toBe("code");
      expect(params.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
      expect(params.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
      expect(params.get("scope")).toBe(SIWC_SCOPE);
      expect(params.get("resource")).toBe(SIWC_RESOURCE);
      expect(params.get("code_challenge_method")).toBe("S256");
      expect((params.get("code_challenge") ?? "").length).toBeGreaterThanOrEqual(43);
      expect((params.get("nonce") ?? "").length).toBeGreaterThanOrEqual(32);
      expect((params.get("state") ?? "").length).toBeGreaterThanOrEqual(32);
      expect(params.has("id_token_hint")).toBe(false);
      expect(params.has("login_hint")).toBe(false);
      expect(params.has("prompt")).toBe(false);

      const hostId = params.get("ext_agent_host_id") ?? "";
      expect(hostId).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
      const redirectUri = params.get("redirect_uri") ?? "";
      expect(redirectUri).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/auth\/callback$/);
      expect(redirectUri).not.toContain("localhost");

      // Mock token endpoint verified S256(code_verifier) === code_challenge from the auth URL.
      expect(mock.state.pkceVerified).toBe(true);
      expect(mock.tokenRequests.length).toBe(1);
      const tokenForm = mock.tokenRequests[0];
      expect(tokenForm.get("grant_type")).toBe("authorization_code");
      expect(tokenForm.get("client_id")).toBe(mock.state.issuedClientId);
      expect(tokenForm.get("redirect_uri")).toBe(redirectUri);
      expect(tokenForm.get("resource")).toBe(SIWC_RESOURCE);
      expect((tokenForm.get("code_verifier") ?? "").length).toBeGreaterThanOrEqual(43);
      expect(tokenForm.has("client_secret")).toBe(false);

      expect(credential.access).toBe(mock.state.accessToken);
      expect(credential.refresh).toBe(mock.state.refreshToken);
      expect(credential.sub).toBe(mock.state.sub);
      expect(credential.clientId).toBe(mock.state.issuedClientId);
      expect(credential.accountId).toBe(accountIdOf(mock.state.sub, mock.state.issuedClientId));
      expect(credential.email).toBe(mock.state.email);
      expect(credential.planUsageEnabled).toBe(true);
      expect(hasPlanUsageScope(credential.scope)).toBe(true);
      expect(credential.expires).toBeGreaterThan(Date.now());
      expect(credential.idToken).toBeString();

      const store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.accounts.length).toBe(1);
      expect(store.accounts[0].sub).toBe(mock.state.sub);
      expect(store.accounts[0].clientId).toBe(mock.state.issuedClientId);
      expect(store.accounts[0].planUsageEnabled).toBe(true);
      expect(store.pendingClient).toBeUndefined();
      expect(store.active).toEqual({ sub: mock.state.sub, clientId: mock.state.issuedClientId });
      expect(store.endpoints?.issuer).toBe(mock.baseUrl);
      expect(store.endpoints?.tokenEndpoint).toBe(`${mock.baseUrl}/oauth/token`);
      expect(store.endpoints?.revocationEndpoint).toBe(`${mock.baseUrl}/oauth/revoke`);
      expect(store.endpoints?.jwksUri).toBe(`${mock.baseUrl}/jwks`);

      const status = await formatPlanStatus();
      expect(status).toContain("ChatGPT (chatgpt)");
      expect(status).toContain(mock.state.email);
      expect(status).toContain(mock.state.sub);
      expect(status).toContain(mock.state.issuedClientId.slice(0, 14));
      expect(status).not.toContain(mock.state.issuedClientId);
      expect(status).not.toContain(mock.state.accessToken);
      expect(status).not.toContain(mock.state.refreshToken);
      expect(status).toContain("Plan usage scope: enabled");
      expect(status).toContain(hostId);

      expect(path.basename(authFilePath())).toBe("chatgpt-auth.json");
      if (process.platform !== "win32") {
        const stat = await fsp.stat(authFilePath());
        expect(stat.mode & 0o777).toBe(0o600);
      }
    } finally {
      await mock.close();
    }
  });

  test("reauth uses issued client_id, omits agent_name_hint, includes id_token_hint; reconsent adds prompt=consent", async () => {
    const mock = await startMockServer();
    try {
      const first = await runLogin(mock);
      mock.state.accessToken = "access-second";
      mock.state.refreshToken = "refresh-second";
      const second = await runLogin(mock);

      expect(mock.authUrls.length).toBe(2);
      const secondParams = mock.authUrls[1].searchParams;
      expect(secondParams.get("client_id")).toBe(mock.state.issuedClientId);
      expect(secondParams.has("agent_name_hint")).toBe(false);
      expect(secondParams.get("id_token_hint")).toBe(first.idToken ?? "");
      expect(secondParams.get("login_hint")).toBe(mock.state.email);
      expect(secondParams.has("prompt")).toBe(false);
      expect(secondParams.get("ext_agent_host_id")).toBe(mock.authUrls[0].searchParams.get("ext_agent_host_id"));
      expect(second.access).toBe("access-second");
      expect(second.refresh).toBe("refresh-second");
      expect(second.planUsageEnabled).toBe(true);
      expect((await readStore()).accounts.length).toBe(1);

      mock.state.accessToken = "access-third";
      mock.state.refreshToken = "refresh-third";
      const third = await runLogin(mock, { mode: "reconsent" });
      const thirdParams = mock.authUrls[2].searchParams;
      expect(thirdParams.get("client_id")).toBe(mock.state.issuedClientId);
      expect(thirdParams.has("agent_name_hint")).toBe(false);
      expect(thirdParams.get("prompt")).toBe("consent");
      expect(thirdParams.get("id_token_hint")).toBe(second.idToken ?? "");
      expect(third.access).toBe("access-third");
      expect(third.planUsageEnabled).toBe(true);
      const store = await readStore();
      expect(store.accounts.length).toBe(1);
      expect(store.accounts[0].accessToken).toBe("access-third");
      expect(store.accounts[0].refreshToken).toBe("refresh-third");
    } finally {
      await mock.close();
    }
  });

  test("callback returning a different client_id than the selected account is rejected", async () => {
    const mock = await startMockServer();
    try {
      const first = await runLogin(mock);
      await expect(runLogin(mock, { callbackClientId: "oaiapp_someone_else" })).rejects.toThrow(/does not match/i);
      expect(mock.state.lastCallbackStatus).toBe(400);
      const store = await readStore();
      expect(store.accounts.length).toBe(1);
      expect(store.accounts[0].accessToken).toBe(first.access);
      expect(store.active?.clientId).toBe(mock.state.issuedClientId);
    } finally {
      await mock.close();
    }
  });

  test("failed token exchange retains the issued client_id and the next sign-in reuses it", async () => {
    const mock = await startMockServer();
    try {
      const hostId = await getOrCreateHostId();
      mock.state.issuedClientId = "oaiapp_survive_123";
      mock.state.tokenError = {
        status: 400,
        body: { error: "invalid_grant", error_description: "authorization code expired" },
      };
      await expect(runLogin(mock)).rejects.toThrow(/invalid_grant.*authorization code expired/i);

      let store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.pendingClient?.clientId).toBe("oaiapp_survive_123");
      expect(store.accounts.length).toBe(0);

      mock.state.tokenError = undefined;
      const credential = await runLogin(mock);
      expect(mock.authUrls.length).toBe(2);
      const retryParams = mock.authUrls[1].searchParams;
      expect(retryParams.get("client_id")).toBe("oaiapp_survive_123");
      expect(retryParams.has("agent_name_hint")).toBe(false);
      expect(retryParams.has("id_token_hint")).toBe(false);
      expect(credential.clientId).toBe("oaiapp_survive_123");
      expect(credential.accountId).toBe(accountIdOf(mock.state.sub, "oaiapp_survive_123"));

      store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.pendingClient).toBeUndefined();
      expect(store.accounts.length).toBe(1);
      expect(store.accounts[0].clientId).toBe("oaiapp_survive_123");
    } finally {
      await mock.close();
    }
  });

  test("missing chatgpt.tokens.use.direct blocks inference and reconsent triggers prompt=consent", async () => {
    const mock = await startMockServer();
    try {
      mock.state.tokenScope = "openid profile email offline_access resource.invoke";
      const credential = await runLogin(mock);
      expect(credential.planUsageEnabled).toBe(false);
      expect(hasPlanUsageScope(credential.scope)).toBe(false);
      expect(() => assertPlanUsageEnabled(credential)).toThrow(PlanScopeRequiredError);
      expect(() => assertPlanUsageEnabled(credential)).toThrow(/\/chatgpt reconsent/);
      expect((await readStore()).accounts[0].planUsageEnabled).toBe(false);

      mock.state.tokenScope = SIWC_SCOPE;
      const reconsented = await runLogin(mock, { mode: "reconsent" });
      expect(mock.authUrls.length).toBe(2);
      const params = mock.authUrls[1].searchParams;
      expect(params.get("prompt")).toBe("consent");
      expect(params.get("client_id")).toBe(mock.state.issuedClientId);
      expect(params.has("agent_name_hint")).toBe(false);
      expect(reconsented.planUsageEnabled).toBe(true);
      expect(hasPlanUsageScope(reconsented.scope)).toBe(true);
      expect(() => assertPlanUsageEnabled(reconsented)).not.toThrow();
      expect((await readStore()).accounts[0].planUsageEnabled).toBe(true);
    } finally {
      await mock.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. ID token verification
// ---------------------------------------------------------------------------

describe("ID token verification", () => {
  test("nonce mismatch is rejected and no credentials are stored", async () => {
    const mock = await startMockServer();
    try {
      mock.state.idTokenOverrides = { nonce: "wrong-nonce-value" };
      await expect(runLogin(mock)).rejects.toThrow(/nonce mismatch/i);
      const store = await readStore();
      expect(store.accounts.length).toBe(0);
      expect(store.pendingClient?.clientId).toBe(mock.state.issuedClientId);

      mock.state.idTokenOverrides = undefined;
      const credential = await runLogin(mock);
      expect(credential.planUsageEnabled).toBe(true);
      expect((await readStore()).accounts.length).toBe(1);
    } finally {
      await mock.close();
    }
  });

  test("audience mismatch and invalid signatures are rejected", async () => {
    const mock = await startMockServer();
    try {
      mock.state.idTokenOverrides = { aud: "some-other-client" };
      await expect(runLogin(mock)).rejects.toThrow(/audience mismatch/i);
      expect((await readStore()).accounts.length).toBe(0);

      await fsp.rm(authFilePath(), { force: true });
      mock.state.idTokenOverrides = { wrongKey: true };
      await expect(runLogin(mock)).rejects.toThrow(/signature verification failed/i);
      expect((await readStore()).accounts.length).toBe(0);

      await fsp.rm(authFilePath(), { force: true });
      mock.state.idTokenOverrides = { tamper: true };
      await expect(runLogin(mock)).rejects.toThrow(/signature verification failed/i);
      expect((await readStore()).accounts.length).toBe(0);
    } finally {
      await mock.close();
    }
  });

  test("re-login with a different subject is rejected and leaves stored credentials unchanged", async () => {
    const mock = await startMockServer();
    try {
      const first = await runLogin(mock);
      const before = await readStore();
      const original = before.accounts[0];
      expect(original.sub).toBe(mock.state.sub);
      expect(original.accessToken).toBe(first.access);

      mock.state.idTokenOverrides = { sub: "different-user-sub" };
      mock.state.accessToken = "should-not-replace-access";
      mock.state.refreshToken = "should-not-replace-refresh";
      await expect(runLogin(mock)).rejects.toThrow(/subject mismatch/i);

      const after = await readStore();
      expect(after.accounts.length).toBe(1);
      expect(after.accounts[0].sub).toBe(mock.state.sub);
      expect(after.accounts[0].clientId).toBe(mock.state.issuedClientId);
      expect(after.accounts[0].accessToken).toBe(original.accessToken);
      expect(after.accounts[0].refreshToken).toBe(original.refreshToken);
      expect(after.accounts[0].idToken).toBe(original.idToken);
      expect(after.accounts[0].planUsageEnabled).toBe(true);
      expect(after.active).toEqual({ sub: mock.state.sub, clientId: mock.state.issuedClientId });
      // The auth URL for the re-login attempted reauthorization with the saved client id.
      const reauthParams = mock.authUrls[1].searchParams;
      expect(reauthParams.get("client_id")).toBe(mock.state.issuedClientId);
      expect(reauthParams.has("agent_name_hint")).toBe(false);
    } finally {
      await mock.close();
    }
  });

  test("verifyIdToken accepts ES256 JWKS signatures, caches JWKS, and rejects expired tokens", async () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecJwk = {
      ...(ec.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: "ec-key-1",
      use: "sig",
      alg: "ES256",
    };
    let jwksHits = 0;
    const server = createServer((req, res) => {
      if (req.url === "/jwks") {
        jwksHits += 1;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ keys: [ecJwk] }));
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    const listening = Promise.withResolvers<void>();
    server.listen(0, "127.0.0.1", () => listening.resolve());
    await listening.promise;
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    const jwksUri = `http://127.0.0.1:${port}/jwks`;
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const header = { alg: "ES256", typ: "JWT", kid: "ec-key-1" };
      const signEcToken = (payload: Record<string, unknown>): string => {
        const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
        const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
        const signingInput = `${encodedHeader}.${encodedPayload}`;
        const signature = cryptoSign("sha256", Buffer.from(signingInput), {
          key: ec.privateKey,
          dsaEncoding: "ieee-p1363",
        }).toString("base64url");
        return `${signingInput}.${signature}`;
      };
      const payload = {
        iss: "https://issuer.example",
        aud: "oaiapp_ec_client_1",
        sub: "ec-user-sub",
        nonce: "ec-nonce",
        iat: nowSec,
        exp: nowSec + 600,
      };
      const token = signEcToken(payload);
      const claims = await verifyIdToken({
        idToken: token,
        jwksUri,
        issuer: "https://issuer.example",
        clientId: "oaiapp_ec_client_1",
        nonce: "ec-nonce",
      });
      expect(claims.sub).toBe("ec-user-sub");
      expect(jwksHits).toBe(1);
      await verifyIdToken({
        idToken: token,
        jwksUri,
        issuer: "https://issuer.example",
        clientId: "oaiapp_ec_client_1",
        nonce: "ec-nonce",
      });
      expect(jwksHits).toBe(1);

      const expired = signEcToken({ ...payload, exp: nowSec - 3600 });
      await expect(
        verifyIdToken({
          idToken: expired,
          jwksUri,
          issuer: "https://issuer.example",
          clientId: "oaiapp_ec_client_1",
          nonce: "ec-nonce",
        }),
      ).rejects.toThrow(/expired/i);
    } finally {
      const closed = Promise.withResolvers<void>();
      server.close(() => closed.resolve());
      if ("closeAllConnections" in server && typeof server.closeAllConnections === "function") {
        const closeAll = server.closeAllConnections;
        closeAll.call(server);
      }
      await closed.promise;
    }
  });

  test("verifyIdToken enforces multi-audience azp, numeric claims, clock skew, and refreshes JWKS on signature failure", async () => {
    const otherPublicJwk = {
      ...(otherRsa.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: "test-key-1",
      use: "sig",
      alg: "RS256",
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const baseClaims = {
      iss: "https://issuer.example",
      aud: "oaiapp_client_1",
      sub: "user-sub-1",
      nonce: "nonce-1",
      iat: nowSec,
      exp: nowSec + 600,
    };
    const verify = (claims: Record<string, unknown>, fetchImpl: typeof fetch, extra: Record<string, unknown> = {}) =>
      verifyIdToken({
        idToken: signRs256(claims),
        jwksUri: "https://issuer.example/jwks",
        issuer: "https://issuer.example",
        clientId: "oaiapp_client_1",
        nonce: "nonce-1",
        fetch: fetchImpl,
        ...extra,
      });

    let rotatedCalls = 0;
    const rotatedFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      rotatedCalls += 1;
      expect(String(input)).toBe("https://issuer.example/jwks");
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("accept")).toBe("application/json");
      expect(init?.redirect).toBe("error");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      const keys = rotatedCalls === 1 ? [otherPublicJwk] : [rsaPublicJwk];
      return new Response(JSON.stringify({ keys }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const rotatedClaims = await verify(baseClaims, rotatedFetch);
    expect(rotatedClaims.sub).toBe("user-sub-1");
    expect(rotatedCalls).toBe(2);
    await verify(baseClaims, rotatedFetch);
    expect(rotatedCalls).toBe(2);

    clearJwksCache();
    let staticCalls = 0;
    const staticFetch = (async () => {
      staticCalls += 1;
      return new Response(JSON.stringify({ keys: [rsaPublicJwk] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    await expect(verify({ ...baseClaims, aud: ["oaiapp_client_1", "other-aud"] }, staticFetch)).rejects.toThrow(/azp/i);
    await expect(
      verify({ ...baseClaims, aud: ["oaiapp_client_1", "other-aud"], azp: "oaiapp_client_1" }, staticFetch),
    ).resolves.toMatchObject({ sub: "user-sub-1" });
    await expect(
      verify({ ...baseClaims, aud: ["oaiapp_client_1"], azp: "other-client" }, staticFetch),
    ).rejects.toThrow(/azp/i);
    await expect(
      verify({ ...baseClaims, aud: ["oaiapp_client_1", 5] }, staticFetch),
    ).rejects.toThrow(/non-string/i);
    await expect(verify({ ...baseClaims, nbf: "soon" }, staticFetch)).rejects.toThrow(/nbf/i);
    await expect(verify({ ...baseClaims, iat: "now" }, staticFetch)).rejects.toThrow(/iat/i);
    await expect(verify({ ...baseClaims, iat: nowSec + 3600 }, staticFetch)).rejects.toThrow(/future/i);
    await expect(verify(baseClaims, staticFetch, { clockSkewSec: -1 })).rejects.toThrow(/clockSkewSec/i);
    await expect(verify(baseClaims, staticFetch, { clockSkewSec: Number.NaN })).rejects.toThrow(/clockSkewSec/i);
    await expect(verify(baseClaims, staticFetch, { clockSkewSec: 300 })).resolves.toMatchObject({ sub: "user-sub-1" });
    await expect(verify(baseClaims, staticFetch, { clockSkewSec: 301 })).rejects.toThrow(/clockSkewSec/i);
    expect(staticCalls).toBeGreaterThan(0);
  });

  test("discoverOidc rejects non-HTTPS discovery and cross-origin or credentialed endpoints", async () => {
    let fetchCalls = 0;
    const metadataFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      fetchCalls += 1;
      expect(String(input)).toBe("https://issuer.example/.well-known/openid-configuration");
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("accept")).toBe("application/json");
      expect(init?.redirect).toBe("error");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      return new Response(
        JSON.stringify({
          issuer: "http://issuer.example",
          authorization_endpoint: "https://evil.example/authorize",
          token_endpoint: "http://issuer.example/token",
          revocation_endpoint: "https://user:pass@issuer.example/revoke",
          jwks_uri: "https://issuer.example/jwks",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;
    const meta = await discoverOidc({
      discoveryUrl: "https://issuer.example/.well-known/openid-configuration",
      fetch: metadataFetch,
    });
    expect(fetchCalls).toBe(1);
    expect(meta.authorizationEndpoint).toBe(DEFAULT_AUTHORIZATION_ENDPOINT);
    expect(meta.tokenEndpoint).toBe(DEFAULT_TOKEN_ENDPOINT);
    expect(meta.revocationEndpoint).toBe(DEFAULT_REVOCATION_ENDPOINT);
    expect(meta.issuer).not.toBe("http://issuer.example");
    expect(meta.jwksUri).toBe("https://issuer.example/jwks");

    const insecure = await discoverOidc({
      discoveryUrl: "http://issuer.example/.well-known/openid-configuration",
      fetch: metadataFetch,
    });
    expect(fetchCalls).toBe(1);
    expect(insecure.authorizationEndpoint).toBe(DEFAULT_AUTHORIZATION_ENDPOINT);
    expect(insecure.jwksUri).not.toBe("https://issuer.example/jwks");
  });
});

// ---------------------------------------------------------------------------
// 3. Serialized refresh and revocation
// ---------------------------------------------------------------------------

describe("refresh and logout", () => {
  test("concurrent refresh rotates once under the lock, reuses fresh storage, recovers stale locks, and maps invalid_grant", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      await withAuthLock(async () => {
        const store = await readStore();
        store.accounts[0].expiresAt = Date.now() - 1_000;
        await writeStoreAtomic(store);
      });
      mock.state.refreshBehavior = async () => {
        return {
          status: 200,
          body: {
            access_token: "access-rotated-1",
            refresh_token: "refresh-rotated-1",
            token_type: "Bearer",
            expires_in: 3600,
            scope: SIWC_SCOPE,
          },
        };
      };
      const staleInput = { ...credential, expires: Date.now() - 1_000 };
      const results = await Promise.all([
        refreshSiwcCredential(staleInput, { fetch }),
        refreshSiwcCredential(staleInput, { fetch }),
        refreshSiwcCredential(staleInput, { fetch }),
        refreshSiwcCredential(staleInput, { fetch }),
      ]);
      expect(mock.state.refreshCalls).toBe(1);
      for (const result of results) {
        expect(result.access).toBe("access-rotated-1");
        expect(result.refresh).toBe("refresh-rotated-1");
        expect(result.expires).toBeGreaterThan(Date.now());
        expect(result.scope).toBe(SIWC_SCOPE);
        expect(result.planUsageEnabled).toBe(true);
      }
      expect(mock.refreshRequests.length).toBe(1);
      const refreshForm = mock.refreshRequests[0];
      expect(refreshForm.get("grant_type")).toBe("refresh_token");
      expect(refreshForm.get("client_id")).toBe(mock.state.issuedClientId);
      expect(refreshForm.get("refresh_token")).toBe(mock.state.refreshToken);
      expect(refreshForm.get("resource")).toBe(SIWC_RESOURCE);
      expect(refreshForm.has("client_secret")).toBe(false);

      let store = await readStore();
      expect(store.accounts[0].accessToken).toBe("access-rotated-1");
      expect(store.accounts[0].refreshToken).toBe("refresh-rotated-1");
      expect(store.accounts[0].scope).toBe(SIWC_SCOPE);

      // A later caller still holding the pre-rotation credential sees the stored fresh token, no network call.
      const already = await refreshSiwcCredential(staleInput, { fetch });
      expect(already.access).toBe("access-rotated-1");
      expect(already.refresh).toBe("refresh-rotated-1");
      expect(mock.state.refreshCalls).toBe(1);

      // Stale lock recovery.
      await withAuthLock(async () => {
        const current = await readStore();
        current.accounts[0].expiresAt = Date.now() - 1_000;
        await writeStoreAtomic(current);
      });
      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-rotated-2",
          refresh_token: "refresh-rotated-2",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const lockPath = authLockPath();
      const oldTime = new Date(Date.now() - 120_000);
      await fsp.writeFile(
        lockPath,
        JSON.stringify({ pid: 999_999, hostname: os.hostname(), token: "stale-token", createdAt: oldTime.getTime() }),
      );
      await fsp.utimes(lockPath, oldTime, oldTime);
      const recovered = await refreshSiwcCredential(already, { fetch });
      expect(recovered.access).toBe("access-rotated-2");
      expect(recovered.refresh).toBe("refresh-rotated-2");
      expect(mock.state.refreshCalls).toBe(2);
      await expect(fsp.access(lockPath)).rejects.toThrow();

      // invalid_grant maps to a clear reauthorize error, clears tokens, preserves client_id.
      await withAuthLock(async () => {
        const current = await readStore();
        current.accounts[0].expiresAt = Date.now() - 1_000;
        await writeStoreAtomic(current);
      });
      mock.state.refreshBehavior = async () => ({
        status: 400,
        body: { error: "invalid_grant", error_description: "refresh token reused" },
      });
      let caught: unknown;
      try {
        await refreshSiwcCredential(recovered, { fetch });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
      const reauthError = caught as ReauthorizeRequiredError;
      expect(reauthError.message).toContain("Reauthorization required");
      expect(reauthError.message).toContain("invalid_grant");
      expect(reauthError.message).toContain("refresh token reused");
      expect(reauthError.clientId).toBe(mock.state.issuedClientId);
      store = await readStore();
      expect(store.accounts[0].clientId).toBe(mock.state.issuedClientId);
      expect(store.accounts[0].refreshToken).toBeUndefined();
      expect(store.accounts[0].accessToken).toBeUndefined();
      expect(store.accounts[0].needsReauth).toBe(true);

      // needsReauth fails fast without another token-endpoint call.
      const callsBefore = mock.state.refreshCalls;
      await expect(refreshSiwcCredential(recovered, { fetch })).rejects.toThrow(/Reauthorization required/i);
      expect(mock.state.refreshCalls).toBe(callsBefore);
    } finally {
      await mock.close();
    }
  });

  test("invalid_client maps to a registration error preserving client_id", async () => {
    const mock = await startMockServer();
    try {
      mock.state.refreshBehavior = async () => ({
        status: 401,
        body: { error: "invalid_client", error_description: "unknown client id" },
      });
      let caught: unknown;
      try {
        await requestTokenRefresh(`${mock.baseUrl}/oauth/token`, {
          clientId: "oaiapp_bad_client",
          refreshToken: "refresh-token-x",
          fetch,
        });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(RegistrationConfigError);
      const registrationError = caught as RegistrationConfigError;
      expect(registrationError.message).toContain("invalid_client");
      expect(registrationError.message).toContain("--forget-client");
      expect(registrationError.clientId).toBe("oaiapp_bad_client");
    } finally {
      await mock.close();
    }
  });

  test("OAuth and revocation errors redact JSON token fields", async () => {
    const tokenFetch = (status: number, body: unknown): typeof fetch =>
      (async (input: RequestInfo | URL, init?: RequestInit) => {
        expect(String(input)).toBe("https://issuer.example/oauth/token");
        expect(init?.method).toBe("POST");
        expect(init?.redirect).toBe("error");
        return new Response(JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        });
      }) as unknown as typeof fetch;

    let caught: unknown;
    try {
      await requestTokenRefresh("https://issuer.example/oauth/token", {
        clientId: "oaiapp_redact",
        refreshToken: "refresh-redact",
        fetch: tokenFetch(500, {
          error: "server_error",
          error_description: '{"access_token":"short-desc-secret"}',
        }),
      });
    } catch (error) {
      caught = error;
    }
    expect((caught as Error).message).not.toContain("short-desc-secret");
    expect((caught as Error).message).toContain("[redacted]");

    caught = undefined;
    try {
      await requestTokenRefresh("https://issuer.example/oauth/token", {
        clientId: "oaiapp_redact",
        refreshToken: "refresh-redact",
        fetch: tokenFetch(500, {
          error: "server_error",
          detail: '{"refresh_token":"short-detail-secret","code":"short-code-secret"}',
        }),
      });
    } catch (error) {
      caught = error;
    }
    expect((caught as Error).message).not.toContain("short-detail-secret");
    expect((caught as Error).message).not.toContain("short-code-secret");
    expect((caught as Error).message).toContain("[redacted]");

    const revoke = await revokeRefreshToken({
      revocationEndpoint: "https://issuer.example/oauth/revoke",
      clientId: "oaiapp_redact",
      token: "refresh-redact",
      fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
        expect(String(input)).toBe("https://issuer.example/oauth/revoke");
        expect(init?.method).toBe("POST");
        expect(init?.redirect).toBe("error");
        return new Response(JSON.stringify({ detail: '{"refresh_token":"short-revoke-secret"}' }), {
          status: 400,
          headers: { "content-type": "application/json" },
        });
      }) as unknown as typeof fetch,
      maxAttempts: 1,
    });
    expect(revoke.ok).toBe(false);
    expect(revoke.error).toContain("[redacted]");
    expect(revoke.error).not.toContain("short-revoke-secret");
  });

  test("logout revokes refresh token with bounded retry, preserves host ID, and reauth omits id_token_hint", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      const hostId = (await readStore()).hostId;
      mock.state.revokeBehavior = (_form, call) =>
        call < 3 ? { status: 500, body: { error: "server_error" } } : { status: 200, body: {} };
      const result: LogoutResult = await logoutSiwc({ fetch, revokeBackoffMs: [1, 1] });
      expect(mock.revokeRequests.length).toBe(3);
      for (const form of mock.revokeRequests) {
        expect(form.get("token")).toBe(credential.refresh);
        expect(form.get("client_id")).toBe(credential.clientId);
        expect(form.get("token_type_hint")).toBe("refresh_token");
      }
      expect(result.revoked.length).toBe(1);
      expect(result.revoked[0].ok).toBe(true);
      expect(result.revoked[0].attempts).toBe(3);
      expect(result.hostId).toBe(hostId);
      expect(result.forgotClient).toBe(false);

      let store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.accounts.length).toBe(1);
      expect(store.accounts[0].clientId).toBe(credential.clientId);
      expect(store.accounts[0].accessToken).toBeUndefined();
      expect(store.accounts[0].refreshToken).toBeUndefined();
      expect(store.accounts[0].idToken).toBeUndefined();
      expect(store.accounts[0].expiresAt).toBe(0);
      expect(store.accounts[0].planUsageEnabled).toBe(false);
      expect(store.accounts[0].signedOutAt).toBeGreaterThan(0);

      // Re-login after logout keeps the issued client_id, omits agent_name_hint and id_token_hint.
      mock.state.accessToken = "access-after-logout";
      mock.state.refreshToken = "refresh-after-logout";
      await runLogin(mock);
      const reauthParams = mock.authUrls[1].searchParams;
      expect(reauthParams.get("client_id")).toBe(credential.clientId);
      expect(reauthParams.has("agent_name_hint")).toBe(false);
      expect(reauthParams.has("id_token_hint")).toBe(false);

      // Always-failing revocation is bounded and still clears local tokens.
      mock.state.revokeBehavior = () => ({ status: 500, body: { error: "still_down" } });
      const failed: LogoutResult = await logoutSiwc({ fetch, revokeBackoffMs: [1, 1] });
      expect(failed.revoked.length).toBe(1);
      expect(failed.revoked[0].ok).toBe(false);
      expect(failed.revoked[0].attempts).toBe(3);
      expect(failed.forgotClient).toBe(false);
      store = await readStore();
      expect(store.accounts[0].refreshToken).toBeUndefined();
      expect(store.hostId).toBe(hostId);

      // logout --forget-client resets the issued client mapping while preserving host ID.
      mock.state.revokeBehavior = () => ({ status: 200, body: {} });
      await runLogin(mock);
      const forgot: LogoutResult = await logoutSiwc({ fetch, forgetClient: true, revokeBackoffMs: [1, 1] });
      expect(forgot.forgotClient).toBe(true);
      expect(forgot.hostId).toBe(hostId);
      const forgotStore = await readStore();
      expect(forgotStore.hostId).toBe(hostId);
      expect(forgotStore.accounts.length).toBe(0);
      expect(forgotStore.pendingClient).toBeUndefined();
      expect(forgotStore.active).toBeUndefined();

      await runLogin(mock);
      const freshParams = mock.authUrls[mock.authUrls.length - 1].searchParams;
      expect(freshParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
      expect(freshParams.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
      expect(freshParams.get("ext_agent_host_id")).toBe(hostId);

      // Direct revocation helper: 4xx is not retried.
      let calls = 0;
      const nonRetryable: RevokeResult = await revokeRefreshToken({
        revocationEndpoint: `${mock.baseUrl}/oauth/revoke`,
        clientId: "oaiapp_x",
        token: "refresh-x",
        fetch: (async () => {
          calls += 1;
          return new Response(JSON.stringify({ error: "invalid_token" }), { status: 400 });
        }) as unknown as typeof fetch,
        maxAttempts: 3,
        backoffMs: [1, 1],
      });
      expect(nonRetryable.ok).toBe(false);
      expect(nonRetryable.attempts).toBe(1);
      expect(calls).toBe(1);
    } finally {
      await mock.close();
    }
  });

  test("withAuthLock respects deadline before attempting stale-lock reclaim", async () => {
    const lockPath = authLockPath();
    await fsp.mkdir(path.dirname(lockPath), { recursive: true });
    await fsp.writeFile(lockPath, JSON.stringify({ pid: 1, hostname: "other", token: "stale", createdAt: 1 }), "utf8");
    const old = new Date(Date.now() - 60_000);
    await fsp.utimes(lockPath, old, old);
    await expect(
      withAuthLock(async () => "never", { timeoutMs: 0, staleMs: 0, pollMs: 5 }),
    ).rejects.toThrow(/Timed out waiting for the ChatGPT credential lock/);
    expect(await fsp.readFile(lockPath, "utf8")).toContain("stale");
  });

  test("stale-lock rollback never overwrites or deletes a replacement lock created during reclaim", async () => {
    const lockPath = authLockPath();
    await fsp.mkdir(path.dirname(lockPath), { recursive: true });
    await fsp.writeFile(
      lockPath,
      JSON.stringify({ pid: 1, hostname: "other", token: "stale-owner", createdAt: 1 }),
      "utf8",
    );
    const old = new Date(Date.now() - 60_000);
    await fsp.utimes(lockPath, old, old);
    const replacementRaw = JSON.stringify({
      pid: process.pid,
      hostname: os.hostname(),
      token: "replacement-owner",
      createdAt: Date.now(),
    });

    const originalRename = fsp.rename;
    let intercepted = false;
    fsp.rename = async (oldPath, newPath) => {
      await originalRename(oldPath, newPath);
      if (!intercepted && oldPath === lockPath) {
        intercepted = true;
        // Simulate the displaced owner updating the lock after our snapshot (forcing
        // the mismatch rollback) and another waiter acquiring lockPath immediately.
        await fsp.appendFile(newPath, " ", "utf8");
        await fsp.writeFile(lockPath, replacementRaw, "utf8");
      }
    };
    try {
      await expect(
        withAuthLock(async () => "never", { timeoutMs: 80, staleMs: 10_000, pollMs: 5 }),
      ).rejects.toThrow(/Timed out waiting for the ChatGPT credential lock/);
    } finally {
      fsp.rename = originalRename;
    }

    expect(intercepted).toBe(true);
    expect(await fsp.readFile(lockPath, "utf8")).toBe(replacementRaw);
    const entries = await fsp.readdir(path.dirname(lockPath));
    expect(entries.some((name) => name.includes(".stale."))).toBe(false);
  });

  test("refresh rejects signed-out accounts without caller-token fallback; credential lookup never leaks across accounts", async () => {
    const now = Date.now();
    await writeStoreAtomic({
      version: 1,
      hostId: "urn:uuid:11111111-1111-4111-8111-111111111111",
      accounts: [
        {
          sub: "user-sub-1",
          clientId: "oaiapp_signed_out",
          email: "plan-user@example.com",
          planUsageEnabled: false,
          signedOutAt: now,
          expiresAt: 0,
          createdAt: now,
          updatedAt: now,
        },
      ],
      active: { sub: "user-sub-1", clientId: "oaiapp_signed_out" },
    });
    let fetchCalls = 0;
    const noFetch = (async () => {
      fetchCalls += 1;
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;
    let caught: unknown;
    try {
      await refreshSiwcCredential(
        { sub: "user-sub-1", clientId: "oaiapp_signed_out", refresh: "caller-supplied-refresh" },
        { fetch: noFetch, lockTimeoutMs: 1_000 },
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
    expect((caught as Error).message).toMatch(/signed out/i);
    expect(fetchCalls).toBe(0);
    const stored = await readStore();
    expect(stored.accounts[0].refreshToken).toBeUndefined();
    expect(stored.accounts[0].accessToken).toBeUndefined();

    const store: AuthStore = {
      version: 1,
      hostId: "urn:uuid:11111111-1111-4111-8111-111111111111",
      accounts: [
        {
          sub: "a",
          clientId: "oaiapp_a",
          planUsageEnabled: true,
          expiresAt: now + 60_000,
          createdAt: now,
          updatedAt: now + 1,
        },
        {
          sub: "b",
          clientId: "oaiapp_b",
          planUsageEnabled: true,
          expiresAt: now + 60_000,
          createdAt: now,
          updatedAt: now + 2,
        },
      ],
      active: { sub: "a", clientId: "oaiapp_a" },
    };
    expect(findAccountForCredential(store, { sub: "missing" })).toBeUndefined();
    expect(findAccountForCredential(store, { clientId: "oaiapp_missing" })).toBeUndefined();
    expect(findAccountForCredential(store, { accountId: "missing:oaiapp_missing" })).toBeUndefined();
    expect(findAccountForCredential(store, { sub: "a", clientId: "oaiapp_b" })).toBeUndefined();
    expect(findAccountForCredential(store, {})?.sub).toBe("a");
  });

  test("signOutCredential clears local tokens under lock and revokes outside the lock, without touching other accounts", async () => {
    const now = Date.now();
    const hostId = "urn:uuid:22222222-2222-4222-8222-222222222222";
    await writeStoreAtomic({
      version: 1,
      hostId,
      accounts: [
        {
          sub: "user-sub-1",
          clientId: "oaiapp_signout",
          email: "plan-user@example.com",
          planUsageEnabled: true,
          accessToken: "access-signout",
          refreshToken: "refresh-signout",
          idToken: "id-signout",
          scope: SIWC_SCOPE,
          expiresAt: now + 60_000,
          createdAt: now,
          updatedAt: now,
        },
      ],
      active: { sub: "user-sub-1", clientId: "oaiapp_signout" },
      endpoints: {
        issuer: "https://auth.openai.com",
        authorizationEndpoint: DEFAULT_AUTHORIZATION_ENDPOINT,
        tokenEndpoint: DEFAULT_TOKEN_ENDPOINT,
        revocationEndpoint: "https://mock.example/oauth/revoke",
        jwksUri: "https://mock.example/jwks",
      },
    });
    let calls = 0;
    const revokeFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      expect(String(input)).toBe("https://mock.example/oauth/revoke");
      expect(init?.method).toBe("POST");
      const headers = new Headers(init?.headers);
      expect(headers.get("content-type")).toBe("application/x-www-form-urlencoded");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      const form = new URLSearchParams(String(init?.body));
      expect(form.get("token")).toBe("refresh-signout");
      expect(form.get("client_id")).toBe("oaiapp_signout");
      expect(form.get("token_type_hint")).toBe("refresh_token");
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
    await signOutCredential({ sub: "user-sub-1", clientId: "oaiapp_signout" }, { fetch: revokeFetch });
    expect(calls).toBe(1);
    let stored = await readStore();
    expect(stored.hostId).toBe(hostId);
    expect(stored.accounts[0].accessToken).toBeUndefined();
    expect(stored.accounts[0].refreshToken).toBeUndefined();
    expect(stored.accounts[0].idToken).toBeUndefined();
    const signedOutAt = stored.accounts[0].signedOutAt;
    expect(signedOutAt).toBeGreaterThan(0);

    await signOutCredential({ sub: "other-sub", clientId: "oaiapp_other" }, { fetch: revokeFetch });
    expect(calls).toBe(1);
    stored = await readStore();
    expect(stored.accounts[0].signedOutAt).toBe(signedOutAt);
    expect(stored.accounts.length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// 4. Error classification, payload sanitization, fetch wrapper
// ---------------------------------------------------------------------------

describe("errors and transport safety", () => {
  test("classifies detail payloads, HTTP statuses, and subscription_sharing_* codes", () => {
    const authError = classifyHttpFailure(401, JSON.stringify({ detail: "Invalid bearer token" }));
    expect(authError.kind).toBe("auth");
    expect(authError.message).toContain("Invalid bearer token");
    expect(authError.message).toContain("/login chatgpt");
    expect(authError.retryable).toBe(false);
    expect(authError.preserveCredentials).toBe(true);

    const forbidden = classifyHttpFailure(403, JSON.stringify({ detail: "Forbidden resource" }));
    expect(forbidden.kind).toBe("forbidden");
    expect(forbidden.message).toContain("Forbidden resource");
    expect(forbidden.retryable).toBe(false);

    const unavailable503 = classifyHttpFailure(503, JSON.stringify({ detail: "upstream down" }));
    expect(unavailable503.kind).toBe("service_unavailable");
    expect(unavailable503.message).toContain("upstream down");
    expect(unavailable503.retryable).toBe(true);
    expect(unavailable503.maxRetries).toBeGreaterThan(0);
    expect(unavailable503.maxRetries).toBeLessThanOrEqual(3);

    const usageLimit = classifyHttpFailure(
      403,
      JSON.stringify({ detail: "subscription_sharing_usage_limit_exceeded" }),
    );
    expect(usageLimit.kind).toBe("subscription_usage_limit");
    expect(usageLimit.code).toBe("subscription_sharing_usage_limit_exceeded");
    expect(usageLimit.retryable).toBe(false);
    expect(usageLimit.terminal).toBe(false);
    expect(usageLimit.preserveCredentials).toBe(true);
    expect(usageLimit.message).toMatch(/usage limit/i);
    expect(usageLimit.message).not.toMatch(/\b(?:in|after)\s+\d+\s*(?:s|sec|second|min|minute|hour|h)\b/i);
    expect(usageLimit.message).not.toMatch(/\b(?:tomorrow|midnight|\d{1,2}:\d{2})\b/i);

    const notEligible = classifyHttpFailure(
      403,
      JSON.stringify({ error: { code: "subscription_sharing_user_not_eligible", message: "Account not eligible" } }),
    );
    expect(notEligible.kind).toBe("subscription_not_eligible");
    expect(notEligible.terminal).toBe(true);
    expect(notEligible.retryable).toBe(false);
    expect(notEligible.message).toMatch(/not eligible/i);

    for (const code of ["subscription_sharing_usage_unavailable", "subscription_sharing_user_unavailable"]) {
      const classified = classifyHttpFailure(503, JSON.stringify({ detail: code }));
      expect(classified.kind).toBe("subscription_unavailable");
      expect(classified.code).toBe(code);
      expect(classified.retryable).toBe(true);
      expect(classified.preserveCredentials).toBe(true);
      expect(classified.maxRetries).toBeGreaterThan(0);
      expect(classified.maxRetries).toBeLessThanOrEqual(3);
      expect(classified.backoffMs.length).toBe(classified.maxRetries);
    }

    const midStream = classifyStreamEvent(
      JSON.stringify({
        type: "response.failed",
        response: { status: 403, error: { code: "subscription_sharing_user_not_eligible", message: "nope" } },
      }),
    );
    expect(midStream?.kind).toBe("subscription_not_eligible");
    expect(midStream?.terminal).toBe(true);

    const midGeneric = classifyStreamEvent(
      JSON.stringify({ type: "response.failed", response: { error: { code: "server_error", message: "boom detail" } } }),
    );
    expect(midGeneric?.message).toContain("boom detail");
    expect(classifyStreamEvent(JSON.stringify({ type: "response.created" }))).toBeUndefined();
    expect(classifyStreamEvent("[DONE]")).toBeUndefined();

    const nestedDetail = classifyHttpFailure(
      400,
      JSON.stringify({ detail: { message: "bad field", code: "invalid_request_error" } }),
    );
    expect(nestedDetail.message).toContain("bad field");
    const plainText = classifyHttpFailure(502, "gateway exploded");
    expect(plainText.message).toContain("gateway exploded");
  });

  test("payload sanitizer strips unsupported fields, enforces store:false/stream:true, and moves system input to instructions", () => {
    const payload = {
      model: "gpt-5.2",
      instructions: "base instructions",
      input: [
        { role: "system", content: "system rule" },
        { role: "user", content: "hello" },
      ],
      stream: false,
      store: true,
      temperature: 0.7,
      top_p: 0.9,
      max_output_tokens: 321,
      metadata: { source: "test" },
      truncation: "auto",
      user: "user-1",
      previous_response_id: "resp_prev",
      keep_me: "yes",
    };
    const sanitized = sanitizeResponsesPayload(payload) as Record<string, unknown>;
    expect(sanitized.store).toBe(false);
    expect(sanitized.stream).toBe(true);
    for (const field of [
      "temperature",
      "top_p",
      "max_output_tokens",
      "metadata",
      "truncation",
      "user",
      "previous_response_id",
    ]) {
      expect(Object.hasOwn(sanitized, field)).toBe(false);
    }
    expect(sanitized.instructions).toBe("base instructions\n\nsystem rule");
    expect(sanitized.input).toEqual([{ role: "user", content: "hello" }]);
    expect(sanitized.keep_me).toBe("yes");
  });

  test("plan fetch retries subscription_unavailable with bounded backoff and rewrites pre-stream errors", async () => {
    let calls = 0;
    const sleeps: number[] = [];
    const flaky = (async () => {
      calls += 1;
      if (calls < 3) {
        return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), { status: 503 });
      }
      return new Response("ok", { status: 200 });
    }) as unknown as typeof fetch;
    const retryingFetch = createPlanFetch({
      fetch: flaky,
      maxRetries: 2,
      backoffMs: [10, 20],
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });
    const okResponse = await retryingFetch("https://api.openai.com/v1/responses", { method: "POST", body: "{}" });
    expect(okResponse.status).toBe(200);
    expect(calls).toBe(3);
    expect(sleeps).toEqual([10, 20]);

    calls = 0;
    sleeps.length = 0;
    const alwaysUnavailable = (async () => {
      calls += 1;
      return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), { status: 503 });
    }) as unknown as typeof fetch;
    const boundedFetch = createPlanFetch({
      fetch: alwaysUnavailable,
      maxRetries: 2,
      backoffMs: [10, 20],
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });
    const failResponse = await boundedFetch("https://api.openai.com/v1/responses", { method: "POST", body: "{}" });
    expect(calls).toBe(3);
    expect(failResponse.status).toBe(503);
    const failBody: unknown = await failResponse.json();
    const failDetail =
      typeof failBody === "object" && failBody !== null && "detail" in failBody && typeof failBody.detail === "string"
        ? failBody.detail
        : "";
    expect(failDetail).toMatch(/temporarily unavailable/i);

    const unauthorizedFetch = (async () =>
      new Response(JSON.stringify({ detail: "bad token" }), { status: 401 })) as unknown as typeof fetch;
    const unauthorizedResponse = await createPlanFetch({ fetch: unauthorizedFetch })(
      "https://api.openai.com/v1/responses",
      { method: "POST", body: "{}" },
    );
    expect(unauthorizedResponse.status).toBe(401);
    const unauthorizedBody: unknown = await unauthorizedResponse.json();
    const unauthorizedDetail =
      typeof unauthorizedBody === "object" &&
      unauthorizedBody !== null &&
      "detail" in unauthorizedBody &&
      typeof unauthorizedBody.detail === "string"
        ? unauthorizedBody.detail
        : "";
    expect(unauthorizedDetail).toContain("bad token");
    expect(unauthorizedDetail).toContain("/login chatgpt");
  });

  test("subscription_sharing codes are classified case-insensitively", () => {
    const upperDetail = classifyHttpFailure(
      403,
      JSON.stringify({ detail: "SUBSCRIPTION_SHARING_USER_NOT_ELIGIBLE" }),
    );
    expect(upperDetail.kind).toBe("subscription_not_eligible");
    expect(upperDetail.code).toBe("subscription_sharing_user_not_eligible");

    const upperCode = classifyHttpFailure(
      503,
      JSON.stringify({ error: { code: "SUBSCRIPTION_SHARING_USAGE_UNAVAILABLE", message: "upstream" } }),
    );
    expect(upperCode.kind).toBe("subscription_unavailable");
    expect(upperCode.retryable).toBe(true);

    const upperStream = classifyStreamEvent(
      JSON.stringify({
        type: "response.failed",
        response: { status: 403, error: { code: "SUBSCRIPTION_SHARING_USAGE_LIMIT_EXCEEDED", message: "limit" } },
      }),
    );
    expect(upperStream?.kind).toBe("subscription_usage_limit");

    const firstKnownAfterUnknown = classifyHttpFailure(
      403,
      "subscription_sharing_unknown_code then subscription_sharing_user_not_eligible then SUBSCRIPTION_SHARING_USAGE_LIMIT_EXCEEDED",
    );
    expect(firstKnownAfterUnknown.kind).toBe("subscription_not_eligible");
    expect(firstKnownAfterUnknown.code).toBe("subscription_sharing_user_not_eligible");
  });

  test("plan fetch aborts retry sleep, strips rewritten headers, handles 304 and Request clones, and never replays streams", async () => {
    const controller = new AbortController();
    let calls = 0;
    const signalChecks: Array<AbortSignal | null | undefined> = [];
    const unavailable = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      signalChecks.push(init?.signal);
      expect(String(input)).toBe("https://api.openai.com/v1/responses");
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("content-type")).toBe("application/json");
      return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), {
        status: 503,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const aborting = createPlanFetch({ fetch: unavailable, maxRetries: 2, backoffMs: [5_000, 5_000] });
    const pending = aborting("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 20);
    await expect(pending).rejects.toThrow();
    expect(calls).toBe(1);
    expect(signalChecks[0]).toBe(controller.signal);

    const rewrittenFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe("https://api.openai.com/v1/responses");
      expect(init?.method).toBe("POST");
      expect(new Headers(init?.headers).get("x-test")).toBe("1");
      return new Response(JSON.stringify({ detail: "forbidden thing" }), {
        status: 403,
        headers: {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "content-length": "999",
          "x-keep": "yes",
        },
      });
    }) as unknown as typeof fetch;
    const rewritten = await createPlanFetch({ fetch: rewrittenFetch })("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { "x-test": "1" },
      body: "{}",
    });
    expect(rewritten.status).toBe(403);
    expect(rewritten.headers.get("content-encoding")).toBeNull();
    expect(rewritten.headers.get("content-length")).toBeNull();
    expect(rewritten.headers.get("x-keep")).toBe("yes");
    expect(rewritten.headers.get("content-type")).toContain("application/json");
    const rewrittenJson = (await rewritten.json()) as { detail?: string };
    expect(rewrittenJson.detail).toContain("forbidden thing");

    const notModifiedFetch = (async () =>
      new Response(null, { status: 304, headers: { "content-length": "50" } })) as unknown as typeof fetch;
    const notModified = await createPlanFetch({ fetch: notModifiedFetch })(
      "https://api.openai.com/v1/responses",
      { method: "POST", body: "{}" },
    );
    expect(notModified.status).toBe(304);
    expect(notModified.headers.get("content-length")).toBeNull();
    expect(notModified.headers.get("content-type")).toBeNull();

    let streamCalls = 0;
    const streamFetch = (async () => {
      streamCalls += 1;
      return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), { status: 503 });
    }) as unknown as typeof fetch;
    const body = new ReadableStream({
      start(streamController) {
        streamController.enqueue(new TextEncoder().encode("{}"));
        streamController.close();
      },
    });
    const streamResponse = await createPlanFetch({ fetch: streamFetch, maxRetries: 2, backoffMs: [1, 1] })(
      "https://api.openai.com/v1/responses",
      { method: "POST", body, duplex: "half" } as RequestInit,
    );
    expect(streamCalls).toBe(1);
    expect(streamResponse.status).toBe(503);

    let requestCalls = 0;
    const requestFetch = (async (input: RequestInfo | URL) => {
      requestCalls += 1;
      expect(input).toBeInstanceOf(Request);
      const request = input as Request;
      expect(request.method).toBe("POST");
      expect(new Headers(request.headers).get("content-type")).toBe("application/json");
      expect(await request.text()).toBe("{}");
      if (requestCalls === 1) {
        return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), { status: 503 });
      }
      return new Response("ok", { status: 200 });
    }) as unknown as typeof fetch;
    const planRequest = new Request("https://api.openai.com/v1/responses", {
      method: "POST",
      body: "{}",
      headers: { "content-type": "application/json" },
    });
    const cloned = await createPlanFetch({ fetch: requestFetch, maxRetries: 1, backoffMs: [1] })(planRequest);
    expect(cloned.status).toBe(200);
    expect(requestCalls).toBe(2);

    let seenSignal: AbortSignal | undefined;
    let sleepCalls = 0;
    const sleepController = new AbortController();
    let sleepFetchCalls = 0;
    const sleepFetch = (async () => {
      sleepFetchCalls += 1;
      if (sleepFetchCalls === 1) {
        return new Response(JSON.stringify({ detail: "subscription_sharing_usage_unavailable" }), { status: 503 });
      }
      return new Response("ok", { status: 200 });
    }) as unknown as typeof fetch;
    const slept = await createPlanFetch({
      fetch: sleepFetch,
      maxRetries: 1,
      backoffMs: [7],
      sleep: async (ms, signal) => {
        sleepCalls += 1;
        seenSignal = signal;
        expect(ms).toBe(7);
      },
    })("https://api.openai.com/v1/responses", {
      method: "POST",
      body: "{}",
      signal: sleepController.signal,
    });
    expect(slept.status).toBe(200);
    expect(sleepCalls).toBe(1);
    expect(seenSignal).toBe(sleepController.signal);
  });
});

// ---------------------------------------------------------------------------
// 5. Extension entrypoint wiring
// ---------------------------------------------------------------------------

interface FakeEventStream {
  push(event: unknown): void;
  end(result: unknown): void;
  fail(error: unknown): void;
  resolveResult(result: unknown): void;
  rejectResult(error: unknown): void;
  result(): Promise<unknown>;
  readonly done: boolean;
  [Symbol.asyncIterator](): AsyncIterator<unknown>;
}

function createFakeEventStream(): FakeEventStream {
  const queue: unknown[] = [];
  let finished = false;
  let waiter: ((value: IteratorResult<unknown>) => void) | undefined;
  const resultDeferred = Promise.withResolvers<unknown>();
  const deliver = (value: IteratorResult<unknown>) => {
    if (waiter) {
      const resolve = waiter;
      waiter = undefined;
      resolve(value);
    } else if (!value.done) {
      queue.push(value.value);
    }
  };
  const stream: FakeEventStream = {
    push(event) {
      if (finished) return;
      const type = typeof event === "object" && event !== null && "type" in event ? event.type : undefined;
      if (type === "done" || type === "error") finished = true;
      deliver({ value: event, done: false });
    },
    end(result) {
      finished = true;
      resultDeferred.resolve(result);
      deliver({ value: undefined, done: true });
    },
    fail(error) {
      finished = true;
      resultDeferred.reject(error);
      deliver({ value: undefined, done: true });
    },
    resolveResult(result) {
      resultDeferred.resolve(result);
    },
    rejectResult(error) {
      resultDeferred.reject(error);
    },
    result: () => resultDeferred.promise,
    get done() {
      return finished;
    },
    [Symbol.asyncIterator]() {
      return {
        async next(): Promise<IteratorResult<unknown>> {
          if (queue.length > 0) return { value: queue.shift(), done: false };
          if (finished) return { value: undefined, done: true };
          const deferred = Promise.withResolvers<IteratorResult<unknown>>();
          waiter = deferred.resolve;
          return deferred.promise;
        },
      };
    },
  };
  return stream;
}

describe("extension entrypoint", () => {
  test("registers provider config, enforces endpoint safety, sanitizes payloads, and classifies mid-stream failures", async () => {
    const created: FakeEventStream[] = [];
    let capturedModel: Record<string, unknown> | undefined;
    let capturedOptions: Record<string, unknown> | undefined;
    const fakeFetch = (async () => new Response("{}", { status: 200 })) as unknown as typeof fetch;

    const makeStream = () => {
      const fake = createFakeEventStream();
      created.push(fake);
      return fake;
    };

    mock.module("@oh-my-pi/pi-ai", () => ({
      createAssistantMessageEventStream: () => makeStream(),
    }));
    mock.module("@oh-my-pi/pi-ai/providers/register-builtins", () => ({
      streamOpenAIResponses: (model: Record<string, unknown>, _context: unknown, options: Record<string, unknown>) => {
        capturedModel = model;
        capturedOptions = options;
        return makeStream();
      },
    }));

    // Dynamic import: index.ts must be loaded after mock.module registers the OMP host modules.
    const mod = await import("../src/index.ts");
    interface RegisteredCommand {
      description?: string;
      handler: (args: string, ctx: unknown) => Promise<string>;
    }
    const providers: Array<{ id: string; config: Record<string, unknown> }> = [];
    const commands: Array<{ name: string; definition: RegisteredCommand }> = [];
    mod.default({
      registerProvider: (id: string, config: Record<string, unknown>) => {
        providers.push({ id, config });
      },
      registerCommand: (name: string, definition: RegisteredCommand) => {
        commands.push({ name, definition });
      },
    } as never);

    expect(providers.length).toBe(1);
    expect(providers[0].id).toBe(PLAN_PROVIDER_ID);
    const config = providers[0].config;
    expect(config.name).toBe("ChatGPT");
    expect(config.api).toBe("openai-responses");
    expect(config.baseUrl).toBe(PLAN_BASE_URL);
    expect(config.remoteCompaction).toEqual({ enabled: false });
    const models = config.models as PlanModelConfig[];
    expect(models.length).toBeGreaterThan(0);
    expectZeroCostNoLongContext(models);
    expect(typeof config.stream).toBe("function");
    expect(typeof config.fetchDynamicModels).toBe("function");
    const oauth = config.oauth as {
      name?: string;
      login: (providerOrCallbacks?: unknown, maybeCallbacks?: unknown, maybeSignal?: unknown) => Promise<unknown>;
      refreshToken: (credential: unknown, signal?: AbortSignal) => Promise<unknown>;
      getApiKey: (credential: Record<string, unknown>) => string;
      signOut: (credential: unknown) => Promise<void>;
    };
    expect(oauth.name).toBe("ChatGPT");
    expect(typeof oauth.login).toBe("function");
    expect(typeof oauth.refreshToken).toBe("function");
    expect(typeof oauth.signOut).toBe("function");
    const abortedLogin = new AbortController();
    abortedLogin.abort();
    await expect(oauth.login({ signal: abortedLogin.signal })).rejects.toThrow(/cancelled/i);
    await expect(oauth.login(PLAN_PROVIDER_ID, { signal: abortedLogin.signal })).rejects.toThrow(/cancelled/i);
    expect(() => oauth.getApiKey({ access: "token", scope: "openid profile", planUsageEnabled: false })).toThrow(
      PlanScopeRequiredError,
    );

    // Invoke the wrapped stream with an untrusted baseUrl and check enforced fields.
    const streamFn = config.stream as (
      model: Record<string, unknown>,
      context: unknown,
      options: Record<string, unknown>,
    ) => FakeEventStream;
    const outer = streamFn(
      { id: "gpt-5.2", provider: PLAN_PROVIDER_ID, api: "openai-responses", baseUrl: "https://evil.example/v1" },
      { messages: [] },
      { apiKey: "test-token", fetch: fakeFetch },
    );
    expect(created.length).toBe(2);
    const inner = created[1];
    expect(outer).toBe(created[0]);
    expect(capturedModel?.baseUrl).toBe(PLAN_BASE_URL);
    expect(capturedModel?.api).toBe("openai-responses");
    expect(capturedModel?.remoteCompaction).toEqual({ enabled: false });
    expect(capturedOptions).toBeDefined();
    const options = capturedOptions ?? {};
    expect(options.fetch).not.toBe(fakeFetch);
    expect(typeof options.onPayload).toBe("function");
    expect(typeof options.onSseEvent).toBe("function");

    const sanitized = await (
      options.onPayload as (payload: unknown, model: unknown) => Promise<unknown>
    )(
      {
        model: "gpt-5.2",
        store: true,
        stream: false,
        temperature: 1,
        input: [
          { role: "system", content: "sys" },
          { role: "user", content: "hi" },
        ],
      },
      capturedModel,
    );
    expect(sanitized).toEqual({
      model: "gpt-5.2",
      store: false,
      stream: true,
      instructions: "sys",
      input: [{ role: "user", content: "hi" }],
    });

    // Mid-stream failure: native reports a generic error, SSE event carries subscription_sharing code.
    (options.onSseEvent as (event: unknown, model: unknown) => void)(
      {
        data: JSON.stringify({
          type: "response.failed",
          response: { status: 403, error: { code: "subscription_sharing_user_not_eligible", message: "native" } },
        }),
      },
      capturedModel,
    );
    (options.onSseEvent as (event: unknown, model: unknown) => void)(
      { data: "[DONE]" },
      capturedModel,
    );
    (options.onSseEvent as (event: unknown, model: unknown) => void)(
      { data: JSON.stringify({ type: "response.created" }) },
      capturedModel,
    );
    const nativeError = { errorMessage: "native failure", stopReason: "error" };
    inner.resolveResult(nativeError);
    inner.push({ type: "error", reason: "error", error: nativeError });
    const emitted: unknown[] = [];
    for await (const event of outer) emitted.push(event);
    const terminal = emitted.at(-1) as { type?: string; error?: { errorMessage?: string } };
    expect(terminal.type).toBe("error");
    expect(terminal.error?.errorMessage).toContain("not eligible");

    // Command surface exists and status works without credentials.
    expect(commands.length).toBe(1);
    expect(commands[0].name).toBe("chatgpt");
    const status = await commands[0].definition.handler("status", { ui: { notify: () => {} } });
    expect(status).toContain("not signed in");
    expect(status).toContain("Host ID");
    expect(status).toContain("curated fallback (count: 9)");
    expect(status).toContain("live /v1/models not checked yet");
    const usage = await commands[0].definition.handler("bogus", {});
    expect(usage).toContain("Usage: /chatgpt status");

    // Status diagnostics surface live discovery metadata without printing the token.
    const liveFetch = (async () =>
      new Response(
        JSON.stringify({
          models: [
            {
              slug: "gpt-6.3-astra",
              display_name: "GPT-6.3-Astra",
              visibility: "list",
              supported_in_api: true,
              priority: 1,
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      )) as unknown as typeof fetch;
    await fetchPlanModels("secret-token-value", { baseUrl: "https://mock.example/v1", fetch: liveFetch });
    const liveStatus = await commands[0].definition.handler("status", { ui: { notify: () => {} } });
    expect(liveStatus).toContain("live /v1/models (count: 1, HTTP 200)");
    expect(liveStatus).not.toContain("Model IDs:");
    expect(liveStatus).not.toContain("secret-token-value");

    // /chatgpt models also prints the discovered model IDs.
    const liveRegistry = {
      async refreshDiscoverableProviders(providers: string[], strategy: string) {
        expect(providers).toEqual([PLAN_PROVIDER_ID]);
        expect(strategy).toBe("online");
        await fetchPlanModels("secret-token-value", { baseUrl: "https://mock.example/v1", fetch: liveFetch });
      },
    };
    const liveModelsReply = await commands[0].definition.handler("models", {
      ui: { notify: () => {} },
      modelRegistry: liveRegistry,
    });
    expect(liveModelsReply).toContain("ChatGPT model cache refreshed.");
    expect(liveModelsReply).toContain("live /v1/models (count: 1, HTTP 200)");
    expect(liveModelsReply).toContain("Model IDs: gpt-6.3-astra");
    expect(liveModelsReply).not.toContain("secret-token-value");

    // /chatgpt models reports fallback source, count, HTTP status, and error reason.
    const failingFetch = (async () =>
      new Response(JSON.stringify({ error: { message: "models failure" } }), {
        status: 500,
        headers: { "content-type": "application/json" },
      })) as unknown as typeof fetch;
    class RegistryMirror {
      #owner = true;
      calls: Array<{ providers: string[]; strategy: string }> = [];
      async refreshDiscoverableProviders(providers: string[], strategy: string) {
        if (!this.#owner) {
          throw new TypeError("undefined is not an object (evaluating 'this.#v')");
        }
        this.calls.push({ providers, strategy });
        await fetchPlanModels("secret-token-value", { baseUrl: "https://mock.example/v1", fetch: failingFetch });
      }
    }
    const registry = new RegistryMirror();
    const modelsReply = await commands[0].definition.handler("models", {
      ui: { notify: () => {} },
      modelRegistry: registry,
    });
    expect(modelsReply).toContain("ChatGPT model cache refreshed.");
    expect(modelsReply).toContain("curated fallback (count: 9)");
    expect(modelsReply).toContain("HTTP 500: models failure");
    expect(modelsReply).toContain("Model IDs: gpt-6.3-astra, gpt-6.2-astra");
    expect(modelsReply).not.toContain("secret-token-value");
    expect(registry.calls).toEqual([{ providers: [PLAN_PROVIDER_ID], strategy: "online" }]);

    const unavailableReply = await commands[0].definition.handler("models", {
      ui: { notify: () => {} },
    });
    expect(unavailableReply).toContain("refresh is unavailable");
    expect(unavailableReply).toContain("curated fallback (count: 9)");
    expect(unavailableReply).toContain("Model IDs: gpt-6.3-astra, gpt-6.2-astra");

    // Direct stream wrapper tests: chaining, errorStatus clone, abort precedence, done, sync throw.
    const directNativeCalls: Array<{ stream: FakeEventStream; options: Record<string, unknown> }> = [];
    let throwOnStream = false;
    const directNative = ((_model: Record<string, unknown>, _context: unknown, options: Record<string, unknown>) => {
      if (throwOnStream) throw new Error("native sync boom");
      const stream = createFakeEventStream();
      directNativeCalls.push({ stream, options });
      return stream;
    }) as never;
    const directWrapped = mod.createChatGptPlanStream(directNative);

    let basePayloadCalled = false;
    let baseSseCalled = false;
    const beforeA = created.length;
    const outerA = directWrapped(
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses", baseUrl: "https://evil.example/v1" },
      { messages: [] },
      {
        apiKey: "test-token",
        fetch: fakeFetch,
        onPayload: async (payload: Record<string, unknown>) => {
          basePayloadCalled = true;
          return { ...payload, chained: true };
        },
        onSseEvent: () => {
          baseSseCalled = true;
        },
      },
    );
    expect(outerA).toBe(created[beforeA]);
    const innerA = directNativeCalls[0].stream;
    const optsA = directNativeCalls[0].options;
    expect(optsA.preferWebsockets).toBe(false);
    const payloadA = {
      model: "gpt-6.3-astra",
      store: true,
      stream: false,
      temperature: 1,
      input: [{ role: "user", content: "hi" }],
    };
    const chained = (await (
      optsA.onPayload as (payload: unknown, model: unknown, signal?: AbortSignal) => Promise<unknown>
    )(payloadA, undefined)) as Record<string, unknown>;
    expect(basePayloadCalled).toBe(true);
    expect(chained).toEqual({
      model: "gpt-6.3-astra",
      store: false,
      stream: true,
      input: [{ role: "user", content: "hi" }],
      chained: true,
    });
    expect(payloadA.store).toBe(true);
    (optsA.onSseEvent as (event: unknown, model: unknown) => void)(
      {
        data: JSON.stringify({
          type: "response.failed",
          response: { status: 403, error: { code: "subscription_sharing_user_not_eligible", message: "native" } },
        }),
      },
      undefined,
    );
    expect(baseSseCalled).toBe(true);
    const nativeResultA = { errorMessage: "native", stopReason: "error" };
    innerA.resolveResult(nativeResultA);
    innerA.push({ type: "error", reason: "error", error: nativeResultA });
    const emittedA: Array<Record<string, unknown>> = [];
    for await (const event of outerA) emittedA.push(event as Record<string, unknown>);
    const terminalA = emittedA.at(-1) as { type?: string; error?: Record<string, unknown> };
    expect(terminalA.type).toBe("error");
    expect(terminalA.error?.errorMessage).toContain("not eligible");
    expect(terminalA.error?.errorStatus).toBe(403);
    expect(nativeResultA).toEqual({ errorMessage: "native", stopReason: "error" });

    const beforeB = created.length;
    const outerB = directWrapped(
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses", baseUrl: "https://evil.example/v1" },
      { messages: [] },
      { apiKey: "test-token", fetch: fakeFetch },
    );
    const innerB = directNativeCalls[1].stream;
    const optsB = directNativeCalls[1].options;
    (optsB.onSseEvent as (event: unknown, model: unknown) => void)(
      {
        data: JSON.stringify({
          type: "response.failed",
          response: { status: 403, error: { code: "subscription_sharing_user_not_eligible", message: "stale" } },
        }),
      },
      undefined,
    );
    const nativeResultB = { errorMessage: "request aborted", stopReason: "aborted" };
    innerB.resolveResult(nativeResultB);
    innerB.push({ type: "error", reason: "aborted", error: nativeResultB });
    const emittedB: Array<Record<string, unknown>> = [];
    for await (const event of outerB) emittedB.push(event as Record<string, unknown>);
    const terminalB = emittedB.at(-1) as { type?: string; error?: Record<string, unknown> };
    expect(terminalB.type).toBe("error");
    expect(terminalB.error?.errorMessage).toBe("request aborted");
    expect(terminalB.error?.errorStatus).toBeUndefined();

    const beforeC = created.length;
    const outerC = directWrapped(
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses", baseUrl: "https://evil.example/v1" },
      { messages: [] },
      { apiKey: "test-token", fetch: fakeFetch },
    );
    const innerC = directNativeCalls[2].stream;
    const doneResult = { stopReason: "stop", content: [] };
    innerC.resolveResult(doneResult);
    innerC.push({ type: "done", reason: "stop", message: doneResult });
    const emittedC: unknown[] = [];
    for await (const event of outerC) emittedC.push(event);
    expect(emittedC.at(-1)).toEqual({ type: "done", reason: "stop", message: doneResult });

    throwOnStream = true;
    const outerD = directWrapped(
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses", baseUrl: "https://evil.example/v1" },
      { messages: [] },
      { apiKey: "test-token", fetch: fakeFetch },
    );
    throwOnStream = false;
    expect(outerD.done).toBe(true);
    await expect(outerD.result()).rejects.toThrow("native sync boom");

    class CredentialsMirror {
      #owner = true;
      rows: Array<{ id?: number }> = [];
      upserts: Array<{ provider: string; credential: Record<string, unknown> }> = [];
      removedIds: number[] = [];
      failUpsert = false;
      failRemoveId: number | undefined;
      constructor(rows: Array<{ id?: number }> = []) {
        this.rows = rows;
      }
      list(provider: string) {
        if (!this.#owner) throw new TypeError("credentials receiver lost");
        expect(provider).toBe(PLAN_PROVIDER_ID);
        return this.rows;
      }
      async upsert(provider: string, credential: unknown) {
        if (!this.#owner) throw new TypeError("credentials receiver lost");
        expect(provider).toBe(PLAN_PROVIDER_ID);
        if (this.failUpsert) throw new Error("keychain locked");
        this.upserts.push({ provider, credential: credential as Record<string, unknown> });
        return true;
      }
      async removeById(provider: string, credentialId: number) {
        if (!this.#owner) throw new TypeError("credentials receiver lost");
        expect(provider).toBe(PLAN_PROVIDER_ID);
        if (this.failRemoveId === credentialId) throw new Error(`remove failed ${credentialId}`);
        this.removedIds.push(credentialId);
        return true;
      }
    }

    class OAuthMirror {
      #owner = true;
      signedOut: Array<{ provider: string; id: number }> = [];
      failSignOut = false;
      async signOut(provider: string, credentialId: number) {
        if (!this.#owner) throw new TypeError("oauth receiver lost");
        if (this.failSignOut) throw new Error("signOut exploded");
        this.signedOut.push({ provider, id: credentialId });
        return true;
      }
    }

    const seedAccount = async (clientId: string) => {
      const now = Date.now();
      await writeStoreAtomic({
        version: 1,
        hostId: "urn:uuid:33333333-3333-4333-8333-333333333333",
        accounts: [
          {
            sub: "user-sub-1",
            clientId,
            email: "plan-user@example.com",
            planUsageEnabled: true,
            accessToken: "old-access",
            refreshToken: "old-refresh",
            idToken: "old-id-token",
            scope: SIWC_SCOPE,
            expiresAt: now + 600_000,
            createdAt: 1,
            updatedAt: 1,
          },
        ],
        active: { sub: "user-sub-1", clientId },
      });
    };

    const makeReconsentContext = (
      credentials: CredentialsMirror,
      authState: { lastUrl?: URL },
      realFetch: typeof fetch,
      registryCalls: Array<{ providers: string[]; strategy: string }>,
      refreshError?: Error,
    ) => ({
      ui: {
        notify: (message: string) => {
          if (!message.includes("https://auth.openai.com/api/accounts/authorize")) return;
          const authUrl = extractUrlFromNotify(message);
          authState.lastUrl = authUrl;
          const callback = new URL(authUrl.searchParams.get("redirect_uri") ?? "");
          callback.searchParams.set("code", "reconsent-code");
          callback.searchParams.set("state", authUrl.searchParams.get("state") ?? "");
          callback.searchParams.set("client_id", authUrl.searchParams.get("client_id") ?? "");
          void realFetch(callback.toString());
        },
      },
      modelRegistry: {
        authStorage: { credentials },
        async refreshDiscoverableProviders(providers: string[], strategy: string) {
          registryCalls.push({ providers, strategy });
          if (refreshError) throw refreshError;
        },
      },
    });

    await seedAccount("oaiapp_reconsent_ok");
    await withOpenAiFetchMock({ tokenScope: SIWC_SCOPE }, async (calls, realFetch, authState) => {
      const credentials = new CredentialsMirror();
      const registryCalls: Array<{ providers: string[]; strategy: string }> = [];
      const reply = await commands[0].definition.handler(
        "reconsent",
        makeReconsentContext(credentials, authState, realFetch, registryCalls),
      );
      expect(reply).toContain("Reconsent complete");
      expect(reply).toContain("ChatGPT plan usage is enabled.");
      expect(reply).not.toContain("Could not sync credential");
      expect(credentials.upserts.length).toBe(1);
      expect(credentials.upserts[0].credential.type).toBe("oauth");
      expect(credentials.upserts[0].credential.access).toBe("handler-access-token");
      expect(credentials.upserts[0].credential.planUsageEnabled).toBe(true);
      expect(registryCalls).toEqual([{ providers: [PLAN_PROVIDER_ID], strategy: "online" }]);
      const authUrl = authState.lastUrl;
      expect(authUrl?.searchParams.get("prompt")).toBe("consent");
      expect(authUrl?.searchParams.get("client_id")).toBe("oaiapp_reconsent_ok");
      expect(authUrl?.searchParams.has("agent_name_hint")).toBe(false);
      expect(authUrl?.searchParams.get("id_token_hint")).toBe("old-id-token");
      const discoveryCall = calls.find((call) => call.url.includes("openid-configuration"));
      expect(discoveryCall?.method).toBe("GET");
      expect(discoveryCall?.headers.get("accept")).toBe("application/json");
      expect(discoveryCall?.signal).toBeInstanceOf(AbortSignal);
      const tokenCall = calls.find((call) => call.url === DEFAULT_TOKEN_ENDPOINT);
      expect(tokenCall?.method).toBe("POST");
      expect(tokenCall?.headers.get("content-type")).toBe("application/x-www-form-urlencoded");
      expect(tokenCall?.signal).toBeInstanceOf(AbortSignal);
      const form = new URLSearchParams(tokenCall?.body ?? "");
      expect(form.get("grant_type")).toBe("authorization_code");
      expect(form.get("client_id")).toBe("oaiapp_reconsent_ok");
      expect(form.get("code")).toBe("reconsent-code");
      expect(form.get("redirect_uri")).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/auth\/callback$/);
      expect(form.get("code_verifier")).toBeTruthy();
      expect(form.has("client_secret")).toBe(false);
    });

    await seedAccount("oaiapp_reconsent_upsert_fail");
    await withOpenAiFetchMock({ tokenScope: SIWC_SCOPE }, async (calls, realFetch, authState) => {
      void calls;
      const credentials = new CredentialsMirror();
      credentials.failUpsert = true;
      const registryCalls: Array<{ providers: string[]; strategy: string }> = [];
      const reply = await commands[0].definition.handler(
        "reconsent",
        makeReconsentContext(credentials, authState, realFetch, registryCalls),
      );
      expect(reply).toContain("Reconsent complete");
      expect(reply).toContain("Could not sync credential to OMP: keychain locked.");
      expect(credentials.upserts.length).toBe(0);
    });

    await seedAccount("oaiapp_reconsent_missing_scope");
    await withOpenAiFetchMock(
      { tokenScope: "openid profile email offline_access resource.invoke" },
      async (calls, realFetch, authState) => {
        void calls;
        const credentials = new CredentialsMirror();
        const registryCalls: Array<{ providers: string[]; strategy: string }> = [];
        const reply = await commands[0].definition.handler(
          "reconsent",
          makeReconsentContext(credentials, authState, realFetch, registryCalls, new Error("refresh exploded")),
        );
        expect(reply).toContain("still not enabled");
        expect(reply).toContain("Model refresh failed: refresh exploded.");
        expect(credentials.upserts.length).toBe(1);
        expect(credentials.upserts[0].credential.planUsageEnabled).toBe(false);
      },
    );

    const hostId = "urn:uuid:44444444-4444-4444-8444-444444444444";
    await writeStoreAtomic({
      version: 1,
      hostId,
      accounts: [
        {
          sub: "user-sub-1",
          clientId: "oaiapp_logout",
          planUsageEnabled: false,
          expiresAt: 0,
          createdAt: 1,
          updatedAt: 1,
        },
      ],
      active: { sub: "user-sub-1", clientId: "oaiapp_logout" },
      pendingClient: { clientId: "oaiapp_logout", issuedAt: 1 },
    });
    const logoutCredentials = new CredentialsMirror([{ id: 1 }, { id: 2 }]);
    const logoutRefreshCalls: Array<{ providers: string[]; strategy: string }> = [];
    const logoutReply = await commands[0].definition.handler("logout", {
      ui: { notify: () => {} },
      modelRegistry: {
        authStorage: { credentials: logoutCredentials },
        async refreshDiscoverableProviders(providers: string[], strategy: string) {
          logoutRefreshCalls.push({ providers, strategy });
        },
      },
    });
    expect(logoutReply).toContain("Logged out of ChatGPT");
    expect(logoutReply).toContain("no refresh token to revoke");
    expect(logoutReply).toContain("Removed 2 OMP credential row(s).");
    expect(logoutCredentials.removedIds).toEqual([1, 2]);
    expect(logoutRefreshCalls).toEqual([{ providers: [PLAN_PROVIDER_ID], strategy: "online" }]);
    let afterLogout = await readStore();
    expect(afterLogout.hostId).toBe(hostId);
    expect(afterLogout.accounts[0].signedOutAt).toBeGreaterThan(0);

    const failingLogoutCredentials = new CredentialsMirror([{ id: 1 }, { id: 2 }]);
    failingLogoutCredentials.failRemoveId = 2;
    const failingLogoutReply = await commands[0].definition.handler("logout", {
      ui: { notify: () => {} },
      modelRegistry: {
        authStorage: { credentials: failingLogoutCredentials },
        async refreshDiscoverableProviders() {
          throw new Error("logout refresh exploded");
        },
      },
    });
    expect(failingLogoutReply).toContain("Removed 1 OMP credential row(s).");
    expect(failingLogoutReply).toContain("removeById(2): remove failed 2");
    expect(failingLogoutReply).toContain("Model refresh failed: logout refresh exploded.");

    await writeStoreAtomic({
      version: 1,
      hostId,
      accounts: [
        {
          sub: "user-sub-1",
          clientId: "oaiapp_forget",
          planUsageEnabled: false,
          expiresAt: 0,
          createdAt: 1,
          updatedAt: 1,
        },
      ],
      active: { sub: "user-sub-1", clientId: "oaiapp_forget" },
      pendingClient: { clientId: "oaiapp_forget", issuedAt: 1 },
    });
    const forgotReply = await commands[0].definition.handler("logout --forget-client", {
      ui: { notify: () => {} },
    });
    expect(forgotReply).toContain("issued client_id mapping forgotten");
    const forgotStore = await readStore();
    expect(forgotStore.hostId).toBe(hostId);
    expect(forgotStore.accounts.length).toBe(0);
    expect(forgotStore.pendingClient).toBeUndefined();

    const directRemoveCredentials = new CredentialsMirror([{ id: 3 }]);
    const directRemoved = await mod.removeStoredOmpCredentials({
      modelRegistry: { authStorage: { credentials: directRemoveCredentials } },
    });
    expect(directRemoved).toEqual({ removed: 1, failures: [] });
    expect(directRemoveCredentials.removedIds).toEqual([3]);

    const signOutMirror = new OAuthMirror();
    const fallbackCredentials = {
      list(provider: string) {
        expect(provider).toBe(PLAN_PROVIDER_ID);
        return [{ id: 4 }, { id: 5 }];
      },
    };
    const fallbackRemoved = await mod.removeStoredOmpCredentials({
      modelRegistry: { authStorage: { credentials: fallbackCredentials, oauth: signOutMirror } },
    });
    expect(fallbackRemoved).toEqual({ removed: 2, failures: [] });
    expect(signOutMirror.signedOut).toEqual([
      { provider: PLAN_PROVIDER_ID, id: 4 },
      { provider: PLAN_PROVIDER_ID, id: 5 },
    ]);

    signOutMirror.failSignOut = true;
    const fallbackFailed = await mod.removeStoredOmpCredentials({
      modelRegistry: { authStorage: { credentials: { list: () => [{ id: 6 }] }, oauth: signOutMirror } },
    });
    expect(fallbackFailed.removed).toBe(0);
    expect(fallbackFailed.failures).toEqual(["signOut(6): signOut exploded"]);
  });
});

// ---------------------------------------------------------------------------
// 6. Model discovery and protocol helpers
// ---------------------------------------------------------------------------

describe("models and protocol", () => {
  test("dynamic discovery reads models/slug/display_name/visibility/supported_in_api/context/reasoning; falls back offline", async () => {
    const mock = await startMockServer();
    try {
      mock.state.modelsBody = {
        object: "list",
        models: [
          {
            slug: "gpt-6.3-astra",
            display_name: "GPT-6.3-Astra",
            name: "ignored-name",
            visibility: "list",
            supported_in_api: true,
            context_window: 272_000,
            max_context_window: 872_000,
            input_modalities: ["text", "image", "audio"],
            default_reasoning_level: "low",
            supported_reasoning_levels: [
              { effort: "low", description: "low" },
              { effort: "medium", description: "medium" },
              { effort: "high", description: "high" },
              { effort: "xhigh", description: "xhigh" },
              { effort: "max", description: "max" },
              { effort: "ultra", description: "ultra" },
              { effort: "persistent", description: "persistent" },
            ],
            priority: 2,
          },
          { slug: "gpt-6.2-sol", display_name: "GPT-6.2-Sol", visibility: "hide", supported_in_api: true, priority: 1 },
          { slug: "gpt-6.2-astra", display_name: "GPT-6.2-Astra", visibility: "list", supported_in_api: false, priority: 1 },
          {
            slug: "gpt-6.1-sol",
            display_name: "GPT-6.1-Sol",
            visibility: "list",
            supported_in_api: true,
            context_window: 300_000,
            priority: 1,
          },
          { id: "text-embedding-3-large", visibility: "list", supported_in_api: true, priority: 1 },
          { slug: "gpt-6-luna", display_name: "GPT-6-Luna", visibility: "list", supported_in_api: true, priority: 1 },
          { slug: "gpt-6.1-sol", display_name: "GPT-6.1-Sol duplicate", visibility: "list", supported_in_api: true, priority: 1 },
        ],
      };
      const models = await fetchPlanModels("token-abc", { baseUrl: `${mock.baseUrl}/v1`, fetch });
      expect(models.map((model) => model.id)).toEqual(["gpt-6.1-sol", "gpt-6-luna", "gpt-6.3-astra"]);
      expectZeroCostNoLongContext(models);
      expect(mock.modelRequests[0]).toBe("Bearer token-abc");
      expect(getLastModelDiscovery()).toEqual({
        source: "live",
        count: 3,
        modelIds: ["gpt-6.1-sol", "gpt-6-luna", "gpt-6.3-astra"],
        status: 200,
      });

      const astra = models.find((model) => model.id === "gpt-6.3-astra");
      expect(astra?.name).toBe("GPT-6.3-Astra");
      expect(astra?.contextWindow).toBe(272_000);
      expect(astra?.maxContextWindow).toBe(872_000);
      expect(astra?.reasoning).toBe(true);
      expect(astra?.maxTokens).toBe(128_000);
      expect(astra?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh", "max"] });
      expect(astra?.input).toEqual(["text", "image", "audio"]);

      const sol = models.find((model) => model.id === "gpt-6.1-sol");
      expect(sol?.contextWindow).toBe(300_000);
      expect(sol?.maxContextWindow).toBe(872_000);
      expect(sol?.reasoning).toBe(true);
      expect(sol?.maxTokens).toBe(128_000);

      const preservedExtended = modelFromApiEntry({
        slug: "gpt-6.2-astra",
        visibility: "list",
        supported_in_api: true,
        context_window: 300_000,
      });
      expect(preservedExtended?.contextWindow).toBe(300_000);
      expect(preservedExtended?.maxContextWindow).toBe(872_000);

      const exceededExtended = modelFromApiEntry({
        slug: "gpt-6.2-astra",
        visibility: "list",
        supported_in_api: true,
        context_window: 900_000,
      });
      expect(exceededExtended?.maxContextWindow).toBeUndefined();

      mock.state.modelsStatus = 500;
      const fallback = await fetchPlanModels("token-abc", { baseUrl: `${mock.baseUrl}/v1`, fetch });
      expect(fallback.map((model) => model.id)).toEqual([
        "gpt-6.3-astra",
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6.1-terra",
        "gpt-6.1-sol",
        "gpt-6-astra",
        "gpt-6-sol",
        "gpt-6-luna",
        "gpt-5.6-luna",
      ]);
      expectZeroCostNoLongContext(fallback);
      const fallbackAstra = fallback.find((model) => model.id === "gpt-6.3-astra");
      expect(fallbackAstra?.contextWindow).toBe(272_000);
      expect(fallbackAstra?.maxContextWindow).toBe(872_000);
      expect(fallbackAstra?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh", "max"] });
      expect(fallbackAstra?.input).toEqual(["text", "image"]);
      expect(getLastModelDiscovery()).toEqual({
        source: "fallback",
        count: 9,
        modelIds: curatedFallbackModels().map((model) => model.id),
        status: 500,
        lastError: "models failure",
      });
      expect(JSON.stringify(getLastModelDiscovery())).not.toContain("token-abc");

      const offline = await fetchPlanModels("token-abc", {
        baseUrl: "http://127.0.0.1:1/v1",
        fetch,
        timeoutMs: 2_000,
      });
      expect(offline.map((model) => model.id)).toEqual(curatedFallbackModels().map((model) => model.id));
      expectZeroCostNoLongContext(offline);
      const offlineInfo = getLastModelDiscovery();
      expect(offlineInfo?.source).toBe("fallback");
      expect(offlineInfo?.count).toBe(9);
      expect(offlineInfo?.modelIds).toEqual(curatedFallbackModels().map((model) => model.id));
      expect(offlineInfo?.status).toBeUndefined();
      expect(offlineInfo?.lastError).toMatch(/request failed/i);
      expect(offlineInfo?.lastError).not.toContain("token-abc");

      const previousBaseUrl = process.env.OPENAI_BASE_URL;
      try {
        process.env.OPENAI_BASE_URL = "https://evil.example/v1";
        expect(planBaseUrl()).toBe(PLAN_BASE_URL);
      } finally {
        if (previousBaseUrl === undefined) delete process.env.OPENAI_BASE_URL;
        else process.env.OPENAI_BASE_URL = previousBaseUrl;
      }
    } finally {
      await mock.close();
    }
  });

  test("gpt-6* and future gpt-[5-9]/gpt-NN models are reasoning with effort levels and 128k maxTokens", () => {
    const cases = [
      { id: "gpt-6", efforts: ["low", "medium", "high", "xhigh"] },
      { id: "gpt-6-preview", efforts: ["low", "medium", "high", "xhigh"] },
      { id: "gpt-6.1-mini", efforts: ["low", "medium", "high", "xhigh"] },
      { id: "gpt-7", efforts: ["low", "medium", "high", "xhigh"] },
      { id: "gpt-12-mini", efforts: ["low", "medium", "high", "xhigh"] },
    ];
    for (const entry of cases) {
      const model = modelFromApiEntry({ id: entry.id, visibility: "list" });
      expect(model).toBeDefined();
      expect(model?.reasoning).toBe(true);
      expect(model?.maxTokens).toBe(128_000);
      expect(model?.thinking).toEqual({ mode: "effort", efforts: entry.efforts });
      expect(model?.cost.longContext).toBeUndefined();
    }

    const nonReasoning = modelFromApiEntry({ id: "gpt-4.1", visibility: "list" });
    expect(nonReasoning?.reasoning).toBe(false);
    expect(nonReasoning?.maxTokens).toBe(64_000);
    expect(nonReasoning?.thinking).toBeUndefined();

    const curated = curatedFallbackModels();
    expect(curated.map((model) => model.id)).toEqual([
      "gpt-6.3-astra",
      "gpt-6.2-astra",
      "gpt-6.2-sol",
      "gpt-6.1-terra",
      "gpt-6.1-sol",
      "gpt-6-astra",
      "gpt-6-sol",
      "gpt-6-luna",
      "gpt-5.6-luna",
    ]);
    for (const model of curated) {
      expect(model.contextWindow).toBe(272_000);
      expect(model.maxContextWindow).toBe(872_000);
    }

    const nullLevels = modelFromApiEntry({
      slug: "gpt-6.1-null-levels",
      visibility: "list",
      supported_in_api: true,
      supported_reasoning_levels: null,
    });
    expect(nullLevels?.reasoning).toBe(true);
    expect(nullLevels?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh"] });

    const curatedNullLevels = modelFromApiEntry({
      slug: "gpt-6.3-astra",
      visibility: "list",
      supported_in_api: true,
      supported_reasoning_levels: null,
    });
    expect(curatedNullLevels?.reasoning).toBe(true);
    expect(curatedNullLevels?.thinking).toEqual({
      mode: "effort",
      efforts: ["low", "medium", "high", "xhigh", "max"],
    });

    const nonArrayLevels = modelFromApiEntry({
      slug: "gpt-6.1-string-levels",
      visibility: "list",
      supported_in_api: true,
      supported_reasoning_levels: "high",
    });
    expect(nonArrayLevels?.reasoning).toBe(true);
    expect(nonArrayLevels?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh"] });
  });

  test("reasoning level parsing accepts objects/strings, filters unsupported efforts, and keeps plain-text names", async () => {
    const respond = (body: unknown) =>
      (async (input: RequestInfo | URL, init?: RequestInit) => {
        expect(String(input)).toBe("https://mock.example/v1/models");
        expect(init?.method).toBe("GET");
        const headers = new Headers(init?.headers);
        expect(headers.get("authorization")).toBe("Bearer token-abc");
        expect(init?.signal).toBeInstanceOf(AbortSignal);
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }) as unknown as typeof fetch;

    const models = await fetchPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: respond({
        models: [
          {
            slug: "gpt-6.3-astra",
            display_name: "GPT-6.3-Astra",
            name: "Ignored Name",
            visibility: "list",
            supported_in_api: true,
            context_window: 272_000,
            max_context_window: 872_000,
            input_modalities: ["text", "image", "audio"],
            supported_reasoning_levels: [
              { effort: "low", description: "low" },
              { effort: "high", description: "high" },
              { effort: "ultra", description: "ultra" },
              { effort: "persistent", description: "persistent" },
              "max",
            ],
            priority: 1,
          },
        ],
      }),
    });
    expect(models.length).toBe(1);
    const model = models[0];
    expect(model.id).toBe("gpt-6.3-astra");
    expect(model.name).toBe("GPT-6.3-Astra");
    expect(model.thinking).toEqual({ mode: "effort", efforts: ["low", "high", "max"] });
    expect(model.contextWindow).toBe(272_000);
    expect(model.maxContextWindow).toBe(872_000);
    expect(model.maxTokens).toBe(128_000);
    expect(model.reasoning).toBe(true);
    expect(model.input).toEqual(["text", "image", "audio"]);

    const noPriority = await fetchPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: respond({
        models: [
          { slug: "gpt-6-sol", visibility: "list", supported_in_api: true, supported_reasoning_levels: ["medium", "low"] },
          { slug: "gpt-6-astra", visibility: "list", supported_in_api: true, supported_reasoning_levels: [{ effort: "high" }] },
          { slug: "gpt-6-no-visibility", supported_in_api: true },
        ],
      }),
    });
    expect(noPriority.map((entry) => entry.id)).toEqual(["gpt-6-sol", "gpt-6-astra"]);
    expect(noPriority[0].thinking).toEqual({ mode: "effort", efforts: ["low", "medium"] });
    expect(noPriority[0].maxTokens).toBe(128_000);
    expect(noPriority[1].thinking).toEqual({ mode: "effort", efforts: ["high"] });

    const dataModels = await fetchPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: respond({ data: [{ id: "gpt-6-data", visibility: "list", supported_in_api: true }] }),
    });
    expect(dataModels.map((entry) => entry.id)).toEqual(["gpt-6-data"]);

    const arrayModels = await fetchPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: respond([
        { slug: "gpt-6-array", visibility: "list", supported_in_api: true },
        { slug: "gpt-6-first", visibility: "list", supported_in_api: true },
      ]),
    });
    expect(arrayModels.map((entry) => entry.id)).toEqual(["gpt-6-array", "gpt-6-first"]);
  });

  test("listPlanModels caches only successful live discovery and exposes metadata", async () => {
    const mock = await startMockServer();
    try {
      mock.state.modelsStatus = 500;
      const first = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
      });
      expect(first.map((model) => model.id)).toEqual([
        "gpt-6.3-astra",
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6.1-terra",
        "gpt-6.1-sol",
        "gpt-6-astra",
        "gpt-6-sol",
        "gpt-6-luna",
        "gpt-5.6-luna",
      ]);
      expect(mock.modelRequests.length).toBe(1);
      expect(getLastModelDiscovery()).toEqual({
        source: "fallback",
        count: 9,
        modelIds: curatedFallbackModels().map((model) => model.id),
        status: 500,
        lastError: "models failure",
      });

      // A failed fallback is not cached: the next call retries immediately.
      // An HTTP 200 with no listed models is also a fallback and stays uncached.
      mock.state.modelsStatus = 200;
      mock.state.modelsBody = { object: "list", data: [] };
      const empty = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
      });
      expect(mock.modelRequests.length).toBe(2);
      expect(empty.map((model) => model.id)).toEqual(curatedFallbackModels().map((model) => model.id));
      expect(getLastModelDiscovery()).toEqual({
        source: "fallback",
        count: 9,
        modelIds: curatedFallbackModels().map((model) => model.id),
        status: 200,
        lastError: "/v1/models returned no data",
      });

      mock.state.modelsBody = {
        object: "list",
        data: [
          { id: "gpt-6-live", visibility: "list" },
          { id: "gpt-6-live", visibility: "list" },
          { id: "gpt-5.2", visibility: "hidden" },
        ],
      };
      const live = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
      });
      expect(mock.modelRequests.length).toBe(3);
      expect(live.map((model) => model.id)).toEqual(["gpt-6-live"]);
      expect(live[0].reasoning).toBe(true);
      expect(live[0].maxTokens).toBe(128_000);
      expect(getLastModelDiscovery()).toEqual({
        source: "live",
        count: 1,
        modelIds: ["gpt-6-live"],
        status: 200,
      });

      // Successful live discovery is cached.
      mock.state.modelsStatus = 500;
      const cached = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
      });
      expect(mock.modelRequests.length).toBe(3);
      expect(cached.map((model) => model.id)).toEqual(["gpt-6-live"]);
      expect(getLastModelDiscovery()).toEqual({
        source: "live",
        count: 1,
        modelIds: ["gpt-6-live"],
        status: 200,
      });

      // forceRefresh failure drops the stale live cache and is not cached.
      const forced = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
        forceRefresh: true,
      });
      expect(mock.modelRequests.length).toBe(4);
      expect(forced.map((model) => model.id)).toEqual(curatedFallbackModels().map((model) => model.id));
      expect(getLastModelDiscovery()?.source).toBe("fallback");

      mock.state.modelsStatus = 200;
      mock.state.modelsBody = { object: "list", data: [{ id: "gpt-6-astra", visibility: "list" }] };
      const recovered = await listPlanModels("token-abc", {
        baseUrl: `${mock.baseUrl}/v1`,
        fetch,
        cache: true,
      });
      expect(mock.modelRequests.length).toBe(5);
      expect(recovered.map((model) => model.id)).toEqual(["gpt-6-astra"]);
      expect(getLastModelDiscovery()).toEqual({
        source: "live",
        count: 1,
        modelIds: ["gpt-6-astra"],
        status: 200,
      });
    } finally {
      await mock.close();
    }
  });

  test("live reasoning levels override curated defaults, empty levels disable efforts, and cache is keyed and immutable", async () => {
    let calls = 0;
    const liveBody = {
      models: [
        {
          slug: "gpt-6.3-astra",
          display_name: "GPT-6.3-Astra",
          visibility: "list",
          supported_in_api: true,
          context_window: 272_000,
          max_context_window: 872_000,
          supported_reasoning_levels: [{ effort: "high" }, { effort: "low" }],
          priority: 1,
        },
        {
          slug: "gpt-6-empty-levels",
          display_name: "No Efforts",
          visibility: "list",
          supported_in_api: true,
          context_window: 100_000,
          max_context_window: 50_000,
          supported_reasoning_levels: [],
          priority: 2,
        },
      ],
    };
    const liveFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      expect(String(input)).toBe("https://mock.example/v1/models");
      expect(init?.method).toBe("GET");
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBe("Bearer token-abc");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      return new Response(JSON.stringify(liveBody), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const first = await listPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: liveFetch,
      cache: true,
    });
    expect(first.map((model) => model.id)).toEqual(["gpt-6.3-astra", "gpt-6-empty-levels"]);
    const astra = first[0];
    expect(astra.name).toBe("GPT-6.3-Astra");
    expect(astra.thinking).toEqual({ mode: "effort", efforts: ["low", "high"] });
    expect(astra.reasoning).toBe(true);
    expect(astra.contextWindow).toBe(272_000);
    expect(astra.maxContextWindow).toBe(872_000);
    const emptyLevels = first[1];
    expect(emptyLevels.reasoning).toBe(false);
    expect(emptyLevels.thinking).toBeUndefined();
    expect(emptyLevels.contextWindow).toBe(100_000);
    expect(emptyLevels.maxContextWindow).toBeUndefined();

    first[0].name = "MUTATED";
    first[0].thinking?.efforts.push("bogus");
    const second = await listPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1/",
      fetch: liveFetch,
      cache: true,
    });
    expect(calls).toBe(1);
    expect(second[0].name).toBe("GPT-6.3-Astra");
    expect(second[0].thinking).toEqual({ mode: "effort", efforts: ["low", "high"] });

    const failingFetch = (async () =>
      new Response(JSON.stringify({ error: { message: "down" } }), {
        status: 500,
        headers: { "content-type": "application/json" },
      })) as unknown as typeof fetch;
    await fetchPlanModels("token-abc", { baseUrl: "https://mock.example/v1", fetch: failingFetch });
    expect(getLastModelDiscovery()?.source).toBe("fallback");
    const cachedHit = await listPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1",
      fetch: liveFetch,
      cache: true,
    });
    expect(calls).toBe(1);
    expect(cachedHit.map((model) => model.id)).toEqual(["gpt-6.3-astra", "gpt-6-empty-levels"]);
    expect(getLastModelDiscovery()).toEqual({
      source: "live",
      count: 2,
      modelIds: ["gpt-6.3-astra", "gpt-6-empty-levels"],
      status: 200,
    });

    let otherCalls = 0;
    const otherFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      otherCalls += 1;
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBe("Bearer token-other");
      return new Response(
        JSON.stringify({ models: [{ slug: "gpt-6-other", visibility: "list", supported_in_api: true }] }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;
    const other = await listPlanModels("token-other", {
      baseUrl: "https://mock.example/v1",
      fetch: otherFetch,
      cache: true,
    });
    expect(otherCalls).toBe(1);
    expect(other.map((model) => model.id)).toEqual(["gpt-6-other"]);
  });

  test("safeDiscoveryError redacts tokens and JWTs and truncates bounded detail", () => {
    const token = "access-token-very-secret-1234567890";
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
    const detail = safeDiscoveryError(
      JSON.stringify({ detail: `bad token ${token} Bearer abc.def.ghi ${jwt} sk-1234567890` }),
      token,
    );
    expect(detail).toBeDefined();
    expect(detail).not.toContain(token);
    expect(detail).not.toContain(jwt);
    expect(detail).not.toContain("sk-1234567890");
    expect(detail!.length).toBeLessThanOrEqual(240);
    expect(detail).toContain("[redacted");

    const long = safeDiscoveryError("word ".repeat(100), "token");
    expect(long).toBeDefined();
    expect(long!.length).toBeLessThanOrEqual(240);
    expect(long!.endsWith("...")).toBe(true);
  });

  test("redactSecrets keeps Bearer secrets redacted before form/JSON key handling", () => {
    const bearerSecret = "very-secret-bearer-value";
    const formWithBearer = redactSecrets(`access_token=Bearer ${bearerSecret}`);
    expect(formWithBearer).not.toContain(bearerSecret);
    expect(formWithBearer).not.toContain("Bearer very");
    expect(formWithBearer).toContain("[redacted]");

    expect(redactSecrets("access_token=form-secret&refresh_token=refresh-secret")).toBe(
      "access_token=[redacted]&refresh_token=[redacted]",
    );
    expect(redactSecrets('{"access_token":"json-secret","code":"json-code"}')).toBe(
      '{"access_token":"[redacted]","code":"[redacted]"}',
    );
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
    expect(redactSecrets(`Bearer ${jwt} sk-1234567890`)).toBe("Bearer [redacted] [redacted]");
    expect(redactSecrets(`token ${jwt}`)).toBe("token [redacted-jwt]");
  });

  test("audio modality advertised by live /v1/models passes through; curated fallback stays text+image", () => {
    const textAudio = modelFromApiEntry({
      slug: "gpt-6-text-voice",
      visibility: "list",
      supported_in_api: true,
      input_modalities: ["text", "audio"],
    });
    expect(textAudio?.input).toEqual(["text", "audio"]);
    const all = modelFromApiEntry({
      slug: "gpt-6-omni",
      visibility: "list",
      supported_in_api: true,
      input_modalities: ["text", "image", "audio"],
    });
    expect(all?.input).toEqual(["text", "image", "audio"]);
    for (const model of curatedFallbackModels()) {
      expect(model.input).toEqual(["text", "image"]);
    }
  });

  test("authorization URL builder: dynamic vs issued client id, hints, and host id", () => {
    const pkce = createPkce();
    expect(hashChallenge(pkce.verifier)).toBe(pkce.challenge);
    const base = {
      redirectUri: "http://127.0.0.1:43210/auth/callback",
      state: "state-value",
      nonce: "nonce-value",
      codeChallenge: pkce.challenge,
      hostId: "urn:uuid:11111111-1111-4111-8111-111111111111",
    };
    const dynamicUrl = new URL(buildAuthorizationUrl(base));
    expect(dynamicUrl.searchParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
    expect(dynamicUrl.searchParams.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
    expect(dynamicUrl.searchParams.get("resource")).toBe(SIWC_RESOURCE);
    expect(dynamicUrl.searchParams.get("scope")).toBe(SIWC_SCOPE);
    expect(dynamicUrl.searchParams.get("ext_agent_host_id")).toBe(base.hostId);
    expect(dynamicUrl.searchParams.get("code_challenge_method")).toBe("S256");

    const reauthUrl = new URL(
      buildAuthorizationUrl({
        ...base,
        savedClientId: "oaiapp_saved_123",
        idTokenHint: "id-token-hint-value",
        loginHint: "person@example.com",
        promptConsent: true,
      }),
    );
    expect(reauthUrl.searchParams.get("client_id")).toBe("oaiapp_saved_123");
    expect(reauthUrl.searchParams.has("agent_name_hint")).toBe(false);
    expect(reauthUrl.searchParams.get("id_token_hint")).toBe("id-token-hint-value");
    expect(reauthUrl.searchParams.get("login_hint")).toBe("person@example.com");
    expect(reauthUrl.searchParams.get("prompt")).toBe("consent");
    expect(reauthUrl.searchParams.get("ext_agent_host_id")).toBe(base.hostId);

    // Safe defaults exist for the documented endpoints.
    expect(DEFAULT_AUTHORIZATION_ENDPOINT).toBe("https://auth.openai.com/api/accounts/authorize");
    expect(DEFAULT_TOKEN_ENDPOINT).toBe("https://auth.openai.com/api/accounts/oauth/token");
    expect(DEFAULT_REVOCATION_ENDPOINT).toBe("https://auth.openai.com/api/accounts/oauth/revoke");
    expect(PLAN_USAGE_SCOPE).toBe("chatgpt.tokens.use.direct");
    expect(PLAN_PROVIDER_ID).toBe("chatgpt");
    expect(AGENT_NAME_HINT).toBe("omp-chatgpt");
  });
});
