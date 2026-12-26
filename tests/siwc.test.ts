import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import type { StandardEffort } from "@oh-my-pi/pi-ai";
import * as AIError from "@oh-my-pi/pi-ai/error";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { setImmediate as immediate } from "node:timers/promises";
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
  hasPlanUsageScope,
  loginSiwc,
  refreshSiwcCredential,
  requestTokenRefresh,
  revokeRefreshToken,
  startLoopbackServer,
  verifyIdToken,
  type CredentialLike,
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
} from "../src/storage.js";
import {
  DIAGNOSTIC_RESPONSE_HEADERS,
  classifyFailure,
  classifyHttpFailure,
  classifyStreamEvent,
  redactSecrets,
  type ClassifiedError,
} from "../src/errors.js";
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
import { clearTurnStateCache, createPlanFetch, sanitizeResponsesPayload } from "../src/transport.js";
import { createProviderConfig } from "../src/index.js";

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
  discoveryAlgorithms?: string[];
  extraJwksKeys?: Record<string, unknown>[];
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
          ...(state.discoveryAlgorithms
            ? { id_token_signing_alg_values_supported: state.discoveryAlgorithms }
            : {}),
        });
        return;
      }

      if (method === "GET" && requestUrl.pathname === "/jwks") {
        sendJson(res, 200, { keys: [rsaPublicJwk, ...(state.extraJwksKeys ?? [])] });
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
  target?: { sub: string; clientId: string };
  callbackClientId?: string | null;
  stateMismatchFirst?: boolean;
  timeoutMs?: number;
}

async function runLogin(mock: MockServer, options: RunLoginOptions = {}): Promise<PlanCredential> {
  const callbackClientId =
    options.callbackClientId === undefined
      ? options.target?.clientId ?? mock.state.issuedClientId
      : options.callbackClientId;
  return loginSiwc({
    ...(options.target ? { target: options.target } : {}),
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
          access_token: `handler-access-token-${clientId}`,
          refresh_token: `handler-refresh-token-${clientId}`,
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
  test("initial sign-in uses dynamic_agent_client, PKCE S256, host ID, issued callback client_id, and 127.0.0.1 loopback", async () => {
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
      expect(credential.scope).toBe(SIWC_SCOPE);
      expect(credential.planUsageEnabled).toBe(true);
      expect(hasPlanUsageScope(credential.scope)).toBe(true);
      expect(credential.expires).toBeGreaterThan(Date.now());
      expect(Object.hasOwn(credential, "idToken")).toBe(false);

      const store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.pendingClient?.clientId).toBe(mock.state.issuedClientId);
      expect(store.pendingClient?.issuedAt).toBeGreaterThan(0);

      expect(path.basename(authFilePath())).toBe("chatgpt-auth.json");
      if (process.platform !== "win32") {
        const stat = await fsp.stat(authFilePath());
        expect(stat.mode & 0o777).toBe(0o600);
      }
    } finally {
      await mock.close();
    }
  });

  test("every normal login performs fresh dynamic registration and never reuses pendingClient or hints", async () => {
    const mock = await startMockServer();
    try {
      await runLogin(mock);
      mock.state.issuedClientId = "oaiapp_second_registration";
      mock.state.accessToken = "access-second";
      mock.state.refreshToken = "refresh-second";
      const second = await runLogin(mock);

      expect(mock.authUrls.length).toBe(2);
      for (const authUrl of mock.authUrls) {
        const params = authUrl.searchParams;
        expect(params.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
        expect(params.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
        expect(params.has("id_token_hint")).toBe(false);
        expect(params.has("login_hint")).toBe(false);
        expect(params.has("prompt")).toBe(false);
      }
      expect(mock.tokenRequests[1].get("client_id")).toBe("oaiapp_second_registration");
      expect(second.clientId).toBe("oaiapp_second_registration");
      expect(second.accountId).toBe(accountIdOf(mock.state.sub, "oaiapp_second_registration"));
      expect(second.access).toBe("access-second");
      expect(second.refresh).toBe("refresh-second");
      expect((await readStore()).pendingClient?.clientId).toBe("oaiapp_second_registration");
    } finally {
      await mock.close();
    }
  });

  test("targeted reconsent uses target client_id and prompt=consent, allows matching or omitted callback client_id, and rejects mismatch", async () => {
    const mock = await startMockServer();
    try {
      const first = await runLogin(mock);
      const target = { sub: first.sub, clientId: first.clientId };
      const pendingBefore = (await readStore()).pendingClient;

      mock.state.accessToken = "access-reconsent-1";
      mock.state.refreshToken = "refresh-reconsent-1";
      const matched = await runLogin(mock, { target });
      expect(mock.authUrls.length).toBe(2);
      const matchedParams = mock.authUrls[1].searchParams;
      expect(matchedParams.get("client_id")).toBe(target.clientId);
      expect(matchedParams.has("agent_name_hint")).toBe(false);
      expect(matchedParams.has("id_token_hint")).toBe(false);
      expect(matchedParams.has("login_hint")).toBe(false);
      expect(matchedParams.get("prompt")).toBe("consent");
      expect(mock.tokenRequests[1].get("client_id")).toBe(target.clientId);
      expect(matched.clientId).toBe(target.clientId);
      expect(matched.accountId).toBe(target.sub + ":" + target.clientId);
      expect((await readStore()).pendingClient).toEqual(pendingBefore);

      mock.state.accessToken = "access-reconsent-2";
      mock.state.refreshToken = "refresh-reconsent-2";
      const omitted = await runLogin(mock, { target, callbackClientId: null });
      expect(mock.state.lastCallbackStatus).toBe(200);
      const omittedParams = mock.authUrls[2].searchParams;
      expect(omittedParams.get("client_id")).toBe(target.clientId);
      expect(omittedParams.get("prompt")).toBe("consent");
      expect(mock.tokenRequests[2].get("client_id")).toBe(target.clientId);
      expect(omitted.clientId).toBe(target.clientId);
      expect(omitted.access).toBe("access-reconsent-2");
      expect((await readStore()).pendingClient).toEqual(pendingBefore);

      const tokenCallsBefore = mock.tokenRequests.length;
      await expect(runLogin(mock, { target, callbackClientId: "oaiapp_someone_else" })).rejects.toThrow(/does not match/i);
      expect(mock.state.lastCallbackStatus).toBe(400);
      expect(mock.tokenRequests.length).toBe(tokenCallsBefore);
      expect((await readStore()).pendingClient).toEqual(pendingBefore);

      await expect(
        runLogin(mock, { target: { sub: first.sub, clientId: DYNAMIC_CLIENT_ID } }),
      ).rejects.toThrow(/issued client_id/i);
    } finally {
      await mock.close();
    }
  });

  test("targeted reconsent rejects subject mismatch and leaves the sidecar unchanged", async () => {
    const mock = await startMockServer();
    try {
      const first = await runLogin(mock);
      const target = { sub: first.sub, clientId: first.clientId };
      const beforeRaw = await fsp.readFile(authFilePath(), "utf8");

      mock.state.idTokenOverrides = { sub: "different-user-sub" };
      await expect(runLogin(mock, { target })).rejects.toThrow(/subject mismatch/i);
      expect(await fsp.readFile(authFilePath(), "utf8")).toBe(beforeRaw);

      mock.state.idTokenOverrides = undefined;
      mock.state.accessToken = "access-reconsent-ok";
      mock.state.refreshToken = "refresh-reconsent-ok";
      const reconsented = await runLogin(mock, { target });
      expect(reconsented.sub).toBe(first.sub);
      expect(reconsented.clientId).toBe(first.clientId);
      expect(reconsented.access).toBe("access-reconsent-ok");
      expect((await readStore()).pendingClient?.clientId).toBe(first.clientId);
    } finally {
      await mock.close();
    }
  });

  test("normal sign-in rejects missing or non-issued callback client_id before exchange", async () => {
    const mock = await startMockServer();
    try {
      await expect(runLogin(mock, { callbackClientId: null })).rejects.toThrow(/issued client_id/i);
      expect(mock.state.lastCallbackStatus).toBe(400);
      expect(mock.tokenRequests.length).toBe(0);
      expect((await readStore()).pendingClient).toBeUndefined();

      await expect(runLogin(mock, { callbackClientId: DYNAMIC_CLIENT_ID })).rejects.toThrow(/issued client_id/i);
      expect(mock.state.lastCallbackStatus).toBe(400);
      expect(mock.tokenRequests.length).toBe(0);
      expect((await readStore()).pendingClient).toBeUndefined();

      const credential = await runLogin(mock);
      expect(credential.clientId).toBe(mock.state.issuedClientId);
      expect((await readStore()).pendingClient?.clientId).toBe(mock.state.issuedClientId);
    } finally {
      await mock.close();
    }
  });

  test("failed token exchange retains the issued client_id in the sidecar and the next login still registers fresh", async () => {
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
      const failedRaw = await fsp.readFile(authFilePath(), "utf8");
      expect(failedRaw).not.toContain(mock.state.accessToken);
      expect(failedRaw).not.toContain(mock.state.refreshToken);

      mock.state.tokenError = undefined;
      mock.state.issuedClientId = "oaiapp_retry_456";
      mock.state.accessToken = "access-retry";
      mock.state.refreshToken = "refresh-retry";
      const credential = await runLogin(mock);
      expect(mock.authUrls.length).toBe(2);
      const retryParams = mock.authUrls[1].searchParams;
      expect(retryParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
      expect(retryParams.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
      expect(retryParams.has("id_token_hint")).toBe(false);
      expect(mock.tokenRequests[1].get("client_id")).toBe("oaiapp_retry_456");
      expect(credential.clientId).toBe("oaiapp_retry_456");
      expect(credential.accountId).toBe(accountIdOf(mock.state.sub, "oaiapp_retry_456"));

      store = await readStore();
      expect(store.hostId).toBe(hostId);
      expect(store.pendingClient?.clientId).toBe("oaiapp_retry_456");
    } finally {
      await mock.close();
    }
  });

  test("missing chatgpt.tokens.use.direct blocks inference and targeted reconsent with prompt=consent restores it", async () => {
    const mock = await startMockServer();
    try {
      mock.state.tokenScope = "openid profile email offline_access resource.invoke";
      const credential = await runLogin(mock);
      expect(credential.planUsageEnabled).toBe(false);
      expect(hasPlanUsageScope(credential.scope)).toBe(false);
      expect(() => assertPlanUsageEnabled(credential)).toThrow(PlanScopeRequiredError);
      expect(() => assertPlanUsageEnabled(credential)).toThrow(/\/chatgpt reconsent/);

      mock.state.tokenScope = SIWC_SCOPE;
      const reconsented = await runLogin(mock, {
        target: { sub: credential.sub, clientId: credential.clientId },
      });
      expect(mock.authUrls.length).toBe(2);
      const params = mock.authUrls[1].searchParams;
      expect(params.get("prompt")).toBe("consent");
      expect(params.get("client_id")).toBe(credential.clientId);
      expect(params.has("agent_name_hint")).toBe(false);
      expect(reconsented.planUsageEnabled).toBe(true);
      expect(hasPlanUsageScope(reconsented.scope)).toBe(true);
      expect(() => assertPlanUsageEnabled(reconsented)).not.toThrow();
    } finally {
      await mock.close();
    }
  });

  test("multi-user and multi-workspace registrations stay independent for stateless refresh", async () => {
    const mock = await startMockServer();
    try {
      mock.state.sub = "user-a";
      mock.state.email = "a@example.com";
      mock.state.issuedClientId = "oaiapp_user_a_1";
      mock.state.accessToken = "access-a1";
      mock.state.refreshToken = "refresh-a1";
      const a1 = await runLogin(mock);

      mock.state.issuedClientId = "oaiapp_user_a_2";
      mock.state.accessToken = "access-a2";
      mock.state.refreshToken = "refresh-a2";
      const a2 = await runLogin(mock);

      mock.state.sub = "user-b";
      mock.state.email = "b@example.com";
      mock.state.issuedClientId = "oaiapp_user_b_1";
      mock.state.accessToken = "access-b1";
      mock.state.refreshToken = "refresh-b1";
      const b1 = await runLogin(mock);

      expect(mock.authUrls.length).toBe(3);
      for (const authUrl of mock.authUrls) {
        expect(authUrl.searchParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
        expect(authUrl.searchParams.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
      }
      expect(a1.accountId).toBe(accountIdOf("user-a", "oaiapp_user_a_1"));
      expect(a2.accountId).toBe(accountIdOf("user-a", "oaiapp_user_a_2"));
      expect(b1.accountId).toBe(accountIdOf("user-b", "oaiapp_user_b_1"));
      expect(a1.accountId).not.toBe(a2.accountId);
      expect(a2.accountId).not.toBe(b1.accountId);
      expect((await readStore()).pendingClient?.clientId).toBe("oaiapp_user_b_1");

      mock.state.refreshBehavior = (form) => {
        const clientId = form.get("client_id") ?? "";
        return {
          status: 200,
          body: {
            access_token: `rotated-access-${clientId}`,
            refresh_token: `rotated-refresh-${clientId}`,
            token_type: "Bearer",
            expires_in: 3600,
            scope: SIWC_SCOPE,
          },
        };
      };
      const refreshedA = await refreshSiwcCredential(
        { ...a1, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      const refreshedB = await refreshSiwcCredential(
        { ...b1, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      expect(refreshedA.accountId).toBe(a1.accountId);
      expect(refreshedA.sub).toBe("user-a");
      expect(refreshedA.clientId).toBe("oaiapp_user_a_1");
      expect(refreshedA.access).toBe("rotated-access-oaiapp_user_a_1");
      expect(refreshedA.refresh).toBe("rotated-refresh-oaiapp_user_a_1");
      expect(refreshedB.accountId).toBe(b1.accountId);
      expect(refreshedB.sub).toBe("user-b");
      expect(refreshedB.clientId).toBe("oaiapp_user_b_1");
      expect(refreshedB.access).toBe("rotated-access-oaiapp_user_b_1");
      expect(refreshedB.refresh).toBe("rotated-refresh-oaiapp_user_b_1");
      expect(mock.refreshRequests[0].get("refresh_token")).toBe("refresh-a1");
      expect(mock.refreshRequests[1].get("refresh_token")).toBe("refresh-b1");

      const rawText = await fsp.readFile(authFilePath(), "utf8");
      expect(rawText).not.toContain("rotated-access");
      expect(rawText).not.toContain("rotated-refresh");
      expect(rawText).not.toContain("user-a");
      expect(rawText).not.toContain("user-b");
    } finally {
      await mock.close();
    }
  });

  test("legacy v1 sidecar with accounts fails safely without being overwritten", async () => {
    const legacy = {
      version: 1,
      hostId: "urn:uuid:99999999-9999-4999-8999-999999999999",
      accounts: [
        {
          sub: "legacy-sub",
          clientId: "oaiapp_legacy_123",
          planUsageEnabled: true,
          accessToken: "legacy-access",
          refreshToken: "legacy-refresh",
          expiresAt: Date.now() + 60_000,
          createdAt: 1,
          updatedAt: 1,
        },
      ],
      active: { sub: "legacy-sub", clientId: "oaiapp_legacy_123" },
    };
    const raw = JSON.stringify(legacy, null, 2);
    await fsp.writeFile(authFilePath(), raw, "utf8");
    let fetchCalls = 0;
    const failingFetch = (async () => {
      fetchCalls += 1;
      throw new Error("login must fail before network");
    }) as unknown as typeof fetch;
    await expect(
      loginSiwc({
        discoveryUrl: "https://issuer.example/.well-known/openid-configuration",
        fetch: failingFetch,
      }),
    ).rejects.toThrow(/interactive OMP|migrate/i);
    expect(fetchCalls).toBe(0);
    expect(await fsp.readFile(authFilePath(), "utf8")).toBe(raw);
  });
});

// ---------------------------------------------------------------------------
// 2. ID token verification
// ---------------------------------------------------------------------------

describe("ID token verification", () => {
  test("nonce mismatch is rejected, keeps the pending registration, and stores no tokens", async () => {
    const mock = await startMockServer();
    try {
      mock.state.idTokenOverrides = { nonce: "wrong-nonce-value" };
      await expect(runLogin(mock)).rejects.toThrow(/nonce mismatch/i);
      const store = await readStore();
      expect(store.pendingClient?.clientId).toBe(mock.state.issuedClientId);
      const rawText = await fsp.readFile(authFilePath(), "utf8");
      expect(rawText).not.toContain(mock.state.accessToken);
      expect(rawText).not.toContain(mock.state.refreshToken);

      mock.state.idTokenOverrides = undefined;
      const credential = await runLogin(mock);
      expect(credential.planUsageEnabled).toBe(true);
      expect((await readStore()).pendingClient?.clientId).toBe(mock.state.issuedClientId);
    } finally {
      await mock.close();
    }
  });

  test("audience mismatch and invalid signatures are rejected without leaking tokens to the sidecar", async () => {
    const mock = await startMockServer();
    try {
      mock.state.idTokenOverrides = { aud: "some-other-client" };
      await expect(runLogin(mock)).rejects.toThrow(/audience mismatch/i);

      mock.state.idTokenOverrides = { wrongKey: true };
      await expect(runLogin(mock)).rejects.toThrow(/signature verification failed/i);

      mock.state.idTokenOverrides = { tamper: true };
      await expect(runLogin(mock)).rejects.toThrow(/signature verification failed/i);

      const rawText = await fsp.readFile(authFilePath(), "utf8");
      expect(rawText).not.toContain(mock.state.accessToken);
      expect(rawText).not.toContain(mock.state.refreshToken);
      expect(rawText).not.toContain(mock.state.email);
      expect(rawText).not.toContain(mock.state.sub);
    } finally {
      await mock.close();
    }
  });

  test("verifyIdToken accepts ES256 JWKS signatures, caches JWKS, restricts algorithms, and rejects expired tokens", async () => {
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
      await expect(
        verifyIdToken({
          idToken: token,
          jwksUri,
          issuer: "https://issuer.example",
          clientId: "oaiapp_ec_client_1",
          nonce: "ec-nonce",
          allowedAlgorithms: ["RS256"],
        }),
      ).rejects.toThrow(/not allowed/i);
      await expect(
        verifyIdToken({
          idToken: token,
          jwksUri,
          issuer: "https://issuer.example",
          clientId: "oaiapp_ec_client_1",
          nonce: "ec-nonce",
          expectedSubject: "other-sub",
        }),
      ).rejects.toThrow(/subject mismatch/i);
      const expected = await verifyIdToken({
        idToken: token,
        jwksUri,
        issuer: "https://issuer.example",
        clientId: "oaiapp_ec_client_1",
        expectedSubject: "ec-user-sub",
      });
      expect(expected.sub).toBe("ec-user-sub");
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

  test("verifyIdToken enforces multi-audience azp, numeric claims, clock skew, optional nonce, and refreshes JWKS on signature failure", async () => {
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
    await expect(verify({ ...baseClaims, nonce: "other-nonce" }, staticFetch, { nonce: undefined })).resolves.toMatchObject({
      sub: "user-sub-1",
    });
    const { nonce: _nonce, ...claimsWithoutNonce } = baseClaims;
    await expect(verify(claimsWithoutNonce, staticFetch, { nonce: undefined })).resolves.toMatchObject({ sub: "user-sub-1" });
    await expect(verify(claimsWithoutNonce, staticFetch)).rejects.toThrow(/nonce mismatch/i);
    await expect(verify(baseClaims, staticFetch, { allowedAlgorithms: ["RS256"] })).resolves.toMatchObject({
      sub: "user-sub-1",
    });
    await expect(verify(baseClaims, staticFetch, { allowedAlgorithms: ["ES256"] })).rejects.toThrow(/not allowed/i);
    await expect(verify(baseClaims, staticFetch, { expectedSubject: "user-sub-1" })).resolves.toMatchObject({
      sub: "user-sub-1",
    });
    await expect(verify(baseClaims, staticFetch, { expectedSubject: "other-sub" })).rejects.toThrow(/subject mismatch/i);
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
// 3. Stateless refresh and revocation
// ---------------------------------------------------------------------------

describe("refresh and logout", () => {
  test("stateless refresh rotates using only credentials and OIDC without reading or writing the sidecar", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      const sidecarBefore = await fsp.readFile(authFilePath(), "utf8");

      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-rotated-1",
          refresh_token: "refresh-rotated-1",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const refreshed = await refreshSiwcCredential(
        { ...credential, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      expect(mock.state.refreshCalls).toBe(1);
      expect(mock.refreshRequests.length).toBe(1);
      const refreshForm = mock.refreshRequests[0];
      expect(refreshForm.get("grant_type")).toBe("refresh_token");
      expect(refreshForm.get("client_id")).toBe(credential.clientId);
      expect(refreshForm.get("refresh_token")).toBe(credential.refresh);
      expect(refreshForm.get("resource")).toBe(SIWC_RESOURCE);
      expect(refreshForm.has("client_secret")).toBe(false);

      expect(refreshed.access).toBe("access-rotated-1");
      expect(refreshed.refresh).toBe("refresh-rotated-1");
      expect(refreshed.expires).toBeGreaterThan(Date.now());
      expect(refreshed.scope).toBe(SIWC_SCOPE);
      expect(refreshed.planUsageEnabled).toBe(true);
      expect(refreshed.accountId).toBe(credential.accountId);
      expect(refreshed.sub).toBe(credential.sub);
      expect(refreshed.clientId).toBe(credential.clientId);
      expect(refreshed.email).toBe(credential.email);
      expect(Object.hasOwn(refreshed, "idToken")).toBe(false);
      expect(await fsp.readFile(authFilePath(), "utf8")).toBe(sidecarBefore);

      // Corrupt/inaccessible JSON must not affect stateless refresh.
      await fsp.writeFile(authFilePath(), "{not-valid-json", "utf8");
      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-rotated-2",
          refresh_token: "refresh-rotated-2",
          token_type: "Bearer",
          expires_in: 3600,
        },
      });
      const inherited = await refreshSiwcCredential(refreshed, {
        fetch,
        discoveryUrl: mock.discoveryUrl,
      });
      expect(inherited.access).toBe("access-rotated-2");
      expect(inherited.refresh).toBe("refresh-rotated-2");
      expect(inherited.scope).toBe(SIWC_SCOPE);
      expect(inherited.planUsageEnabled).toBe(true);
      expect(await fsp.readFile(authFilePath(), "utf8")).toBe("{not-valid-json");
    } finally {
      await mock.close();
    }
  });

  test("refresh keeps the plan grant immutable and fails closed when an explicit scope loses chatgpt.tokens.use.direct", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);

      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-scoped",
          refresh_token: "refresh-scoped",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const sameScope = await refreshSiwcCredential(
        { ...credential, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      expect(sameScope.scope).toBe(SIWC_SCOPE);
      expect(sameScope.planUsageEnabled).toBe(true);

      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-lost",
          refresh_token: "refresh-lost",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid profile email offline_access resource.invoke",
        },
      });
      let caught: unknown;
      try {
        await refreshSiwcCredential(sameScope, { fetch, discoveryUrl: mock.discoveryUrl });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
      const reauthError = caught as ReauthorizeRequiredError;
      expect(reauthError.message).toContain("invalid_grant");
      expect(reauthError.message).toContain(PLAN_USAGE_SCOPE);
      expect(reauthError.clientId).toBe(credential.clientId);

      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-empty-scope",
          refresh_token: "refresh-empty-scope",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "",
        },
      });
      const emptyScope = await refreshSiwcCredential(sameScope, { fetch, discoveryUrl: mock.discoveryUrl });
      expect(emptyScope.access).toBe("access-empty-scope");
      expect(emptyScope.refresh).toBe("refresh-empty-scope");
      expect(emptyScope.scope).toBe(SIWC_SCOPE);
      expect(emptyScope.planUsageEnabled).toBe(true);

      const metadataOnly = {
        access: credential.access,
        refresh: credential.refresh,
        expires: Date.now() - 1_000,
        accountId: credential.accountId,
        sub: credential.sub,
        clientId: credential.clientId,
        scope: "openid profile email offline_access resource.invoke",
        planUsageEnabled: false,
      };
      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-metadata-only",
          refresh_token: "refresh-metadata-only",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const immutable = await refreshSiwcCredential(metadataOnly, {
        fetch,
        discoveryUrl: mock.discoveryUrl,
      });
      expect(immutable.scope).toBe("openid profile email offline_access resource.invoke");
      expect(immutable.planUsageEnabled).toBe(false);
    } finally {
      await mock.close();
    }
  });

  test("refresh reuses the existing refresh_token when rotation is omitted", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-without-rotation",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const refreshed = await refreshSiwcCredential(
        { ...credential, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      expect(refreshed.access).toBe("access-without-rotation");
      expect(refreshed.refresh).toBe(credential.refresh);
      expect(refreshed.scope).toBe(SIWC_SCOPE);
      expect(refreshed.planUsageEnabled).toBe(true);
    } finally {
      await mock.close();
    }
  });

  test("refresh validates ID tokens with discovery-aligned algorithms, JWKS claims, and no nonce", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      const nowSec = Math.floor(Date.now() / 1000);
      const claims = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
        iss: mock.baseUrl,
        aud: credential.clientId,
        sub: credential.sub,
        email: "refreshed@example.com",
        iat: nowSec,
        exp: nowSec + 600,
        ...overrides,
      });
      const refreshWithIdToken = async (idToken: string | undefined, input: CredentialLike = credential) => {
        mock.state.refreshBehavior = async () => ({
          status: 200,
          body: {
            access_token: "access-with-id",
            refresh_token: "refresh-with-id",
            token_type: "Bearer",
            expires_in: 3600,
            scope: SIWC_SCOPE,
            ...(idToken ? { id_token: idToken } : {}),
          },
        });
        return refreshSiwcCredential(
          { ...input, expires: Date.now() - 1_000 },
          { fetch, discoveryUrl: mock.discoveryUrl },
        );
      };

      const omitted = await refreshWithIdToken(undefined);
      expect(omitted.email).toBe(credential.email);
      expect(Object.hasOwn(omitted, "idToken")).toBe(false);

      const valid = await refreshWithIdToken(signRs256(claims({ azp: credential.clientId })));
      expect(valid.email).toBe("refreshed@example.com");
      expect(valid.accountId).toBe(credential.accountId);
      expect(Object.hasOwn(valid, "idToken")).toBe(false);

      const ignoredNonce = await refreshWithIdToken(signRs256(claims({ nonce: "not-required" })));
      expect(ignoredNonce.access).toBe("access-with-id");

      await expect(refreshWithIdToken(signRs256(claims({ azp: "other-client" })))).rejects.toThrow(/azp/i);
      await expect(
        refreshWithIdToken(signRs256(claims({ aud: [credential.clientId, "other-aud"] }))),
      ).rejects.toThrow(/azp/i);
      await expect(refreshWithIdToken(signRs256(claims({ aud: "oaiapp_other" })))).rejects.toThrow(/audience/i);
      await expect(
        refreshWithIdToken(signRs256(claims({ iss: "https://wrong-issuer.example" }))),
      ).rejects.toThrow(/issuer/i);
      await expect(refreshWithIdToken(signRs256(claims({ exp: nowSec - 3600 })))).rejects.toThrow(/expired/i);
      await expect(refreshWithIdToken(signRs256(claims({ sub: "other-sub" })))).rejects.toThrow(/subject mismatch/i);
      await expect(refreshWithIdToken(signRs256(claims({ sub: undefined })))).rejects.toThrow(/subject/i);
      await expect(
        refreshWithIdToken(signRs256(claims(), otherRsa.privateKey)),
      ).rejects.toThrow(/signature verification failed/i);

      const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
      const ecJwk = {
        ...(ec.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
        kid: "ec-key-1",
        use: "sig",
        alg: "ES256",
      };
      mock.state.extraJwksKeys = [ecJwk];
      mock.state.discoveryAlgorithms = ["RS256", "ES256"];
      const esHeader = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", kid: "ec-key-1" })).toString("base64url");
      const esPayload = Buffer.from(JSON.stringify(claims())).toString("base64url");
      const esInput = `${esHeader}.${esPayload}`;
      const esSignature = cryptoSign("sha256", Buffer.from(esInput), {
        key: ec.privateKey,
        dsaEncoding: "ieee-p1363",
      }).toString("base64url");
      const esToken = `${esInput}.${esSignature}`;
      const accepted = await refreshWithIdToken(esToken);
      expect(accepted.email).toBe("refreshed@example.com");
      mock.state.discoveryAlgorithms = ["RS256"];
      await expect(refreshWithIdToken(esToken)).rejects.toThrow(/not allowed/i);
      mock.state.discoveryAlgorithms = ["RS256", "ES256"];

      // Composite accountId-only rows resolve the same subject and client_id.
      const partial = await refreshWithIdToken(signRs256(claims()), {
        accountId: credential.accountId,
        refresh: credential.refresh,
        scope: credential.scope,
        planUsageEnabled: credential.planUsageEnabled,
      });
      expect(partial.accountId).toBe(credential.accountId);
      expect(partial.sub).toBe(credential.sub);
      expect(partial.clientId).toBe(credential.clientId);
    } finally {
      await mock.close();
    }
  });

  test("grant errors map to terminal invalid_grant messages, including nested codes, while invalid_client stays a registration error", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      const refreshWithError = async (status: number, body: unknown): Promise<unknown> => {
        mock.state.refreshBehavior = async () => ({ status, body });
        try {
          await refreshSiwcCredential(
            { ...credential, expires: Date.now() - 1_000 },
            { fetch, discoveryUrl: mock.discoveryUrl },
          );
          return undefined;
        } catch (error) {
          return error;
        }
      };

      const grantCases: Array<{ body: unknown; code: string; detail?: RegExp }> = [
        { body: { error: "invalid_grant", error_description: "refresh token reused" }, code: "invalid_grant", detail: /refresh token reused/i },
        { body: { error: { code: "refresh_token_reused", message: "already used" } }, code: "refresh_token_reused", detail: /already used/i },
        {
          body: { error: "invalid_grant", detail: { code: "refresh_token_invalidated", message: "revoked by admin" } },
          code: "refresh_token_invalidated",
          detail: /revoked by admin/i,
        },
        { body: { error: "token_expired" }, code: "token_expired" },
        { body: { error: "refresh_token_expired" }, code: "refresh_token_expired" },
        { body: { error: "invalid_refresh_token" }, code: "invalid_refresh_token" },
      ];
      for (const testCase of grantCases) {
        const caught = await refreshWithError(400, testCase.body);
        expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
        const reauthError = caught as ReauthorizeRequiredError;
        expect(reauthError.message).toContain("invalid_grant");
        expect(reauthError.message).toContain(testCase.code);
        if (testCase.detail) expect(reauthError.message).toMatch(testCase.detail);
        expect(reauthError.clientId).toBe(credential.clientId);
      }

      const invalidClient = await refreshWithError(401, {
        error: { code: "invalid_client", message: "unknown client id" },
      });
      expect(invalidClient).toBeInstanceOf(RegistrationConfigError);
      const registrationError = invalidClient as RegistrationConfigError;
      expect(registrationError.message).toContain("invalid_client");
      expect(registrationError.message).toContain("unknown client id");
      expect(registrationError.message).toMatch(/register again/i);
      expect(registrationError.clientId).toBe(credential.clientId);

      const transient = await refreshWithError(500, {
        error: "server_error",
        error_description: "temporarily unavailable",
      });
      expect(transient).not.toBeInstanceOf(ReauthorizeRequiredError);
      expect(transient).not.toBeInstanceOf(RegistrationConfigError);
      expect((transient as Error).message).toContain("server_error");
      expect((transient as Error).message).not.toContain("invalid_grant");
      expect(transient).toMatchObject({ status: 500 });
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

    caught = undefined;
    try {
      await requestTokenRefresh("https://issuer.example/oauth/token", {
        clientId: "oaiapp_redact",
        refreshToken: "echoed-secret-token",
        fetch: tokenFetch(400, {
          error: "invalid_grant",
          error_description: "server rejected echoed-secret-token",
        }),
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
    expect((caught as Error).message).toContain("invalid_grant");
    expect((caught as Error).message).toContain("[redacted]");
    expect((caught as Error).message).not.toContain("echoed-secret-token");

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

  test("revokeRefreshToken retries transient failures with bounded backoff and does not retry 4xx", async () => {
    const mock = await startMockServer();
    try {
      mock.state.revokeBehavior = (_form, call) =>
        call < 3 ? { status: 500, body: { error: "server_error" } } : { status: 200, body: {} };
      const result: RevokeResult = await revokeRefreshToken({
        revocationEndpoint: `${mock.baseUrl}/oauth/revoke`,
        clientId: "oaiapp_revoke",
        token: "refresh-revoke",
        fetch,
        maxAttempts: 3,
        backoffMs: [1, 1],
      });
      expect(mock.revokeRequests.length).toBe(3);
      for (const form of mock.revokeRequests) {
        expect(form.get("token")).toBe("refresh-revoke");
        expect(form.get("client_id")).toBe("oaiapp_revoke");
        expect(form.get("token_type_hint")).toBe("refresh_token");
      }
      expect(result).toEqual({ ok: true, attempts: 3, status: 200 });

      mock.state.revokeBehavior = () => ({ status: 503, body: { error: "still_down" } });
      const failed: RevokeResult = await revokeRefreshToken({
        revocationEndpoint: `${mock.baseUrl}/oauth/revoke`,
        clientId: "oaiapp_revoke",
        token: "refresh-revoke",
        fetch,
        maxAttempts: 3,
        backoffMs: [1, 1],
      });
      expect(failed.ok).toBe(false);
      expect(failed.attempts).toBe(3);
      expect(failed.status).toBe(503);

      let calls = 0;
      const nonRetryable: RevokeResult = await revokeRefreshToken({
        revocationEndpoint: "https://issuer.example/oauth/revoke",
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

      const empty: RevokeResult = await revokeRefreshToken({
        revocationEndpoint: "https://issuer.example/oauth/revoke",
        clientId: "oaiapp_x",
        token: "",
        fetch: (async () => {
          throw new Error("empty token must not fetch");
        }) as unknown as typeof fetch,
      });
      expect(empty).toEqual({ ok: true, attempts: 0 });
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

  test("refresh rejects unusable credentials before network and resolves composite accountId-only rows", async () => {
    let fetchCalls = 0;
    const noFetch = (async () => {
      fetchCalls += 1;
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;

    let caught: unknown;
    try {
      await refreshSiwcCredential(
        { sub: "user-sub-1", clientId: "oaiapp_x", refresh: "", scope: SIWC_SCOPE, planUsageEnabled: true },
        { fetch: noFetch },
      );
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ReauthorizeRequiredError);
    expect((caught as Error).message).toContain("invalid_grant");

    await expect(
      refreshSiwcCredential({ refresh: "refresh-only", scope: SIWC_SCOPE, planUsageEnabled: true }, { fetch: noFetch }),
    ).rejects.toThrow(/invalid_grant/i);
    await expect(
      refreshSiwcCredential(
        { sub: "user-sub-1", clientId: DYNAMIC_CLIENT_ID, refresh: "refresh", scope: SIWC_SCOPE, planUsageEnabled: true },
        { fetch: noFetch },
      ),
    ).rejects.toThrow(/invalid_grant/i);
    expect(fetchCalls).toBe(0);

    const mock = await startMockServer();
    try {
      const full = await runLogin(mock);
      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "access-partial",
          refresh_token: "refresh-partial",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      const partial = await refreshSiwcCredential(
        {
          accountId: full.accountId,
          refresh: full.refresh,
          expires: Date.now() - 1_000,
          scope: full.scope,
          planUsageEnabled: full.planUsageEnabled,
          email: full.email,
        },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      expect(partial.accountId).toBe(full.accountId);
      expect(partial.sub).toBe(full.sub);
      expect(partial.clientId).toBe(full.clientId);
      expect(partial.access).toBe("access-partial");
      expect(partial.refresh).toBe("refresh-partial");
      expect(partial.email).toBe(full.email);
    } finally {
      await mock.close();
    }
  });

  test("sidecar contains no tokens or account data after login, failed exchange, or refresh", async () => {
    const mock = await startMockServer();
    try {
      const credential = await runLogin(mock);
      const raw = JSON.parse(await fsp.readFile(authFilePath(), "utf8"));
      expect(raw.version).toBe(2);
      expect(raw.hostId).toBe((await readStore()).hostId);
      const pending = raw.pendingClient;
      expect(pending).toEqual({
        clientId: credential.clientId,
        issuedAt: expect.any(Number),
      });
      const keys = Object.keys(raw);
      for (const forbidden of [
        "accounts",
        "active",
        "endpoints",
        "access",
        "refresh",
        "accessToken",
        "refreshToken",
        "idToken",
        "scope",
        "planUsageEnabled",
      ]) {
        expect(keys).not.toContain(forbidden);
      }
      const sidecarText = await fsp.readFile(authFilePath(), "utf8");
      expect(sidecarText).not.toContain(credential.access);
      expect(sidecarText).not.toContain(credential.refresh);
      expect(sidecarText).not.toContain(credential.email ?? "");
      expect(sidecarText).not.toContain(credential.sub);

      mock.state.refreshBehavior = async () => ({
        status: 200,
        body: {
          access_token: "sidecar-rotated-access",
          refresh_token: "sidecar-rotated-refresh",
          token_type: "Bearer",
          expires_in: 3600,
          scope: SIWC_SCOPE,
        },
      });
      await refreshSiwcCredential(
        { ...credential, expires: Date.now() - 1_000 },
        { fetch, discoveryUrl: mock.discoveryUrl },
      );
      const afterRefresh = await fsp.readFile(authFilePath(), "utf8");
      expect(afterRefresh).toBe(sidecarText);
      expect(afterRefresh).not.toContain("sidecar-rotated-access");
      expect(afterRefresh).not.toContain("sidecar-rotated-refresh");

      mock.state.tokenError = { status: 400, body: { error: "invalid_grant" } };
      mock.state.issuedClientId = "oaiapp_failed_777";
      await expect(runLogin(mock)).rejects.toThrow(/invalid_grant/i);
      const afterFailure = JSON.parse(await fsp.readFile(authFilePath(), "utf8"));
      expect(afterFailure.pendingClient).toEqual({
        clientId: "oaiapp_failed_777",
        issuedAt: expect.any(Number),
      });
      const afterFailureText = await fsp.readFile(authFilePath(), "utf8");
      expect(afterFailureText).not.toContain(mock.state.accessToken);
      expect(afterFailureText).not.toContain(mock.state.refreshToken);
      expect(afterFailureText).not.toContain(credential.sub);
    } finally {
      await mock.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Loopback lifecycle
// ---------------------------------------------------------------------------

describe("loopback lifecycle", () => {
  test("close before waitForCallback does not produce an unhandled rejection", async () => {
    const session = await startLoopbackServer({ state: "loopback-state", timeoutMs: 1_000 });
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      await session.close();
      // Flush the rejection turn without a wall-clock delay.
      await immediate();
      expect(unhandled).toEqual([]);
      await expect(session.waitForCallback()).rejects.toThrow(/cancelled/i);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      await session.close();
    }
  });

  test("an occupied preferred port falls back to an ephemeral loopback port", async () => {
    const blocker = createServer();
    try {
      const listening = Promise.withResolvers<void>();
      const onError = (error: Error) => listening.reject(error);
      blocker.once("error", onError);
      blocker.listen(0, "127.0.0.1", () => {
        blocker.off("error", onError);
        listening.resolve();
      });
      await listening.promise;
      const address = blocker.address();
      if (!address || typeof address === "string") throw new Error("Blocker did not report a TCP port");
      const session = await startLoopbackServer({
        state: "port-fallback-state",
        preferredPort: address.port,
        timeoutMs: 1_000,
      });
      try {
        const redirect = new URL(session.redirectUri);
        expect(redirect.hostname).toBe("127.0.0.1");
        expect(Number(redirect.port)).not.toBe(address.port);
        expect(Number(redirect.port)).toBeGreaterThan(0);
      } finally {
        await session.close();
      }
    } finally {
      const closed = Promise.withResolvers<void>();
      blocker.close(() => closed.resolve());
      await closed.promise;
    }
  });
});

// ---------------------------------------------------------------------------
// 4. Error classification, payload sanitization, fetch wrapper
// ---------------------------------------------------------------------------

describe("errors and transport safety", () => {
  test("classifies detail payloads, HTTP statuses, and subscription_sharing_* codes", () => {
    const authError = classifyHttpFailure(401, JSON.stringify({ detail: "Invalid credential" }));
    expect(authError.kind).toBe("auth");
    expect(authError.message).toContain("Invalid credential");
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
    const directUsageLimit = classifyFailure({
      status: 403,
      payload: JSON.stringify({ detail: "subscription_sharing_usage_limit_exceeded" }),
    });
    for (const classified of [usageLimit, directUsageLimit]) {
      expect(classified.detail).toBe("subscription_sharing_usage_limit_exceeded");
      expect(classified.message).toContain("subscription_sharing_usage_limit_exceeded");
      expect(classified.message).not.toContain("upstream detail: [redacted]");
    }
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

  test("classifyFailure redacts secrets and SSE null errors retain top-level diagnostics", () => {
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
    const raw = `proxy failure Bearer ${jwt} access_token=form-secret "refresh_token":"json-secret"`;
    const classified = classifyFailure({ status: 400, payload: raw });
    for (const value of [classified.message, classified.detail, classified.raw]) {
      expect(value ?? "").not.toContain(jwt);
      expect(value ?? "").not.toContain("form-secret");
      expect(value ?? "").not.toContain("json-secret");
    }

    const nullError = classifyStreamEvent({
      type: "response.failed",
      status: 429,
      code: "subscription_sharing_usage_limit_exceeded",
      message: `top-level cap ${jwt}`,
      response: { error: null },
    });
    expect(nullError?.kind).toBe("subscription_usage_limit");
    expect(nullError?.message).toContain("top-level cap");
    expect(nullError?.message).toContain("Settings → Usage");
    expect(nullError?.message).not.toContain(jwt);
  });

  test("long diagnostic identifiers are preserved without exposing opaque secrets", () => {
    const requestId = "req_0123456789abcdef0123456789abcdef01234567";
    const opaque = "A9f".repeat(20);
    const classified = classifyHttpFailure(
      429,
      JSON.stringify({ detail: `subscription_sharing_usage_limit_exceeded ${opaque}` }),
      { "x-request-id": requestId },
    );
    expect(classified.requestId).toBe(requestId);
    expect(classified.detail).toContain("subscription_sharing_usage_limit_exceeded");
    expect(classified.detail).not.toContain(opaque);
    expect(classified.message).toContain(requestId);
    expect(classified.message).not.toContain(opaque);
    expect(redactSecrets("subscription_sharing_usage_limit_exceeded")).toBe(
      "subscription_sharing_usage_limit_exceeded",
    );
    expect(redactSecrets(requestId)).toBe(requestId);
    expect(redactSecrets(opaque)).toBe("[redacted]");
  });

  test("plan fetch preserves redacted usage-limit context and disables OMP retries", async () => {
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
    const requestId = "req_0123456789abcdef0123456789abcdef01234567";
    const upstreamDetail = `subscription_sharing_usage_limit_exceeded ${jwt} sk-1234567890`;
    let observed: ClassifiedError | undefined;
    const upstreamFetch = (async () =>
      new Response(JSON.stringify({ detail: upstreamDetail, error: { code: "subscription_sharing_usage_limit_exceeded", message: upstreamDetail } }), {
        status: 429,
        headers: {
          "content-type": "application/json",
          "x-request-id": requestId,
          "retry-after": "120",
          resets_at: "2027-01-01T00:00:00Z",
        },
      })) as unknown as typeof fetch;
    const response = await createPlanFetch({
      fetch: upstreamFetch,
      onFailure: failure => {
        observed = failure;
      },
    })("https://api.openai.com/v1/responses", { method: "POST", body: "{}" });
    expect(response.status).toBe(429);
    expect(response.headers.get("x-should-retry")).toBe("false");
    expect(response.headers.get("x-request-id")).toBe(requestId);
    expect(response.headers.get("retry-after")).toBe("120");
    const body = (await response.json()) as {
      detail?: string;
      status?: number;
      error?: {
        detail?: string;
        status?: number;
        request_id?: string;
        retry_after?: string;
        resets_at?: string;
      };
    };
    expect(body.detail).toContain("HTTP 429");
    expect(body.detail).toContain(requestId);
    expect(body.detail).toContain("120");
    expect(body.detail).toContain("2027-01-01T00:00:00Z");
    expect(body.detail).toContain("Settings → Usage");
    expect(body.detail).not.toContain(jwt);
    expect(body.detail).not.toContain("sk-1234567890");
    expect(body.status).toBe(429);
    expect(body.error?.status).toBe(429);
    expect(body.error?.request_id).toBe(requestId);
    expect(body.error?.retry_after).toBe("120");
    expect(body.error?.resets_at).toBe("2027-01-01T00:00:00Z");
    expect(body.error?.detail).not.toContain(jwt);
    expect(observed?.kind).toBe("subscription_usage_limit");
    expect(observed?.retryable).toBe(false);
    expect(observed?.message).not.toContain(jwt);
  });

  test("plan fetch redacts every diagnostic response header alias", async () => {
    const headers = new Headers();
    for (const [index, name] of DIAGNOSTIC_RESPONSE_HEADERS.entries()) {
      headers.set(name, `sk-${index}-${"a".repeat(40)}`);
    }
    const upstreamFetch = (async () =>
      new Response(JSON.stringify({ detail: "bad request" }), {
        status: 400,
        headers,
      })) as unknown as typeof fetch;
    const response = await createPlanFetch({ fetch: upstreamFetch })(
      "https://api.openai.com/v1/responses",
      { method: "POST", body: "{}" },
    );
    for (const name of DIAGNOSTIC_RESPONSE_HEADERS) {
      expect(response.headers.get(name)).toBe("[redacted]");
    }
  });

  test("payload sanitizer strips unsupported fields, enforces store:false/stream:true, and moves instructions/system input to leading developer items", () => {
    const payload = {
      model: "gpt-6.3-astra",
      instructions: "base instructions",
      input: [
        { role: "system", content: "system rule" },
        { type: "configuration_update", reasoning: { effort: "high" } },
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
      conversation: { id: "conv_previous_account" },
      prompt_cache_retention: "24h",
      prompt_cache_key: "pc_session_1",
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
      "conversation",
      "prompt_cache_retention",
      "instructions",
    ]) {
      expect(Object.hasOwn(sanitized, field)).toBe(false);
    }
    expect(sanitized.input).toEqual([
      { role: "developer", content: "base instructions" },
      { role: "developer", content: "system rule" },
      { role: "user", content: "hello" },
    ]);
    expect(sanitized.prompt_cache_key).toBe("pc_session_1");
    expect(sanitized.keep_me).toBe("yes");
  });

  test("provider config declares type=openai and plan fetch sends session-id/thread-id and echoes x-codex-turn-state per credential", async () => {
    clearTurnStateCache();
    const config = createProviderConfig();
    expect(config.type).toBe("openai");
    const modified = config.oauth.modifyModels([
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses" } as never,
    ]);
    expect((modified[0] as unknown as Record<string, unknown>).providerType).toBe("openai");

    const seenHeaders: Array<Record<string, string | null>> = [];
    const upstreamFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      const h = new Headers(init?.headers);
      seenHeaders.push({
        sessionId: h.get("session-id"),
        threadId: h.get("thread-id"),
        turnState: h.get("x-codex-turn-state"),
      });
      return new Response("ok", {
        status: 200,
        headers: { "x-codex-turn-state": "ts-token-1" },
      });
    }) as unknown as typeof fetch;

    const fetch1 = createPlanFetch({ fetch: upstreamFetch, sessionId: "sess-child", affinitySessionId: "sess-parent" });
    await fetch1("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { Authorization: "Bearer acct-1" },
      body: "{}",
    });
    const fetch2 = createPlanFetch({ fetch: upstreamFetch, sessionId: "sess-child", affinitySessionId: "sess-parent" });
    await fetch2("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { Authorization: "Bearer acct-1" },
      body: "{}",
    });
    // Different credential must not inherit prior account's x-codex-turn-state.
    const fetch3 = createPlanFetch({ fetch: upstreamFetch, sessionId: "sess-child", affinitySessionId: "sess-parent" });
    await fetch3("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: { Authorization: "Bearer acct-2" },
      body: "{}",
    });

    expect(seenHeaders).toEqual([
      { sessionId: "sess-parent", threadId: "sess-child", turnState: null },
      { sessionId: "sess-parent", threadId: "sess-child", turnState: "ts-token-1" },
      { sessionId: "sess-parent", threadId: "sess-child", turnState: null },
    ]);
    clearTurnStateCache();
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
  returnCalls: number;
  return(): Promise<void>;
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
    returnCalls: 0,
    async return() {
      stream.returnCalls += 1;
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
      handler: (args: string, ctx: unknown) => Promise<void>;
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
      login: (callbacks: unknown) => Promise<unknown>;
      refreshToken: (credential: unknown, signal?: AbortSignal, reason?: string) => Promise<unknown>;
      getApiKey: (credential: Record<string, unknown>) => string;
      modifyModels: (models: unknown[], credential: unknown) => unknown[];
    };
    expect(oauth.name).toBe("ChatGPT");
    expect(typeof oauth.login).toBe("function");
    expect(typeof oauth.refreshToken).toBe("function");
    const other = { provider: "unrelated", id: "other", preferWebsockets: true };
    const plan = { provider: PLAN_PROVIDER_ID, id: "shared", preferWebsockets: true };
    const projected = oauth.modifyModels([other, plan], { planUsageEnabled: false });
    expect(projected[0]).toBe(other);
    expect(projected[1]).toEqual({
      ...plan, providerType: "openai", baseUrl: PLAN_BASE_URL, preferWebsockets: false, remoteCompaction: { enabled: false },
    });
    expect(projected.length).toBe(2);
    // Headless trial registration has neither session hooks nor command UI.
    const headless: string[] = [];
    mod.default({ registerProvider(id: string) { headless.push(id); } } as never);
    expect(headless).toEqual(["chatgpt"]);
    const abortedLogin = new AbortController();
    abortedLogin.abort();
    await expect(oauth.login({ signal: abortedLogin.signal })).rejects.toThrow(/cancelled/i);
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
      input: [
        { role: "developer", content: "sys" },
        { role: "user", content: "hi" },
      ],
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
    async function runCommand(args: string, registry: object = { authStorage: { credentials: { list: () => [] } } }) {
      const messages: string[] = [];
      await commands[0].definition.handler(args, {
        ui: { notify: (message: string) => messages.push(message) },
        modelRegistry: registry,
      });
      return messages.join("\n");
    }
    const status = await runCommand("status");
    expect(status).toContain("not signed in");
    expect(status).toContain("curated fallback (count: 9)");
    expect(status).toContain("live /v1/models not checked yet");
    const usage = await runCommand("bogus");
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
    const liveStatus = await runCommand("status");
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
    const liveModelsReply = await runCommand("models", liveRegistry);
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
    const modelsReply = await runCommand("models", registry);
    expect(modelsReply).toContain("ChatGPT model cache refreshed.");
    expect(modelsReply).toContain("curated fallback (count: 9)");
    expect(modelsReply).toContain("HTTP 500: models failure");
    expect(modelsReply).toContain("Model IDs: gpt-6.3-astra, gpt-6.2-astra");
    expect(modelsReply).not.toContain("secret-token-value");
    expect(registry.calls).toEqual([{ providers: [PLAN_PROVIDER_ID], strategy: "online" }]);

    const unavailableReply = await runCommand("models");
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
    const directWrapped = mod.createChatGptPlanStream(directNative) as unknown as (
      model: Record<string, unknown>,
      context: unknown,
      options: Record<string, unknown>,
    ) => FakeEventStream;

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
  });

  test("usage-limit SSE failures remain terminal on premature EOF and close the inner stream", async () => {
    // Static import would bypass this suite's intentional OMP module-mock boundary.
    const { createChatGptPlanStream } = await import("../src/index.ts");
    const nativeCalls: Array<{ stream: FakeEventStream; options: Record<string, unknown> }> = [];
    const native = ((_model: Record<string, unknown>, _context: unknown, options: Record<string, unknown>) => {
      const stream = createFakeEventStream();
      nativeCalls.push({ stream, options });
      return stream;
    }) as never;
    const wrapped = createChatGptPlanStream(native);
    const streamFn = wrapped as unknown as (
      model: Record<string, unknown>,
      context: unknown,
      options: Record<string, unknown>,
    ) => FakeEventStream;
    const outer = streamFn(
      { id: "gpt-6.3-astra", provider: PLAN_PROVIDER_ID, api: "openai-responses" },
      { messages: [] },
      { apiKey: "test-token", fetch: async () => new Response("{}", { status: 200 }) },
    );
    const { stream: inner, options } = nativeCalls[0];
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart";
    (options.onSseEvent as (event: unknown, model: unknown) => void)(
      {
        data: JSON.stringify({
          type: "response.failed",
          response: {
            status: 429,
            error: { code: "subscription_sharing_usage_limit_exceeded", message: `stream cap ${jwt}` },
            headers: { "x-request-id": "req_stream", "retry-after": "60" },
            resets_at: "2027-01-01T00:00:00Z",
          },
        }),
      },
      undefined,
    );
    // HTTP 200 carried the SSE event; no terminal native event follows (EOF).
    inner.end({ stopReason: "error", errorMessage: "native EOF" });
    const emitted: unknown[] = [];
    for await (const event of outer) emitted.push(event);
    const result = (await outer.result()) as {
      errorMessage?: string;
      errorStatus?: number;
      errorId?: number;
      errorClassificationMessage?: string;
    };
    expect(inner.returnCalls).toBe(1);
    expect(result.errorMessage).toContain("Settings → Usage");
    expect(result.errorMessage).toContain("req_stream");
    expect(result.errorMessage).toContain("60");
    expect(result.errorMessage).not.toContain(jwt);
    expect(result.errorStatus).toBe(429);
    expect(AIError.retriable(AIError.classifyMessage(result))).toBe(false);
    expect(AIError.retriable(result.errorId)).toBe(false);
    expect(AIError.is(result.errorId ?? 0, AIError.Flag.RetriesExhausted)).toBe(true);
    expect(AIError.is(result.errorId ?? 0, AIError.Flag.UsageLimit)).toBe(false);
    expect(emitted).toEqual([]);
  });

  test("native SQLite login, targeted consent, rotation, status and one-of-two deletion", async () => {
    // OMP resolves its config and dotenv roots at import time, before opening SQLite.
    const isolated = {
      HOME: tempDir, USERPROFILE: tempDir, OMP_PROFILE: "", PI_PROFILE: "", PI_CONFIG_DIR: ".test-omp",
      XDG_DATA_HOME: tempDir, XDG_STATE_HOME: tempDir, XDG_CACHE_HOME: tempDir, XDG_CONFIG_HOME: tempDir,
      // Windows holds the native library open until process exit. Cache the
      // dependency alongside its package, never inside the temporary agent directory.
      PI_NATIVES_DIR: path.resolve(import.meta.dir, "../node_modules/.cache/omp-chatgpt-natives"),
    };
    const prior = new Map(Object.keys(isolated).map(key => [key, process.env[key]]));
    Object.assign(process.env, isolated);
    try {
      const { AuthStorage } = await import("@oh-my-pi/pi-ai/auth-storage");
      const { registerOAuthProvider, unregisterOAuthProvider } = await import("@oh-my-pi/pi-ai/oauth");
      const { default: extension } = await import("../src/index.ts");
      const storage = await AuthStorage.create(path.join(tempDir, "agent.db"));
      const hooks: Record<string, (...args: unknown[]) => Promise<void>> = {};
      let command!: (args: string, ctx: unknown) => Promise<void>;
      try {
        extension({
          registerProvider(id, config) { registerOAuthProvider({ id, ...config.oauth! }); },
          registerCommand(_name, config) {
            command = config.handler as unknown as (args: string, ctx: unknown) => Promise<void>;
          },
          on(name, hook) { hooks[name] = hook as unknown as (...args: unknown[]) => Promise<void>; },
        } as Parameters<typeof extension>[0]);
        await storage.credentials.reload();
        await withOpenAiFetchMock({}, async (calls, realFetch, authState) => {
          const registry = { authStorage: storage };
          const messages: string[] = [];
          const revokeForms = () => calls.filter(c => c.url === DEFAULT_REVOCATION_ENDPOINT)
            .map(c => Object.fromEntries(new URLSearchParams(c.body)));
          const accounts = () => storage.credentials.list("chatgpt");
          let pick: number | undefined = 1;
          const clientIds = ["oaiapp_personal", "oaiapp_team", "oaiapp_third", "oaiapp_fourth"];
          let issued = 0;
          const authorize = async (url: URL) => {
            authState.lastUrl = url;
            const callback = new URL(url.searchParams.get("redirect_uri")!);
            callback.searchParams.set("state", url.searchParams.get("state")!);
            callback.searchParams.set("code", "test-code");
            const client = url.searchParams.get("client_id")!;
            callback.searchParams.set("client_id", client === DYNAMIC_CLIENT_ID ? clientIds[issued++] : client);
            await realFetch(callback);
          };
          const ctx = {
            modelRegistry: registry,
            ui: {
              notify(message: string) {
                messages.push(message);
                if (message.includes(DEFAULT_AUTHORIZATION_ENDPOINT)) void authorize(extractUrlFromNotify(message));
              },
              async select(_title: string, labels: string[]) {
                return pick === undefined ? undefined : labels[pick];
              },
            },
          };
          const login = () => storage.oauth.login("chatgpt", {
            onAuth: ({ url }) => authorize(new URL(url)),
            onPrompt: async () => { throw new Error("unexpected prompt"); },
          });
          await hooks.session_start({}, ctx);
          await login();
          const host = authState.lastUrl!.searchParams.get("ext_agent_host_id");
          await login();
          expect(authState.lastUrl!.searchParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
          expect(authState.lastUrl!.searchParams.get("ext_agent_host_id")).toBe(host);
          await storage.credentials.reload();
          const [personal, team] = accounts();
          expect(accounts().map(row => row.credential.type === "oauth" ? row.credential.accountId : undefined)).toEqual([
            "user-sub-1:oaiapp_personal", "user-sub-1:oaiapp_team",
          ]);
          await command("status", ctx);
          const status = messages.at(-1)!;
          expect(status).toContain("oaiapp_personal");
          expect(status).toContain("oaiapp_team");
          expect(status).not.toContain("handler-access-token");
          expect(status).not.toContain("handler-refresh-token");
          pick = undefined;
          await command("logout", ctx);
          await command("reconsent", ctx);
          expect(accounts()).toHaveLength(2);
          expect(calls.filter(c => c.url === DEFAULT_TOKEN_ENDPOINT)).toHaveLength(2);
          pick = 1;
          await command("reconsent", ctx);
          expect(messages.at(-1)).toContain("Reconsent complete");
          const params = authState.lastUrl!.searchParams;
          expect(params.get("client_id")).toBe("oaiapp_team");
          expect(params.get("ext_agent_host_id")).toBe(host);
          expect(params.get("prompt")).toBe("consent");
          expect(params.has("agent_name_hint")).toBe(false);
          expect(params.has("id_token_hint")).toBe(false);
          expect(accounts().map(row => row.id)).toEqual([personal.id, team.id]);

          // Native refresh passes (credentials, signal, reason), then merges a fixed allowlist.
          await fsp.unlink(authFilePath());
          await storage.oauth.refresh(team.id, undefined, { reason: "auth-recovery" });
          await storage.credentials.reload();
          expect(accounts()[1].credential).toMatchObject({
            sub: "user-sub-1", clientId: "oaiapp_team", refresh: "handler-refreshed-refresh",
          });
          expect(revokeForms()).toEqual([]);
          await storage.oauth.signOut("chatgpt", team.id);
          await hooks.session_shutdown({}, ctx);
          expect(revokeForms()).toEqual([{
            client_id: "oaiapp_team", token: "handler-refreshed-refresh", token_type_hint: "refresh_token",
          }]);
          expect(accounts()).toEqual([personal]);

          await hooks.session_start({}, ctx);
          await login();
          pick = 0;
          await command("logout", ctx);
          expect(accounts().map(row => row.credential.type === "oauth" ? row.credential.accountId : undefined)).toEqual(["user-sub-1:oaiapp_third"]);
          expect(revokeForms()[1]).toEqual({
            client_id: "oaiapp_personal", token: "handler-refresh-token-oaiapp_personal", token_type_hint: "refresh_token",
          });
          await login();
          const beforeFailure = accounts();
          const originalFetch = globalThis.fetch;
          globalThis.fetch = (async (input, init) => {
            if (String(input) !== DEFAULT_TOKEN_ENDPOINT) return originalFetch(input, init);
            return Response.json({ error: "refresh_token_invalidated" }, { status: 400 });
          }) as typeof fetch;
          try {
            // The SQLite lease owner records the provider error on the tombstone
            // and reports the removed row, not the original error, to the caller.
            await expect(storage.oauth.refresh(beforeFailure[0].id)).rejects.toThrow(/no longer exists/i);
            const disabled = await storage.credentials.listDisabled("chatgpt");
            expect(disabled.find(row => row.id === beforeFailure[0].id)?.cause).toContain("refresh_token_invalidated");
          } finally {
            globalThis.fetch = originalFetch;
          }
          expect(accounts()).toEqual([beforeFailure[1]]);
          expect((await storage.oauth.access("chatgpt"))?.accountId).toBe("user-sub-1:oaiapp_fourth");
          await hooks.session_shutdown({}, ctx);
          expect(revokeForms()).toHaveLength(2);
        });
      } finally {
        unregisterOAuthProvider("chatgpt");
        storage.close();
      }
    } finally {
      for (const [key, value] of prior) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  test("session start generations prevent a stale watcher from replacing a newer session", async () => {
    // Load after the suite's intentional OMP module-mock boundary is installed.
    const { default: extension } = await import("../src/index.ts");
    const handlers: Record<string, (event: unknown, ctx: unknown) => Promise<void>> = {};
    extension({
      registerProvider() {},
      on(name: string, hook: unknown) {
        handlers[name] = hook as unknown as (event: unknown, ctx: unknown) => Promise<void>;
      },
    } as never);

    const makeStorage = (withGrant: boolean, disabled?: Promise<unknown[]>) => {
      const rows = withGrant ? [{
        id: 1,
        provider: PLAN_PROVIDER_ID,
        credential: {
          type: "oauth",
          access: "access-one",
          refresh: "refresh-one",
          expires: Date.now() + 60_000,
          accountId: "user:oaiapp_test_123456",
          sub: "user",
          clientId: "oaiapp_test_123456",
          scope: SIWC_SCOPE,
        },
      }] : [];
      let generation: (() => void) | undefined;
      let unsubscribed = false;
      const credentials = {
        list: () => rows,
        listDisabled: () => disabled ?? Promise.resolve([]),
        reload: async () => {},
        upsert: async () => [],
        onGeneration: (callback: () => void) => {
          generation = callback;
          return () => { unsubscribed = true; };
        },
      };
      return {
        storage: { credentials },
        rows,
        get generation() { return generation; },
        get unsubscribed() { return unsubscribed; },
      };
    };

    const disabled = Promise.withResolvers<unknown[]>();
    const first = makeStorage(true, disabled.promise);
    const second = makeStorage(false);
    const third = makeStorage(false);
    const starts: Promise<void>[] = [];
    try {
      const firstStart = handlers.session_start!({}, { modelRegistry: { authStorage: first.storage } });
      starts.push(firstStart);
      await immediate();
      await firstStart;
      expect(first.generation).toBeDefined();

      first.rows.length = 0;
      first.generation!();
      const secondStart = handlers.session_start!({}, { modelRegistry: { authStorage: second.storage } });
      starts.push(secondStart);
      await immediate();
      expect(first.unsubscribed).toBe(true);

      const thirdStart = handlers.session_start!({}, { modelRegistry: { authStorage: third.storage } });
      starts.push(thirdStart);
      await immediate();
      await thirdStart;
      expect(third.generation).toBeDefined();
      expect(second.generation).toBeUndefined();

      disabled.resolve([]);
      await secondStart;
      expect(second.generation).toBeUndefined();
      expect(third.generation).toBeDefined();
    } finally {
      disabled.resolve([]);
      await Promise.allSettled(starts);
      await handlers.session_shutdown?.({}, {});
    }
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
      expect(astra?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh", "max"] as StandardEffort[] });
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
      expect(fallbackAstra?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh", "max"] as StandardEffort[] });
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
      { id: "gpt-6", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] },
      { id: "gpt-6-preview", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] },
      { id: "gpt-6.1-mini", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] },
      { id: "gpt-7", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] },
      { id: "gpt-12-mini", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] },
    ];
    for (const entry of cases) {
      const model = modelFromApiEntry({ id: entry.id, visibility: "list" });
      expect(model).toBeDefined();
      expect(model?.reasoning).toBe(true);
      expect(model?.maxTokens).toBe(128_000);
      expect(model?.thinking).toEqual({ mode: "effort", efforts: entry.efforts as StandardEffort[] });
      expect(Object.hasOwn(model?.cost ?? {}, "longContext")).toBe(false);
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
    expect(nullLevels?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] });

    const curatedNullLevels = modelFromApiEntry({
      slug: "gpt-6.3-astra",
      visibility: "list",
      supported_in_api: true,
      supported_reasoning_levels: null,
    });
    expect(curatedNullLevels?.reasoning).toBe(true);
    expect(curatedNullLevels?.thinking).toEqual({
      mode: "effort",
      efforts: ["low", "medium", "high", "xhigh", "max"] as StandardEffort[],
    });

    const nonArrayLevels = modelFromApiEntry({
      slug: "gpt-6.1-string-levels",
      visibility: "list",
      supported_in_api: true,
      supported_reasoning_levels: "high",
    });
    expect(nonArrayLevels?.reasoning).toBe(true);
    expect(nonArrayLevels?.thinking).toEqual({ mode: "effort", efforts: ["low", "medium", "high", "xhigh"] as StandardEffort[] });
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
    expect(model.thinking).toEqual({ mode: "effort", efforts: ["low", "high", "max"] as StandardEffort[] });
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
    expect(noPriority[0].thinking).toEqual({ mode: "effort", efforts: ["low", "medium"] as StandardEffort[] });
    expect(noPriority[0].maxTokens).toBe(128_000);
    expect(noPriority[1].thinking).toEqual({ mode: "effort", efforts: ["high"] as StandardEffort[] });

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
    expect(astra.thinking).toEqual({ mode: "effort", efforts: ["low", "high"] as StandardEffort[] });
    expect(astra.reasoning).toBe(true);
    expect(astra.contextWindow).toBe(272_000);
    expect(astra.maxContextWindow).toBe(872_000);
    const emptyLevels = first[1];
    expect(emptyLevels.reasoning).toBe(false);
    expect(emptyLevels.thinking).toBeUndefined();
    expect(emptyLevels.contextWindow).toBe(100_000);
    expect(emptyLevels.maxContextWindow).toBeUndefined();

    first[0].name = "MUTATED";
    first[0].thinking?.efforts.push("bogus" as StandardEffort);
    const second = await listPlanModels("token-abc", {
      baseUrl: "https://mock.example/v1/",
      fetch: liveFetch,
      cache: true,
    });
    expect(calls).toBe(1);
    expect(second[0].name).toBe("GPT-6.3-Astra");
    expect(second[0].thinking).toEqual({ mode: "effort", efforts: ["low", "high"] as StandardEffort[] });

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

  test("model cache fingerprints tuple boundaries instead of raw delimiter keys", async () => {
    let calls = 0;
    const fetchModel = (id: string) =>
      (async () => {
        calls += 1;
        return new Response(JSON.stringify({ models: [{ id, visibility: "list" }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }) as unknown as typeof fetch;
    const first = await listPlanModels("b\nc", { baseUrl: "a", fetch: fetchModel("gpt-6-luna"), cache: true });
    const second = await listPlanModels("c", { baseUrl: "a\nb", fetch: fetchModel("gpt-6-sol"), cache: true });
    expect(calls).toBe(2);
    expect(first.map(model => model.id)).toEqual(["gpt-6-luna"]);
    expect(second.map(model => model.id)).toEqual(["gpt-6-sol"]);
  });

  test("model cache prunes expired entries using the write-time TTL", async () => {
    const originalNow = Date.now;
    let now = 1_000_000;
    let calls = 0;
    Date.now = () => now;
    const liveFetch = (async () => {
      calls += 1;
      now += 60_000;
      return new Response(JSON.stringify({ models: [{ id: "gpt-6-luna", visibility: "list" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const options = { baseUrl: "https://expiry.example/v1", fetch: liveFetch, cache: true };
    try {
      await listPlanModels("token-expiry", options);
      expect(calls).toBe(1);
      now = 1_359_999;
      await listPlanModels("token-expiry", options);
      expect(calls).toBe(1);
      now = 1_360_000;
      await listPlanModels("token-expiry", options);
      expect(calls).toBe(2);
    } finally {
      Date.now = originalNow;
    }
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
    expect(redactSecrets("id_token_hint=sensitive&token=sensitive")).not.toContain("sensitive");
    expect(redactSecrets('{"id_token_hint":"sensitive","refresh":"sensitive"}')).not.toContain("sensitive");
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

    const longSnakeSecret = `secret_${"a".repeat(40)}`;
    expect(redactSecrets(`Bearer ${longSnakeSecret}`)).toBe("Bearer [redacted]");
    expect(redactSecrets(`access_token=${longSnakeSecret}`)).toBe("access_token=[redacted]");
    expect(redactSecrets(`{"refresh_token":"${longSnakeSecret}"}`)).toBe(
      '{"refresh_token":"[redacted]"}',
    );
    expect(redactSecrets(`oaiapp_${"a".repeat(40)}`)).toBe("[redacted]");
    expect(redactSecrets(`sk-${"a".repeat(40)}`)).toBe("[redacted]");
    expect(redactSecrets(`eyJ${"a".repeat(40)}.${"b".repeat(40)}.${"c".repeat(40)}`)).toBe("[redacted-jwt]");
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

  test("authorization URL builder: dynamic registration vs targeted reconsent and host id", () => {
    const pkce = createPkce();
    expect(hashChallenge(pkce.verifier)).toBe(pkce.challenge);
    const base = {
      redirectUri: "http://127.0.0.1:43210/auth/callback",
      state: "state-value",
      nonce: "nonce-value",
      codeChallenge: pkce.challenge,
      hostId: "urn:uuid:11111111-1111-4111-8111-111111111111",
    };
    const dynamicUrl = new URL(buildAuthorizationUrl({
      ...base,
      authorizationEndpoint: `${DEFAULT_AUTHORIZATION_ENDPOINT}?prompt=login&id_token_hint=unsafe&login_hint=unsafe`,
    }));
    expect(dynamicUrl.searchParams.get("client_id")).toBe(DYNAMIC_CLIENT_ID);
    expect(dynamicUrl.searchParams.get("agent_name_hint")).toBe(AGENT_NAME_HINT);
    expect(dynamicUrl.searchParams.get("resource")).toBe(SIWC_RESOURCE);
    expect(dynamicUrl.searchParams.get("scope")).toBe(SIWC_SCOPE);
    expect(dynamicUrl.searchParams.get("ext_agent_host_id")).toBe(base.hostId);
    expect(dynamicUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(dynamicUrl.searchParams.has("id_token_hint")).toBe(false);
    expect(dynamicUrl.searchParams.has("login_hint")).toBe(false);
    expect(dynamicUrl.searchParams.has("prompt")).toBe(false);

    const reconsentUrl = new URL(
      buildAuthorizationUrl({
        ...base,
        clientId: "oaiapp_saved_123",
      }),
    );
    expect(reconsentUrl.searchParams.get("client_id")).toBe("oaiapp_saved_123");
    expect(reconsentUrl.searchParams.has("agent_name_hint")).toBe(false);
    expect(reconsentUrl.searchParams.get("prompt")).toBe("consent");
    expect(reconsentUrl.searchParams.has("id_token_hint")).toBe(false);
    expect(reconsentUrl.searchParams.has("login_hint")).toBe(false);
    expect(reconsentUrl.searchParams.get("ext_agent_host_id")).toBe(base.hostId);

    // Safe defaults exist for the documented endpoints.
    expect(DEFAULT_AUTHORIZATION_ENDPOINT).toBe("https://auth.openai.com/api/accounts/authorize");
    expect(DEFAULT_TOKEN_ENDPOINT).toBe("https://auth.openai.com/api/accounts/oauth/token");
    expect(DEFAULT_REVOCATION_ENDPOINT).toBe("https://auth.openai.com/api/accounts/oauth/revoke");
    expect(PLAN_USAGE_SCOPE).toBe("chatgpt.tokens.use.direct");
    expect(PLAN_PROVIDER_ID).toBe("chatgpt");
    expect(AGENT_NAME_HINT).toBe("omp-chatgpt");
  });
});
