/**
 * omp-chatgpt — OMP extension entrypoint.
 *
 * Registers the `chatgpt` provider (api: openai-responses, hardcoded
 * https://api.openai.com/v1, remote compaction disabled) using OpenAI's public
 * Sign in with ChatGPT (dynamic_agent_client) OIDC flow, plus the lightweight
 * `/chatgpt` slash command.
 */

import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { createAssistantMessageEventStream } from "@oh-my-pi/pi-ai";
import type {
  AssistantMessage,
  AssistantMessageEvent,
  AssistantMessageEventStream,
  ProviderHooks,
  RawSseEvent,
} from "@oh-my-pi/pi-ai";
import { streamOpenAIResponses } from "@oh-my-pi/pi-ai/providers/register-builtins";
import {
  assertPlanUsageEnabled,
  formatPlanStatus,
  loginSiwc,
  logoutSiwc,
  refreshSiwcCredential,
  ReauthorizeRequiredError,
  signOutCredential,
  type CredentialLike,
  type LoginCallbacks,
} from "./auth.js";
import { classifyStreamEvent, redactSecrets, type ClassifiedError } from "./errors.js";
import {
  clearPlanModelCache,
  curatedFallbackModels,
  getLastModelDiscovery,
  listPlanModels,
  PLAN_BASE_URL,
  PLAN_PROVIDER_ID,
  recordModelDiscoveryFallback,
  type PlanModelConfig,
} from "./models.js";
import { createPlanFetch, sanitizeResponsesPayload } from "./transport.js";

export const PROVIDER_ID = PLAN_PROVIDER_ID;

interface NativeStreamModel {
  id: string;
  provider: string;
  api: string;
  baseUrl?: string;
  headers?: Record<string, string>;
  [key: string]: unknown;
}

interface NativeStreamOptions {
  apiKey?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  onPayload?: (payload: unknown, model: unknown, signal?: AbortSignal) => unknown | Promise<unknown>;
  onSseEvent?: (event: RawSseEvent, model: unknown) => void;
  [key: string]: unknown;
}

type NativeStream = (
  model: NativeStreamModel,
  context: unknown,
  options: NativeStreamOptions,
) => AssistantMessageEventStream;

function attachErrorStatus(message: object, status: number): void {
  if ("errorStatus" in message && message.errorStatus !== undefined) return;
  try {
    Object.defineProperty(message, "errorStatus", {
      value: status,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  } catch {
    // AssistantMessage layouts without a configurable errorStatus keep the provider error text.
  }
}

/**
 * Wrap OMP's native openai-responses stream: force the official endpoint,
 * sanitize every payload, wrap fetch for pre-stream error classification, and
 * enrich terminal errors with mid-stream `response.failed` classification.
 */
export function createChatGptPlanStream(nativeStream: typeof streamOpenAIResponses): NonNullable<ProviderHooks["stream"]> {
  const stream = nativeStream as unknown as NativeStream;
  return (model, context, options) => {
    const outer = createAssistantMessageEventStream();
    let lastClassification: ClassifiedError | undefined;

    const baseOptions = options as unknown as NativeStreamOptions;
    const planFetch = createPlanFetch({ fetch: baseOptions.fetch ?? fetch });

    const nativeModel: NativeStreamModel = {
      ...(model as unknown as NativeStreamModel),
      api: "openai-responses",
      baseUrl: PLAN_BASE_URL,
      preferWebsockets: false,
      remoteCompaction: { enabled: false },
    };

    const nativeOptions: NativeStreamOptions = {
      ...baseOptions,
      preferWebsockets: false,
      fetch: planFetch,
      onPayload: async (payload: unknown, requestModel: unknown, signal?: AbortSignal) => {
        lastClassification = undefined;
        const replaced = await baseOptions.onPayload?.(payload, requestModel, signal);
        return sanitizeResponsesPayload(replaced === undefined ? payload : replaced);
      },
      onSseEvent: (event: RawSseEvent, eventModel: unknown) => {
        const classified = classifyStreamEvent(event?.data);
        if (classified !== undefined) lastClassification = classified;
        baseOptions.onSseEvent?.(event, eventModel);
      },
    };

    let inner: AssistantMessageEventStream;
    try {
      inner = stream(nativeModel, context, nativeOptions);
    } catch (error) {
      outer.fail(error);
      return outer;
    }

    const closeInner = async (): Promise<void> => {
      if (typeof inner !== "object" || inner === null) return;
      if (!("return" in inner) || typeof inner.return !== "function") return;
      try {
        await inner.return();
      } catch {
        // inner stream already finished or failed
      }
    };

    void (async () => {
      try {
        let terminal: AssistantMessageEvent | undefined;
        for await (const event of inner) {
          if (event.type === "done" || event.type === "error") {
            terminal = event;
            break;
          }
          outer.push(event);
          if (outer.done) {
            await closeInner();
            return;
          }
        }
        const baseResult: AssistantMessage = await inner.result();
        if (outer.done) {
          await closeInner();
          return;
        }
        const aborted =
          baseResult.stopReason === "aborted" ||
          (terminal?.type === "error" && terminal.reason === "aborted");
        const classification = terminal?.type === "error" && !aborted ? lastClassification : undefined;
        let result: AssistantMessage = baseResult;
        if (classification) {
          const cloned: AssistantMessage = { ...baseResult, errorMessage: classification.message };
          if (classification.status !== undefined) attachErrorStatus(cloned, classification.status);
          result = cloned;
        }
        if (terminal?.type === "error") {
          if (classification) {
            outer.push({ type: "error", reason: aborted ? "aborted" : "error", error: result });
          } else {
            outer.push(terminal);
          }
        } else if (terminal?.type === "done") {
          outer.push(terminal);
        } else {
          outer.end(result);
        }
      } catch (error) {
        if (!outer.done) outer.fail(error);
      }
    })();

    return outer;
  };
}

function isAbortSignalLike(value: unknown): value is AbortSignal {
  if (typeof AbortSignal !== "undefined" && value instanceof AbortSignal) return true;
  if (typeof value !== "object" || value === null) return false;
  const rec = value as { aborted?: unknown; addEventListener?: unknown };
  return typeof rec.aborted === "boolean" && typeof rec.addEventListener === "function";
}

function isLoginCallbacks(value: unknown): value is LoginCallbacks {
  if (typeof value !== "object" || value === null || isAbortSignalLike(value)) return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.onAuth === "function" ||
    typeof rec.onProgress === "function" ||
    typeof rec.onPrompt === "function" ||
    isAbortSignalLike(rec.signal)
  );
}

export function createProviderConfig() {
  return {
    name: "ChatGPT",
    api: "openai-responses",
    baseUrl: PLAN_BASE_URL,
    headers: {} as Record<string, string>,
    remoteCompaction: { enabled: false },
    rules: { "pricing-status": "included" },
    models: curatedFallbackModels(),
    oauth: {
      name: "ChatGPT",
      // Support login(callbacks, signal) and login(provider, callbacks, signal).
      login: async (providerOrCallbacks?: unknown, maybeCallbacks?: unknown, maybeSignal?: unknown) => {
        let callbacks: LoginCallbacks = {};
        let signal: AbortSignal | undefined;
        if (isLoginCallbacks(providerOrCallbacks)) {
          callbacks = providerOrCallbacks;
          if (isAbortSignalLike(maybeCallbacks)) signal = maybeCallbacks;
          else if (isAbortSignalLike(maybeSignal)) signal = maybeSignal;
        } else if (isLoginCallbacks(maybeCallbacks)) {
          callbacks = maybeCallbacks;
          if (isAbortSignalLike(maybeSignal)) signal = maybeSignal;
        } else if (isAbortSignalLike(maybeCallbacks)) {
          signal = maybeCallbacks;
          if (isAbortSignalLike(maybeSignal)) signal = maybeSignal;
        } else if (isAbortSignalLike(providerOrCallbacks)) {
          signal = providerOrCallbacks;
        } else if (isAbortSignalLike(maybeSignal)) {
          signal = maybeSignal;
        }
        if (!signal && isAbortSignalLike(callbacks.signal)) {
          signal = callbacks.signal;
        }
        return loginSiwc({ callbacks, ...(signal ? { signal } : {}) });
      },
      refreshToken: async (credentials: CredentialLike, signal?: AbortSignal) =>
        refreshSiwcCredential(credentials, { signal }),
      getApiKey: (credentials: CredentialLike): string => {
        assertPlanUsageEnabled(credentials);
        if (typeof credentials.access !== "string" || credentials.access.length === 0) {
          throw new ReauthorizeRequiredError({
            ...(typeof credentials.clientId === "string" ? { clientId: credentials.clientId } : {}),
            message:
              "Reauthorization required: no access token is stored for this ChatGPT plan account. Run /login chatgpt or /chatgpt reconsent to sign in again.",
          });
        }
        return credentials.access;
      },
      signOut: async (credentials: CredentialLike, options?: { signal?: AbortSignal }) => {
        await signOutCredential(credentials, { signal: options?.signal });
      },
    },
    fetchDynamicModels: async (apiKey: string | undefined, context?: { signal?: AbortSignal }) => {
      const token = typeof apiKey === "string" ? apiKey.trim() : "";
      if (!token) {
        recordModelDiscoveryFallback("no access token");
        return curatedFallbackModels();
      }
      return listPlanModels(token, { signal: context?.signal });
    },
    stream: createChatGptPlanStream(streamOpenAIResponses),
  };
}

interface CommandUi {
  notify?: (message: string, type?: "info" | "warning" | "error") => void;
}

interface CredentialRow {
  id?: number;
  credential?: Record<string, unknown>;
}

interface CredentialsApi {
  list?: (provider: string) => CredentialRow[];
  upsert?: (provider: string, credential: unknown) => Promise<unknown>;
  removeById?: (provider: string, credentialId: number) => Promise<boolean>;
}

interface CommandContext {
  hasUI?: boolean;
  ui?: CommandUi;
  modelRegistry?: {
    authStorage?: {
      credentials?: CredentialsApi;
      oauth?: {
        signOut?: (provider: string, credentialId: number) => Promise<unknown>;
      };
    };
    refreshDiscoverableProviders?: (
      providers: string[],
      strategy: "online" | "offline" | "online-if-uncached",
    ) => Promise<void>;
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function conciseError(error: unknown, maxLength = 180): string {
  const message = redactSecrets(errorMessage(error));
  return message.length > maxLength ? `${message.slice(0, maxLength - 1)}…` : message;
}

const COMMAND_VERBS = [
  { value: "status", label: "status", description: "Show sign-in, client_id, scope, and token expiry" },
  { value: "reconsent", label: "reconsent", description: "Re-run ChatGPT sign-in with prompt=consent" },
  { value: "logout", label: "logout", description: "Revoke the refresh token and clear local tokens" },
  { value: "logout --forget-client", label: "logout --forget-client", description: "Logout and forget the issued client_id mapping" },
  { value: "models", label: "models", description: "Refresh the ChatGPT model cache" },
];

async function refreshDiscoverableModels(registry: CommandContext["modelRegistry"]): Promise<boolean> {
  if (!registry || typeof registry.refreshDiscoverableProviders !== "function") return false;
  // Call through the registry so OMP's class method keeps its `this` receiver.
  await registry.refreshDiscoverableProviders([PROVIDER_ID], "online");
  return true;
}

function formatModelDiscovery(includeModelIds = false): string {
  const info = getLastModelDiscovery();
  const fallbackIds = curatedFallbackModels().map((model) => model.id);
  let summary: string;
  if (!info) {
    summary = `Models: curated fallback (count: ${fallbackIds.length}) — live /v1/models not checked yet`;
  } else if (info.source === "live") {
    const statusNote = info.status !== undefined ? `, HTTP ${info.status}` : "";
    summary = `Models: live /v1/models (count: ${info.count}${statusNote})`;
  } else {
    const reasons: string[] = [];
    if (info.status !== undefined) reasons.push(`HTTP ${info.status}`);
    if (info.lastError) reasons.push(info.lastError);
    summary = `Models: curated fallback (count: ${info.count})${reasons.length > 0 ? ` — ${reasons.join(": ")}` : ""}`;
  }
  if (!includeModelIds) return summary;
  const ids = info?.modelIds ?? fallbackIds;
  return `${summary}\nModel IDs: ${ids.length > 0 ? ids.join(", ") : "(none)"}`;
}

export async function removeStoredOmpCredentials(
  ctx: CommandContext,
): Promise<{ removed: number; failures: string[] }> {
  const storage = ctx.modelRegistry?.authStorage;
  let rows: CredentialRow[] = [];
  const failures: string[] = [];
  try {
    rows = storage?.credentials?.list?.(PROVIDER_ID) ?? [];
  } catch (error) {
    failures.push(`list: ${conciseError(error)}`);
  }
  let removed = 0;
  if (storage?.credentials?.removeById) {
    for (const row of rows) {
      if (typeof row.id !== "number") continue;
      try {
        if (await storage.credentials.removeById(PROVIDER_ID, row.id)) removed += 1;
      } catch (error) {
        failures.push(`removeById(${row.id}): ${conciseError(error)}`);
      }
    }
  } else if (storage?.oauth?.signOut) {
    for (const row of rows) {
      if (typeof row.id !== "number") continue;
      try {
        await storage.oauth.signOut(PROVIDER_ID, row.id);
        removed += 1;
      } catch (error) {
        failures.push(`signOut(${row.id}): ${conciseError(error)}`);
      }
    }
  }
  return { removed, failures };
}

export default function chatGptPlanExtension(pi: ExtensionAPI): void {
  pi.registerProvider(PROVIDER_ID, createProviderConfig());

  pi.registerCommand("chatgpt", {
    description: "ChatGPT: status | reconsent | logout [--forget-client] | models",
    getArgumentCompletions: (prefix: string) => {
      const raw = prefix.trimStart().toLowerCase();
      if (raw === "") return COMMAND_VERBS;
      const matches = COMMAND_VERBS.filter((verb) => verb.value.startsWith(raw) || verb.label.startsWith(raw));
      return matches.length > 0 ? matches : null;
    },
    handler: async (args: string, ctx: CommandContext) => {
      const reply = (text: string) => {
        ctx.ui?.notify?.(text);
        return text;
      };
      const raw = (args ?? "").trim();
      const tokens = raw.length > 0 ? raw.split(/\s+/) : [];
      const verb = (tokens[0] ?? "status").toLowerCase();
      const rest = tokens.slice(1);

      if (verb === "status") {
        try {
          return reply(`${await formatPlanStatus()}\n${formatModelDiscovery()}`);
        } catch (error) {
          return reply(`Unable to read ChatGPT status: ${errorMessage(error)}`);
        }
      }

      if (verb === "models") {
        clearPlanModelCache();
        try {
          const refreshed = await refreshDiscoverableModels(ctx.modelRegistry);
          if (!refreshed) {
            return reply(
              `ChatGPT model cache cleared; model registry refresh is unavailable in this context.\n${formatModelDiscovery(true)}`,
            );
          }
          return reply(`ChatGPT model cache refreshed.\n${formatModelDiscovery(true)}`);
        } catch (error) {
          return reply(
            `ChatGPT model cache cleared, but refresh failed: ${conciseError(error)}\n${formatModelDiscovery(true)}`,
          );
        }
      }

      if (verb === "reconsent") {
        const callbacks: LoginCallbacks = {
          onAuth: ({ url, instructions }) => {
            ctx.ui?.notify?.(`Open this URL in your browser to re-consent ChatGPT plan usage:\n${url}${instructions ? `\n${instructions}` : ""}`);
          },
          onProgress: (message) => ctx.ui?.notify?.(message),
        };
        try {
          const credential = await loginSiwc({ mode: "reconsent", callbacks });
          let synced = false;
          let syncError: string | undefined;
          const credentials = ctx.modelRegistry?.authStorage?.credentials;
          if (credentials?.upsert) {
            try {
              // Call through the store so OMP's class method keeps its `this` receiver.
              await credentials.upsert(PROVIDER_ID, { type: "oauth", ...credential, authorizedAt: Date.now() });
              synced = true;
            } catch (error) {
              synced = false;
              syncError = conciseError(error);
            }
          }
          clearPlanModelCache();
          let refreshError: string | undefined;
          try {
            await refreshDiscoverableModels(ctx.modelRegistry);
          } catch (error) {
            refreshError = conciseError(error);
          }
          const scopeNote = credential.planUsageEnabled
            ? "ChatGPT plan usage is enabled."
            : "ChatGPT plan usage is still not enabled (chatgpt.tokens.use.direct was not granted).";
          const syncNote = synced
            ? ""
            : ` Could not sync credential to OMP${syncError ? `: ${syncError}` : ""}. Run /login chatgpt if the credential does not update in OMP.`;
          const refreshNote = refreshError ? ` Model refresh failed: ${refreshError}.` : "";
          return reply(`Reconsent complete for ${credential.email ?? credential.sub}. ${scopeNote}${syncNote}${refreshNote}`);
        } catch (error) {
          return reply(`Reconsent failed: ${conciseError(error)}`);
        }
      }

      if (verb === "logout") {
        const forgetClient = rest.some((token) => {
          const normalized = token.toLowerCase();
          return normalized === "--forget-client" || normalized === "forget-client";
        });
        try {
          const result = await logoutSiwc({ forgetClient });
          const cleanup = await removeStoredOmpCredentials(ctx);
          clearPlanModelCache();
          let refreshError: string | undefined;
          try {
            await refreshDiscoverableModels(ctx.modelRegistry);
          } catch (error) {
            refreshError = conciseError(error);
          }
          const ok = result.revoked.filter((entry) => entry.ok).length;
          const failed = result.revoked.filter((entry) => !entry.ok).length;
          const revocationNote =
            result.revoked.length === 0
              ? "no refresh token to revoke"
              : `revocation ${ok} ok${failed > 0 ? `, ${failed} failed` : ""}`;
          const clientNote = forgetClient
            ? "issued client_id mapping forgotten"
            : "issued client_id mapping preserved";
          const removedNote = cleanup.removed > 0 ? ` Removed ${cleanup.removed} OMP credential row(s).` : "";
          const cleanupNote =
            cleanup.failures.length > 0
              ? ` OMP credential cleanup failed: ${cleanup.failures.join("; ")}.`
              : "";
          const refreshNote = refreshError ? ` Model refresh failed: ${refreshError}.` : "";
          return reply(
            `Logged out of ChatGPT (${revocationNote}; ${clientNote}; host ID preserved).${removedNote}${cleanupNote}${refreshNote}`,
          );
        } catch (error) {
          return reply(`Logout failed: ${conciseError(error)}`);
        }
      }

      return reply(
        "Usage: /chatgpt status | /chatgpt reconsent | /chatgpt logout [--forget-client] | /chatgpt models",
      );
    },
  });
}
