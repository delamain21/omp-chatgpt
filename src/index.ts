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
  Model,
  OAuthRefreshReason,
  RawSseEvent,
} from "@oh-my-pi/pi-ai";
import type { ProviderHooks } from "@oh-my-pi/pi-ai/provider-hooks";
import * as AIError from "@oh-my-pi/pi-ai/error";
import { createInitialAssistantMessage } from "@oh-my-pi/pi-ai/providers/assistant-stream";
import { streamOpenAIResponses } from "@oh-my-pi/pi-ai/providers/register-builtins";
import {
  assertPlanUsageEnabled,
  loginSiwc,
  refreshSiwcCredential,
  ReauthorizeRequiredError,
  type CredentialLike,
  type LoginCallbacks,
} from "./auth.js";
import {
  accountLabel,
  formatPlanStatus,
  listAccounts,
  loginTarget,
  logout,
  planEnabled,
  reconsent,
  watchLogouts,
  type LogoutWatcher,
} from "./accounts.js";
import { migrateLegacyStore } from "./storage.js";
import { classifyStreamEvent, redactSecrets, type ClassifiedError } from "./errors.js";
import {
  clearPlanModelCache,
  curatedFallbackModels,
  getLastModelDiscovery,
  listPlanModels,
  PLAN_BASE_URL,
  PLAN_PROVIDER_ID,
  recordModelDiscoveryFallback,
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

const USAGE_LIMIT_CLASSIFICATION_MESSAGE = "ChatGPT request rejected by the upstream application.";

function applyFailureClassification(message: AssistantMessage, classification: ClassifiedError): AssistantMessage {
  const cloned: AssistantMessage = {
    ...message,
    stopReason: "error",
    errorMessage: classification.message,
  };
  if (classification.status !== undefined) attachErrorStatus(cloned, classification.status);
  if (classification.requestId !== undefined) cloned.requestId = classification.requestId;
  if (classification.kind === "subscription_usage_limit") {
    // Keep display diagnostics out of OMP's retry classifier. RetriesExhausted
    // spends this model's budget but still permits a configured fallback chain.
    cloned.errorClassificationMessage = USAGE_LIMIT_CLASSIFICATION_MESSAGE;
    cloned.errorId = AIError.create(AIError.Flag.RetriesExhausted);
    AIError.classifyMessage(cloned);
  }
  return cloned;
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
    const sessionId = typeof baseOptions.sessionId === "string" && baseOptions.sessionId.trim()
      ? baseOptions.sessionId.trim()
      : undefined;
    const rawAffinity =
      typeof baseOptions.cacheAffinitySessionId === "string" && baseOptions.cacheAffinitySessionId.trim()
        ? baseOptions.cacheAffinitySessionId.trim()
        : typeof baseOptions.parentSessionId === "string" && baseOptions.parentSessionId.trim()
          ? baseOptions.parentSessionId.trim()
          : undefined;
    const planFetch = createPlanFetch({
      fetch: baseOptions.fetch ?? fetch,
      sessionId,
      affinitySessionId: rawAffinity,
      onFailure: classified => {
        lastClassification = classified;
      },
    });

    const nativeModel: NativeStreamModel = {
      ...(model as unknown as NativeStreamModel),
      api: "openai-responses",
      providerType: "openai",
      baseUrl: PLAN_BASE_URL,
      preferWebsockets: false,
      remoteCompaction: { enabled: false },
    };

    const emitClassifiedFailure = (): boolean => {
      const classification = lastClassification;
      if (!classification || outer.done || baseOptions.signal?.aborted) return false;
      const result = applyFailureClassification(
        {
          ...createInitialAssistantMessage(nativeModel.api, nativeModel.provider, nativeModel.id),
          stopReason: "error",
        },
        classification,
      );
      outer.push({ type: "error", reason: "error", error: result });
      return true;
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
      if (!emitClassifiedFailure() && !outer.done) outer.fail(error);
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
          if (outer.done) return;
        }
        const baseResult: AssistantMessage = await inner.result();
        if (outer.done) return;
        const aborted =
          baseResult.stopReason === "aborted" ||
          (terminal?.type === "error" && terminal.reason === "aborted");
        const classification =
          !aborted && (terminal?.type === "error" || terminal === undefined) ? lastClassification : undefined;
        const result = classification ? applyFailureClassification(baseResult, classification) : baseResult;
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
        if (!emitClassifiedFailure() && !outer.done) outer.fail(error);
      } finally {
        await closeInner();
      }
    })();

    return outer;
  };
}

export function createProviderConfig() {
  return {
    name: "ChatGPT",
    type: "openai",
    api: "openai-responses",
    baseUrl: PLAN_BASE_URL,
    headers: {} as Record<string, string>,
    remoteCompaction: { enabled: false },
    rules: { "pricing-status": "included" },
    models: curatedFallbackModels(),
    oauth: {
      name: "ChatGPT",
      login: (callbacks: LoginCallbacks) =>
        loginSiwc({ callbacks, signal: callbacks.signal, target: loginTarget(callbacks) }),
      refreshToken: (credentials: CredentialLike, signal?: AbortSignal, _reason?: OAuthRefreshReason) =>
        refreshSiwcCredential(credentials, { signal }),
      // OMP supplies the whole catalog but only the first account. Never project
      // that account's scope or token onto models shared by its siblings.
      modifyModels: (models: Model[]) => models.map(model => model.provider === PROVIDER_ID
        ? { ...model, providerType: "openai", baseUrl: PLAN_BASE_URL, preferWebsockets: false, remoteCompaction: { enabled: false } }
        : model),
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

interface DiscoveryRegistry {
  refreshDiscoverableProviders?: (
    providers: string[],
    strategy: "online" | "offline" | "online-if-uncached",
  ) => Promise<void>;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function conciseError(error: unknown, maxLength = 180): string {
  const message = redactSecrets(errorMessage(error));
  return message.length > maxLength ? `${message.slice(0, maxLength - 1)}…` : message;
}

const COMMAND_VERBS = [
  { value: "status", label: "status", description: "List linked accounts, plan scope and expiry" },
  { value: "reconsent", label: "reconsent", description: "Reauthorize a linked account" },
  { value: "logout", label: "logout", description: "Remove one linked account and revoke its grant" },
  { value: "models", label: "models", description: "Refresh the ChatGPT model cache" },
];

async function refreshDiscoverableModels(registry?: DiscoveryRegistry): Promise<boolean> {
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

export default function chatGptPlanExtension(pi: ExtensionAPI): void {
  pi.registerProvider(PROVIDER_ID, createProviderConfig());

  let watcher: LogoutWatcher | undefined;
  let watcherGeneration = 0;
  pi.on?.("session_start", async (_event, ctx) => {
    const generation = ++watcherGeneration;
    const previous = watcher;
    watcher = undefined;
    await previous?.stop();
    if (generation !== watcherGeneration) return;
    const storage = ctx.modelRegistry?.authStorage;
    if (!storage?.credentials) return;
    watcher = watchLogouts(storage, message => ctx.ui?.notify?.(message, "warning"));
    try {
      await migrateLegacyStore(storage.credentials);
    } catch (error) {
      if (generation === watcherGeneration) {
        ctx.ui?.notify?.(`ChatGPT migration failed; legacy file retained. ${conciseError(error)}`, "error");
      }
    }
  });
  pi.on?.("session_shutdown", async () => {
    watcherGeneration += 1;
    const current = watcher;
    watcher = undefined;
    await current?.stop();
  });

  pi.registerCommand?.("chatgpt", {
    description: "ChatGPT: status | reconsent | logout | models",
    getArgumentCompletions: (prefix: string) => {
      const raw = prefix.trimStart().toLowerCase();
      if (raw === "") return COMMAND_VERBS;
      const matches = COMMAND_VERBS.filter((verb) => verb.value.startsWith(raw) || verb.label.startsWith(raw));
      return matches.length > 0 ? matches : null;
    },
    handler: async (args, ctx) => {
      const reply = (text: string) => { ctx.ui?.notify?.(text); };
      const verb = args.trim().toLowerCase() || "status";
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

      if (!["status", "reconsent", "logout"].includes(verb)) {
        return reply("Usage: /chatgpt status | /chatgpt reconsent | /chatgpt logout | /chatgpt models");
      }
      const storage = ctx.modelRegistry?.authStorage;
      if (!storage?.credentials) return reply("OMP credential storage is unavailable.");
      try {
        const accounts = listAccounts(storage);
        if (verb === "status") return reply(`${formatPlanStatus(accounts)}\n${formatModelDiscovery()}`);
        if (!accounts.length) return reply("ChatGPT: not signed in — run /login chatgpt");
        let account = accounts[0];
        if (accounts.length > 1) {
          if (!ctx.ui?.select || ctx.hasUI === false) return reply("Select an account in an interactive OMP session.");
          const labels = accounts.map(accountLabel);
          const choice = await ctx.ui.select(`ChatGPT ${verb}: choose an account`, labels);
          const index = choice ? labels.indexOf(choice) : -1;
          if (index < 0) return reply("Cancelled.");
          account = accounts[index];
        }

        let message: string;
        if (verb === "reconsent") {
          if (!ctx.ui?.notify || ctx.hasUI === false) return reply("Reconsent requires an interactive OMP session.");
          await reconsent(storage, account, reply);
          const saved = listAccounts(storage).find(row => row.credential.accountId === account.credential.accountId);
          message = saved && planEnabled(saved.credential)
            ? "Reconsent complete. ChatGPT plan usage is enabled."
            : "ChatGPT plan usage is still not enabled (chatgpt.tokens.use.direct was not granted).";
        } else {
          message = await logout(storage, account, watcher);
        }
        clearPlanModelCache();
        try {
          await refreshDiscoverableModels(ctx.modelRegistry);
        } catch (error) {
          message += ` Model refresh failed: ${conciseError(error)}.`;
        }
        reply(message);
      } catch (error) {
        reply(`ChatGPT ${verb} failed: ${conciseError(error)}`);
      }
    },
  });
}
