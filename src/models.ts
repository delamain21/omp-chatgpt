/**
 * ChatGPT model catalog: live `GET /v1/models` discovery plus a curated
 * fallback. Every row has flat zero cost and never carries `cost.longContext`,
 * which prevents OMP from capping `contextWindow` when extendedContext is off.
 */

import { createHash } from "node:crypto";
import type { StandardEffort } from "@oh-my-pi/pi-ai";
import { redactSecrets } from "./errors.js";

export const PLAN_PROVIDER_ID = "chatgpt";
export const PLAN_BASE_URL = "https://api.openai.com/v1";
const MODELS_CACHE_TTL_MS = 5 * 60 * 1_000;
const DISCOVERY_TIMEOUT_MS = 12_000;

export interface PlanModelCost {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
}

export type ModelDiscoverySource = "live" | "fallback";

export interface ModelDiscoveryMetadata {
  source: ModelDiscoverySource;
  count: number;
  modelIds: string[];
  lastError?: string;
  status?: number;
}

export type PlanInputModality = "text" | "image" | "audio";

export interface PlanModelConfig {
  id: string;
  name: string;
  api: "openai-responses";
  baseUrl: string;
  reasoning: boolean;
  thinking?: { mode: "effort"; efforts: StandardEffort[] };
  input: PlanInputModality[];
  cost: PlanModelCost;
  contextWindow: number;
  maxContextWindow?: number;
  maxTokens: number;
  preferWebsockets: false;
  remoteCompaction: { enabled: false };
}

interface CuratedModel {
  id: string;
  name: string;
  contextWindow: number;
  maxContextWindow?: number;
  maxTokens: number;
  efforts: StandardEffort[];
  input: PlanInputModality[];
}

// OMP declares these wire strings as a const enum, unavailable at runtime in extensions.
const CURATED_EFFORTS = ["low", "medium", "high", "xhigh", "max"] as StandardEffort[];

const CURATED_MODELS: readonly CuratedModel[] = [
  {
    id: "gpt-6.3-astra",
    name: "GPT-6.3-Astra",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6.2-astra",
    name: "GPT-6.2-Astra",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6.2-sol",
    name: "GPT-6.2-Sol",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6.1-terra",
    name: "GPT-6.1-Terra",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6.1-sol",
    name: "GPT-6.1-Sol",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6-astra",
    name: "GPT-6-Astra",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6-sol",
    name: "GPT-6-Sol",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-6-luna",
    name: "GPT-6-Luna",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
  {
    id: "gpt-5.6-luna",
    name: "GPT-5.6-Luna",
    contextWindow: 272_000,
    maxContextWindow: 872_000,
    maxTokens: 128_000,
    efforts: CURATED_EFFORTS,
    input: ["text", "image"],
  },
];

const CURATED_BY_ID: Record<string, CuratedModel> = {};
for (const model of CURATED_MODELS) CURATED_BY_ID[model.id] = model;

const NON_CHAT_ID = /(?:embedding|tts|whisper|dall-e|moderation|transcribe|realtime|audio|image|sora|search|computer-use|deep-research)/i;
const CHAT_ID_PREFIX = /^(?:gpt-|o[1-9](?:-|$)|codex|chatgpt-)/i;
const REASONING_ID_PREFIX = /^(?:gpt-(?:[5-9]|\d{2,})(?:[._-]|$)|o[1-9](?:-|$)|codex)/i;

// OMP's `thinking.efforts` schema accepts minimal/low/medium/high/xhigh/max/persistent,
// but `persistent` is rejected by OMP's openai-responses request path; `ultra` is not
// an OMP effort at all. Keep only the intersection that works cleanly at runtime.
const EFFORT_RANK: Record<StandardEffort, number> = {
  minimal: 0,
  low: 1,
  medium: 2,
  high: 3,
  xhigh: 4,
  max: 5,
};

/**
 * The transport destination is always the official API. OPENAI_BASE_URL is
 * deliberately ignored so a bearer token can never be redirected.
 */
export function planBaseUrl(): string {
  return PLAN_BASE_URL;
}

export function zeroCost(): PlanModelCost {
  return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function positiveNumber(rec: Record<string, unknown>, keys: string[]): number | undefined {
  for (const key of keys) {
    const value = rec[key];
    if (typeof value === "number" && Number.isFinite(value) && value > 0) return Math.floor(value);
    if (typeof value === "string" && value.trim() !== "") {
      const parsed = Number(value);
      if (Number.isFinite(parsed) && parsed > 0) return Math.floor(parsed);
    }
  }
  return undefined;
}

function parseReasoningLevels(entry: Record<string, unknown> | undefined): { present: boolean; efforts: StandardEffort[] } {
  const levels = entry?.supported_reasoning_levels;
  if (levels === undefined || levels === null || !Array.isArray(levels)) {
    return { present: false, efforts: [] };
  }
  const seen = new Set<StandardEffort>();
  for (const level of levels) {
    const record = asRecord(level);
    const raw = record ? record.effort : level;
    if (typeof raw !== "string") continue;
    const effort = raw.trim().toLowerCase();
    if (Object.hasOwn(EFFORT_RANK, effort)) seen.add(effort as StandardEffort);
  }
  return { present: true, efforts: [...seen].sort((a, b) => EFFORT_RANK[a] - EFFORT_RANK[b]) };
}

function titleFromId(id: string): string {
  return id
    .split(/[-_]/)
    .filter(Boolean)
    .map((part) => (/^gpt$/i.test(part) ? "GPT" : /^o\d$/i.test(part) ? part.toLowerCase() : part.length <= 3 && /^[a-z]+$/i.test(part) ? part.toUpperCase() : `${part[0]?.toUpperCase() ?? ""}${part.slice(1)}`))
    .join(" ");
}

function modelFromId(id: string, entry?: Record<string, unknown>): PlanModelConfig {
  const curated = Object.hasOwn(CURATED_BY_ID, id) ? CURATED_BY_ID[id] : undefined;
  const isChat = curated !== undefined || (CHAT_ID_PREFIX.test(id) && !NON_CHAT_ID.test(id));
  const levels = parseReasoningLevels(entry);
  const baseReasoning = curated !== undefined || (isChat && REASONING_ID_PREFIX.test(id) && !/chat-latest/i.test(id));
  const reasoning = levels.present ? levels.efforts.length > 0 : baseReasoning;
  const defaultEfforts =
    curated?.efforts ??
    (baseReasoning
      ? /(^|-)o[1-9](-|$)/.test(id)
        ? ["minimal", "low", "medium", "high", "xhigh"] as StandardEffort[]
        : ["low", "medium", "high", "xhigh"] as StandardEffort[]
      : undefined);
  const efforts = levels.present ? (levels.efforts.length > 0 ? levels.efforts : undefined) : defaultEfforts;
  const entryContextWindow = entry
    ? positiveNumber(entry, ["context_window", "context_length", "max_context_length", "contextWindow"])
    : undefined;
  const contextWindow = entryContextWindow ?? curated?.contextWindow ?? 272_000;
  const entryMaxContextWindow = entry ? positiveNumber(entry, ["max_context_window", "maxContextWindow"]) : undefined;
  const rawMaxContextWindow = entryMaxContextWindow ?? curated?.maxContextWindow;
  const maxContextWindow =
    rawMaxContextWindow !== undefined && rawMaxContextWindow > contextWindow ? rawMaxContextWindow : undefined;
  const maxTokens =
    (entry ? positiveNumber(entry, ["max_output_tokens", "max_completion_tokens", "max_output", "maxTokens"]) : undefined) ??
    curated?.maxTokens ??
    (reasoning || baseReasoning ? 128_000 : 64_000);
  let input: PlanInputModality[] = curated?.input ?? (/^gpt-/i.test(id) ? ["text", "image"] : ["text"]);
  const modalities = entry?.input_modalities ?? entry?.modalities;
  if (Array.isArray(modalities) && modalities.length > 0) {
    const values = modalities.filter((item): item is string => typeof item === "string");
    const hasImage = values.some((item) => /image|vision/i.test(item));
    const hasAudio = values.some((item) => /audio/i.test(item));
    input = ["text", ...(hasImage ? ["image" as const] : []), ...(hasAudio ? ["audio" as const] : [])];
  }
  const entryName =
    typeof entry?.display_name === "string" && entry.display_name.trim()
      ? entry.display_name.trim()
      : typeof entry?.name === "string" && entry.name.trim()
        ? entry.name.trim()
        : undefined;
  const name = entryName ?? curated?.name ?? titleFromId(id);
  return {
    id,
    name,
    api: "openai-responses",
    baseUrl: PLAN_BASE_URL,
    reasoning,
    ...(reasoning && efforts && efforts.length > 0 ? { thinking: { mode: "effort" as const, efforts } } : {}),
    input,
    cost: zeroCost(),
    contextWindow,
    ...(maxContextWindow !== undefined ? { maxContextWindow } : {}),
    maxTokens,
    preferWebsockets: false,
    remoteCompaction: { enabled: false },
  };
}

/** Curated fallback catalog, always available offline. */
export function curatedFallbackModels(): PlanModelConfig[] {
  return CURATED_MODELS.map((model) => modelFromId(model.id));
}

/**
 * Filter and map one `/v1/models` entry. Only rows with strict
 * `visibility: "list"` are eligible (absent or any other value is excluded);
 * rows with `supported_in_api: false` and non-chat model families are ignored.
 */
export function modelFromApiEntry(raw: unknown): PlanModelConfig | undefined {
  const entry = asRecord(raw);
  if (!entry) return undefined;
  const rawId =
    typeof entry.slug === "string" && entry.slug.trim()
      ? entry.slug
      : typeof entry.id === "string"
        ? entry.id
        : "";
  const id = rawId.trim();
  if (!id || id.length > 200) return undefined;
  if (entry.visibility !== "list") return undefined;
  if (entry.supported_in_api === false) return undefined;
  if (!CHAT_ID_PREFIX.test(id) || NON_CHAT_ID.test(id)) return undefined;
  return modelFromId(id, entry);
}

export interface FetchModelsOptions {
  fetch?: typeof fetch;
  baseUrl?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

function combineSignals(signal: AbortSignal | undefined, timeoutMs: number): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("model discovery timed out")), timeoutMs);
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

interface DiscoveryOutcome {
  models: PlanModelConfig[];
  metadata: ModelDiscoveryMetadata;
}

let lastModelDiscovery: ModelDiscoveryMetadata | undefined;

function cloneDiscoveryMetadata(metadata: ModelDiscoveryMetadata): ModelDiscoveryMetadata {
  return { ...metadata, modelIds: [...metadata.modelIds] };
}

export function getLastModelDiscovery(): ModelDiscoveryMetadata | undefined {
  return lastModelDiscovery ? cloneDiscoveryMetadata(lastModelDiscovery) : undefined;
}

function fallbackOutcome(reason: { status?: number; lastError?: string } = {}): DiscoveryOutcome {
  const models = curatedFallbackModels();
  return {
    models,
    metadata: {
      source: "fallback",
      count: models.length,
      modelIds: models.map((model) => model.id),
      ...(reason.status !== undefined ? { status: reason.status } : {}),
      ...(reason.lastError ? { lastError: reason.lastError } : {}),
    },
  };
}

/** Extract a bounded, token-redacted reason from an error response body. */
export function safeDiscoveryError(text: string, accessToken: string): string | undefined {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  let detail = trimmed;
  try {
    const parsed = asRecord(JSON.parse(trimmed));
    const nested = asRecord(parsed?.error);
    const candidates: unknown[] = [
      nested?.message,
      nested?.code,
      parsed?.detail,
      parsed?.message,
      typeof parsed?.error === "string" ? parsed.error : undefined,
    ];
    for (const candidate of candidates) {
      if (typeof candidate === "string" && candidate.trim()) {
        detail = candidate.trim();
        break;
      }
    }
  } catch {
    // Plain-text response; keep the trimmed body.
  }
  detail = redactSecrets(detail, { accessToken });
  return detail.length > 240 ? `${detail.slice(0, 237)}...` : detail;
}

async function discoverPlanModels(accessToken: string, options: FetchModelsOptions): Promise<DiscoveryOutcome> {
  const baseUrl = (options.baseUrl ?? planBaseUrl()).replace(/\/+$/, "");
  const fetchImpl = options.fetch ?? fetch;
  const { signal, cleanup } = combineSignals(options.signal, options.timeoutMs ?? DISCOVERY_TIMEOUT_MS);
  try {
    const response = await fetchImpl(`${baseUrl}/models`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${accessToken}`,
      },
      signal,
    });
    if (!response.ok) {
      let bodyText = "";
      try {
        bodyText = await response.text();
      } catch {
        // Status alone still explains the fallback.
      }
      const detail = safeDiscoveryError(bodyText, accessToken) ?? (response.statusText.trim() || undefined);
      return fallbackOutcome({
        status: response.status,
        ...(detail ? { lastError: detail } : {}),
      });
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      return fallbackOutcome({ status: response.status, lastError: "invalid JSON in /v1/models response" });
    }
    const rec = asRecord(body);
    const data: unknown[] = Array.isArray(body)
      ? body
      : Array.isArray(rec?.models)
        ? (rec.models as unknown[])
        : Array.isArray(rec?.data)
          ? (rec.data as unknown[])
          : [];
    const seen = new Set<string>();
    const rows: Array<{ model: PlanModelConfig; priority?: number; index: number }> = [];
    for (const item of data) {
      const model = modelFromApiEntry(item);
      if (!model || seen.has(model.id)) continue;
      seen.add(model.id);
      const entry = asRecord(item);
      const rawPriority = entry?.priority;
      const priority =
        typeof rawPriority === "number" && Number.isFinite(rawPriority) ? rawPriority : undefined;
      rows.push({
        model,
        ...(priority !== undefined ? { priority } : {}),
        index: rows.length,
      });
    }
    if (rows.some((row) => row.priority !== undefined)) {
      rows.sort((a, b) => {
        if (a.priority === undefined && b.priority === undefined) return a.index - b.index;
        if (a.priority === undefined) return 1;
        if (b.priority === undefined) return -1;
        if (a.priority !== b.priority) return a.priority - b.priority;
        return a.index - b.index;
      });
    }
    const models = rows.map((row) => row.model);
    if (models.length === 0) {
      return fallbackOutcome({
        status: response.status,
        lastError:
          data.length > 0
            ? "no chat models with visibility=list in /v1/models"
            : "/v1/models returned no data",
      });
    }
    return {
      models,
      metadata: {
        source: "live",
        count: models.length,
        modelIds: models.map((model) => model.id),
        status: response.status,
      },
    };
  } catch (error) {
    const reason = signal.aborted
      ? signal.reason instanceof Error
        ? signal.reason.message
        : "request aborted"
      : error instanceof Error
        ? error.message
        : String(error);
    const detail = safeDiscoveryError(reason, accessToken);
    return fallbackOutcome({ lastError: `request failed: ${detail ?? "unknown error"}` });
  } finally {
    cleanup();
  }
}

/** Fetch live models; any failure falls back to the curated catalog. */
export async function fetchPlanModels(accessToken: string, options: FetchModelsOptions = {}): Promise<PlanModelConfig[]> {
  const outcome = await discoverPlanModels(accessToken, options);
  lastModelDiscovery = cloneDiscoveryMetadata(outcome.metadata);
  return outcome.models;
}

interface ModelCacheEntry {
  expiresAt: number;
  models: PlanModelConfig[];
  metadata: ModelDiscoveryMetadata;
}

const modelCache = new Map<string, ModelCacheEntry>();

/** SHA-256 fingerprint of the (normalized base URL, access token) tuple. */
function modelCacheKey(normalizedBaseUrl: string, accessToken: string): string {
  return createHash("sha256")
    .update(JSON.stringify([normalizedBaseUrl, accessToken]))
    .digest("hex");
}

function pruneExpiredModelCache(now: number): void {
  for (const [key, entry] of modelCache) {
    if (entry.expiresAt <= now) modelCache.delete(key);
  }
}

function clonePlanModel(model: PlanModelConfig): PlanModelConfig {
  return {
    ...model,
    ...(model.thinking
      ? { thinking: { mode: model.thinking.mode, efforts: [...model.thinking.efforts] } }
      : {}),
    input: [...model.input],
    cost: { ...model.cost },
    remoteCompaction: { ...model.remoteCompaction },
  };
}

export function clearPlanModelCache(): void {
  modelCache.clear();
  lastModelDiscovery = undefined;
}

/** Record that the latest discovery used the curated fallback (e.g. no token). */
export function recordModelDiscoveryFallback(lastError?: string): void {
  const fallback = curatedFallbackModels();
  lastModelDiscovery = {
    source: "fallback",
    count: fallback.length,
    modelIds: fallback.map((model) => model.id),
    ...(lastError ? { lastError } : {}),
  };
}

export interface ListPlanModelsOptions extends FetchModelsOptions {
  forceRefresh?: boolean;
  cache?: boolean;
}

/**
 * Cached live discovery used by the provider's fetchDynamicModels hook.
 * Only successful live `/v1/models` results are cached in a Map keyed by a
 * SHA-256 fingerprint of (normalized base URL, access token); failures return
 * the curated fallback and stay uncached so the next call retries immediately.
 */
export async function listPlanModels(accessToken: string, options: ListPlanModelsOptions = {}): Promise<PlanModelConfig[]> {
  const useCache = options.cache ?? (options.baseUrl === undefined && options.fetch === undefined);
  const normalizedBaseUrl = (options.baseUrl ?? planBaseUrl()).trim().replace(/\/+$/, "");
  const key = modelCacheKey(normalizedBaseUrl, accessToken);
  const now = Date.now();
  if (useCache) pruneExpiredModelCache(now);
  if (useCache && !options.forceRefresh) {
    const cached = modelCache.get(key);
    if (cached && cached.expiresAt > now) {
      lastModelDiscovery = cloneDiscoveryMetadata(cached.metadata);
      return cached.models.map(clonePlanModel);
    }
  }
  const outcome = await discoverPlanModels(accessToken, options);
  lastModelDiscovery = cloneDiscoveryMetadata(outcome.metadata);
  if (useCache) {
    const writeTime = Date.now();
    pruneExpiredModelCache(writeTime);
    if (outcome.metadata.source === "live") {
      const models = outcome.models.map(clonePlanModel);
      modelCache.set(key, {
        expiresAt: writeTime + MODELS_CACHE_TTL_MS,
        models,
        metadata: cloneDiscoveryMetadata(outcome.metadata),
      });
      return models.map(clonePlanModel);
    }
    modelCache.delete(key);
  }
  return outcome.models;
}

