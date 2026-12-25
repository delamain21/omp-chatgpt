/**
 * Metadata and migration storage for omp-chatgpt.
 *
 * State lives in the OMP agent directory resolved dynamically on every call
 * (PI_CODING_AGENT_DIR or ~/.omp/agent), never in a hardcoded user path:
 *
 *   chatgpt-auth.json   atomic, mode 0600 metadata sidecar (version 2)
 *   chatgpt-auth.json.lock   cross-process mutation lock
 *
 * Version 2 is intentionally tiny and strictly allowlisted: OMP owns all
 * credential/account rows, while this sidecar keeps only the stable host ID and
 * the last issued client registration (diagnostic metadata, never reused).
 *
 * Legacy version 1 files carried the account rows themselves. They are migrated
 * into OMP's credential store by {@link migrateLegacyStore}; until that succeeds
 * the legacy file is never overwritten.
 */

import { promises as fsp, type Stats } from "node:fs";
import type { FileHandle } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { randomBytes, randomUUID } from "node:crypto";
import type { CredentialsApi, OAuthCredential } from "@oh-my-pi/pi-ai";
import type { PlanCredential } from "./auth.js";
import { asRecord, isSafeClientId, nonEmptyString } from "./auth-common.js";
import { PLAN_PROVIDER_ID } from "./models.js";
import { DYNAMIC_CLIENT_ID } from "./protocol.js";

export const AUTH_FILE_NAME = "chatgpt-auth.json";
export const LOCK_SUFFIX = ".lock";

// OMP replaces refresh tokens with this marker in auth-broker client snapshots.
export const REMOTE_REFRESH_SENTINEL = "__remote__";

export interface PendingClient {
  clientId: string;
  issuedAt: number;
}

export interface AuthStore {
  version: 2;
  hostId: string;
  pendingClient?: PendingClient;
}

/**
 * Structural subset of OMP's `AuthStorage.credentials` used by migration:
 * synchronous `list(provider)`, async `listDisabled(provider)`, `reload()`,
 * and `upsert(provider, { type: "oauth", ... })`.
 */
export type MigrationCredentials = Pick<CredentialsApi, "list" | "listDisabled" | "reload" | "upsert">;

/** Legacy v1 account shape, read only to migrate it into OMP. */
interface LegacyStoredAccount {
  sub: string;
  clientId: string;
  email?: string;
  planUsageEnabled: boolean;
  scope?: string;
  accessToken?: string;
  refreshToken?: string;
  expiresAt: number;
  needsReauth?: boolean;
  signedOutAt?: number;
  updatedAt: number;
}

export function resolveStateDir(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.PI_CODING_AGENT_DIR?.trim();
  return configured && configured.length > 0 ? configured : path.join(os.homedir(), ".omp", "agent");
}

export function authFilePath(): string {
  return path.join(resolveStateDir(), AUTH_FILE_NAME);
}

export function authLockPath(): string {
  return `${authFilePath()}${LOCK_SUFFIX}`;
}

export function emptyStore(): AuthStore {
  return { version: 2, hostId: "" };
}

export function accountIdOf(sub: string, clientId: string): string {
  return `${sub}:${clientId}`;
}

export function isUrnUuid(value: unknown): value is string {
  return typeof value === "string" && /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

/**
 * Resolve the immutable `{ sub, clientId }` registration from explicit fields
 * or, for older cached rows that only carry the composite `${sub}:${clientId}`
 * account ID, from the last colon in that ID.
 */
export function registrationOf(credential: {
  sub?: string;
  clientId?: string;
  accountId?: string;
}): { sub: string; clientId: string } | undefined {
  const accountId = nonEmptyString(credential.accountId);
  const separator = accountId?.lastIndexOf(":") ?? -1;
  const composite = accountId && separator > 0;
  const sub = nonEmptyString(credential.sub) ?? (composite ? accountId.slice(0, separator) : undefined);
  const clientId = nonEmptyString(credential.clientId) ?? (composite ? accountId.slice(separator + 1) : undefined);
  if (!sub || !isSafeClientId(clientId) || clientId === DYNAMIC_CLIENT_ID) return undefined;
  if (composite && accountId !== accountIdOf(sub, clientId)) return undefined;
  return { sub, clientId };
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

const FS_RETRY_ATTEMPTS = 6;
const FS_RETRY_BASE_MS = 20;
const FS_RETRY_MAX_MS = 250;

function isRetryableFsError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "EPERM" || code === "EACCES" || code === "EBUSY";
}

function fsSleep(ms: number): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, ms);
  return promise;
}

async function retryFsOperation<T>(operation: () => Promise<T>): Promise<T> {
  let lastError: unknown;
  for (let attempt = 0; attempt < FS_RETRY_ATTEMPTS; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      if (!isRetryableFsError(error) || attempt === FS_RETRY_ATTEMPTS - 1) throw error;
      const base = Math.min(FS_RETRY_MAX_MS, FS_RETRY_BASE_MS * 2 ** attempt);
      await fsSleep(base + Math.floor(Math.random() * base));
    }
  }
  throw lastError;
}

function normalizeLegacyAccount(raw: unknown): LegacyStoredAccount | undefined {
  const rec = asRecord(raw);
  if (!rec) return undefined;
  const sub = nonEmptyString(rec.sub);
  const clientId = nonEmptyString(rec.clientId);
  if (!sub || !clientId) return undefined;
  const account: LegacyStoredAccount = {
    sub,
    clientId,
    planUsageEnabled: rec.planUsageEnabled === true,
    expiresAt: num(rec.expiresAt) ?? 0,
    updatedAt: num(rec.updatedAt) ?? 0,
  };
  if (typeof rec.email === "string" && rec.email.length > 0) account.email = rec.email;
  if (typeof rec.scope === "string") account.scope = rec.scope;
  if (typeof rec.accessToken === "string" && rec.accessToken.length > 0) account.accessToken = rec.accessToken;
  if (typeof rec.refreshToken === "string" && rec.refreshToken.length > 0) account.refreshToken = rec.refreshToken;
  if (rec.needsReauth === true) account.needsReauth = true;
  const signedOutAt = num(rec.signedOutAt);
  if (signedOutAt !== undefined) account.signedOutAt = signedOutAt;
  return account;
}

/**
 * Strict allowlist for version 2 metadata: only version, a valid host ID, and
 * a valid pending client survive. Legacy account rows/endpoints/active fields
 * and any unknown properties are dropped.
 */
function normalizeStore(raw: unknown): AuthStore {
  const rec = asRecord(raw);
  if (!rec) return emptyStore();
  const store: AuthStore = {
    version: 2,
    hostId: isUrnUuid(rec.hostId) ? rec.hostId : "",
  };
  const pending = asRecord(rec.pendingClient);
  if (pending) {
    const clientId = nonEmptyString(pending.clientId);
    if (isSafeClientId(clientId) && clientId !== DYNAMIC_CLIENT_ID) {
      store.pendingClient = { clientId, issuedAt: num(pending.issuedAt) ?? 0 };
    }
  }
  return store;
}

interface RawAuthFile {
  /** Version 2 projection of whatever metadata is on disk. */
  store: AuthStore;
  /** Valid legacy v1 account rows; empty for v2/missing files. */
  legacyAccounts: LegacyStoredAccount[];
  legacy: boolean;
}

async function readRawAuthFile(): Promise<RawAuthFile> {
  const file = authFilePath();
  let text: string;
  try {
    text = await retryFsOperation(() => fsp.readFile(file, "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    text = "";
  }
  if (!text.trim()) return { store: emptyStore(), legacyAccounts: [], legacy: false };
  let rec: Record<string, unknown> | undefined;
  try {
    rec = asRecord(JSON.parse(text));
  } catch {
    // JSON parser diagnostics can include raw credential bytes.
    throw new Error(`Invalid JSON in ${AUTH_FILE_NAME}.`);
  }
  if (!rec || (rec.version !== 1 && rec.version !== 2)) {
    throw new Error(`Unsupported ${AUTH_FILE_NAME} format.`);
  }
  const legacyAccounts: LegacyStoredAccount[] = [];
  if (rec.version === 1) {
    if (!Array.isArray(rec.accounts)) throw new Error(`Missing account list in ${AUTH_FILE_NAME}.`);
    for (const item of rec.accounts) {
      const account = normalizeLegacyAccount(item);
      if (!account || !registrationOf(account)) throw new Error(`Invalid registration in ${AUTH_FILE_NAME}.`);
      legacyAccounts.push(account);
    }
  }
  return { store: normalizeStore(rec), legacyAccounts, legacy: rec.version === 1 };
}

/** Read the v2 metadata store. Missing file returns an empty store; corrupt JSON throws. */
export async function readStore(): Promise<AuthStore> {
  return (await readRawAuthFile()).store;
}

export class LegacyStoreMigrationRequiredError extends Error {
  readonly code = "LEGACY_STORE_MIGRATION_REQUIRED";

  constructor() {
    super(
      "Legacy ChatGPT accounts are still stored in chatgpt-auth.json and have not been migrated into OMP. " +
        "Start interactive OMP once to migrate them before updating the ChatGPT credential store.",
    );
    this.name = "LegacyStoreMigrationRequiredError";
  }
}

async function writeStoreAtomicInternal(store: AuthStore, allowLegacyOverwrite: boolean): Promise<void> {
  if (!allowLegacyOverwrite) {
    const current = await readRawAuthFile();
    if (current.legacyAccounts.length) throw new LegacyStoreMigrationRequiredError();
  }
  const normalized = normalizeStore(store);
  const file = authFilePath();
  const dir = path.dirname(file);
  await fsp.mkdir(dir, { recursive: true });
  const temp = path.join(dir, `.${AUTH_FILE_NAME}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const payload = `${JSON.stringify(normalized, null, 2)}\n`;
  let handle: FileHandle | undefined;
  try {
    handle = await fsp.open(temp, "wx", 0o600);
    await handle.writeFile(payload, "utf8");
    await handle.sync();
    await handle.close();
    handle = undefined;
    try {
      await fsp.chmod(temp, 0o600);
    } catch {
      // Windows does not map POSIX permission bits; the file was created with the process ACL.
    }
    await retryFsOperation(() => fsp.rename(temp, file));
    try {
      await fsp.chmod(file, 0o600);
    } catch {
      // best effort
    }
  } catch (error) {
    if (handle) {
      try {
        await handle.close();
      } catch {
        // ignore
      }
    }
    try {
      await fsp.unlink(temp);
    } catch {
      // ignore
    }
    throw error;
  }
}

/**
 * Atomically write the v2 metadata store with mode 0600 (temp file + fsync +
 * rename). Throws {@link LegacyStoreMigrationRequiredError} instead of
 * overwriting a v1 file that still contains unmigrated accounts.
 */
export async function writeStoreAtomic(store: AuthStore): Promise<void> {
  await writeStoreAtomicInternal(store, false);
}

function processAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

interface LockOwner {
  pid?: number;
  hostname?: string;
  token?: string;
  createdAt?: number;
}

async function tryReclaimStaleLock(lockPath: string, staleMs: number): Promise<boolean> {
  let before: Stats;
  let raw: string;
  let snapshotHandle: FileHandle | undefined;
  try {
    snapshotHandle = await fsp.open(lockPath, "r");
    before = await snapshotHandle.stat();
    raw = await snapshotHandle.readFile("utf8");
  } catch {
    return false;
  } finally {
    if (snapshotHandle) {
      try {
        await snapshotHandle.close();
      } catch {
        // ignore close failure
      }
    }
  }
  // Decide staleness from the snapshot we are about to rename; a fresh lock
  // replaced between the initial EEXIST and this read must not be reclaimed.
  const age = Date.now() - before.mtimeMs;
  let stale = age > staleMs;
  if (!stale) {
    let owner: LockOwner | undefined;
    try {
      owner = JSON.parse(raw) as LockOwner;
    } catch {
      owner = undefined;
    }
    stale =
      owner !== undefined &&
      owner.hostname === os.hostname() &&
      typeof owner.pid === "number" &&
      age > 2_000 &&
      !processAlive(owner.pid);
  }
  if (!stale) return false;
  const tombstone = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
  try {
    await fsp.rename(lockPath, tombstone);
  } catch {
    return false;
  }
  try {
    const after = await retryFsOperation(() => fsp.stat(tombstone));
    const afterRaw = await retryFsOperation(() => fsp.readFile(tombstone, "utf8"));
    if (after.mtimeMs !== before.mtimeMs || afterRaw !== raw) {
      try {
        await retryFsOperation(() => fsp.link(tombstone, lockPath));
        await retryFsOperation(() => fsp.unlink(tombstone));
      } catch (linkError) {
        if ((linkError as NodeJS.ErrnoException).code === "EEXIST") {
          try {
            await retryFsOperation(() => fsp.unlink(tombstone));
          } catch {
            // best-effort cleanup; never overwrite a live lock
          }
        }
      }
      return false;
    }
    await retryFsOperation(() => fsp.unlink(tombstone));
    return true;
  } catch {
    // Do not unlink the tombstone: stat/readFile may have failed before we
    // verified that the renamed inode is still the stale lock we snapshotted.
    return false;
  }
}

export interface LockOptions {
  timeoutMs?: number;
  staleMs?: number;
  pollMs?: number;
}

/**
 * Cross-process exclusive lock around credential mutations. Stale locks are
 * recovered; acquisition is bounded by timeoutMs.
 */
export async function withAuthLock<T>(fn: () => Promise<T>, options: LockOptions = {}): Promise<T> {
  const lockPath = authLockPath();
  await fsp.mkdir(path.dirname(lockPath), { recursive: true });
  const token = randomBytes(16).toString("hex");
  const timeoutMs = options.timeoutMs ?? 30_000;
  const staleMs = options.staleMs ?? 60_000;
  const pollMs = options.pollMs ?? 25;
  const deadline = Date.now() + timeoutMs;
  let acquired = false;
  while (!acquired) {
    let created = false;
    try {
      const handle = await fsp.open(lockPath, "wx", 0o600);
      created = true;
      try {
        await handle.writeFile(
          JSON.stringify({ pid: process.pid, hostname: os.hostname(), token, createdAt: Date.now() }),
          "utf8",
        );
      } finally {
        await handle.close();
      }
      acquired = true;
    } catch (error) {
      if (created) {
        try {
          await fsp.unlink(lockPath);
        } catch {
          // best effort: avoid leaving an empty lock after a failed write
        }
        throw error;
      }
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "EEXIST") throw error;
      if (Date.now() >= deadline) {
        throw new Error(
          `Timed out waiting for the ChatGPT credential lock (${lockPath}). Another OMP process may be migrating accounts; try again.`,
        );
      }
      if (await tryReclaimStaleLock(lockPath, staleMs)) continue;
      // Another waiter recovered/replaced it or it is still live; yield before retrying.
      await fsSleep(pollMs + Math.floor(Math.random() * pollMs));
    }
  }
  try {
    return await fn();
  } finally {
    try {
      const raw = await fsp.readFile(lockPath, "utf8");
      const parsed = JSON.parse(raw) as LockOwner;
      if (parsed.token === token) await fsp.unlink(lockPath);
    } catch {
      // lock already gone or reclaimed
    }
  }
}

/**
 * Generate once per machine and persist as urn:uuid:<uuidv4>. Reused on every
 * authorization request and preserved across logout and migration.
 */
export async function getOrCreateHostId(): Promise<string> {
  return withAuthLock(async () => {
    const { store, legacyAccounts } = await readRawAuthFile();
    if (legacyAccounts.length) throw new LegacyStoreMigrationRequiredError();
    if (isUrnUuid(store.hostId)) return store.hostId;
    const hostId = `urn:uuid:${randomUUID()}`;
    store.hostId = hostId;
    await writeStoreAtomic(store);
    return hostId;
  });
}

/**
 * Diagnostically remember the last client registration issued by the server.
 * Unlike version 1's pendingClient, this is never reused for authorization.
 */
export async function persistPendingClient(clientId: string): Promise<void> {
  const value = nonEmptyString(clientId);
  if (!value) return;
  await withAuthLock(async () => {
    const store = await readStore();
    store.pendingClient = { clientId: value, issuedAt: Date.now() };
    await writeStoreAtomic(store);
  });
}

function dedupeLegacyAccounts(accounts: LegacyStoredAccount[]): LegacyStoredAccount[] {
  const byAccountId = new Map<string, LegacyStoredAccount>();
  for (const account of accounts) {
    const id = accountIdOf(account.sub, account.clientId);
    const existing = byAccountId.get(id);
    if (!existing || account.updatedAt >= existing.updatedAt) byAccountId.set(id, account);
  }
  return [...byAccountId.values()];
}

/** Import only absent registrations. Never merge v1 token bytes into a live OMP row. */
export async function migrateLegacyStore(credentials: MigrationCredentials): Promise<void> {
  if (!(await readRawAuthFile()).legacy) return;
  await withAuthLock(async () => {
    const raw = await readRawAuthFile();
    if (!raw.legacy) return;
    await credentials.reload();
    const disabled = await credentials.listDisabled(PLAN_PROVIDER_ID);
    for (const legacy of dedupeLegacyAccounts(raw.legacyAccounts)) {
      const accountId = accountIdOf(legacy.sub, legacy.clientId);
      const existing = credentials.list(PLAN_PROVIDER_ID).find(({ credential }) => {
        if (credential.type !== "oauth") return false;
        if (credential.accountId === accountId) return true;
        const registration = registrationOf(credential);
        return registration?.sub === legacy.sub && registration.clientId === legacy.clientId;
      })?.credential;

      if (existing?.type === "oauth") {
        const current: OAuthCredential & { sub?: string; clientId?: string } = existing;
        if (current.refresh === REMOTE_REFRESH_SENTINEL || (current.sub && current.clientId)) continue;
        const updated = { ...current, sub: current.sub || legacy.sub, clientId: current.clientId || legacy.clientId };
        await credentials.upsert(PLAN_PROVIDER_ID, updated);
        continue;
      }

      if (legacy.signedOutAt !== undefined || legacy.needsReauth || !legacy.refreshToken ||
          legacy.refreshToken === REMOTE_REFRESH_SENTINEL) continue;
      const deleted = disabled.some(row => row.type === "oauth" && (row.accountId
        ? row.accountId === accountId
        : !!legacy.email && row.email?.toLowerCase() === legacy.email.toLowerCase()));
      if (deleted) continue;
      const credential: PlanCredential & { type: "oauth" } = {
        type: "oauth",
        sub: legacy.sub,
        clientId: legacy.clientId,
        accountId,
        email: legacy.email,
        scope: legacy.scope ?? "",
        planUsageEnabled: legacy.planUsageEnabled,
        access: legacy.accessToken ?? "",
        refresh: legacy.refreshToken,
        expires: legacy.expiresAt,
      };
      await credentials.upsert(PLAN_PROVIDER_ID, credential);
    }
    // A failed upsert leaves v1 intact; retry sees previously imported rows above.
    await writeStoreAtomicInternal(raw.store, true);
  });
}
