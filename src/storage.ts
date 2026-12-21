/**
 * Credential and host identity storage for omp-chatgpt.
 *
 * State lives in the OMP agent directory resolved dynamically on every call
 * (PI_CODING_AGENT_DIR or ~/.omp/agent), never in a hardcoded user path:
 *
 *   chatgpt-auth.json   atomic, mode 0600 credential + host-ID store
 *   chatgpt-auth.json.lock   cross-process mutation lock
 *
 * Only Node/Bun built-ins are used.
 */

import { promises as fsp, type Stats } from "node:fs";
import type { FileHandle } from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { randomBytes, randomUUID } from "node:crypto";

export const AUTH_FILE_NAME = "chatgpt-auth.json";
export const LOCK_SUFFIX = ".lock";

export interface StoredEndpoints {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint: string;
  jwksUri: string;
}

export interface StoredAccount {
  sub: string;
  clientId: string;
  email?: string;
  planUsageEnabled: boolean;
  scope?: string;
  accessToken?: string;
  refreshToken?: string;
  idToken?: string;
  expiresAt: number;
  tokenType?: string;
  needsReauth?: boolean;
  signedOutAt?: number;
  createdAt: number;
  updatedAt: number;
}

export interface PendingClient {
  clientId: string;
  issuedAt: number;
}

export interface ActiveAccountRef {
  sub: string;
  clientId: string;
}

export interface AuthStore {
  version: 1;
  hostId: string;
  accounts: StoredAccount[];
  pendingClient?: PendingClient;
  active?: ActiveAccountRef;
  endpoints?: StoredEndpoints;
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
  return { version: 1, hostId: "", accounts: [] };
}

export function accountIdOf(sub: string, clientId: string): string {
  return `${sub}:${clientId}`;
}

export function isUrnUuid(value: unknown): value is string {
  return typeof value === "string" && /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function str(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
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

function normalizeAccount(raw: unknown): StoredAccount | undefined {
  const rec = asRecord(raw);
  if (!rec) return undefined;
  const sub = str(rec.sub);
  const clientId = str(rec.clientId);
  if (!sub || !clientId) return undefined;
  const account: StoredAccount = {
    sub,
    clientId,
    planUsageEnabled: rec.planUsageEnabled === true,
    expiresAt: num(rec.expiresAt) ?? 0,
    createdAt: num(rec.createdAt) ?? 0,
    updatedAt: num(rec.updatedAt) ?? 0,
  };
  if (typeof rec.email === "string" && rec.email.length > 0) account.email = rec.email;
  if (typeof rec.scope === "string") account.scope = rec.scope;
  if (typeof rec.accessToken === "string" && rec.accessToken.length > 0) account.accessToken = rec.accessToken;
  if (typeof rec.refreshToken === "string" && rec.refreshToken.length > 0) account.refreshToken = rec.refreshToken;
  if (typeof rec.idToken === "string" && rec.idToken.length > 0) account.idToken = rec.idToken;
  if (typeof rec.tokenType === "string" && rec.tokenType.length > 0) account.tokenType = rec.tokenType;
  if (rec.needsReauth === true) account.needsReauth = true;
  const signedOutAt = num(rec.signedOutAt);
  if (signedOutAt !== undefined) account.signedOutAt = signedOutAt;
  return account;
}

function validPersistedEndpoint(raw: unknown): string | undefined {
  const value = str(raw)?.trim();
  if (!value) return undefined;
  try {
    const url = new URL(value);
    const loopbackHttp =
      url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
    if (url.protocol !== "https:" && !loopbackHttp) return undefined;
    if (url.username || url.password) return undefined;
    return value;
  } catch {
    return undefined;
  }
}

function normalizeEndpoints(raw: unknown): StoredEndpoints | undefined {
  const rec = asRecord(raw);
  if (!rec) return undefined;
  const issuer = validPersistedEndpoint(rec.issuer);
  const authorizationEndpoint = validPersistedEndpoint(rec.authorizationEndpoint);
  const tokenEndpoint = validPersistedEndpoint(rec.tokenEndpoint);
  const revocationEndpoint = validPersistedEndpoint(rec.revocationEndpoint);
  const jwksUri = validPersistedEndpoint(rec.jwksUri);
  if (!issuer || !authorizationEndpoint || !tokenEndpoint || !revocationEndpoint || !jwksUri) return undefined;
  return { issuer, authorizationEndpoint, tokenEndpoint, revocationEndpoint, jwksUri };
}

function normalizeStore(raw: unknown): AuthStore {
  const rec = asRecord(raw);
  if (!rec) return emptyStore();
  const store: AuthStore = {
    version: 1,
    hostId: isUrnUuid(rec.hostId) ? rec.hostId : "",
    accounts: [],
  };
  if (Array.isArray(rec.accounts)) {
    for (const item of rec.accounts) {
      const account = normalizeAccount(item);
      if (account) store.accounts.push(account);
    }
  }
  const pending = asRecord(rec.pendingClient);
  if (pending && str(pending.clientId)) {
    store.pendingClient = { clientId: pending.clientId as string, issuedAt: num(pending.issuedAt) ?? 0 };
  }
  const active = asRecord(rec.active);
  if (active && str(active.sub) && str(active.clientId)) {
    store.active = { sub: active.sub as string, clientId: active.clientId as string };
  }
  const endpoints = normalizeEndpoints(rec.endpoints);
  if (endpoints) store.endpoints = endpoints;
  return store;
}

/** Read the store. Missing file returns an empty store; corrupt JSON throws. */
export async function readStore(): Promise<AuthStore> {
  let text: string;
  try {
    text = await retryFsOperation(() => fsp.readFile(authFilePath(), "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return emptyStore();
    throw error;
  }
  if (text.trim() === "") return emptyStore();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`ChatGPT credential store is corrupt (${authFilePath()}): ${(error as Error).message}`);
  }
  return normalizeStore(parsed);
}

/** Atomically write the store with mode 0600 (temp file + fsync + rename). */
export async function writeStoreAtomic(store: AuthStore): Promise<void> {
  const file = authFilePath();
  const dir = path.dirname(file);
  await fsp.mkdir(dir, { recursive: true });
  const temp = path.join(dir, `.${AUTH_FILE_NAME}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const payload = `${JSON.stringify(store, null, 2)}\n`;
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
          `Timed out waiting for the ChatGPT credential lock (${lockPath}). Another OMP process may be refreshing the token; try again.`,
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

export function findAccount(store: AuthStore, sub: string, clientId: string): StoredAccount | undefined {
  return store.accounts.find((account) => account.sub === sub && account.clientId === clientId);
}

export function upsertAccount(store: AuthStore, account: StoredAccount): void {
  const index = store.accounts.findIndex(
    (existing) => existing.sub === account.sub && existing.clientId === account.clientId,
  );
  if (index >= 0) store.accounts[index] = account;
  else store.accounts.push(account);
}

export function getActiveAccount(store: AuthStore): StoredAccount | undefined {
  if (store.active) {
    const active = findAccount(store, store.active.sub, store.active.clientId);
    if (active) return active;
  }
  if (store.accounts.length === 0) return undefined;
  return [...store.accounts].sort((a, b) => b.updatedAt - a.updatedAt)[0];
}

/**
 * Generate once per machine and persist as urn:uuid:<uuidv4>. Reused on every
 * authorization request and preserved across logout.
 */
export async function getOrCreateHostId(): Promise<string> {
  return withAuthLock(async () => {
    const store = await readStore();
    if (isUrnUuid(store.hostId)) return store.hostId;
    const hostId = `urn:uuid:${randomUUID()}`;
    store.hostId = hostId;
    await writeStoreAtomic(store);
    return hostId;
  });
}
