import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DisabledCredentialSummary, OAuthCredential, StoredAuthCredential } from "@oh-my-pi/pi-ai";
import {
  authFilePath, getOrCreateHostId, migrateLegacyStore, persistPendingClient, readStore,
  registrationOf, writeStoreAtomic, type MigrationCredentials,
} from "../src/storage.js";
import { SIWC_SCOPE } from "../src/protocol.js";

const hostId = "urn:uuid:11111111-1111-4111-8111-111111111111";
const pendingClient = { clientId: "oaiapp_pending", issuedAt: 42 };
let previous: string | undefined;
let dir: string;

beforeEach(async () => {
  previous = process.env.PI_CODING_AGENT_DIR;
  dir = await fs.mkdtemp(join(tmpdir(), "omp-chatgpt-migration-"));
  process.env.PI_CODING_AGENT_DIR = dir;
});

afterEach(async () => {
  if (previous === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = previous;
  await fs.rm(dir, { recursive: true, force: true });
});

function legacy(clientId: string) {
  return {
    sub: "user:1", clientId, email: "same@example.com", planUsageEnabled: true, scope: SIWC_SCOPE,
    accessToken: `legacy-access-${clientId}`, refreshToken: `legacy-refresh-${clientId}`,
    idToken: "legacy-id", expiresAt: 9_999_999_999_999, createdAt: 1, updatedAt: 2,
  };
}

async function writeLegacy(accounts: unknown[]) {
  const text = JSON.stringify({
    version: 1, hostId, accounts, active: { sub: "user:1", clientId: "oaiapp_one" },
    pendingClient: { ...pendingClient, extra: "secret" }, endpoints: { issuer: "https://example.com" },
  });
  await fs.writeFile(authFilePath(), text);
  return text;
}

const fresh = {
  type: "oauth" as const, accountId: "user:1:oaiapp_one", email: "current@example.com",
  access: "new-access", refresh: "new-refresh", expires: 100, scope: SIWC_SCOPE, authorizedAt: 25,
};

type TestOAuthCredential = OAuthCredential & {
  sub?: string;
  clientId?: string;
  scope?: string;
  planUsageEnabled?: boolean;
};

// Model only the four operations required by migration; native SQLite is exercised in siwc.test.ts.
function pool(initial: TestOAuthCredential[] = [], disabled: DisabledCredentialSummary[] = []) {
  const rows: StoredAuthCredential[] = [];
  const writes: TestOAuthCredential[] = [];
  const credentials: MigrationCredentials = {
    async reload() {
      if (!rows.length) initial.forEach((credential, id) => rows.push({ id, provider: "chatgpt", credential, disabledCause: null }));
    },
    list(provider) { return rows.filter(row => row.provider === provider); },
    async listDisabled(provider) { return disabled.filter(row => row.provider === provider); },
    async upsert(provider, credential) {
      if (credential.type !== "oauth") throw new Error("Expected OAuth");
      writes.push(credential);
      const existing = rows.find(row => row.credential.type === "oauth" && row.credential.accountId === credential.accountId);
      // OMP may keep the previous snapshot on a custom-metadata-only change.
      if (!existing) rows.push({ id: rows.length, provider, credential, disabledCause: null });
      return [];
    },
  };
  return { credentials, writes, rows };
}

describe("0.1.0 migration", () => {
  test("preserves fresher SQLite credentials, backfills only registration fields and imports missing workspaces once", async () => {
    const full = { ...fresh, accountId: "user:1:oaiapp_two", sub: "user:1", clientId: "oaiapp_two" };
    const alternate = { ...fresh, accountId: "old-format", sub: "user:1", clientId: "oaiapp_three" };
    const { credentials, writes } = pool([fresh, full, alternate]);
    await writeLegacy([legacy("oaiapp_one"), legacy("oaiapp_two"), legacy("oaiapp_three"), legacy("oaiapp_four")]);
    await migrateLegacyStore(credentials);
    await migrateLegacyStore(credentials);
    expect(writes).toEqual([
      { ...fresh, sub: "user:1", clientId: "oaiapp_one" },
      {
        type: "oauth", accountId: "user:1:oaiapp_four", sub: "user:1", clientId: "oaiapp_four",
        email: "same@example.com", scope: SIWC_SCOPE, planUsageEnabled: true, expires: 9_999_999_999_999,
        access: "legacy-access-oaiapp_four", refresh: "legacy-refresh-oaiapp_four",
      },
    ]);
    expect(JSON.parse(await fs.readFile(authFilePath(), "utf8"))).toEqual({ version: 2, hostId, pendingClient });
    if (process.platform !== "win32") expect((await fs.stat(authFilePath())).mode & 0o777).toBe(0o600);
  });

  test("skips broker sentinels, signed-out or dead grants and tombstones without excluding sibling workspaces", async () => {
    const deleted = { id: 2, provider: "chatgpt", type: "oauth" as const, cause: "deleted by user", email: "same@example.com" };
    const { credentials, writes } = pool([{ ...fresh, refresh: "__remote__" }], [
      { ...deleted, accountId: "user:1:oaiapp_removed" },
      { ...deleted, id: 3, email: "DELETED@example.com" },
      { ...deleted, id: 4, type: "api_key" },
    ]);
    await writeLegacy([
      legacy("oaiapp_one"), legacy("oaiapp_removed"), { ...legacy("oaiapp_old"), email: "deleted@example.com" },
      { ...legacy("oaiapp_signed_out"), signedOutAt: 5 }, { ...legacy("oaiapp_dead"), needsReauth: true },
      { ...legacy("oaiapp_no_refresh"), refreshToken: undefined }, legacy("oaiapp_valid"),
    ]);
    await migrateLegacyStore(credentials);
    expect(writes.map(row => row.accountId)).toEqual(["user:1:oaiapp_valid"]);
    expect(await readStore()).toEqual({ version: 2, hostId, pendingClient });
  });

  test("keeps v1 intact on partial failure, then resumes without reimporting successful rows", async () => {
    const original = await writeLegacy([legacy("oaiapp_a"), legacy("oaiapp_b")]);
    const { credentials, writes } = pool();
    const failing: MigrationCredentials = {
      ...credentials,
      async upsert(provider, credential) {
        if (writes.length) throw new Error("keychain locked");
        return credentials.upsert(provider, credential);
      },
    };
    await expect(migrateLegacyStore(failing)).rejects.toThrow("keychain locked");
    expect(await fs.readFile(authFilePath(), "utf8")).toBe(original);
    await migrateLegacyStore(credentials);
    expect(writes.map(row => row.refresh)).toEqual(["legacy-refresh-oaiapp_a", "legacy-refresh-oaiapp_b"]);
    expect(JSON.parse(await fs.readFile(authFilePath(), "utf8"))).toEqual({ version: 2, hostId, pendingClient });
  });

  for (const method of ["reload", "listDisabled"] as const) {
    test(`retains v1 if ${method} fails`, async () => {
      const original = await writeLegacy([legacy("oaiapp_one")]);
      const { credentials, writes } = pool();
      credentials[method] = async () => { throw new Error("store unavailable"); };
      await expect(migrateLegacyStore(credentials)).rejects.toThrow("store unavailable");
      expect(await fs.readFile(authFilePath(), "utf8")).toBe(original);
      expect(writes).toEqual([]);
    });
  }

  test("guards unmigrated rows and only serializes allowlisted metadata", async () => {
    const original = await writeLegacy([legacy("oaiapp_one")]);
    await expect(getOrCreateHostId()).rejects.toThrow(/interactive OMP/);
    await expect(persistPendingClient("oaiapp_new")).rejects.toThrow(/interactive OMP/);
    expect(await fs.readFile(authFilePath(), "utf8")).toBe(original);
    await migrateLegacyStore(pool().credentials);
    const polluted = { version: 2 as const, hostId, pendingClient: { ...pendingClient, access: "secret" }, accounts: [legacy("oaiapp_one")] };
    await writeStoreAtomic(polluted);
    expect(JSON.parse(await fs.readFile(authFilePath(), "utf8"))).toEqual({ version: 2, hostId, pendingClient });
  });

  test("retries Windows rename failures and leaves no temporary files or locks", async () => {
    const failures = ["EPERM", "EACCES", "EBUSY"];
    const rename = fs.rename;
    fs.rename = async (from, to) => {
      if (String(to) === authFilePath() && failures.length) throw Object.assign(new Error("busy"), { code: failures.shift() });
      return rename(from, to);
    };
    try {
      const host = await getOrCreateHostId();
      expect((await readStore()).hostId).toBe(host);
    } finally {
      fs.rename = rename;
    }
    expect(failures).toEqual([]);
    expect(await fs.readdir(dir)).toEqual(["chatgpt-auth.json"]);
  });

  test("skips absent or already migrated metadata", async () => {
    const { credentials } = pool();
    await migrateLegacyStore(credentials);
    expect(await fs.readdir(dir)).toEqual([]);
    const compact = JSON.stringify({ version: 2, hostId });
    await fs.writeFile(authFilePath(), compact);
    await migrateLegacyStore(credentials);
    expect(await fs.readFile(authFilePath(), "utf8")).toBe(compact);
  });

  test("resolves cached composite identities without mixing registrations", () => {
    const registration = { sub: "user:1", clientId: "oaiapp_one" };
    expect(registrationOf(fresh)).toEqual(registration);
    expect(registrationOf({ ...fresh, sub: "user:1" })).toEqual(registration);
    expect(registrationOf({ ...fresh, clientId: "oaiapp_other" })).toBeUndefined();
    expect(registrationOf({ accountId: "incomplete" })).toBeUndefined();
  });
});
