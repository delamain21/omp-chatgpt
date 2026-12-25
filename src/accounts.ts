import type { AuthStorage, OAuthCredential, OAuthLoginController } from "@oh-my-pi/pi-ai";
import {
  DEFAULT_REVOCATION_ENDPOINT,
  hasPlanUsageScope,
  revokeRefreshToken,
  type CredentialLike,
  type LoginCallbacks,
  type ReconsentTarget,
} from "./auth.js";
import { clearPlanModelCache, PLAN_PROVIDER_ID } from "./models.js";
import { registrationOf, REMOTE_REFRESH_SENTINEL } from "./storage.js";

export interface Account {
  id: number;
  credential: OAuthCredential & CredentialLike;
}

export function listAccounts(storage: AuthStorage): Account[] {
  const accounts: Account[] = [];
  for (const { id, credential } of storage.credentials.list(PLAN_PROVIDER_ID)) {
    if (credential.type === "oauth") accounts.push({ id, credential });
  }
  return accounts;
}

export function accountLabel({ id, credential }: Account): string {
  const registration = registrationOf(credential);
  const name = credential.email || registration?.sub || "ChatGPT";
  return `#${id} ${name}${registration ? ` (${registration.clientId})` : ""}`;
}

export function planEnabled(credential: CredentialLike): boolean {
  return hasPlanUsageScope(credential.scope) && credential.planUsageEnabled !== false;
}

export function formatPlanStatus(accounts: Account[]): string {
  if (!accounts.length) return "ChatGPT: not signed in — run /login chatgpt";
  const lines = [`ChatGPT accounts: ${accounts.length}`];
  for (const account of accounts) {
    const { credential } = account;
    const scope = planEnabled(credential) ? "plan usage enabled" : "missing chatgpt.tokens.use.direct — run /chatgpt reconsent";
    const expiry = credential.expires > Date.now() ? `expires ${new Date(credential.expires).toISOString()}` : "expired";
    lines.push(`${accountLabel(account)} — ${scope}; access ${expiry}`);
  }
  return lines.join("\n");
}

// OMP rebuilds the controller for the provider but forwards onAuth unchanged.
// Bind the target to this login only, never to the next /login in the process.
const targets = new WeakMap<NonNullable<LoginCallbacks["onAuth"]>, ReconsentTarget>();

export function loginTarget(callbacks: LoginCallbacks): ReconsentTarget | undefined {
  return callbacks.onAuth && targets.get(callbacks.onAuth);
}

export async function reconsent(storage: AuthStorage, account: Account, notify: (message: string) => void): Promise<void> {
  const target = registrationOf(account.credential);
  if (!target) throw new Error("Missing registration for this account. Run /login chatgpt.");
  const controller: OAuthLoginController = {
    onAuth({ url }) {
      const params = new URL(url).searchParams;
      if (params.get("client_id") !== target.clientId || params.get("prompt") !== "consent" || params.has("id_token_hint")) {
        throw new Error("OMP did not forward the selected ChatGPT registration.");
      }
      notify(`Open this URL to approve ChatGPT plan usage:\n${url}`);
    },
    onProgress: notify,
    async onPrompt() {
      throw new Error("Unexpected manual input request during ChatGPT consent.");
    },
  };
  targets.set(controller.onAuth, target);
  try {
    const identity = await storage.oauth.login(PLAN_PROVIDER_ID, controller);
    if (!identity) throw new Error("OMP did not save the sign-in.");
  } finally {
    targets.delete(controller.onAuth);
  }
}

interface Grant {
  clientId: string;
  refresh: string;
  accountId?: string;
}

function grantOf({ credential }: Account): Grant | undefined {
  const { refresh, accountId } = credential;
  const registration = registrationOf(credential);
  // Broker clients see a sentinel, never a revocable token.
  if (!registration || !refresh || refresh === REMOTE_REFRESH_SENTINEL) return undefined;
  return { clientId: registration.clientId, refresh, accountId };
}

async function revoke(grant: Grant): Promise<boolean> {
  const result = await revokeRefreshToken({
    revocationEndpoint: DEFAULT_REVOCATION_ENDPOINT,
    clientId: grant.clientId,
    token: grant.refresh,
  });
  return result.ok;
}

function activeGrants(storage: AuthStorage): Map<number, Grant> {
  const grants = new Map<number, Grant>();
  for (const account of listAccounts(storage)) {
    const grant = grantOf(account);
    if (grant) grants.set(account.id, grant);
  }
  return grants;
}

export interface LogoutWatcher {
  storage: AuthStorage;
  drain(): Promise<void>;
  stop(): Promise<void>;
}

/** OMP 19.8 invokes signOut only for built-ins. Observe local deletions, not refresh failures or replacements. */
export function watchLogouts(storage: AuthStorage, warn: (message: string) => void): LogoutWatcher | undefined {
  const pool = storage.credentials;
  if (!pool.onGeneration || !pool.listDisabled) return;
  let active = activeGrants(storage);
  const pending = new Set<Promise<void>>();
  const unsubscribe = pool.onGeneration(() => {
    // Advance the snapshot synchronously: another change can arrive while listDisabled is pending.
    const removed = active;
    active = activeGrants(storage);
    for (const id of active.keys()) removed.delete(id);
    if (!removed.size) return;
    clearPlanModelCache();
    const task = storage.credentials.listDisabled(PLAN_PROVIDER_ID).then(async (disabled) => {
      for (const row of disabled) {
        const grant = removed.get(row.id);
        if (!grant || row.cause !== "deleted by user" || (row.accountId && row.accountId !== grant.accountId)) continue;
        if (!(await revoke(grant))) warn(`ChatGPT account #${row.id} removed, but remote revocation failed.`);
      }
    }).catch(() => warn("Could not verify ChatGPT logout or revoke the removed grant."));
    pending.add(task);
    void task.finally(() => pending.delete(task));
  });
  return {
    storage,
    async stop() {
      unsubscribe();
      active.clear();
      await Promise.all(pending);
    },
    async drain() {
      await Promise.all(pending);
    },
  };
}

export async function logout(storage: AuthStorage, account: Account, watcher?: LogoutWatcher): Promise<string> {
  if (!await storage.credentials.removeById(PLAN_PROVIDER_ID, account.id)) {
    return "The selected ChatGPT account was not removed.";
  }
  if (watcher?.storage === storage) {
    await watcher.drain();
  } else {
    // Hosts without session hooks still support the explicit command.
    const grant = grantOf(account);
    if (grant && !await revoke(grant)) return "Account removed, but remote revocation failed.";
  }
  return `Logged out of ChatGPT account #${account.id}.`;
}
