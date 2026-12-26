# omp-chatgpt

Sign in with ChatGPT provider plugin for [Oh My Pi (`omp`)](https://github.com/can1357/oh-my-pi).

Adds a `chatgpt` provider using OpenAI's official **Sign in with ChatGPT** (`dynamic_agent_client`) OAuth flow against the public Responses API (`https://api.openai.com/v1`). Use your ChatGPT plan with the full `gpt-6.x` lineup—including `872K` extended context—without an API key or Codex-only model restrictions.

> Unofficial community plugin, not affiliated with OpenAI.

## Requirements

- [Oh My Pi (`omp`)](https://github.com/can1357/oh-my-pi) 19.8.14 (the version tested with this release)
- Bun `>= 1.4.4` or OMP's bundled Bun
- An eligible ChatGPT plan with plan usage enabled during sign-in

## Install & Setup

```bash
omp plugin install omp-chatgpt
omp plugin install github:delamain21/omp-chatgpt
omp plugin list
omp plugin doctor
```

Then inside OMP:

1. Run `/login chatgpt` and approve **ChatGPT plan usage** in your browser.
2. Repeat `/login chatgpt` for each additional account or workspace. Select the intended account in the browser. Check `/chatgpt status` to see which registrations OMP saved.
3. Select any `chatgpt/*` model in `/model`. OMP chooses credentials from its native account pool.
4. *(Optional)* Enable extended context to widen models from `272K` to `872K`:
   ```bash
   omp config set extendedContext true
   ```

## Features

- **Official SIWC OAuth:** OIDC discovery, PKCE S256, loopback callback, and JWKS ID-token verification with no external runtime dependencies.
- **Live model discovery:** Fetches `GET /v1/models` (cached 5 minutes per access token) with a curated offline fallback. Passes through `text`, `image`, and `audio` input modalities when advertised (curated fallback defaults to `text` + `image`).
- **Extended context:** Models report flat zero cost (no `cost.longContext`), `contextWindow: 272_000`, and `maxContextWindow: 872_000` for OMP's `extendedContext` mode.
- **Safe, cache-friendly Responses transport:** Hardcodes `https://api.openai.com/v1` (ignores `OPENAI_BASE_URL`), strips unsupported SIWC fields, normalizes `instructions` and `system` items into leading `developer` messages for GPT-6.2+/6.3 prompt caching, sends OpenAI session-affinity headers (`session-id`, `thread-id`, `x-codex-turn-state`), disables remote compaction, and retries transient `subscription_sharing_*` errors with bounded backoff.
- **Native multi-account support:** OMP owns credential selection, refresh leases, token rotation and failover. Each user/workspace registration has a separate row, even when two rows share an email address.

## Slash Commands

| Command | What it does |
|---|---|
| `/login chatgpt` | Add an account or workspace using a fresh browser sign-in. |
| `/chatgpt status` | List linked accounts with row IDs, registrations, plan access, expiry and model discovery status. Never prints tokens. |
| `/chatgpt models` | Clears the model cache, refreshes `/v1/models`, and prints the discovered model IDs. |
| `/chatgpt reconsent` | Choose an existing registration and approve plan access again. Use this instead of `/login` to update that row. |
| `/logout chatgpt` | Use OMP's account picker to remove a login. |
| `/chatgpt logout` | Remove one account, prompting when several are linked. The old `--forget-client` option is no longer needed. |

## Storage and upgrading from 0.1.0

Close sessions running the old plugin, update it, then start an interactive OMP session. The plugin migrates `chatgpt-auth.json` automatically. It imports missing active logins and fills in missing registration IDs on existing rows. **An existing OMP token always wins**, even when the JSON copy has a later expiry. If migration fails, the original file is retained for retry. Resolve the reported error and restart OMP before deleting anything.

- OMP's `agent.db` is the only persistent token store.
- `chatgpt-auth.json` in the agent directory (`PI_CODING_AGENT_DIR`, otherwise `~/.omp/agent`) holds only the random machine host ID and non-secret registration metadata. It is replaced atomically with mode `0600` on POSIX. The `.lock` file coordinates metadata changes, not refresh.
- Removing a login while the plugin is active triggers best-effort remote revocation of that row's latest refresh token. Automatic disables do not trigger revocation. No revocation queue survives shutdown, and an auth-broker client cannot revoke a token it never receives.

## Protocol & Security Details

<details>
<summary>Implementation details</summary>

- **Registration:** PKCE S256, `127.0.0.1:<ephemeral>/auth/callback`, `resource=https://api.openai.com/v1` and one shared random `ext_agent_host_id` preserved across logouts. Add-account sign-in always starts with `dynamic_agent_client` and `agent_name_hint=omp-chatgpt`, without prompts or identity hints. The issued `client_id` is saved before code exchange. Only targeted reconsent reuses it, with `prompt=consent`; a different registration or subject is rejected.
- **Identity and scope:** Login verifies the signed ID token against provider JWKS, including issuer, audience, authorized party, expiry and nonce. The row identity is `sub:clientId`, not email. Inference requires `chatgpt.tokens.use.direct`. If missing, run `/chatgpt reconsent`.
- **Refresh:** OMP supplies the row's refresh token and registration. The refresh request omits `scope`; a rotated `refresh_token` replaces the stored token, while an omitted one reuses the existing grant. A returned ID token must pass the discovery-advertised signature algorithm allowlist (or the verifier's supported defaults) and claims checks, including the original subject; an omitted ID token is allowed. Empty returned scopes do not erase the input grant, while explicit loss of plan scope still requires reauthorization. A dead grant is reported to OMP so it can try another account.
- **Transport & prompt caching:** Declares `type: "openai"` so OMP sends `session-id`, `thread-id`, and `x-client-request-id` affinity headers, and echoes `x-codex-turn-state` per `(session-id, credential)` without leaking across rotated accounts. Enforces `store: false` and `stream: true`, disables WebSockets and remote compaction, normalizes `instructions` and `role: "system"` items into leading `role: "developer"` input items (avoiding uncached top-level `instructions` on GPT-6.2+/6.3), and strips `conversation`, `previous_response_id`, `temperature`, `top_p`, `max_output_tokens`, `metadata`, `truncation`, `user`, `prompt_cache_retention`, and `configuration_update` items. Retries transient subscription availability errors with bounded, abort-aware backoff. Mid-stream `response.failed` events retain their error classification; usage-limit diagnostics are redacted and preserve status, request, and reset metadata while marking OMP's same-model retry budget exhausted without disabling configured fallback chains.
- **Model filtering & caching:** Filters `GET /v1/models` strictly to `visibility === "list"` with `supported_in_api !== false`. Live results are cached for 5 minutes under a SHA-256 fingerprint of the normalized base URL + access token tuple, pruned when expired, and returned as cloned objects; failures fall back to the curated catalog without poisoning the cache. Live `max_context_window` applies only when `> contextWindow`, and live entries omitting `max_context_window` preserve the curated `872_000` extended window.

</details>

## Development & Testing

```bash
bun install
bun test
bun run typecheck
```

## License

[MIT](./LICENSE)
