# omp-chatgpt

Sign in with ChatGPT provider plugin for [Oh My Pi (`omp`)](https://github.com/can1357/oh-my-pi).

Adds a `chatgpt` provider using OpenAI's official **Sign in with ChatGPT** (`dynamic_agent_client`) OAuth flow against the public Responses API (`https://api.openai.com/v1`). Use your ChatGPT plan with the full `gpt-6.x` lineup—including `872K` extended context—without an API key or Codex-only model restrictions.

> Unofficial community plugin, not affiliated with OpenAI.

## Requirements

- [Oh My Pi (`omp`)](https://github.com/can1357/oh-my-pi)
- Bun `>= 1.1.0` (or OMP's bundled Bun)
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
2. Select any `chatgpt/*` model in `/model`.
3. *(Optional)* Enable extended context to widen models from `272K` to `872K`:
   ```bash
   omp config set extendedContext true
   ```

## Features

- **Official SIWC OAuth:** OIDC discovery, PKCE S256, loopback callback, and JWKS ID-token verification with no external runtime dependencies.
- **Live model discovery:** Fetches `GET /v1/models` (cached 5 minutes per access token) with a curated offline fallback. Passes through `text`, `image`, and `audio` input modalities when advertised (curated fallback defaults to `text` + `image`).
- **Extended context:** Models report flat zero cost (no `cost.longContext`), `contextWindow: 272_000`, and `maxContextWindow: 872_000` for OMP's `extendedContext` mode.
- **Safe Responses transport:** Hardcodes `https://api.openai.com/v1` (ignores `OPENAI_BASE_URL`), strips unsupported Responses fields, moves `system` items to `instructions`, disables remote compaction, and retries transient `subscription_sharing_*` errors with bounded backoff.
- **Cross-process token refresh:** Serializes refresh behind a lockfile with stale-lock recovery so concurrent OMP sessions share rotated refresh tokens cleanly.

## Slash Commands

| Command | What it does |
|---|---|
| `/chatgpt status` | Shows sign-in state, account info, issued `client_id` prefix, scope gate, token expiry, and model discovery state (never prints raw tokens). |
| `/chatgpt models` | Clears the model cache, refreshes `/v1/models`, and prints the discovered model IDs. |
| `/chatgpt reconsent` | Re-runs sign-in with `prompt=consent` if `chatgpt.tokens.use.direct` wasn't granted. |
| `/chatgpt logout [--forget-client]` | Revokes the refresh token, clears local & OMP credentials, and keeps `ext_agent_host_id`. Pass `--forget-client` to also drop the issued `client_id` mapping. |

## State

Stored under `PI_CODING_AGENT_DIR` (or `~/.omp/agent` by default):

- `chatgpt-auth.json` — atomic credential and host-ID store (mode `0600` on POSIX)
- `chatgpt-auth.json.lock` — cross-process mutation lock

## Protocol & Security Details

<details>
<summary>Implementation details</summary>

- **OAuth & registration:** Loopback callback on `127.0.0.1:<ephemeral>/auth/callback` with `ext_agent_host_id` (`urn:uuid:<uuidv4>`) persisted once and preserved across logout. Initial sign-in uses `client_id=dynamic_agent_client` with `agent_name_hint=omp-chatgpt`; the issued `oaiapp_…` `client_id` is saved before token exchange to prevent registration loops, and reauthorization reuses it with `id_token_hint` / `login_hint`.
- **ID token verification:** Verifies JWT signatures (RSA `RS*`/`PS*` and EC `ES*`) against provider JWKS with one forced refresh on signature failure, plus `iss`, `aud` (`=== client_id`, requiring `azp === client_id` for multi-audience tokens), `exp`/`nbf`/`iat` with bounded clock skew (`<= 300s`), and `nonce`. Accounts are keyed by `(sub, client_id)`, never by email.
- **Scope gate & refresh:** Missing `chatgpt.tokens.use.direct` persists `planUsageEnabled: false`, blocks inference, and points to `/chatgpt reconsent`. `invalid_grant`-family errors clear tokens while preserving `client_id`; `invalid_client` surfaces a registration error. All OAuth/OIDC requests enforce `redirect: "error"` and redact secrets/JWTs from error snippets.
- **Transport sanitization:** Enforces `store: false` and `stream: true`, strips `temperature`, `top_p`, `max_output_tokens`, `metadata`, `truncation`, `user`, and `previous_response_id`, and disables `/responses/compact`. Retries `subscription_sharing_usage_unavailable` and `subscription_sharing_user_unavailable` with bounded abort-aware backoff without guessing usage-limit reset times.
- **Model filtering & caching:** Filters `GET /v1/models` strictly to `visibility === "list"` with `supported_in_api !== false`. Live results are cached for 5 minutes keyed by normalized base URL + access token and returned as cloned objects; failures fall back to the curated catalog without poisoning the cache. Live `max_context_window` applies only when `> contextWindow`, and live entries omitting `max_context_window` preserve the curated `872_000` extended window.

</details>

## Development & Testing

```bash
# With Bun installed
bun test tests/siwc.test.ts

# Or using OMP's bundled Bun
BUN_BE_BUN=1 omp test tests/siwc.test.ts
```

## License

[MIT](./LICENSE)
