/** Shared OpenAI Sign in with ChatGPT (SIWC) protocol constants. */

export const OIDC_DISCOVERY_URL = "https://auth.openai.com/.well-known/openid-configuration";
export const DEFAULT_ISSUER = "https://auth.openai.com";
export const DEFAULT_AUTHORIZATION_ENDPOINT = "https://auth.openai.com/api/accounts/authorize";
export const DEFAULT_TOKEN_ENDPOINT = "https://auth.openai.com/api/accounts/oauth/token";
export const DEFAULT_REVOCATION_ENDPOINT = "https://auth.openai.com/api/accounts/oauth/revoke";
export const DEFAULT_JWKS_URI = "https://auth.openai.com/.well-known/jwks.json";

export const DYNAMIC_CLIENT_ID = "dynamic_agent_client";
export const AGENT_NAME_HINT = "omp-chatgpt";
export const SIWC_SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
export const SIWC_RESOURCE = "https://api.openai.com/v1";
export const PLAN_USAGE_SCOPE = "chatgpt.tokens.use.direct";

export const CALLBACK_HOST = "127.0.0.1";
export const CALLBACK_PATH = "/auth/callback";

export const DEFAULT_LOGIN_TIMEOUT_MS = 300_000;
export const CLOCK_SKEW_SECONDS = 60;
