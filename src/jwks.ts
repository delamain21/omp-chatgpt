/**
 * OpenAI Sign in with ChatGPT (SIWC) ID token verification: JWKS fetch/cache,
 * RSA/EC JWT signature verification, and OIDC claim checks.
 */

import {
  constants as cryptoConstants,
  createPublicKey,
  verify as cryptoVerify,
} from "node:crypto";
import {
  SiwcAuthError,
  asRecord,
  combineSignals,
  nonEmptyString,
  timingSafeEqualStrings,
} from "./auth-common.js";
import { CLOCK_SKEW_SECONDS } from "./protocol.js";

export interface VerifyIdTokenOptions {
  idToken: string;
  jwksUri: string;
  issuer: string;
  clientId: string;
  /** Required during login; omitted on refresh (where no nonce is issued). */
  nonce?: string;
  /** Require the verified subject claim to equal this value. */
  expectedSubject?: string;
  /** Restrict accepted JWT signing algorithms to discovery-advertised or caller-supplied allowlists. */
  allowedAlgorithms?: readonly string[];
  fetch?: typeof fetch;
  signal?: AbortSignal;
  clockSkewSec?: number;
  now?: number;
  jwksCacheMs?: number;
}

export interface IdTokenClaims {
  sub: string;
  email?: string;
  exp: number;
  iss: string;
  aud: string | string[];
  nonce?: string;
  raw: Record<string, unknown>;
}

interface JwkRecord {
  kty?: unknown;
  kid?: unknown;
  use?: unknown;
  alg?: unknown;
  n?: unknown;
  e?: unknown;
  crv?: unknown;
  x?: unknown;
  y?: unknown;
}

interface JwtAlgorithmSpec {
  hash: string;
  kty: "RSA" | "EC";
  crv?: string;
  pss?: boolean;
}

const JWT_ALGORITHMS: Record<string, JwtAlgorithmSpec> = {
  RS256: { hash: "sha256", kty: "RSA" },
  RS384: { hash: "sha384", kty: "RSA" },
  RS512: { hash: "sha512", kty: "RSA" },
  PS256: { hash: "sha256", kty: "RSA", pss: true },
  PS384: { hash: "sha384", kty: "RSA", pss: true },
  PS512: { hash: "sha512", kty: "RSA", pss: true },
  ES256: { hash: "sha256", kty: "EC", crv: "P-256" },
  ES384: { hash: "sha384", kty: "EC", crv: "P-384" },
  ES512: { hash: "sha512", kty: "EC", crv: "P-521" },
};

const JWKS_CACHE_MS = 5 * 60_000;
const jwksCache = new Map<string, { keys: JwkRecord[]; fetchedAt: number }>();

export function clearJwksCache(): void {
  jwksCache.clear();
}

async function fetchJwks(
  jwksUri: string,
  fetchImpl: typeof fetch,
  signal: AbortSignal | undefined,
  timeoutMs: number,
  bypassCache: boolean,
  cacheMs: number,
): Promise<JwkRecord[]> {
  const cached = jwksCache.get(jwksUri);
  if (!bypassCache && cached && Date.now() - cached.fetchedAt < cacheMs) {
    return cached.keys;
  }
  const { signal: combinedSignal, cleanup } = combineSignals(signal, timeoutMs);
  try {
    const response = await fetchImpl(jwksUri, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: combinedSignal,
    });
    if (!response.ok) {
      throw new SiwcAuthError("jwks_fetch_failed", `Unable to fetch sign-in JWKS (HTTP ${response.status}).`, {
        status: response.status,
      });
    }
    const rec = asRecord(await response.json());
    const keys = rec && Array.isArray(rec.keys) ? (rec.keys.filter((key) => asRecord(key) !== undefined) as JwkRecord[]) : undefined;
    if (!keys) throw new SiwcAuthError("jwks_fetch_failed", "JWKS response did not contain a keys array.");
    jwksCache.set(jwksUri, { keys, fetchedAt: Date.now() });
    return keys;
  } catch (error) {
    if (error instanceof SiwcAuthError) throw error;
    if (signal?.aborted) throw new SiwcAuthError("aborted", "Sign-in was cancelled.");
    throw new SiwcAuthError("jwks_fetch_failed", `Unable to fetch sign-in JWKS: ${(error as Error).message}`);
  } finally {
    cleanup();
  }
}

function decodeJwtObject(part: string): Record<string, unknown> | undefined {
  try {
    const json = Buffer.from(part, "base64url").toString("utf8");
    return asRecord(JSON.parse(json));
  } catch {
    return undefined;
  }
}

function verifyJwtSignature(signingInput: string, signature: Buffer, jwk: JwkRecord, alg: string): boolean {
  if (!Object.hasOwn(JWT_ALGORITHMS, alg)) return false;
  const spec = JWT_ALGORITHMS[alg];
  if (jwk.kty !== spec.kty) return false;
  if (typeof jwk.use === "string" && jwk.use !== "sig") return false;
  if (typeof jwk.alg === "string" && jwk.alg !== alg) return false;
  let keyMaterial: Record<string, unknown>;
  if (spec.kty === "RSA") {
    if (typeof jwk.n !== "string" || typeof jwk.e !== "string") return false;
    keyMaterial = { kty: "RSA", n: jwk.n, e: jwk.e };
  } else {
    if (jwk.crv !== spec.crv || typeof jwk.x !== "string" || typeof jwk.y !== "string") return false;
    keyMaterial = { kty: "EC", crv: spec.crv, x: jwk.x, y: jwk.y };
  }
  try {
    const publicKey = createPublicKey({ key: keyMaterial, format: "jwk" } as Parameters<typeof createPublicKey>[0]);
    const data = Buffer.from(signingInput, "utf8");
    if (spec.kty === "EC") {
      return cryptoVerify(spec.hash, data, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
    }
    if (spec.pss) {
      return cryptoVerify(
        spec.hash,
        data,
        {
          key: publicKey,
          padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
          saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
        },
        signature,
      );
    }
    return cryptoVerify(spec.hash, data, publicKey, signature);
  } catch {
    return false;
  }
}

function extractEmail(claims: Record<string, unknown>): string | undefined {
  const direct = nonEmptyString(claims.email);
  if (direct) return direct;
  const profile = asRecord(claims["https://api.openai.com/profile"]);
  return nonEmptyString(profile?.email);
}

const MAX_CLOCK_SKEW_SECONDS = 300;

/**
 * Verify an OIDC ID token against OpenAI's JWKS: JWT signature (RSA/EC or an
 * explicit algorithm allowlist), issuer, audience === issued client_id,
 * expiry with clock skew, optional nonce, and optional expected subject.
 */
export async function verifyIdToken(options: VerifyIdTokenOptions): Promise<IdTokenClaims> {
  const fetchImpl = options.fetch ?? fetch;
  const parts = options.idToken.trim().split(".");
  if (parts.length !== 3) {
    throw new SiwcAuthError("id_token_format", "ID token is not a three-part JWT.");
  }
  const [headerPart, payloadPart, signaturePart] = parts;
  const header = decodeJwtObject(headerPart);
  const payload = decodeJwtObject(payloadPart);
  if (!header || !payload) {
    throw new SiwcAuthError("id_token_format", "ID token header or payload is not valid JSON.");
  }
  const alg = nonEmptyString(header.alg);
  if (!alg || !Object.hasOwn(JWT_ALGORITHMS, alg)) {
    throw new SiwcAuthError("id_token_alg", `Unsupported ID token signing algorithm${alg ? `: ${alg}` : ""}.`);
  }
  if (options.allowedAlgorithms && !options.allowedAlgorithms.includes(alg)) {
    throw new SiwcAuthError("id_token_alg", `ID token signing algorithm is not allowed: ${alg}.`);
  }
  const kid = nonEmptyString(header.kid);
  if (!/^[A-Za-z0-9_-]+$/.test(signaturePart)) {
    throw new SiwcAuthError("id_token_signature", "ID token signature is not valid base64url.");
  }
  const signature = Buffer.from(signaturePart, "base64url");
  if (signature.length === 0) {
    throw new SiwcAuthError("id_token_signature", "ID token signature is missing.");
  }
  if (signature.toString("base64url") !== signaturePart) {
    throw new SiwcAuthError("id_token_signature", "ID token signature encoding is non-canonical.");
  }
  const rawSkew = options.clockSkewSec ?? CLOCK_SKEW_SECONDS;
  if (
    typeof rawSkew !== "number" ||
    !Number.isFinite(rawSkew) ||
    rawSkew < 0 ||
    rawSkew > MAX_CLOCK_SKEW_SECONDS
  ) {
    throw new SiwcAuthError(
      "id_token_options",
      `Invalid clockSkewSec: expected a finite number between 0 and ${MAX_CLOCK_SKEW_SECONDS}.`,
    );
  }
  const cacheMs = options.jwksCacheMs ?? JWKS_CACHE_MS;
  let refreshedSigningKeys = false;
  let keys = await fetchJwks(options.jwksUri, fetchImpl, options.signal, 10_000, false, cacheMs);
  let candidates = kid ? keys.filter((key) => key.kid === kid) : keys;
  if (kid && candidates.length === 0) {
    refreshedSigningKeys = true;
    keys = await fetchJwks(options.jwksUri, fetchImpl, options.signal, 10_000, true, cacheMs);
    candidates = keys.filter((key) => key.kid === kid);
  }
  if (candidates.length === 0) {
    throw new SiwcAuthError("id_token_key", `No JWKS key matches the ID token key id (${kid ?? "none"}).`);
  }
  const signingInput = `${headerPart}.${payloadPart}`;
  let valid = candidates.some((key) => verifyJwtSignature(signingInput, signature, key, alg));
  if (!valid && !refreshedSigningKeys) {
    refreshedSigningKeys = true;
    keys = await fetchJwks(options.jwksUri, fetchImpl, options.signal, 10_000, true, cacheMs);
    candidates = kid ? keys.filter((key) => key.kid === kid) : keys;
    if (candidates.length > 0) {
      valid = candidates.some((key) => verifyJwtSignature(signingInput, signature, key, alg));
    }
  }
  if (!valid) {
    throw new SiwcAuthError("id_token_signature", "ID token signature verification failed.");
  }

  const issuer = payload.iss;
  if (typeof issuer !== "string" || issuer !== options.issuer) {
    throw new SiwcAuthError("id_token_issuer", "ID token issuer mismatch.");
  }
  const audience = payload.aud;
  let audienceValues: string[];
  if (Array.isArray(audience)) {
    if (!audience.every((value): value is string => typeof value === "string")) {
      throw new SiwcAuthError("id_token_audience", "ID token audience contains a non-string value.");
    }
    audienceValues = audience;
  } else if (typeof audience === "string") {
    audienceValues = [audience];
  } else {
    audienceValues = [];
  }
  if (audienceValues.length === 0 || !audienceValues.includes(options.clientId)) {
    throw new SiwcAuthError("id_token_audience", "ID token audience mismatch.");
  }
  const azp = payload.azp;
  if (azp !== undefined) {
    if (typeof azp !== "string" || azp !== options.clientId) {
      throw new SiwcAuthError("id_token_azp", "ID token authorized party (azp) mismatch.");
    }
  }
  if (audienceValues.length > 1 && azp !== options.clientId) {
    throw new SiwcAuthError("id_token_azp", "ID token authorized party (azp) is required for multiple audiences.");
  }
  const exp = payload.exp;
  if (typeof exp !== "number" || !Number.isFinite(exp)) {
    throw new SiwcAuthError("id_token_expiry", "ID token is missing an expiry claim.");
  }
  const nowMs = options.now ?? Date.now();
  const nowSeconds = Math.floor(nowMs / 1_000);
  const skew = rawSkew;
  if (nowSeconds >= exp + skew) {
    throw new SiwcAuthError("id_token_expired", "ID token has expired.");
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      throw new SiwcAuthError("id_token_nbf", "ID token nbf claim is not numeric.");
    }
    if (payload.nbf > nowSeconds + skew) {
      throw new SiwcAuthError("id_token_not_yet_valid", "ID token is not valid yet.");
    }
  }
  if (payload.iat !== undefined) {
    if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
      throw new SiwcAuthError("id_token_iat", "ID token iat claim is not numeric.");
    }
    if (payload.iat > nowSeconds + skew) {
      throw new SiwcAuthError("id_token_future_iat", "ID token was issued in the future.");
    }
  }
  const nonce = payload.nonce;
  const expectedNonce = options.nonce;
  if (
    expectedNonce !== undefined &&
    (typeof nonce !== "string" || !timingSafeEqualStrings(nonce, expectedNonce))
  ) {
    throw new SiwcAuthError("id_token_nonce", "ID token nonce mismatch.");
  }
  const sub = nonEmptyString(payload.sub);
  if (!sub) {
    throw new SiwcAuthError("id_token_subject", "ID token is missing a subject claim.");
  }
  if (options.expectedSubject !== undefined && sub !== options.expectedSubject) {
    throw new SiwcAuthError("id_token_subject", "ID token subject mismatch.");
  }
  const email = extractEmail(payload);
  return {
    sub,
    ...(email ? { email } : {}),
    exp,
    iss: issuer,
    aud: audience as string | string[],
    ...(typeof nonce === "string" ? { nonce } : {}),
    raw: payload,
  };
}
