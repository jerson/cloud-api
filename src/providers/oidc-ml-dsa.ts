import { fetchOIDCJSON, isJSONObject } from "./oidc-json";

const algorithms = {
  "ML-DSA-65": "ml_dsa65",
  "ML-DSA-44": "ml_dsa44",
  "ML-DSA-87": "ml_dsa87",
} as const;
type MLDSAAlgorithm = keyof typeof algorithms;

export function isMLDSAAlgorithm(alg: string): alg is MLDSAAlgorithm {
  return Object.hasOwn(algorithms, alg);
}

function decodeBase64url(value: unknown) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value))
    throw new Error("Invalid base64url encoding");
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value)
    throw new Error("Invalid base64url encoding");
  return decoded;
}

function decodeObject(bytes: Uint8Array) {
  const value: unknown = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
  );
  if (!isJSONObject(value)) throw new Error("Invalid JWT object");
  return value;
}

export async function verifyMLDSAIDToken(
  token: unknown,
  options: {
    alg: MLDSAAlgorithm;
    issuer: string;
    clientId: string;
    jwksUri: string;
    nonce: string;
  },
) {
  if (typeof token !== "string") throw new Error("Missing ID token");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid compact ID token");
  const [protectedHeader, payload, signature] = parts;
  const header = decodeObject(decodeBase64url(protectedHeader));
  if (
    header.alg !== options.alg ||
    typeof header.kid !== "string" ||
    !header.kid ||
    header.crit !== undefined ||
    (header.b64 !== undefined && header.b64 !== true)
  )
    throw new Error("Invalid ML-DSA ID token header");

  const verifier = (await import("@noble/post-quantum/ml-dsa.js"))[
    algorithms[options.alg]
  ];
  const payloadBytes = decodeBase64url(payload);
  const sig = decodeBase64url(signature);
  if (sig.length !== verifier.lengths.signature)
    throw new Error("Invalid ML-DSA signature length");

  const { keys } = await fetchOIDCJSON(
    options.jwksUri,
    { Accept: "application/json, application/jwk-set+json" },
    ["application/json", "application/jwk-set+json"],
  );
  if (!Array.isArray(keys)) throw new Error("Invalid JWKS");
  const candidates = keys.filter(
    key =>
      isJSONObject(key) &&
      key.kty === "AKP" &&
      key.alg === options.alg &&
      key.kid === header.kid &&
      (key.use === undefined || key.use === "sig") &&
      (key.key_ops === undefined ||
        (Array.isArray(key.key_ops) && key.key_ops.includes("verify"))) &&
      !Object.hasOwn(key, "priv"),
  );
  if (candidates.length !== 1) throw new Error("No unique ML-DSA verification key");
  const publicKey = decodeBase64url(candidates[0].pub);
  // RFC 9964 uses pure ML-DSA with an empty context and the original JWS signing input.
  if (
    publicKey.length !== verifier.lengths.publicKey ||
    !verifier.verify(
      sig,
      Buffer.from(`${protectedHeader}.${payload}`, "ascii"),
      publicKey,
    )
  )
    throw new Error("Invalid ML-DSA ID token signature");

  const claims = decodeObject(payloadBytes);
  const now = Math.floor(Date.now() / 1000);
  const { iss, aud, azp, iat, nbf, exp, nonce, sub } = claims;
  if (
    iss !== options.issuer ||
    typeof sub !== "string" ||
    !sub ||
    (Array.isArray(aud)
      ? !aud.every(a => typeof a === "string") ||
        !aud.includes(options.clientId) ||
        (aud.length > 1 && azp !== options.clientId)
      : aud !== options.clientId) ||
    (azp !== undefined && azp !== options.clientId) ||
    typeof iat !== "number" ||
    !Number.isFinite(iat) ||
    typeof exp !== "number" ||
    !Number.isFinite(exp) ||
    exp <= now ||
    (nbf !== undefined &&
      (typeof nbf !== "number" || !Number.isFinite(nbf) || nbf > now)) ||
    nonce !== options.nonce
  )
    throw new Error("Invalid ML-DSA ID token claims");
  return claims;
}
