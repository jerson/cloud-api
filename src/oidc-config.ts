import { openSync, readSync, closeSync } from "node:fs";
import { posix } from "node:path";

export const OIDC_ID_TOKEN_ALGORITHMS = [
  "RS256",
  "PS256",
  "ES256",
  "EdDSA",
  "RS384",
  "PS384",
  "ES384",
  "RS512",
  "PS512",
  "ES512",
  "ML-DSA-65",
  "ML-DSA-44",
  "ML-DSA-87",
] as const;

export interface OIDCProvider {
  key: string;
  label: string;
  icon?: string;
  issuer: string;
  clientId: string;
  clientSecretEnv: string;
  idTokenSigningAlg?: (typeof OIDC_ID_TOKEN_ALGORITHMS)[number];
  requireVerifiedEmail?: boolean;
  logoutReturn?: boolean;
}

export const allowsOIDCURL = (raw: string, production: boolean) => {
  try {
    const url = new URL(raw);
    return (
      !url.username &&
      !url.password &&
      !url.hash &&
      (url.protocol === "https:" ||
        (!production &&
          url.protocol === "http:" &&
          ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
    );
  } catch {
    return false;
  }
};

export const validOIDCIcon = (icon: string) => {
  if (["", "authentik", "google", "generic"].includes(icon)) return true;
  if (/^\/oidc-icons\/[A-Za-z0-9][A-Za-z0-9_./-]*\.(svg|png|webp|jpe?g)$/.test(icon)) {
    return posix.normalize(icon) === icon;
  }
  if (icon.startsWith("data:")) {
    const match =
      /^data:image\/(png|jpeg|webp|svg\+xml);base64,([A-Za-z0-9+/]+={0,2})$/.exec(icon);
    if (!match) return false;
    const data = Buffer.from(match[2], "base64");
    if (data.toString("base64").replace(/=+$/, "") !== match[2].replace(/=+$/, ""))
      return false;
    switch (match[1]) {
      case "png":
        return data.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
      case "jpeg":
        return data[0] === 255 && data[1] === 216 && data[2] === 255;
      case "webp":
        return (
          data.toString("ascii", 0, 4) === "RIFF" &&
          data.toString("ascii", 8, 12) === "WEBP"
        );
      case "svg+xml":
        return (
          /^\s*(?:<\?xml[^>]*>\s*)?(?:<!--[\s\S]*?-->\s*)*<svg(?:\s|>)[\s\S]*<\/svg>\s*$/.test(
            data.toString("utf8"),
          ) || /^\s*<svg\b[^>]*\/\s*>\s*$/.test(data.toString("utf8"))
        );
    }
  }
  try {
    const url = new URL(icon);
    return (
      ["http:", "https:"].includes(url.protocol) &&
      !!url.hostname &&
      !url.username &&
      !url.password &&
      !url.hash
    );
  } catch {
    return false;
  }
};

export function parseOIDCProviders(
  raw: string,
  env: NodeJS.ProcessEnv = process.env,
): OIDCProvider[] {
  if (Buffer.byteLength(raw) > 64 * 1024)
    throw new Error("OIDC_PROVIDERS_FILE exceeds 64 KiB");
  const entries: unknown = JSON.parse(raw);
  if (!Array.isArray(entries))
    throw new Error("OIDC_PROVIDERS_FILE must contain a JSON array");
  const keys = new Set<string>();
  const issuers = new Set<string>();
  const fields = [
    "key",
    "label",
    "icon",
    "issuer",
    "clientId",
    "clientSecretEnv",
    "idTokenSigningAlg",
    "requireVerifiedEmail",
    "logoutReturn",
  ];
  return entries.map((entry, i) => {
    if (
      !entry ||
      typeof entry !== "object" ||
      Array.isArray(entry) ||
      Object.keys(entry).some(key => !fields.includes(key))
    ) {
      throw new Error(`Invalid OIDC provider entry ${i + 1}`);
    }
    const p = entry as OIDCProvider;
    if (
      typeof p.key !== "string" ||
      !/^[a-z][a-z0-9-]{0,31}$/.test(p.key) ||
      typeof p.label !== "string" ||
      !p.label.trim() ||
      p.label.length > 200 ||
      typeof p.issuer !== "string" ||
      !allowsOIDCURL(p.issuer, env.NODE_ENV === "production") ||
      new URL(p.issuer).search ||
      p.issuer.includes("?") ||
      typeof p.clientId !== "string" ||
      !p.clientId.trim() ||
      typeof p.clientSecretEnv !== "string" ||
      !/^[A-Za-z_][A-Za-z0-9_]*$/.test(p.clientSecretEnv) ||
      (p.idTokenSigningAlg !== undefined &&
        !OIDC_ID_TOKEN_ALGORITHMS.includes(p.idTokenSigningAlg)) ||
      (p.icon !== undefined && (typeof p.icon !== "string" || !validOIDCIcon(p.icon))) ||
      (p.requireVerifiedEmail !== undefined &&
        typeof p.requireVerifiedEmail !== "boolean") ||
      (p.logoutReturn !== undefined && typeof p.logoutReturn !== "boolean")
    ) {
      throw new Error(`Invalid OIDC provider entry ${i + 1}`);
    }
    if (keys.has(p.key) || issuers.has(p.issuer))
      throw new Error("OIDC provider keys and issuers must be unique");
    if (!env[p.clientSecretEnv]?.trim())
      throw new Error(
        `Missing OIDC client secret environment variable ${p.clientSecretEnv}`,
      );
    keys.add(p.key);
    issuers.add(p.issuer);
    return Object.freeze({ ...p });
  });
}

export function loadOIDCProviders(
  path = process.env.OIDC_PROVIDERS_FILE,
  env = process.env,
) {
  if (!path) return [];
  // Bound the read even if a misconfigured path points at a large file.
  const fd = openSync(path, "r");
  try {
    const buffer = Buffer.alloc(64 * 1024 + 1);
    let size = 0;
    while (size < buffer.length) {
      const count = readSync(fd, buffer, size, buffer.length - size, null);
      if (!count) break;
      size += count;
    }
    return parseOIDCProviders(buffer.subarray(0, size).toString("utf8"), env);
  } finally {
    closeSync(fd);
  }
}

export const OIDC_PROVIDERS = loadOIDCProviders();

export function validateOIDCProviderEnv(providers = OIDC_PROVIDERS, env = process.env) {
  if (!providers.length) return;
  for (const name of ["API_HOSTNAME", "APP_HOSTNAME"] as const) {
    const raw = env[name];
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new Error(`${name} must be an absolute origin when OIDC is enabled`);
    }
    if (
      url.origin !== raw ||
      !["https:", "http:"].includes(url.protocol) ||
      (env.NODE_ENV === "production" && url.protocol !== "https:")
    ) {
      throw new Error(
        `${name} must be an origin without a trailing slash (HTTPS in production)`,
      );
    }
  }
}

// Keep public metadata separate: neither secret values nor their env names leave the API.
export const publicOIDCProviders = (providers = OIDC_PROVIDERS) =>
  providers.map(({ key, label, icon }) => ({ key, label, icon }));
