import { OIDC_PROVIDERS } from "./oidc-config";

const SUPPORTED_AUTH_PROVIDERS = ["google"] as const;

type BuiltinAuthProvider = (typeof SUPPORTED_AUTH_PROVIDERS)[number];
export type AuthProvider = BuiltinAuthProvider | `oidc:${string}`;

const supportedProviders = new Set<string>(SUPPORTED_AUTH_PROVIDERS);

export const parseAuthProviders = (rawProviders?: string, hasOIDCProviders = false) => {
  const providers = (rawProviders ?? (hasOIDCProviders ? "" : "google"))
    .split(",")
    .map(provider => provider.trim().toLowerCase())
    .filter(Boolean);

  if (providers.length === 0 && !hasOIDCProviders) {
    throw new Error("AUTH_PROVIDERS must enable at least one provider");
  }

  for (const provider of providers) {
    if (!supportedProviders.has(provider)) {
      throw new Error(`Unsupported auth provider: ${provider}`);
    }
  }

  return [...new Set(providers as BuiltinAuthProvider[])];
};

export const AUTH_PROVIDERS = parseAuthProviders(
  process.env.AUTH_PROVIDERS,
  OIDC_PROVIDERS.length > 0,
);

export const isAuthProviderEnabled = (provider: BuiltinAuthProvider) =>
  AUTH_PROVIDERS.includes(provider);

export const requireAuthProviderEnabled = (provider: BuiltinAuthProvider) => {
  if (!isAuthProviderEnabled(provider)) {
    throw new Error(`${provider} auth provider is not enabled`);
  }
};

export const validateAuthProviderEnv = (
  providers = AUTH_PROVIDERS,
  env = process.env,
) => {
  if (providers.includes("google")) {
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
      throw new Error(
        "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required when google auth is enabled",
      );
    }
  }
};
