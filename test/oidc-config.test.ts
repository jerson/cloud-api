import { describe, expect, it } from "vitest";
import {
  parseOIDCProviders,
  publicOIDCProviders,
  validOIDCIcon,
} from "../src/oidc-config";
import { parseAuthProviders } from "../src/auth-providers";

const entry = {
  key: "sso",
  label: "SSO",
  issuer: "https://auth.example.com",
  clientId: "jetkvm",
  clientSecretEnv: "JETKVM_OIDC_CLIENT_SECRET",
  requireVerifiedEmail: true,
  icon: "https://auth.example.com/provider-logo.svg",
};
const env = {
  NODE_ENV: "production",
  JETKVM_OIDC_CLIENT_SECRET: "not-public",
} as NodeJS.ProcessEnv;

describe("Mycalidraw-compatible OIDC configuration", () => {
  it("loads SSO and exposes only public button metadata", () => {
    const providers = parseOIDCProviders(JSON.stringify([entry]), env);
    expect(providers).toEqual([entry]);
    expect(publicOIDCProviders(providers)).toEqual([
      { key: "sso", label: "SSO", icon: entry.icon },
    ]);
    expect(JSON.stringify(publicOIDCProviders(providers))).not.toMatch(
      /client|secret|issuer/i,
    );
  });
  it("supports OIDC-only and optional Google sign-in", () => {
    expect(parseAuthProviders(undefined, true)).toEqual([]);
    expect(parseAuthProviders("", true)).toEqual([]);
    expect(parseAuthProviders("google", true)).toEqual(["google"]);
    expect(() => parseAuthProviders("", false)).toThrow();
  });
  it.each([
    { requireVerifiedEmail: "false" },
    { idTokenSigningAlg: "none" },
    { idTokenSigningAlg: "HS256" },
    { idTokenSigningAlg: "ml-dsa-65" },
    { idTokenSigningAlg: null },
    { icon: "javascript:alert(1)" },
    { issuer: "http://auth.example.com" },
    { issuer: "https://id.example.com?x=1" },
    { key: "../bad" },
    { clientId: "" },
    { clientSecret: "leak" },
    { clientSecretEnv: "MISSING_SECRET" },
  ])("rejects invalid entry %j", changes => {
    expect(() =>
      parseOIDCProviders(JSON.stringify([{ ...entry, ...changes }]), env),
    ).toThrow();
  });
  it.each(["ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "RS256", "EdDSA"])(
    "accepts a private per-provider signing algorithm %s",
    idTokenSigningAlg => {
      const providers = parseOIDCProviders(
        JSON.stringify([{ ...entry, idTokenSigningAlg }]),
        env,
      );
      expect(providers[0].idTokenSigningAlg).toBe(idTokenSigningAlg);
      expect(publicOIDCProviders(providers)[0]).not.toHaveProperty("idTokenSigningAlg");
    },
  );
  it("rejects duplicate keys and issuers and oversized files", () => {
    expect(() => parseOIDCProviders(JSON.stringify([entry, entry]), env)).toThrow(
      /unique/,
    );
    expect(() =>
      parseOIDCProviders(JSON.stringify([entry, { ...entry, key: "other" }]), env),
    ).toThrow(/unique/);
    expect(() => parseOIDCProviders(" ".repeat(65537), env)).toThrow(/64 KiB/);
    expect(() => parseOIDCProviders("{}", env)).toThrow(/array/);
  });
  it.each([
    "authentik",
    "google",
    "generic",
    "/oidc-icons/custom.svg",
    "http://icons.example.com/logo.png",
    "https://auth.example.com/provider-logo.svg",
    `data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>').toString("base64")}`,
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl6pAAAAABJRU5ErkJggg==",
    `data:image/jpeg;base64,${Buffer.from([255, 216, 255, 224]).toString("base64")}`,
    `data:image/webp;base64,${Buffer.from("RIFF0000WEBPVP8 ").toString("base64")}`,
  ])("accepts icon %s", icon => expect(validOIDCIcon(icon)).toBe(true));
  it.each([
    "/oidc-icons/../bad.svg",
    "//example.com/icon.svg",
    "javascript:alert(1)",
    "data:text/html;base64,PHN2Zz48L3N2Zz4=",
    "data:image/svg+xml;base64,bm90LXN2Zw==",
    "data:image/png;base64,bm90LXB uZw==",
    "data:image/png;base64,bm90LXBuZw==",
    "https://user:password@example.com/icon.svg",
  ])("rejects icon %s", icon => expect(validOIDCIcon(icon)).toBe(false));
});

describe("provider logout return configuration", () => {
  it("accepts an explicit false return policy and rejects non-booleans", () => {
    const entry = {
      key: "sso",
      label: "SSO",
      issuer: "https://auth.example.test",
      clientId: "cloud",
      clientSecretEnv: "TEST_SECRET",
      logoutReturn: false,
    };
    const env = {
      NODE_ENV: "production",
      TEST_SECRET: "disposable",
    } as NodeJS.ProcessEnv;
    expect(parseOIDCProviders(JSON.stringify([entry]), env)[0].logoutReturn).toBe(false);
    expect(() =>
      parseOIDCProviders(JSON.stringify([{ ...entry, logoutReturn: "false" }]), env),
    ).toThrow();
  });
});
