import { describe, expect, it } from "vitest";
import { parseAuthProviders, validateAuthProviderEnv } from "../src/auth-providers";

describe("parseAuthProviders", () => {
  it("normalizes and deduplicates the built-in Google provider", () => {
    expect(parseAuthProviders(" Google,google ")).toEqual(["google"]);
  });

  it("defaults to google", () => {
    expect(parseAuthProviders(undefined)).toEqual(["google"]);
  });

  it("rejects unsupported providers", () => {
    expect(() => parseAuthProviders("github")).toThrow("Unsupported auth provider");
    expect(() => parseAuthProviders("pocketbase", true)).toThrow(
      "Unsupported auth provider: pocketbase",
    );
  });
});

describe("validateAuthProviderEnv", () => {
  it("requires only google env for google-only deployments", () => {
    expect(() =>
      validateAuthProviderEnv(["google"], {
        GOOGLE_CLIENT_ID: "google-client-id",
        GOOGLE_CLIENT_SECRET: "google-client-secret",
      } as NodeJS.ProcessEnv),
    ).not.toThrow();
  });

  it("does not require Google credentials for OIDC-only deployments", () => {
    expect(() => validateAuthProviderEnv([], {} as NodeJS.ProcessEnv)).not.toThrow();
  });

  it("fails when enabled provider env is missing", () => {
    expect(() => validateAuthProviderEnv(["google"], {} as NodeJS.ProcessEnv)).toThrow(
      "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET",
    );
  });
});
