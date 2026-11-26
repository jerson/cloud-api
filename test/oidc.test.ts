import express, { type ErrorRequestHandler } from "express";
import cookieSession from "cookie-session";
import { createHash, randomUUID } from "node:crypto";
import type { Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { createOIDCAuth, oidcReturnTo } from "../src/providers/oidc";
import { parseOIDCProviders, publicOIDCProviders } from "../src/oidc-config";
import { getSessionUser } from "../src/session";
import { prisma } from "../src/db";
import { HttpError } from "../src/errors";
import * as authModule from "../src/auth";

let server: Server;
let base: string;
let issuer: string;
let claims: Record<string, unknown>;
let overrides: {
  issuer?: string;
  audience?: string;
  nonce?: string;
  expired?: boolean;
  wrongSignature?: boolean;
};
const codes = new Map<string, URLSearchParams>();
const suffix = randomUUID();
const email = `user-${suffix}@oidc.test`;
let auth: ReturnType<typeof createOIDCAuth>;
let signingAlgorithm = "RS256";
const errors: ErrorRequestHandler = (error, _req, res, _next) => {
  res
    .status(error instanceof HttpError ? error.status : 500)
    .json({ message: error.message });
};

async function start(key = "sso", body: Record<string, string> = {}, origin?: string) {
  const response = await fetch(`${base}/auth/oidc/${key}/start`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: origin ?? base,
    },
    body: new URLSearchParams(body),
  });
  if (response.status !== 302) return { response, callback: "", cookie: "" };
  const cookie = response.headers
    .getSetCookie()
    .map(c => c.split(";")[0])
    .join("; ");
  const authorization = new URL(response.headers.get("location")!);
  expect(authorization.searchParams.get("code_challenge_method")).toBe("S256");
  expect(authorization.searchParams.get("nonce")).toBeTruthy();
  const redirect = await fetch(authorization, { redirect: "manual" });
  return { response, cookie, callback: redirect.headers.get("location")! };
}
async function finish(attempt: Awaited<ReturnType<typeof start>>) {
  return fetch(attempt.callback, {
    headers: { Cookie: attempt.cookie },
    redirect: "manual",
  });
}

beforeAll(async () => {
  const signing = await generateKeyPair("RS256");
  const wrongSigning = await generateKeyPair("RS256");
  const edSigning = await generateKeyPair("EdDSA");
  const jwk = {
    ...(await exportJWK(signing.publicKey)),
    kid: "test-key",
    use: "sig",
    alg: "RS256",
  };
  const edJWK = {
    ...(await exportJWK(edSigning.publicKey)),
    kid: "ed-key",
    use: "sig",
    alg: "EdDSA",
  };
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(cookieSession({ keys: ["disposable-test-key"], sameSite: "strict" }));
  app.get("/issuer/.well-known/openid-configuration", (_req, res) =>
    res.json({
      issuer,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      jwks_uri: `${base}/jwks`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: [signingAlgorithm],
      token_endpoint_auth_methods_supported: ["client_secret_basic"],
    }),
  );
  app.get("/jwks", (_req, res) => res.json({ keys: [jwk, edJWK] }));
  app.get("/authorize", (req, res) => {
    const params = new URL(`${base}${req.url}`).searchParams;
    const code = randomUUID();
    codes.set(code, params);
    const callback = new URL(params.get("redirect_uri")!);
    callback.searchParams.set("state", params.get("state")!);
    callback.searchParams.set("code", code);
    res.redirect(callback.href);
  });
  app.post("/token", async (req, res) => {
    const params = codes.get(req.body.code);
    codes.delete(req.body.code);
    if (
      !params ||
      req.get("authorization") !==
        `Basic ${Buffer.from("jetkvm:test-secret").toString("base64")}` ||
      params.get("code_challenge") !==
        createHash("sha256").update(req.body.code_verifier).digest("base64url")
    ) {
      return res.status(400).json({ error: "invalid_grant" });
    }
    const token = await new SignJWT({
      ...claims,
      sub: params.get("test-subject") ?? claims.sub,
      nonce: overrides.nonce ?? params.get("nonce"),
    })
      .setProtectedHeader({
        alg: signingAlgorithm,
        kid: signingAlgorithm === "EdDSA" ? "ed-key" : "test-key",
      })
      .setIssuer(overrides.issuer ?? issuer)
      .setAudience(overrides.audience ?? "jetkvm")
      .setIssuedAt()
      .setExpirationTime(overrides.expired ? "-1h" : "5m")
      .sign(
        overrides.wrongSignature
          ? wrongSigning.privateKey
          : signingAlgorithm === "EdDSA"
            ? edSigning.privateKey
            : signing.privateKey,
      );
    return res.json({
      access_token: "unused",
      token_type: "Bearer",
      id_token: token,
      expires_in: 300,
    });
  });
  app.post("/auth/oidc/:provider/start", (req, res) => auth.start(req, res));
  app.get("/auth/oidc/:provider/callback", (req, res) => auth.callback(req, res));
  app.get("/me", (req, res) => {
    const user = getSessionUser(req);
    res.json({ ...user, userId: user.userId.toString() });
  });
  app.use(errors);
  server = await new Promise<Server>(resolve => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  issuer = `${base}/issuer`;
  process.env.APP_HOSTNAME = base;
  const providers = parseOIDCProviders(
    JSON.stringify([
      {
        key: "sso",
        label: "SSO",
        issuer,
        clientId: "jetkvm",
        clientSecretEnv: "TEST_OIDC_SECRET",
      },
      {
        key: "authentik",
        label: "Authentik",
        issuer: `${issuer}/trusted`,
        clientId: "jetkvm",
        clientSecretEnv: "TEST_OIDC_SECRET",
        requireVerifiedEmail: false,
      },
    ]),
    { NODE_ENV: "development", TEST_OIDC_SECRET: "test-secret" } as NodeJS.ProcessEnv,
  );
  // The fixture reuses discovery endpoints while exercising different policies.
  auth = createOIDCAuth(providers, {
    API_HOSTNAME: base,
    APP_HOSTNAME: base,
    TEST_OIDC_SECRET: "test-secret",
    NODE_ENV: "development",
  } as NodeJS.ProcessEnv);
  expect(JSON.stringify(publicOIDCProviders(providers))).not.toContain("test-secret");
});
beforeEach(() => {
  signingAlgorithm = "RS256";
  claims = { sub: "subject-1", email, email_verified: true };
  overrides = {};
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => {
  if (server)
    await new Promise<void>((resolve, reject) =>
      server.close(error => (error ? reject(error) : resolve())),
    );
  const users = await prisma.user.findMany({
    where: { email: { contains: suffix } },
    select: { id: true },
  });
  const ids = users.map(user => user.id);
  await prisma.device.deleteMany({ where: { userId: { in: ids } } });
  await prisma.user.deleteMany({ where: { id: { in: ids } } });
  await prisma.$disconnect();
});

describe("generic OIDC authorization-code login", () => {
  it("supports EdDSA-only discovery and signed ID tokens", async () => {
    signingAlgorithm = "EdDSA";
    const original = auth;
    auth = createOIDCAuth(
      [
        {
          key: "sso-ed",
          label: "SSO",
          issuer,
          clientId: "jetkvm",
          clientSecretEnv: "TEST_OIDC_SECRET",
        },
      ],
      {
        API_HOSTNAME: base,
        APP_HOSTNAME: base,
        TEST_OIDC_SECRET: "test-secret",
        NODE_ENV: "development",
      } as NodeJS.ProcessEnv,
    );
    try {
      expect((await finish(await start("sso-ed"))).status).toBe(302);
    } finally {
      auth = original;
    }
  });
  it("creates a cloud session, consumes the transaction, and does not store provider tokens", async () => {
    const attempt = await start();
    expect(attempt.response.headers.get("set-cookie")).toContain("SameSite=Lax");
    const response = await finish(attempt);
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe(`${base}/devices`);
    const cookie = response.headers
      .getSetCookie()
      .map(c => c.split(";")[0])
      .join("; ");
    const me = await fetch(`${base}/me`, { headers: { Cookie: cookie } });
    expect(await me.json()).toMatchObject({
      email,
      provider: `oidc:${issuer}`,
      providerUserId: "subject-1",
    });
    expect(cookie).not.toContain("unused");
    expect((await finish(attempt)).status).toBe(400);
  });
  it("rejects wrong state, wrong browser, and wrong provider without consuming the valid attempt", async () => {
    const attempt = await start();
    expect(
      (await finish({ ...attempt, cookie: "jetkvm_oidc_browser=wrong" })).status,
    ).toBe(400);
    expect(
      (
        await finish({
          ...attempt,
          callback: attempt.callback.replace("/sso/", "/authentik/"),
        })
      ).status,
    ).toBe(400);
    const url = new URL(attempt.callback);
    url.searchParams.set("state", "wrong");
    expect((await finish({ ...attempt, callback: url.href })).status).toBe(400);
    expect((await finish(attempt)).status).toBe(302);
  });
  it("rejects expired transactions", async () => {
    const attempt = await start();
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 6 * 60_000);
    expect((await finish(attempt)).status).toBe(400);
  });
  it.each([
    { issuer: "https://wrong.example.com" },
    { audience: "other-client" },
    { nonce: "wrong" },
    { expired: true },
    { wrongSignature: true },
  ])("rejects invalid signed ID tokens %j", async invalid => {
    overrides = invalid;
    expect((await finish(await start())).status).toBe(401);
  });
  it("rejects unverified email by default", async () => {
    claims.email_verified = false;
    expect((await finish(await start())).status).toBe(401);
  });
  it("enforces the cloud identity allowlist before creating an account", async () => {
    vi.spyOn(authModule, "isIdentityAllowed").mockReturnValue(false);
    claims.email = `denied-${suffix}@oidc.test`;
    expect((await finish(await start())).status).toBe(401);
    expect(await prisma.user.count({ where: { email: claims.email as string } })).toBe(0);
  });
  it("serializes conflicting first-time links to an existing account", async () => {
    const account = await prisma.user.create({
      data: { email: `concurrent-${suffix}@oidc.test` },
    });
    const first = await start();
    const second = await start();
    // The fixture snapshots token claims at exchange; use different subjects
    // for each code while the database callbacks overlap.
    const firstCode = new URL(first.callback).searchParams.get("code")!;
    const secondCode = new URL(second.callback).searchParams.get("code")!;
    codes.get(firstCode)!.set("test-subject", "concurrent-one");
    codes.get(secondCode)!.set("test-subject", "concurrent-two");
    claims.email = account.email;
    const responses = await Promise.all([finish(first), finish(second)]);
    expect(responses.map(response => response.status).sort()).toEqual([302, 409]);
    expect(await prisma.userIdentity.count({ where: { userId: account.id } })).toBe(1);
  });
  it.each([undefined, "invalid-email", "", 123])(
    "rejects missing or malformed email %j",
    async value => {
      claims.email = value;
      expect((await finish(await start())).status).toBe(400);
    },
  );
  it("rejects cancelled authorization and consumes the attempt", async () => {
    const attempt = await start();
    const callback = new URL(attempt.callback);
    callback.searchParams.delete("code");
    callback.searchParams.set("error", "access_denied");
    expect((await finish({ ...attempt, callback: callback.href })).status).toBe(401);
    expect((await finish(attempt)).status).toBe(400);
  });
  it("accepts trusted unverified email only when explicitly configured", async () => {
    const trusted = createOIDCAuth(
      [
        {
          key: "trusted",
          label: "Trusted",
          issuer,
          clientId: "jetkvm",
          clientSecretEnv: "TEST_OIDC_SECRET",
          requireVerifiedEmail: false,
        },
      ],
      {
        API_HOSTNAME: base,
        APP_HOSTNAME: base,
        TEST_OIDC_SECRET: "test-secret",
        NODE_ENV: "development",
      } as NodeJS.ProcessEnv,
    );
    const original = auth;
    auth = trusted;
    try {
      claims.email_verified = false;
      expect((await finish(await start("trusted"))).status).toBe(302);
    } finally {
      auth = original;
    }
  });
  it("links a legacy PocketBase account and rejects another subject for the same issuer", async () => {
    const linkedEmail = `linked-${suffix}@oidc.test`;
    const user = await prisma.user.create({ data: { email: linkedEmail } });
    await prisma.userIdentity.create({
      data: { provider: "pocketbase", providerUserId: suffix, userId: user.id },
    });
    claims.email = linkedEmail;
    claims.sub = "linked-subject";
    expect((await finish(await start())).status).toBe(302);
    expect(await prisma.userIdentity.count({ where: { userId: user.id } })).toBe(2);
    claims.sub = "different-subject";
    expect((await finish(await start())).status).toBe(409);
  });
  it("resolves a returning identity when the provider display key changes", async () => {
    const renamed = createOIDCAuth(
      [
        {
          key: "renamed",
          label: "Renamed",
          issuer,
          clientId: "jetkvm",
          clientSecretEnv: "TEST_OIDC_SECRET",
        },
      ],
      {
        API_HOSTNAME: base,
        APP_HOSTNAME: base,
        TEST_OIDC_SECRET: "test-secret",
        NODE_ENV: "development",
      } as NodeJS.ProcessEnv,
    );
    const original = auth;
    auth = renamed;
    try {
      expect((await finish(await start("renamed"))).status).toBe(302);
    } finally {
      auth = original;
    }
    expect(
      await prisma.userIdentity.count({
        where: { provider: `oidc:${issuer}`, providerUserId: "subject-1" },
      }),
    ).toBe(1);
  });
  it("adopts a device using cloudIdentity without disclosing OIDC tokens", async () => {
    const deviceId = `test-${suffix}`;
    const response = await finish(
      await start("sso", { deviceId, returnTo: "http://192.0.2.10/adopt" }),
    );
    expect(response.status).toBe(302);
    const url = new URL(response.headers.get("location")!);
    expect(url.origin).toBe("http://192.0.2.10");
    expect(url.searchParams.get("cloudIdentity")).toBe(email);
    expect(url.searchParams.get("deviceId")).toBe(deviceId);
    expect(url.searchParams.has("oidcGoogle")).toBe(false);
    expect(url.searchParams.has("id_token")).toBe(false);
    const device = await prisma.device.findUniqueOrThrow({ where: { id: deviceId } });
    expect(device.tempToken).toBe(url.searchParams.get("tempToken"));
    expect(device.tempTokenExpiresAt!.getTime()).toBeGreaterThan(Date.now());
    claims.email = `other-${suffix}@oidc.test`;
    claims.sub = "other-subject";
    const other = await finish(
      await start("sso", { deviceId, returnTo: "http://192.0.2.10/adopt" }),
    );
    expect(other.headers.get("location")).toBe(`${base}/already-adopted`);
    expect(
      (await prisma.device.findUniqueOrThrow({ where: { id: deviceId } })).tempToken,
    ).toBe(device.tempToken);
  });
  it("rejects unknown providers, foreign login origins, and arbitrary return URLs", async () => {
    expect((await start("missing")).response.status).toBe(400);
    expect((await start("sso", {}, "https://evil.example.com")).response.status).toBe(
      403,
    );
    expect(
      (await start("sso", { returnTo: "https://evil.example.com/" })).response.status,
    ).toBe(400);
    expect(() => oidcReturnTo("javascript:alert(1)", undefined, base)).toThrow();
    expect(() => oidcReturnTo("//evil.example.com/adopt", undefined, base)).toThrow();
  });
});
