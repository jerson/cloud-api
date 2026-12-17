import express, { type ErrorRequestHandler } from "express";
import cookieSession from "cookie-session";
import { createHash, randomUUID } from "node:crypto";
import type { Server } from "node:http";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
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
import {
  parseOIDCProviders,
  publicOIDCProviders,
  type OIDCProvider,
} from "../src/oidc-config";
import { authenticateSession, getSessionUser } from "../src/session";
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
  kid?: string | null;
  tokenClaims?: Record<string, unknown>;
};
const codes = new Map<string, URLSearchParams>();
const suffix = randomUUID();
const email = `user-${suffix}@oidc.test`;
let auth: ReturnType<typeof createOIDCAuth>;
let userInfoMode = "normal";
let logoutMode = "normal";
let userInfoClaims: Record<string, unknown> | undefined;
let includeIDProfile = false;
let tokenType: unknown = "Bearer";
let userInfoRequests = 0;
let redirectRequests = 0;
const accessTokens = new Map<string, Record<string, unknown>>();
const mlDsaSigners = {
  "ML-DSA-65": ml_dsa65,
  "ML-DSA-44": ml_dsa44,
  "ML-DSA-87": ml_dsa87,
} as const;
type MLDSAAlgorithm = keyof typeof mlDsaSigners;
let signingAlgorithm: "RS256" | "EdDSA" | MLDSAAlgorithm = "RS256";
let advertisedAlgorithms: string[] | undefined;
let akpChanges: Record<string, unknown>;
let duplicateAKP: boolean;
const errors: ErrorRequestHandler = (error, _req, res, _next) => {
  res
    .status(error instanceof HttpError ? error.status : 500)
    .json({ message: error.message });
};

async function start(
  key = "sso",
  body: Record<string, string> = {},
  origin?: string,
  sessionCookie?: string,
) {
  const response = await fetch(`${base}/auth/oidc/${key}/start`, {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: origin ?? base,
      ...(sessionCookie ? { Cookie: sessionCookie } : {}),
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
  const mlDsaKeys = new Map(
    Object.entries(mlDsaSigners).map(([alg, signer]) => [alg, signer.keygen()]),
  );
  const akpJWKs = Array.from(mlDsaKeys, ([alg, { publicKey }]) => ({
    kty: "AKP",
    kid: alg,
    alg,
    pub: Buffer.from(publicKey).toString("base64url"),
    use: "sig",
    key_ops: ["verify"],
  }));
  const older65Key = {
    ...akpJWKs[0],
    kid: "older-65-key",
    pub: Buffer.from(ml_dsa65.keygen().publicKey).toString("base64url"),
  };
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));
  app.use(cookieSession({ keys: ["disposable-test-key"], sameSite: "strict" }));
  app.get("/issuer/.well-known/openid-configuration", (_req, res) => {
    if (logoutMode === "unavailable") return res.sendStatus(503);
    return res.json({
      ...(userInfoMode === "legacy"
        ? {}
        : {
            userinfo_endpoint:
              userInfoMode === "insecure"
                ? "http://userinfo.invalid.test/"
                : `${base}/userinfo`,
          }),
      issuer,
      ...(logoutMode === "missing"
        ? {}
        : {
            end_session_endpoint:
              logoutMode === "insecure"
                ? "http://logout.invalid.test/"
                : `${base}/provider-logout`,
          }),
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      jwks_uri: `${base}/jwks`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: advertisedAlgorithms ?? [signingAlgorithm],
      token_endpoint_auth_methods_supported: ["client_secret_basic"],
    });
  });
  app.get("/jwks", (_req, res) => {
    const keys = akpJWKs.map(key =>
      key.alg === signingAlgorithm ? { ...key, ...akpChanges } : key,
    );
    if (duplicateAKP) keys.push(keys[0]);
    return res
      .type("application/jwk-set+json")
      .json({ keys: [older65Key, ...keys, jwk, edJWK] });
  });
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
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      ...(includeIDProfile || userInfoMode === "legacy" ? claims : {}),
      sub: params.get("test-subject") ?? claims.sub,
      nonce: overrides.nonce ?? params.get("nonce"),
      iss: overrides.issuer ?? issuer,
      aud: overrides.audience ?? "jetkvm",
      iat: now,
      exp: now + (overrides.expired ? -3600 : 300),
      ...overrides.tokenClaims,
    };
    const alg = signingAlgorithm;
    let token: string;
    if (alg === "RS256" || alg === "EdDSA") {
      token = await new SignJWT(payload)
        .setProtectedHeader({ alg, kid: alg === "EdDSA" ? "ed-key" : "test-key" })
        .sign(
          overrides.wrongSignature
            ? wrongSigning.privateKey
            : alg === "EdDSA"
              ? edSigning.privateKey
              : signing.privateKey,
        );
    } else {
      const kid = overrides.kid === null ? undefined : overrides.kid ?? alg;
      const encode = (value: unknown) =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      const input = `${encode({ alg, kid })}.${encode(payload)}`;
      const signer = mlDsaSigners[alg];
      const key = overrides.wrongSignature ? signer.keygen() : mlDsaKeys.get(alg)!;
      const sig = signer.sign(Buffer.from(input), key.secretKey);
      token = `${input}.${Buffer.from(sig).toString("base64url")}`;
    }
    const access = randomUUID();
    accessTokens.set(access, {
      ...claims,
      sub: params.get("test-subject") ?? claims.sub,
    });
    return res.json({
      access_token: access,
      token_type: tokenType,
      id_token: token,
      expires_in: 300,
    });
  });
  app.get("/userinfo", (req, res) => {
    userInfoRequests++;
    const token = req.get("authorization")?.replace(/^Bearer /, "");
    const info = token && accessTokens.get(token);
    if (!info || req.get("authorization") !== `Bearer ${token}`)
      return res.sendStatus(401);
    if (userInfoMode === "unavailable") return res.sendStatus(503);
    if (userInfoMode === "redirect")
      return res.redirect(`${base}/userinfo-redirect-target`);
    if (userInfoMode === "oversized")
      return res.json({ ...info, padding: "x".repeat(128 * 1024) });
    if (userInfoMode === "malformed") return res.type("json").send("{");
    if (userInfoMode === "mismatch")
      return res.json({ ...info, sub: "different-subject" });
    return res.json(userInfoClaims ?? info);
  });
  app.get("/userinfo-redirect-target", (_req, res) => {
    redirectRequests++;
    res.sendStatus(500);
  });
  app.post("/auth/oidc/:provider/start", (req, res) => auth.start(req, res));
  app.get("/auth/oidc/:provider/callback", (req, res) => auth.callback(req, res));
  // Emulate a previously issued, signed local cookie with no new OIDC association.
  app.post("/fixture/legacy-session", async (req, res) => {
    const user = await authenticateSession(req);
    req.session = {
      userId: user.userId.toString(),
      provider: user.provider,
      providerUserId: user.providerUserId,
      email: user.email,
    };
    return res.json({});
  });
  app.post("/logout", (req, res) => auth.logout(req, res));
  app.get("/auth/oidc/logout-complete", (req, res) => auth.logoutCallback(req, res));
  app.get("/provider-logout", (req, res) => {
    if (req.query.client_id !== "jetkvm") return res.sendStatus(400);
    if (!req.query.post_logout_redirect_uri) return res.send("Provider session ended");
    if (
      req.query.post_logout_redirect_uri !== `${base}/auth/oidc/logout-complete` ||
      (logoutMode === "requires-hint" && !req.query.id_token_hint)
    )
      return res.sendStatus(400);
    const target = new URL(req.query.post_logout_redirect_uri as string);
    target.searchParams.set("state", req.query.state as string);
    return res.redirect(target.href);
  });
  app.get("/me", async (req, res) => {
    await authenticateSession(req);
    const user = getSessionUser(req);
    res.json({
      ...user,
      userId: user.userId.toString(),
      oidcLogoutProvider: await auth.logoutProvider(req),
    });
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
  advertisedAlgorithms = undefined;
  akpChanges = {};
  duplicateAKP = false;
  userInfoMode = "normal";
  logoutMode = "normal";
  userInfoClaims = undefined;
  includeIDProfile = false;
  tokenType = "Bearer";
  userInfoRequests = 0;
  redirectRequests = 0;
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

async function withSigningConfig(
  alg: OIDCProvider["idTokenSigningAlg"],
  check: () => Promise<void>,
) {
  const original = auth;
  auth = createOIDCAuth(
    [
      {
        key: "sso",
        label: "SSO",
        issuer,
        clientId: "jetkvm",
        clientSecretEnv: "TEST_OIDC_SECRET",
        idTokenSigningAlg: alg,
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
    await check();
  } finally {
    auth = original;
  }
}

describe("RFC 9964 OIDC authorization-code login", () => {
  it.each(["ML-DSA-65", "ML-DSA-44", "ML-DSA-87"] as const)(
    "verifies %s with its configured algorithm and kid from a mixed JWKS",
    async alg => {
      signingAlgorithm = alg;
      advertisedAlgorithms = ["RS256", "EdDSA", ...Object.keys(mlDsaSigners)];
      await withSigningConfig(alg, async () => {
        expect((await finish(await start())).status).toBe(302);
        expect(userInfoRequests).toBe(1);
      });
    },
  );

  it("can discover ML-DSA without an explicit configuration", async () => {
    signingAlgorithm = "ML-DSA-65";
    advertisedAlgorithms = Object.keys(mlDsaSigners);
    await withSigningConfig(undefined, async () => {
      expect((await finish(await start())).status).toBe(302);
    });
  });

  it("rejects a configured algorithm that discovery does not advertise", async () => {
    await withSigningConfig("ML-DSA-65", async () => {
      expect((await start()).response.status).not.toBe(302);
    });
  });

  it("does not fall back to RS256 if the provider sends it instead of the pinned algorithm", async () => {
    advertisedAlgorithms = ["RS256", "ML-DSA-65"];
    await withSigningConfig("ML-DSA-65", async () => {
      expect((await finish(await start())).status).toBe(401);
      expect(userInfoRequests).toBe(0);
    });
  });

  it("rejects a code response with a mismatched authorization issuer", async () => {
    signingAlgorithm = "ML-DSA-65";
    await withSigningConfig(signingAlgorithm, async () => {
      const attempt = await start();
      const callback = new URL(attempt.callback);
      const code = callback.searchParams.get("code")!;
      callback.searchParams.set("iss", "https://other-issuer.example");
      expect((await finish({ ...attempt, callback: callback.href })).status).toBe(401);
      expect(codes.delete(code)).toBe(true); // Rejected before exchanging the code.
    });
  });

  it.each([
    { wrongSignature: true },
    { kid: "no-such-key" },
    { kid: null },
    { kid: "ML-DSA-44" },
    { nonce: "wrong-nonce" },
    { issuer: "https://other-issuer.example" },
    { audience: "wrong-audience" },
    { expired: true },
    { tokenClaims: { iat: undefined } },
    { tokenClaims: { aud: ["jetkvm", "other"], azp: "other" } },
  ])("rejects invalid ML-DSA token %j before UserInfo", async changes => {
    signingAlgorithm = "ML-DSA-65";
    overrides = changes;
    await withSigningConfig(signingAlgorithm, async () => {
      expect((await finish(await start())).status).toBe(401);
      expect(userInfoRequests).toBe(0);
    });
  });

  it.each([
    { kty: "OKP" },
    { alg: undefined },
    { pub: "aGVsbG8=" },
    { pub: "aGVsbG8" },
    { use: "enc" },
    { key_ops: ["sign"] },
    { priv: "not-public" },
  ])("rejects a matching ML-DSA key with invalid properties %j", async changes => {
    signingAlgorithm = "ML-DSA-65";
    akpChanges = changes;
    await withSigningConfig(signingAlgorithm, async () => {
      expect((await finish(await start())).status).toBe(401);
      expect(userInfoRequests).toBe(0);
    });
  });

  it("rejects ambiguous matching keys", async () => {
    signingAlgorithm = "ML-DSA-65";
    duplicateAKP = true;
    await withSigningConfig(signingAlgorithm, async () => {
      expect((await finish(await start())).status).toBe(401);
    });
  });

  it("preserves RS256 discovery priority and allows an explicit EdDSA pin with the same mixed JWKS", async () => {
    advertisedAlgorithms = ["RS256", "EdDSA", ...Object.keys(mlDsaSigners)];
    await withSigningConfig(undefined, async () => {
      expect((await finish(await start())).status).toBe(302);
    });
    signingAlgorithm = "EdDSA";
    await withSigningConfig("EdDSA", async () => {
      expect((await finish(await start())).status).toBe(302);
    });
  });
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
  it.each(["DPoP", "MAC", " Bearer", "Bearer ", undefined, null, 123])(
    "rejects unsupported access token type %j before UserInfo",
    async value => {
      tokenType = value;
      expect((await finish(await start())).status).toBe(401);
      expect(userInfoRequests).toBe(0);
    },
  );
  it("accepts Bearer token types case-insensitively", async () => {
    tokenType = "bEaReR";
    expect((await finish(await start())).status).toBe(302);
    expect(userInfoRequests).toBe(1);
  });
  it("uses UserInfo profile when the verified ID token omits email", async () => {
    expect((await finish(await start())).status).toBe(302);
    expect(userInfoRequests).toBe(1);
  });
  it.each(["mismatch", "unavailable", "redirect", "oversized", "malformed"])(
    "fails closed on UserInfo %s even with usable ID-token email",
    async mode => {
      includeIDProfile = true;
      userInfoMode = mode;
      claims.email = `userinfo-${mode}-${suffix}@oidc.test`;
      const result = await finish(await start());
      expect(result.status).toBe(401);
      expect(await prisma.user.count({ where: { email: claims.email as string } })).toBe(
        0,
      );
      expect(redirectRequests).toBe(0);
    },
  );
  it("does not borrow ID-token verification for a UserInfo email", async () => {
    includeIDProfile = true;
    userInfoClaims = { sub: "subject-1", email: `unverified-${suffix}@oidc.test` };
    expect((await finish(await start())).status).toBe(401);
    expect(
      await prisma.user.count({ where: { email: userInfoClaims.email as string } }),
    ).toBe(0);
  });
  it("uses UserInfo email as one authoritative profile source", async () => {
    includeIDProfile = true;
    const preferred = `userinfo-authority-${suffix}@oidc.test`;
    claims.email = `id-only-${suffix}@oidc.test`;
    userInfoClaims = { sub: "subject-1", email: preferred, email_verified: true };
    const result = await finish(await start());
    expect(result.status).toBe(302);
    const cookie = result.headers
      .getSetCookie()
      .map(c => c.split(";")[0])
      .join("; ");
    const me = await fetch(`${base}/me`, { headers: { Cookie: cookie } });
    expect(await me.json()).toMatchObject({
      email: preferred,
      providerUserId: "subject-1",
    });
    expect(await prisma.user.count({ where: { email: claims.email as string } })).toBe(0);
  });
  it("rejects non-loopback HTTP UserInfo endpoints", async () => {
    userInfoMode = "insecure";
    const original = auth;
    auth = createOIDCAuth(
      [
        {
          key: "insecure",
          label: "Test",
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
      expect((await start("insecure")).response.status).toBe(500);
    } finally {
      auth = original;
    }
  });
  it("retains verified ID-token profile support only when no UserInfo endpoint is advertised", async () => {
    userInfoMode = "legacy";
    const original = auth;
    auth = createOIDCAuth(
      [
        {
          key: "legacy",
          label: "Test",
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
      expect((await finish(await start("legacy"))).status).toBe(302);
      expect(userInfoRequests).toBe(0);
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
    expect(userInfoRequests).toBe(0);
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
    expect(other.headers.get("location")).toBe(`${base}/devices/already-adopted`);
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

const responseCookies = (response: Response) =>
  response.headers
    .getSetCookie()
    .map(c => c.split(";")[0])
    .join("; ");
const logoutRequest = (cookie: string, body: object = {}, origin = base) =>
  fetch(`${base}/logout`, {
    method: "POST",
    redirect: "manual",
    headers: { Origin: origin, Cookie: cookie, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
const freshLogoutAuth = (key: string, logoutReturn = true) =>
  createOIDCAuth(
    [
      {
        key,
        logoutReturn,
        label: "Example SSO",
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

describe("explicit RP-initiated logout", () => {
  it("keeps ordinary local logout local and does not contact a provider", async () => {
    const login = await finish(await start());
    const response = await logoutRequest(responseCookies(login));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ message: "Logged out" });
    expect(response.headers.getSetCookie().join(";")).toContain("session=;");
  });
  it("keeps previously issued cookies without provider association local-only", async () => {
    const signed = responseCookies(await finish(await start()));
    const legacy = await fetch(`${base}/fixture/legacy-session`, {
      method: "POST",
      headers: { Cookie: signed },
    });
    const cookie = responseCookies(legacy);
    const me = await fetch(`${base}/me`, { headers: { Cookie: cookie } });
    expect(me.status).toBe(401);
    expect(await (await logoutRequest(cookie, { providerLogout: true })).json()).toEqual({
      message: "Logged out",
    });
  });
  it("clears local login before returning a browser-bound provider logout URL", async () => {
    const login = await finish(await start());
    const cookie = responseCookies(login);
    const me = await fetch(`${base}/me`, { headers: { Cookie: cookie } });
    expect((await me.json()).oidcLogoutProvider).toBe("SSO");
    const response = await logoutRequest(cookie, { providerLogout: true });
    expect(response.status).toBe(200);
    expect(response.headers.getSetCookie().join(";")).toContain("session=;");
    expect(response.headers.getSetCookie().join(";")).toContain("SameSite=Lax");
    expect(response.headers.get("cache-control")).toBe("no-store");
    const url = new URL((await response.json()).redirectTo);
    expect(url.origin).toBe(base);
    expect(url.pathname).toBe("/provider-logout");
    expect(url.searchParams.get("client_id")).toBe("jetkvm");
    expect(url.searchParams.get("post_logout_redirect_uri")).toBe(
      `${base}/auth/oidc/logout-complete`,
    );
    for (const key of ["id_token_hint", "access_token", "refresh_token"])
      expect(url.searchParams.has(key)).toBe(false);
    const provider = await fetch(url, { redirect: "manual" });
    const callback = provider.headers.get("location")!;
    const binding = responseCookies(response);
    expect((await fetch(callback, { redirect: "manual" })).status).toBe(400);
    const returned = await fetch(callback, {
      redirect: "manual",
      headers: { Cookie: binding },
    });
    expect(returned.status).toBe(302);
    expect(returned.headers.get("location")).toBe(`${base}/login`);
    expect(
      (await fetch(callback, { redirect: "manual", headers: { Cookie: binding } }))
        .status,
    ).toBe(400);
  });
  it("rejects cross-site, form-encoded and submitted provider/redirect overrides", async () => {
    const cookie = responseCookies(await finish(await start()));
    expect(
      (
        await logoutRequest(
          cookie,
          { providerLogout: true },
          "https://attacker.example.test",
        )
      ).status,
    ).toBe(403);
    const form = await fetch(`${base}/logout`, {
      method: "POST",
      headers: {
        Origin: base,
        Cookie: cookie,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "providerLogout=true",
    });
    expect(form.status).toBe(403);
    expect(
      (
        await logoutRequest(cookie, {
          providerLogout: true,
          returnTo: "https://attacker.example.test/",
        })
      ).status,
    ).toBe(400);
    expect(
      (await logoutRequest(cookie, { providerLogout: true, provider: "another" })).status,
    ).toBe(400);
    expect((await fetch(`${base}/me`, { headers: { Cookie: cookie } })).status).toBe(200);
  });
  it("expires state and rejects a wrong browser without consuming the correct proof", async () => {
    const response = await logoutRequest(responseCookies(await finish(await start())), {
      providerLogout: true,
    });
    const target = new URL((await response.json()).redirectTo);
    const callback = `${base}/auth/oidc/logout-complete?${new URLSearchParams({ state: target.searchParams.get("state")! })}`;
    const binding = responseCookies(response);
    expect(
      (
        await fetch(callback, {
          redirect: "manual",
          headers: { Cookie: "jetkvm_oidc_logout_browser=wrong" },
        })
      ).status,
    ).toBe(400);
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 6 * 60_000);
    expect(
      (await fetch(callback, { redirect: "manual", headers: { Cookie: binding } }))
        .status,
    ).toBe(400);
  });
  it.each(["missing", "insecure"])(
    "falls back to local logout for %s metadata",
    async mode => {
      const original = auth;
      logoutMode = mode;
      auth = freshLogoutAuth(`logout-${mode}`);
      try {
        const cookie = responseCookies(await finish(await start(`logout-${mode}`)));
        const me = await fetch(`${base}/me`, { headers: { Cookie: cookie } });
        expect((await me.json()).oidcLogoutProvider).toBeUndefined();
        const response = await logoutRequest(cookie, { providerLogout: true });
        expect(await response.json()).toEqual({ message: "Logged out" });
        expect(response.headers.getSetCookie().join(";")).toContain("session=;");
      } finally {
        auth = original;
      }
    },
  );
  it("retains local logout when fresh discovery is unavailable", async () => {
    const cookie = responseCookies(await finish(await start()));
    const original = auth;
    logoutMode = "unavailable";
    auth = freshLogoutAuth("sso");
    try {
      const response = await logoutRequest(cookie, { providerLogout: true });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ message: "Logged out" });
      expect(response.headers.getSetCookie().join(";")).toContain("session=;");
    } finally {
      auth = original;
    }
  });
  it("falls back locally after provider removal or client ID change", async () => {
    const cookie = responseCookies(await finish(await start()));
    const original = auth;
    try {
      auth = createOIDCAuth([], {
        API_HOSTNAME: base,
        APP_HOSTNAME: base,
        NODE_ENV: "development",
      } as NodeJS.ProcessEnv);
      expect(
        await (await logoutRequest(cookie, { providerLogout: true })).json(),
      ).toEqual({ message: "Logged out" });
      auth = createOIDCAuth(
        [
          {
            key: "sso",
            label: "SSO",
            issuer,
            clientId: "changed",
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
      expect(
        await (await logoutRequest(cookie, { providerLogout: true })).json(),
      ).toEqual({ message: "Logged out" });
    } finally {
      auth = original;
    }
  });
  it("supports explicit no-return logout without storing a browser callback", async () => {
    const original = auth;
    logoutMode = "requires-hint";
    auth = freshLogoutAuth("no-return", false);
    try {
      const response = await logoutRequest(
        responseCookies(await finish(await start("no-return"))),
        { providerLogout: true },
      );
      const url = new URL((await response.json()).redirectTo);
      expect(url.searchParams.get("client_id")).toBe("jetkvm");
      const provider = await fetch(url, { redirect: "manual" });
      expect(provider.status).toBe(200);
      expect(await provider.text()).toBe("Provider session ended");
      for (const key of ["state", "post_logout_redirect_uri", "id_token_hint"])
        expect(url.searchParams.has(key)).toBe(false);
      expect(response.headers.getSetCookie().join(";")).not.toContain(
        "jetkvm_oidc_logout_browser=",
      );
      expect(response.headers.getSetCookie().join(";")).toContain("session=;");
    } finally {
      auth = original;
    }
  });
  it("does not let an old callback clear a newly signed-in account", async () => {
    const response = await logoutRequest(responseCookies(await finish(await start())), {
      providerLogout: true,
    });
    const target = new URL((await response.json()).redirectTo);
    claims.sub = "logout-new-account";
    claims.email = `logout-new-${suffix}@oidc.test`;
    const newSession = responseCookies(await finish(await start()));
    const callback = `${base}/auth/oidc/logout-complete?${new URLSearchParams({ state: target.searchParams.get("state")! })}`;
    const returned = await fetch(callback, {
      redirect: "manual",
      headers: { Cookie: responseCookies(response) + "; " + newSession },
    });
    expect(returned.status).toBe(302);
    expect(returned.headers.getSetCookie().join(";")).not.toContain("session=;");
    const me = await fetch(`${base}/me`, { headers: { Cookie: newSession } });
    expect((await me.json()).email).toBe(claims.email);
  });
});

describe("server session context during OIDC callbacks", () => {
  it.each([true, false])(
    "rejects a late callback when a different valid SID is presented (prior=%s)",
    async hadPrevious => {
      const old = hadPrevious ? responseCookies(await finish(await start())) : undefined;
      const pending = await start("sso", {}, undefined, old);
      const newer = responseCookies(await finish(await start()));
      const response = await finish({
        ...pending,
        cookie: pending.cookie + "; " + newer,
      });
      expect(response.status).toBe(401);
      expect((await fetch(`${base}/me`, { headers: { Cookie: newer } })).status).toBe(
        200,
      );
      if (old)
        expect((await fetch(`${base}/me`, { headers: { Cookie: old } })).status).toBe(
          200,
        );
    },
  );
  it("revokes only the start-captured SID when the Strict cookie is absent", async () => {
    const old = responseCookies(await finish(await start()));
    const pending = await start("sso", {}, undefined, old);
    const newer = responseCookies(await finish(await start()));
    const completed = await finish(pending);
    expect(completed.status).toBe(302);
    expect((await fetch(`${base}/me`, { headers: { Cookie: old } })).status).toBe(401);
    expect((await fetch(`${base}/me`, { headers: { Cookie: newer } })).status).toBe(200);
  });
  it("allows a fresh sign-in with an expired cookie still presented", async () => {
    const old = responseCookies(await finish(await start()));
    const raw = JSON.parse(
      Buffer.from(
        old
          .split(";")
          .find(c => c.trim().startsWith("session="))!
          .trim()
          .slice(8),
        "base64",
      ).toString(),
    ).sid;
    await prisma.cloudSession.update({
      where: { id: createHash("sha256").update(raw).digest("hex") },
      data: { expiresAt: new Date(Date.now() - 1) },
    });
    const pending = await start("sso", {}, undefined, old);
    expect(
      (await finish({ ...pending, cookie: pending.cookie + "; " + old })).status,
    ).toBe(302);
  });
});
