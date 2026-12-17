import express, { type ErrorRequestHandler } from "express";
import cookieSession from "cookie-session";
import type { Server } from "node:http";
import { randomUUID } from "node:crypto";
import { generators, Issuer } from "openid-client";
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
import {
  beginGoogleAttempt,
  consumeGoogleAttempt,
} from "../src/providers/google-attempts";
import { prisma } from "../src/db";
import { authenticated } from "../src/auth";
import { getSessionUser } from "../src/session";
import { HttpError } from "../src/errors";
import * as auth from "../src/auth";
const suffix = randomUUID();
let server: Server, base: string;
let latest: URL;
let callbackCalls = 0;
let discover: ReturnType<typeof vi.spyOn>;
const cookies = (r: Response) =>
  r.headers
    .getSetCookie()
    .map(c => c.split(";")[0])
    .join("; ");
const payload = (cookie: string) =>
  JSON.parse(Buffer.from(cookie.split(";")[0].slice(8), "base64").toString());
async function start(body: object = {}, origin?: string, previous?: string) {
  return fetch(`${base}/oidc/google`, {
    method: "POST",
    headers: {
      Origin: origin ?? base,
      "Content-Type": "application/json",
      ...(previous ? { Cookie: previous } : {}),
    },
    body: JSON.stringify(body),
    redirect: "manual",
  });
}
async function callback(proof: string, state: string, code = "fixture-code") {
  return fetch(`${base}/oidc/callback_o?${new URLSearchParams({ state, code })}`, {
    headers: { Cookie: proof },
    redirect: "manual",
  });
}

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use(cookieSession({ keys: ["google-pending-fixture"], sameSite: "strict" }));
  server = await new Promise<Server>(resolve => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  process.env.API_HOSTNAME = base;
  process.env.APP_HOSTNAME = base;
  process.env.AUTH_PROVIDERS = "google";
  const google = await import("../src/providers/google");
  app.post("/oidc/google", google.Google);
  app.get("/oidc/callback_o", google.Callback);
  app.get("/oidc/callback", google.CallbackBridge);
  app.get("/me", authenticated, (req, res) => {
    const p = getSessionUser(req);
    res.json({ email: p.email, userId: p.userId.toString() });
  });
  const errors: ErrorRequestHandler = (e, _req, res, _next) =>
    res.status(e instanceof HttpError ? e.status : 500).json({ message: e.message });
  app.use(errors);
});
beforeEach(() => {
  callbackCalls = 0;
  vi.spyOn(auth, "isIdentityAllowed").mockReturnValue(true);
  discover = vi.spyOn(Issuer, "discover").mockResolvedValue({
    Client: class {
      authorizationUrl(params: Record<string, string>) {
        latest = new URL(base + "/provider");
        Object.entries(params).forEach(([key, value]) =>
          latest.searchParams.set(key, value),
        );
        return latest.href;
      }
      callbackParams(req: express.Request) {
        return Object.fromEntries(new URL(req.url, base).searchParams);
      }
      async callback(
        _redirect: string,
        params: Record<string, string>,
        checks: { state: string; nonce: string; code_verifier: string },
      ) {
        callbackCalls++;
        expect(checks.state).toBe(latest.searchParams.get("state"));
        expect(checks.nonce).toBe(latest.searchParams.get("nonce"));
        expect(generators.codeChallenge(checks.code_verifier)).toBe(
          latest.searchParams.get("code_challenge"),
        );
        if (params.code === "bad") throw new Error("private-google-token-diagnostic");
        return {
          id_token: "server-only-google-fixture-token",
          claims: () => ({ sub: `google-${suffix}` }),
        };
      }
      async userinfo() {
        return {
          email: `google-${suffix}@pending.test`,
          picture: "https://images.example.test/avatar.png",
        };
      }
    },
  } as never);
});
afterEach(() => vi.restoreAllMocks());
afterAll(async () => {
  await new Promise<void>((resolve, reject) =>
    server.close(e => (e ? reject(e) : resolve())),
  );
  await prisma.device.deleteMany({ where: { id: `google-device-${suffix}` } });
  await prisma.user.deleteMany({ where: { email: `google-${suffix}@pending.test` } });
});

describe("server-only Google pending authentication", () => {
  it("keeps PKCE,nonce and return path out of cookie and mints SID-only session", async () => {
    const response = await start({ returnTo: "/devices" });
    expect(response.status).toBe(302);
    expect(latest.searchParams.has("prompt")).toBe(false);
    const proof = cookies(response),
      p = payload(proof);
    expect(Object.keys(p)).toEqual(["googleLogin"]);
    expect(p.googleLogin).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const state = latest.searchParams.get("state")!;
    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(JSON.stringify(p)).not.toContain("verifier");
    expect(JSON.stringify(p)).not.toContain("nonce");
    const completed = await callback(proof, state);
    expect(completed.status).toBe(302);
    expect(completed.headers.get("location")).toBe(`${base}/devices`);
    expect(Object.keys(payload(cookies(completed)))).toEqual(["sid"]);
    expect(
      (await fetch(`${base}/me`, { headers: { Cookie: cookies(completed) } })).status,
    ).toBe(200);
    expect((await callback(proof, state)).status).toBe(400);
  });
  it("rejects wrong/missing/replayed proof before provider discovery or exchange", async () => {
    const response = await start(),
      proof = cookies(response),
      state = latest.searchParams.get("state")!;
    const count = discover.mock.calls.length;
    expect((await callback("", state)).status).toBe(400);
    expect((await callback(proof, "wrong")).status).toBe(400);
    expect(discover.mock.calls.length).toBe(count);
    expect(callbackCalls).toBe(0);
    expect((await callback(proof, state)).status).toBe(302);
    const done = discover.mock.calls.length;
    expect((await callback(proof, state)).status).toBe(400);
    expect(discover.mock.calls.length).toBe(done);
  });
  it("expires server attempts after five minutes", async () => {
    const response = await start(),
      state = latest.searchParams.get("state")!;
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 6 * 60_000);
    expect((await callback(cookies(response), state)).status).toBe(400);
    expect(callbackCalls).toBe(0);
  });
  it("invalidates an older pending sign-in when another is started", async () => {
    const first = await start(),
      oldState = latest.searchParams.get("state")!;
    const second = await start({}, undefined, cookies(first)),
      state = latest.searchParams.get("state")!;
    expect((await callback(cookies(first), oldState)).status).toBe(400);
    expect((await callback(cookies(second), state)).status).toBe(302);
  });
  it("consumes failed exchanges without exposing raw credential diagnostics", async () => {
    const response = await start(),
      proof = cookies(response),
      state = latest.searchParams.get("state")!;
    const failed = await callback(proof, state, "bad");
    expect(failed.status).toBe(401);
    expect(await failed.text()).not.toContain("private-google-token");
    expect((await callback(proof, state)).status).toBe(400);
  });
  it("rejects foreign origins and non-adoption external return URLs before discovery", async () => {
    expect((await start({}, "https://attacker.example.test")).status).toBe(403);
    expect((await start({ returnTo: "https://attacker.example.test/" })).status).toBe(
      400,
    );
    expect((await start({ returnTo: "javascript:alert(1)" })).status).toBe(400);
    expect(discover).not.toHaveBeenCalled();
  });
  it("preserves the bounded device adoption handoff", async () => {
    const response = await start({
      deviceId: `google-device-${suffix}`,
      returnTo: "http://192.0.2.10/adopt?state=one-time-code",
    });
    const state = latest.searchParams.get("state")!;
    expect(latest.searchParams.get("prompt")).toBe("select_account");
    const completed = await callback(cookies(response), state);
    expect(completed.status).toBe(302);
    const target = new URL(completed.headers.get("location")!);
    expect(target.origin).toBe("http://192.0.2.10");
    expect(target.pathname).toBe("/adopt");
    expect(target.searchParams.get("state")).toBe("one-time-code");
    expect(target.searchParams.get("deviceId")).toBe(`google-device-${suffix}`);
    expect(target.searchParams.has("tempToken")).toBe(true);
  });
  it("keeps the SameSite bridge local and escapes query text", async () => {
    const state = `'\"><script>alert(1)</script>`;
    const response = await fetch(
      `${base}/oidc/callback?${new URLSearchParams({ state, code: "disposable" })}`,
      { redirect: "manual" },
    );
    const body = await response.text();
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    expect(body).toContain("/oidc/callback_o?");
    expect(body).not.toContain("<script>");
    expect(body).not.toContain(state);
  });
});
