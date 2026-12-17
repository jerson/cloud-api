import express, { type ErrorRequestHandler } from "express";
import cookieSession from "cookie-session";
import type { Server } from "node:http";
import { createHash, randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { authenticated } from "../src/auth";
import { prisma } from "../src/db";
import { HttpError } from "../src/errors";
import {
  authenticateSession,
  CLOUD_SESSION_TTL,
  getSessionUser,
  pruneSessions,
  setSessionUser,
} from "../src/session";
import { createOIDCAuth } from "../src/providers/oidc";
vi.mock("../src/webrtc-signaling", () => ({
  activeConnections: new Map(),
  iceServers: [],
  inFlight: new Set(),
}));
const Devices = await import("../src/devices");

const suffix = randomUUID();
let server: Server, base: string;
let owner: bigint, other: bigint;
let dbFailure: string | undefined;
let lookupCount = 0,
  privilegedCalls = 0;
const cookies = (r: Response) =>
  r.headers
    .getSetCookie()
    .map(c => c.split(";")[0])
    .join("; ");
const token = (cookie: string) =>
  JSON.parse(
    Buffer.from(cookie.split(";")[0].slice("session=".length), "base64").toString(),
  ).sid as string;
const digest = (value: string) => createHash("sha256").update(value).digest("hex");
async function login(google = false) {
  return fetch(`${base}/signin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ google }),
  });
}
async function me(cookie: string) {
  return fetch(`${base}/me`, {
    headers: { Cookie: cookie },
    signal: AbortSignal.timeout(2000),
  });
}
async function logout(cookie: string) {
  return fetch(`${base}/logout`, {
    method: "POST",
    headers: { Cookie: cookie, Origin: base, "Content-Type": "application/json" },
    body: "{}",
    signal: AbortSignal.timeout(2000),
  });
}
beforeAll(async () => {
  prisma.$use(async (params, next) => {
    if (params.model === "CloudSession" && params.action === "findUnique") lookupCount++;
    if (params.model === "CloudSession" && params.action === dbFailure)
      throw new Error("private-database-diagnostic");
    return next(params);
  });
  owner = (
    await prisma.user.create({
      data: {
        email: `owner-${suffix}@sessions.test`,
        identities: {
          create: [
            { provider: "oidc:https://fixture.test", providerUserId: "owner" },
            { provider: "google", providerUserId: "owner-google" },
          ],
        },
      },
    })
  ).id;
  other = (
    await prisma.user.create({
      data: {
        email: `other-${suffix}@sessions.test`,
        identities: {
          create: { provider: "oidc:https://fixture.test", providerUserId: "other" },
        },
      },
    })
  ).id;
  await prisma.device.create({
    data: { id: `other-${suffix}`, userId: other, name: "Other device" },
  });
  const app = express();
  app.use(express.json());
  app.use(
    cookieSession({ keys: ["server-session-fixture-key"], maxAge: CLOUD_SESSION_TTL }),
  );
  app.post("/signin", async (req, res) => {
    await setSessionUser(req, {
      userId: owner,
      provider: req.body.google ? "google" : "oidc:https://fixture.test",
      providerUserId: req.body.google ? "owner-google" : "owner",
      email: `owner-${suffix}@sessions.test`,
      providerToken: req.body.google ? "disposable-google-token" : undefined,
    });
    res.json({});
  });
  app.post("/forge", (req, res) => {
    req.session = { ...req.session, ...req.body };
    res.json({});
  });
  app.get("/me", authenticated, (req, res) => {
    const user = getSessionUser(req);
    res.json({
      userId: user.userId.toString(),
      email: user.email,
      provider: user.provider,
    });
  });
  app.get("/devices/:id", authenticated, Devices.Retrieve);
  app.all("/protected", authenticated, (_req, res) => {
    privilegedCalls++;
    res.json({});
  });
  app.delete("/devices/:id", Devices.Delete);
  // Populate actual ephemeral origins after listen without exposing a bypass in production.
  const env = {
    API_HOSTNAME: "",
    APP_HOSTNAME: "",
    NODE_ENV: "development",
  } as NodeJS.ProcessEnv;
  const logoutAuth = createOIDCAuth([], env);
  app.post("/logout", logoutAuth.logout);
  const errors: ErrorRequestHandler = (error, _req, res, _next) =>
    res
      .status(error instanceof HttpError ? error.status : 500)
      .json({ message: error.message });
  app.use(errors);
  server = await new Promise(resolve => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  env.API_HOSTNAME = base;
  env.APP_HOSTNAME = base;
  process.env.API_HOSTNAME = base;
  process.env.APP_HOSTNAME = base;
});
afterEach(() => {
  dbFailure = undefined;
  vi.restoreAllMocks();
});
afterAll(async () => {
  await new Promise<void>((resolve, reject) =>
    server.close(e => (e ? reject(e) : resolve())),
  );
  await prisma.device.deleteMany({ where: { id: `other-${suffix}` } });
  await prisma.user.deleteMany({ where: { id: { in: [owner, other] } } });
});

describe("server-authoritative cloud sessions", () => {
  it("stores only opaque SID in cookie and only its digest in registry", async () => {
    const cookie = cookies(await login());
    const raw = token(cookie);
    expect(raw).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const payload = JSON.parse(
      Buffer.from(cookie.split(";")[0].slice(8), "base64").toString(),
    );
    expect(Object.keys(payload)).toEqual(["sid"]);
    const row = await prisma.cloudSession.findUniqueOrThrow({
      where: { id: digest(raw) },
    });
    expect(row.userId).toBe(owner);
    expect(row.id).not.toBe(raw);
    expect(row.expiresAt.getTime() - row.createdAt.getTime()).toBeGreaterThan(
      CLOUD_SESSION_TTL - 1000,
    );
    expect((await me(cookie)).status).toBe(200);
  });
  it("logout revokes copied cookies server-side", async () => {
    const cookie = cookies(await login());
    expect((await logout(cookie)).status).toBe(200);
    expect((await me(cookie)).status).toBe(401);
    expect(
      (
        await prisma.cloudSession.findUniqueOrThrow({
          where: { id: digest(token(cookie)) },
        })
      ).revokedAt,
    ).not.toBeNull();
  });
  it("enforces expiry independently of browser cookie attributes", async () => {
    const cookie = cookies(await login());
    await prisma.cloudSession.update({
      where: { id: digest(token(cookie)) },
      data: { expiresAt: new Date(Date.now() - 1) },
    });
    expect((await me(cookie)).status).toBe(401);
  });
  it("rotates and revokes the old current browser session at new sign-in", async () => {
    const cookie = cookies(await login());
    const replacement = await fetch(`${base}/signin`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(token(cookies(replacement))).not.toBe(token(cookie));
    expect((await me(cookie)).status).toBe(401);
    expect((await me(cookies(replacement))).status).toBe(200);
  });
  it("keeps another browser session active when one logs out", async () => {
    const first = cookies(await login()),
      second = cookies(await login());
    await logout(first);
    expect((await me(second)).status).toBe(200);
  });
  it("ignores browser-supplied identity and role fields even in a signed fixture cookie", async () => {
    const cookie = cookies(await login());
    const forged = await fetch(`${base}/forge`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json" },
      body: JSON.stringify({
        userId: other.toString(),
        email: `other-${suffix}@sessions.test`,
        provider: "google",
        role: "admin",
        admin: true,
      }),
    });
    const signed = cookies(forged);
    expect(await (await me(signed)).json()).toMatchObject({
      userId: owner.toString(),
      provider: "oidc:https://fixture.test",
    });
    const device = await fetch(`${base}/devices/other-${suffix}`, {
      headers: { Cookie: signed },
    });
    expect(device.status).toBe(404);
  });
  it("requires old signed profile cookies to sign in again", async () => {
    const cookie = cookies(await login());
    const forged = await fetch(`${base}/forge`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json" },
      body: JSON.stringify({
        sid: null,
        userId: owner.toString(),
        provider: "google",
        providerUserId: "owner-google",
        email: `owner-${suffix}@sessions.test`,
      }),
    });
    expect((await me(cookies(forged))).status).toBe(401);
  });
  it("keeps Google compatibility token server-only", async () => {
    const cookie = cookies(await login(true));
    expect(Buffer.from(cookie.split(";")[0].slice(8), "base64").toString()).not.toContain(
      "disposable-google-token",
    );
    const row = await prisma.cloudSession.findUniqueOrThrow({
      where: { id: digest(token(cookie)) },
    });
    expect(row.providerToken).toBe("disposable-google-token");
    expect(await (await me(cookie)).text()).not.toContain("disposable-google-token");
    await logout(cookie);
    expect(
      (
        await prisma.cloudSession.findUniqueOrThrow({
          where: { id: digest(token(cookie)) },
        })
      ).providerToken,
    ).toBeNull();
  });
  it("rechecks current account identity and email rather than a login snapshot", async () => {
    const cookie = cookies(await login());
    const next = `renamed-${suffix}@sessions.test`;
    await prisma.user.update({ where: { id: owner }, data: { email: next } });
    expect((await (await me(cookie)).json()).email).toBe(next);
    await prisma.user.update({
      where: { id: owner },
      data: { email: `owner-${suffix}@sessions.test` },
    });
    await prisma.userIdentity.deleteMany({
      where: { provider: "oidc:https://fixture.test", providerUserId: "owner" },
    });
    expect((await me(cookie)).status).toBe(401);
    await prisma.userIdentity.create({
      data: {
        userId: owner,
        provider: "oidc:https://fixture.test",
        providerUserId: "owner",
      },
    });
  });
  it.each(["POST", "PUT", "PATCH", "DELETE"])(
    "rejects unsafe cookie %s from foreign/missing/null Origin before database or actions",
    async method => {
      const raw = cookies(await login()),
        before = lookupCount,
        calls = privilegedCalls;
      for (const origin of [undefined, "null", "https://sibling.example.test"]) {
        const response = await fetch(`${base}/protected`, {
          method,
          headers: {
            Cookie: raw,
            "Content-Type": "application/x-www-form-urlencoded",
            ...(origin ? { Origin: origin } : {}),
          },
          body: "id=other&sd=untrusted",
        });
        expect(response.status).toBe(403);
      }
      expect(lookupCount).toBe(before);
      expect(privilegedCalls).toBe(calls);
      expect(
        (
          await fetch(`${base}/protected`, {
            method,
            headers: { Cookie: raw, Origin: base, "Content-Type": "application/json" },
            body: "{}",
          })
        ).status,
      ).toBe(200);
    },
  );
  it("fails closed without exposing DB diagnostics", async () => {
    const cookie = cookies(await login());
    dbFailure = "findUnique";
    const response = await me(cookie);
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain("private-database");
  });
  it("does not report successful logout if registry revocation fails", async () => {
    const cookie = cookies(await login());
    dbFailure = "updateMany";
    const response = await logout(cookie);
    expect(response.status).toBe(500);
    expect(response.headers.getSetCookie().join(";")).not.toContain("session=;");
    dbFailure = undefined;
    expect((await me(cookie)).status).toBe(200);
  });
  it("terminates unauthenticated/revoked DELETE requests without hanging or deleting devices", async () => {
    const url = `${base}/devices/other-${suffix}`;
    expect(
      (
        await fetch(url, {
          method: "DELETE",
          headers: { Origin: base },
          signal: AbortSignal.timeout(2000),
        })
      ).status,
    ).toBe(401);
    const cookie = cookies(await login());
    await logout(cookie);
    expect(
      (
        await fetch(url, {
          method: "DELETE",
          headers: { Cookie: cookie, Origin: base },
          signal: AbortSignal.timeout(2000),
        })
      ).status,
    ).toBe(401);
    expect(await prisma.device.count({ where: { id: `other-${suffix}` } })).toBe(1);
    const valid = cookies(await login());
    dbFailure = "findUnique";
    expect(
      (
        await fetch(url, {
          method: "DELETE",
          headers: { Cookie: valid, Origin: base },
          signal: AbortSignal.timeout(2000),
        })
      ).status,
    ).toBe(500);
    dbFailure = undefined;
    expect((await me(valid)).status).toBe(200);
  });
  it("cleans expired records without deleting active sessions", async () => {
    const active = cookies(await login()),
      expired = cookies(await login());
    await prisma.cloudSession.update({
      where: { id: digest(token(expired)) },
      data: { expiresAt: new Date(Date.now() - 1) },
    });
    await pruneSessions();
    expect((await me(active)).status).toBe(200);
    expect((await me(expired)).status).toBe(401);
  });
});
