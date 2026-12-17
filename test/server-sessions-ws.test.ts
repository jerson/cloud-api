import express, { type ErrorRequestHandler } from "express";
import cookieSession from "cookie-session";
import { createServer, type Server } from "node:http";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { WebSocket } from "ws";
import { beforeAll, afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { prisma } from "../src/db";
import { setSessionUser } from "../src/session";
import { createOIDCAuth } from "../src/providers/oidc";
import { HttpError } from "../src/errors";
vi.mock("../src/index", async () => ({
  cookieSessionMiddleware: (await import("cookie-session")).default({
    keys: ["ws-session-fixture-key"],
  }),
}));
const { registerWebSocketRouter } = await import("../src/webrtc-signaling");
const suffix = randomUUID();
let server: Server, base: string, owner: bigint;
let failLookup = false;
const clients = new Set<WebSocket>(),
  devices = new Set<WebSocket>();
const deviceId = (i: number) => `ws-${i}-${suffix}`;
const cookie = (r: Response) =>
  r.headers
    .getSetCookie()
    .map(c => c.split(";")[0])
    .join("; ");
const id = (c: string) =>
  createHash("sha256")
    .update(JSON.parse(Buffer.from(c.split(";")[0].slice(8), "base64").toString()).sid)
    .digest("hex");
async function login() {
  return cookie(await fetch(`${base}/signin`, { method: "POST" }));
}
async function open(raw: string, path: string, origin: string | undefined = base) {
  const ws = new WebSocket(base.replace("http:", "ws:") + path, {
    headers: { Cookie: raw, ...(origin ? { Origin: origin } : {}) },
    handshakeTimeout: 2000,
  });
  const messages: string[] = [];
  ws.on("message", data => messages.push(data.toString()));
  ws.on("error", () => {});
  await once(ws, "open");
  clients.add(ws);
  return { ws, messages };
}
async function closed(ws: WebSocket) {
  if (ws.readyState === WebSocket.CLOSED) return;
  await once(ws, "close", { signal: AbortSignal.timeout(2000) });
}

beforeAll(async () => {
  prisma.$use(async (params, next) => {
    if (failLookup && params.model === "CloudSession" && params.action === "findUnique")
      throw new Error("private-db-error");
    return next(params);
  });
  owner = (
    await prisma.user.create({
      data: {
        email: `ws-${suffix}@sessions.test`,
        identities: { create: { provider: "google", providerUserId: `ws-${suffix}` } },
      },
    })
  ).id;
  for (const i of [1, 2])
    await prisma.device.create({
      data: {
        id: deviceId(i),
        userId: owner,
        secretToken: `disposable-secret-${i}-${suffix}`,
      },
    });
  const app = express();
  app.use(express.json());
  app.use(cookieSession({ keys: ["ws-session-fixture-key"] }));
  app.post("/signin", async (req, res) => {
    await setSessionUser(req, {
      userId: owner,
      provider: "google",
      providerUserId: `ws-${suffix}`,
      email: `ws-${suffix}@sessions.test`,
      providerToken: "server-only-fixture-google-token",
    });
    res.json({});
  });
  app.post("/legacy", (req, res) => {
    req.session = {
      userId: owner.toString(),
      provider: "google",
      providerUserId: `ws-${suffix}`,
      email: `ws-${suffix}@sessions.test`,
    };
    res.json({});
  });
  const env = {
    API_HOSTNAME: "",
    APP_HOSTNAME: "",
    NODE_ENV: "development",
  } as NodeJS.ProcessEnv;
  const auth = createOIDCAuth([], env);
  app.post("/logout", auth.logout);
  const errors: ErrorRequestHandler = (e, _req, res, _next) =>
    res.status(e instanceof HttpError ? e.status : 500).json({ message: "Failed" });
  app.use(errors);
  server = createServer(app);
  registerWebSocketRouter(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  env.API_HOSTNAME = base;
  env.APP_HOSTNAME = base;
  process.env.API_HOSTNAME = base;
  process.env.APP_HOSTNAME = base;
  for (const i of [1, 2]) {
    const ws = new WebSocket(base.replace("http:", "ws:") + "/", {
      headers: {
        Authorization: `Bearer disposable-secret-${i}-${suffix}`,
        "X-Device-ID": deviceId(i),
      },
    });
    ws.on("error", () => {});
    await once(ws, "open");
    devices.add(ws);
  }
});
afterEach(async () => {
  failLookup = false;
  for (const ws of clients) {
    if (ws.readyState !== WebSocket.CLOSED) {
      ws.terminate();
      await closed(ws);
    }
  }
  clients.clear();
});
afterAll(async () => {
  for (const ws of devices) {
    ws.terminate();
    await closed(ws);
  }
  await new Promise<void>(resolve => server.close(() => resolve()));
});

describe("server-authoritative browser WebSockets", () => {
  it("rejects missing/foreign Origin and legacy profile cookies at upgrade", async () => {
    const valid = await login();
    await expect(
      open(
        valid,
        `/webrtc/signaling/client?id=${deviceId(1)}`,
        "https://attacker.example.test",
      ),
    ).rejects.toThrow();

    const missing = new WebSocket(
      base.replace("http:", "ws:") + `/webrtc/signaling/client?id=${deviceId(2)}`,
      { headers: { Cookie: valid }, handshakeTimeout: 2000 },
    );
    missing.on("error", () => {});
    await expect(once(missing, "open")).rejects.toThrow();
    const legacy = cookie(await fetch(`${base}/legacy`, { method: "POST" }));
    await expect(
      open(legacy, `/webrtc/signaling/client?id=${deviceId(2)}`),
    ).rejects.toThrow();
  });
  it("closes only the current revoked session's browser socket", async () => {
    const first = await login(),
      second = await login();
    const a = await open(first, `/webrtc/signaling/client?id=${deviceId(1)}`),
      b = await open(second, `/webrtc/signaling/client?id=${deviceId(2)}`);
    const response = await fetch(`${base}/logout`, {
      method: "POST",
      headers: { Cookie: first, Origin: base, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(response.status).toBe(200);
    await closed(a.ws);
    expect(b.ws.readyState).toBe(WebSocket.OPEN);
    b.ws.send("ping");
    await vi.waitFor(() => expect(b.messages).toContain("pong"));
    for (const device of devices) expect(device.readyState).toBe(WebSocket.OPEN);
  });
  it("does not let a second session replace an active device's handlers", async () => {
    const first = await login(),
      second = await login();
    const a = await open(first, `/webrtc/signaling/client?id=${deviceId(1)}`),
      b = await open(second, `/webrtc/signaling/client?id=${deviceId(1)}`);
    await closed(b.ws);
    expect(a.ws.readyState).toBe(WebSocket.OPEN);
    [...devices][0].send(JSON.stringify({ type: "answer", data: "first-session-only" }));
    await vi.waitFor(() =>
      expect(a.messages.some(m => m.includes("first-session-only"))).toBe(true),
    );
    await fetch(`${base}/logout`, {
      method: "POST",
      headers: { Cookie: second, Origin: base, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(a.ws.readyState).toBe(WebSocket.OPEN);
  });
  it("rejects a copied revoked cookie at a later upgrade", async () => {
    const raw = await login();
    await prisma.cloudSession.update({
      where: { id: id(raw) },
      data: { revokedAt: new Date() },
    });
    await expect(
      open(raw, `/webrtc/signaling/client?id=${deviceId(1)}`),
    ).rejects.toThrow();
  });
  it("rechecks session expiry on incoming client messages", async () => {
    const raw = await login();
    const client = await open(raw, `/webrtc/signaling/client?id=${deviceId(1)}`);
    await prisma.cloudSession.update({
      where: { id: id(raw) },
      data: { expiresAt: new Date(Date.now() - 1) },
    });
    client.ws.send("ping");
    await closed(client.ws);
    expect(client.messages).not.toContain("pong");
  });
  it("does not forward device replies after manual registry revocation", async () => {
    const raw = await login();
    const client = await open(raw, `/webrtc/signaling/client?id=${deviceId(1)}`);
    await prisma.cloudSession.update({
      where: { id: id(raw) },
      data: { revokedAt: new Date() },
    });
    [...devices][0].send(JSON.stringify({ type: "answer", data: "must-not-forward" }));
    await closed(client.ws);
    expect(client.messages.some(m => m.includes("must-not-forward"))).toBe(false);
  });
  it("bounds signaling payloads without stopping the API or device channel", async () => {
    const raw = await login(),
      client = await open(raw, `/webrtc/signaling/client?id=${deviceId(1)}`);
    client.ws.send(Buffer.alloc(300 * 1024));
    await closed(client.ws);
    expect((await fetch(`${base}/signin`, { method: "POST" })).status).toBe(200);
    for (const device of devices) expect(device.readyState).toBe(WebSocket.OPEN);
  });
  it("fails closed on database outage before forwarding a device reply", async () => {
    const raw = await login();
    const client = await open(raw, `/webrtc/signaling/client?id=${deviceId(1)}`);
    failLookup = true;
    [...devices][0].send(JSON.stringify({ type: "answer", data: "private-reply" }));
    await closed(client.ws);
    expect(client.messages.some(m => m.includes("private-reply"))).toBe(false);
  });
});
