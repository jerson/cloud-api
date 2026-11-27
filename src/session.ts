import express from "express";
import { createHash, randomBytes } from "node:crypto";
import { prisma } from "./db";
import { InternalServerError, UnauthorizedError } from "./errors";
import { AuthProvider } from "./auth-providers";
import { normalizeEmail } from "./email";

export const CLOUD_SESSION_TTL = 24 * 60 * 60 * 1000;
export interface SessionUser {
  userId: bigint;
  provider: AuthProvider;
  providerUserId: string;
  email: string;
  picture?: string | null;
  providerToken?: string;
  oidcProviderKey?: string;
  oidcClientId?: string;
}
const principals = new WeakMap<
  object,
  { user: SessionUser; id: string; expires: number }
>();
const revocationListeners = new Set<(id: string) => void>();
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
function sessionID(req: express.Request) {
  const raw = req.session?.sid;
  return typeof raw === "string" && /^[A-Za-z0-9_-]{43}$/.test(raw)
    ? hash(raw)
    : undefined;
}
// A stale flow may not replace a different currently presented signed session.
// Missing Strict cookies on a cross-site callback can only revoke the trusted
// session captured at start; they never imply authority over a newer session.
export async function assertLoginSession(
  req: express.Request,
  previousSessionId?: string,
) {
  let current: string | undefined;
  if (sessionID(req)) {
    try {
      await authenticateSession(req);
      current = getSessionID(req);
    } catch (error) {
      if (!(error instanceof UnauthorizedError)) throw error;
    }
  }
  if (current && current !== previousSessionId)
    throw new UnauthorizedError("Sign-in session changed; start again");
}

export function onSessionRevoked(listener: (id: string) => void) {
  revocationListeners.add(listener);
  return () => {
    revocationListeners.delete(listener);
  };
}
function announceRevocation(id: string) {
  for (const listener of revocationListeners) {
    try {
      listener(id);
    } catch {
      /* A closed socket cannot undo committed revocation. */
    }
  }
}

// Browser cookies carry only a random identifier. Identity, provider credentials,
// absolute expiry and revocation are authoritative database records.
export const setSessionUser = async (
  req: express.Request,
  user: SessionUser,
  login?: { previousSessionId?: string },
) => {
  if (login) await assertLoginSession(req, login.previousSessionId);
  const raw = randomBytes(32).toString("base64url");
  const previous = login ? login.previousSessionId : sessionID(req);
  const expiresAt = new Date(Date.now() + CLOUD_SESSION_TTL);
  await prisma
    .$transaction(async tx => {
      await tx.cloudSession.create({
        data: {
          id: hash(raw),
          userId: user.userId,
          provider: user.provider,
          providerUserId: user.providerUserId,
          oidcProviderKey: user.oidcProviderKey,
          oidcClientId: user.oidcClientId,
          providerToken: user.providerToken,
          expiresAt,
        },
      });
      if (previous)
        await tx.cloudSession.updateMany({
          where: { id: previous, revokedAt: null },
          data: { revokedAt: new Date(), providerToken: null },
        });
    })
    .catch(() => {
      throw new InternalServerError("Authentication temporarily unavailable");
    });
  if (previous) announceRevocation(previous);
  principals.delete(req);
  req.session = { sid: raw };
};

export const authenticateSession = async (req: express.Request): Promise<SessionUser> => {
  principals.delete(req);
  const id = sessionID(req);
  if (!id) throw new UnauthorizedError("Sign in again");
  const record = await prisma.cloudSession
    .findUnique({
      where: { id },
      include: { user: { include: { identities: true } } },
    })
    .catch(() => {
      throw new InternalServerError("Authentication temporarily unavailable");
    });
  if (
    !record ||
    record.revokedAt ||
    record.expiresAt.getTime() <= Date.now() ||
    (!["google"].includes(record.provider) && !record.provider.startsWith("oidc:")) ||
    !record.user.identities.some(
      identity =>
        identity.provider === record.provider &&
        identity.providerUserId === record.providerUserId,
    )
  )
    throw new UnauthorizedError("Session expired or revoked");
  const user: SessionUser = {
    userId: record.user.id,
    provider: record.provider as AuthProvider,
    providerUserId: record.providerUserId,
    email: normalizeEmail(record.user.email),
    picture: record.user.picture,
    providerToken: record.providerToken ?? undefined,
    oidcProviderKey: record.oidcProviderKey ?? undefined,
    oidcClientId: record.oidcClientId ?? undefined,
  };
  principals.set(req, { user, id, expires: record.expiresAt.getTime() });
  return user;
};

// Logout must revoke server authority before clearing the browser identifier.
// Database errors propagate: no successful revocation response is invented.
export const clearSessionUser = async (req: express.Request) => {
  const id = sessionID(req);
  if (id) {
    await prisma.cloudSession
      .updateMany({
        where: { id, revokedAt: null },
        data: { revokedAt: new Date(), providerToken: null },
      })
      .catch(() => {
        throw new InternalServerError("Authentication temporarily unavailable");
      });
    announceRevocation(id);
  }
  principals.delete(req);
  req.session = null;
};
export const getSessionUser = (req: express.Request): SessionUser => {
  const principal = principals.get(req);
  if (!principal || principal.expires <= Date.now())
    throw new UnauthorizedError("Sign in again");
  return principal.user;
};
export const getSessionID = (req: express.Request) => {
  getSessionUser(req);
  return principals.get(req)!.id;
};
export const getCloudIdentity = (req: express.Request) => getSessionUser(req).email;
export async function pruneSessions() {
  const expired = await prisma.cloudSession.findMany({
    where: { expiresAt: { lte: new Date() } },
    select: { id: true },
    take: 500,
  });
  if (expired.length)
    await prisma.cloudSession.deleteMany({
      where: { id: { in: expired.map(row => row.id) }, expiresAt: { lte: new Date() } },
    });
}
