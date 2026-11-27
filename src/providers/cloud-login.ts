import type { Request, Response } from "express";
import { randomBytes } from "node:crypto";
import { prisma } from "../db";
import { setSessionUser, type SessionUser } from "../session";

// Generic OIDC providers use the cloud's device identity protocol.
export async function completeCloudLogin(
  req: Request,
  res: Response,
  user: SessionUser,
  deviceId?: string,
  returnTo = `${process.env.APP_HOSTNAME}/devices`,
  login?: { previousSessionId?: string },
) {
  await setSessionUser(req, user, login);
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (!deviceId) return res.redirect(returnTo);

  const device = await prisma.device.findUnique({
    where: { id: deviceId },
    select: { userId: true },
  });
  if (device && device.userId !== user.userId) {
    return res.redirect(`${process.env.APP_HOSTNAME}/devices/already-adopted`);
  }
  const tempToken = randomBytes(20).toString("hex");
  await prisma.user.update({
    where: { id: user.userId },
    data: {
      device: {
        upsert: {
          create: {
            id: deviceId,
            tempToken,
            tempTokenExpiresAt: new Date(Date.now() + 5 * 60_000),
          },
          where: { id: deviceId },
          update: { tempToken, tempTokenExpiresAt: new Date(Date.now() + 5 * 60_000) },
        },
      },
    },
  });
  const url = new URL(returnTo);
  url.searchParams.set("tempToken", tempToken);
  url.searchParams.set("deviceId", deviceId);
  url.searchParams.set("cloudIdentity", user.email);
  return res.redirect(url.toString());
}
