import { generators, Issuer } from "openid-client";
import express from "express";
import { BadRequestError, ForbiddenError, UnauthorizedError } from "../errors";
import { isIdentityAllowed } from "../auth";
import { normalizeEmail } from "../email";
import {
  authenticateSession,
  assertLoginSession,
  getSessionID,
  setSessionUser,
} from "../session";
import { upsertUserIdentity } from "../user-identities";
import { prisma } from "../db";
import { requireAuthProviderEnabled } from "../auth-providers";
import * as crypto from "crypto";
import { beginGoogleAttempt, consumeGoogleAttempt } from "./google-attempts";
import { oidcReturnTo } from "./oidc";

const API_HOSTNAME = process.env.API_HOSTNAME;
const APP_HOSTNAME = process.env.APP_HOSTNAME;
const REDIRECT_URI = `${API_HOSTNAME}/oidc/callback`;

const getGoogleOIDCClient = async () => {
  const googleIssuer = await Issuer.discover("https://accounts.google.com");
  return new googleIssuer.Client({
    client_id: process.env.GOOGLE_CLIENT_ID!,
    client_secret: process.env.GOOGLE_CLIENT_SECRET!,
    redirect_uris: [REDIRECT_URI],
    response_types: ["code"],
  });
};

export const Google = async (req: express.Request, res: express.Response) => {
  requireAuthProviderEnabled("google");
  if (
    ![new URL(APP_HOSTNAME).origin, new URL(API_HOSTNAME).origin].includes(
      req.get("Origin") ?? "",
    )
  )
    throw new ForbiddenError("Invalid sign-in origin");
  const deviceId = req.body?.deviceId;
  if (
    deviceId !== undefined &&
    (typeof deviceId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(deviceId))
  )
    throw new BadRequestError("Invalid device ID");
  const destination = oidcReturnTo(req.body?.returnTo, deviceId, APP_HOSTNAME);
  let previousSessionId: string | undefined;
  if (req.session?.sid) {
    try {
      await authenticateSession(req);
      previousSessionId = getSessionID(req);
    } catch (error) {
      if (!(error instanceof UnauthorizedError)) throw error;
    }
  }
  const attempt = beginGoogleAttempt(
    destination,
    deviceId,
    req.session?.googleLogin,
    previousSessionId,
  );
  const sid = req.session?.sid;
  req.session = {
    ...(typeof sid === "string" ? { sid } : {}),
    googleLogin: attempt.browser,
  };
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");

  const client = await getGoogleOIDCClient();
  const authorizationUrl = client.authorizationUrl({
    scope: "openid email profile",
    state: attempt.state,
    nonce: attempt.nonce,
    code_challenge: generators.codeChallenge(attempt.verifier),
    code_challenge_method: "S256",
    ...(deviceId ? { prompt: "select_account" } : {}),
  });

  return res.redirect(authorizationUrl);
};

export const Callback = async (req: express.Request, res: express.Response) => {
  requireAuthProviderEnabled("google");
  const attempt = consumeGoogleAttempt(req.query.state, req.session?.googleLogin);
  await assertLoginSession(req, attempt.previousSessionId);
  delete req.session!.googleLogin;
  const client = await getGoogleOIDCClient();
  const params = client.callbackParams(req);
  if (!params)
    throw new BadRequestError("Missing callback parameters", "missing_callback_params");
  const deviceId = attempt.deviceId,
    returnTo = attempt.returnTo;
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  let tokenSet, userInfo;
  try {
    tokenSet = await client.callback(REDIRECT_URI, params, {
      state: params.state,
      nonce: attempt.nonce,
      code_verifier: attempt.verifier,
    });
    userInfo = await client.userinfo(tokenSet);
  } catch {
    throw new UnauthorizedError("Google sign-in could not be verified; try again");
  }
  const tokenClaims = tokenSet.claims();
  if (!tokenClaims)
    throw new BadRequestError("Missing claims in token", "missing_claims");
  if (!tokenSet.id_token)
    throw new BadRequestError("Missing ID Token", "missing_id_token");
  if (!userInfo.email)
    throw new BadRequestError("Missing email claim in user info", "missing_email_claim");

  const normalizedEmail = normalizeEmail(userInfo.email);
  if (!isIdentityAllowed(normalizedEmail)) {
    req.session = null;
    throw new UnauthorizedError("Account is not in the allowlist", "account_not_allowed");
  }

  const { user } = await upsertUserIdentity({
    provider: "google",
    providerUserId: tokenClaims.sub,
    email: normalizedEmail,
    picture: userInfo.picture,
  });

  await setSessionUser(
    req,
    {
      userId: user.id,
      provider: "google",
      providerUserId: tokenClaims.sub,
      email: normalizedEmail,
      picture: userInfo.picture,
      providerToken: tokenSet.id_token,
    },
    { previousSessionId: attempt.previousSessionId },
  );

  if (deviceId) {
    const deviceAdopted = await prisma.device.findUnique({
      where: { id: deviceId },
      select: { userId: true },
    });

    const isAdoptedByCurrentUser = deviceAdopted?.userId === user.id;
    const isAdoptedByOther = deviceAdopted && !isAdoptedByCurrentUser;
    if (isAdoptedByOther) {
      return res.redirect(`${APP_HOSTNAME}/devices/already-adopted`);
    }

    const tempToken = crypto.randomBytes(20).toString("hex");
    const tempTokenExpiresAt = new Date(new Date().getTime() + 5 * 60000);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        device: {
          upsert: {
            create: { id: deviceId, tempToken, tempTokenExpiresAt },
            where: { id: deviceId },
            update: { tempToken, tempTokenExpiresAt },
          },
        },
      },
    });

    const url = new URL(returnTo);
    url.searchParams.append("tempToken", tempToken);
    url.searchParams.append("deviceId", deviceId);
    url.searchParams.append("cloudIdentity", normalizedEmail);
    url.searchParams.append("oidcGoogle", tokenSet.id_token.toString());
    url.searchParams.append("clientId", process.env.GOOGLE_CLIENT_ID!);
    return res.redirect(url.toString());
  }

  return res.redirect(returnTo);
};

// A committed same-origin page restores SameSite=Strict cookies before the
// actual Google callback. Only a fixed local path is used; query text is escaped.
export const CallbackBridge = (req: express.Request, res: express.Response) => {
  const query = new URL(req.url, "http://local.invalid").search;
  const target = ("/oidc/callback_o" + query).replace(
    /[&<>"']/g,
    char =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]!,
  );
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  return res
    .type("html")
    .send(
      `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0; url=${target}"><title>Completing sign-in</title><style>body{font:16px system-ui,sans-serif;background:#fff;color:#111;padding:24px}@media(prefers-color-scheme:dark){body{background:#000;color:#eee}}a{color:inherit}</style></head><body><a href="${target}">Continue sign-in</a></body></html>`,
    );
};
