import type { Request, Response } from "express";
import { createHash, randomBytes } from "node:crypto";
import { generators, Issuer, type Client } from "openid-client";
import { OIDC_PROVIDERS, allowsOIDCURL, type OIDCProvider } from "../oidc-config";
import { BadRequestError, ForbiddenError, UnauthorizedError } from "../errors";
import { normalizeEmail } from "../email";
import { isIdentityAllowed } from "../auth";
import { upsertUserIdentity } from "../user-identities";
import { completeCloudLogin } from "./cloud-login";

const COOKIE = "jetkvm_oidc_browser";
const TTL = 5 * 60_000;
const digest = (value: string) => createHash("sha256").update(value).digest("hex");
interface Attempt {
  key: string;
  browser: string;
  state: string;
  nonce: string;
  verifier: string;
  expires: number;
  deviceId?: string;
  returnTo: string;
}

export function oidcReturnTo(
  raw: unknown,
  deviceId: string | undefined,
  appHostname: string,
) {
  const app = new URL(appHostname);
  if (raw === undefined || raw === "") return new URL("/devices", app).href;
  if (typeof raw !== "string" || raw.length > 2048 || /[\\\r\n\t]/.test(raw)) {
    throw new BadRequestError("Invalid returnTo");
  }
  let url: URL;
  try {
    url = new URL(raw, app);
  } catch {
    throw new BadRequestError("Invalid returnTo");
  }
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.hash ||
    (url.origin !== app.origin && !(deviceId && url.pathname === "/adopt"))
  ) {
    throw new BadRequestError("Invalid returnTo");
  }
  return url.href;
}

export function createOIDCAuth(providers = OIDC_PROVIDERS, env = process.env) {
  const attempts = new Map<string, Attempt>();
  const clients = new Map<string, Promise<Client>>();
  const providerByKey = (req: Request) => {
    const provider = providers.find(p => p.key === req.params.provider);
    if (!provider) throw new BadRequestError("Unknown OIDC provider");
    return provider;
  };
  const redirectURI = (p: OIDCProvider) =>
    `${env.API_HOSTNAME}/auth/oidc/${p.key}/callback`;
  const getClient = (p: OIDCProvider) => {
    let pending = clients.get(p.key);
    if (!pending) {
      pending = (async () => {
        const issuer = await Issuer.discover(p.issuer);
        if (issuer.issuer !== p.issuer)
          throw new Error("OIDC discovery issuer does not match configuration");
        for (const endpoint of [
          issuer.metadata.authorization_endpoint,
          issuer.metadata.token_endpoint,
          issuer.metadata.jwks_uri,
        ]) {
          if (!endpoint || !allowsOIDCURL(endpoint, env.NODE_ENV === "production")) {
            throw new Error("Invalid OIDC discovery endpoint");
          }
        }
        const methods = issuer.metadata.token_endpoint_auth_methods_supported ?? [
          "client_secret_basic",
        ];
        const method = methods.includes("client_secret_basic")
          ? "client_secret_basic"
          : "client_secret_post";
        if (!methods.includes(method))
          throw new Error("OIDC provider must support a client secret");
        const signingAlgorithms = issuer.metadata.id_token_signing_alg_values_supported;
        const signingAlgorithm = [
          "RS256",
          "PS256",
          "ES256",
          "EdDSA",
          "RS384",
          "PS384",
          "ES384",
          "RS512",
          "PS512",
          "ES512",
        ].find(alg =>
          Array.isArray(signingAlgorithms) && signingAlgorithms.includes(alg),
        );
        if (!signingAlgorithm)
          throw new Error("OIDC provider must support asymmetric signed ID tokens");
        return new issuer.Client({
          client_id: p.clientId,
          client_secret: env[p.clientSecretEnv],
          redirect_uris: [redirectURI(p)],
          response_types: ["code"],
          token_endpoint_auth_method: method,
          id_token_signed_response_alg: signingAlgorithm,
        });
      })();
      clients.set(p.key, pending);
      pending.catch(() => clients.delete(p.key));
    }
    return pending;
  };
  const cookieOptions = {
    httpOnly: true,
    secure: env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/auth/oidc",
  };

  return {
    start: async (req: Request, res: Response) => {
      const provider = providerByKey(req);
      const origin = req.get("Origin");
      if (
        !origin ||
        ![new URL(env.APP_HOSTNAME).origin, new URL(env.API_HOSTNAME).origin].includes(
          origin,
        )
      ) {
        throw new ForbiddenError("Invalid sign-in origin");
      }
      for (const [state, attempt] of attempts)
        if (attempt.expires <= Date.now()) attempts.delete(state);
      if (attempts.size >= 1000)
        throw new BadRequestError("Too many pending sign-ins; try again shortly");
      if (!req.body || typeof req.body !== "object" || Array.isArray(req.body))
        throw new BadRequestError("Invalid sign-in request");
      const deviceId =
        typeof req.body.deviceId === "string" ? req.body.deviceId : undefined;
      if (req.body.deviceId !== undefined && typeof req.body.deviceId !== "string")
        throw new BadRequestError("Invalid device ID");
      if (deviceId && !/^[A-Za-z0-9_-]{1,128}$/.test(deviceId))
        throw new BadRequestError("Invalid device ID");
      const returnTo = oidcReturnTo(req.body.returnTo, deviceId, env.APP_HOSTNAME);
      const client = await getClient(provider);
      const browser = randomBytes(32).toString("base64url");
      const state = generators.state();
      const attempt: Attempt = {
        key: provider.key,
        browser: digest(browser),
        state,
        nonce: generators.nonce(),
        verifier: generators.codeVerifier(),
        expires: Date.now() + TTL,
        deviceId,
        returnTo,
      };
      attempts.set(state, attempt);
      res.cookie(COOKIE, browser, { ...cookieOptions, maxAge: TTL });
      res.setHeader("Cache-Control", "no-store");
      return res.redirect(
        client.authorizationUrl({
          scope: "openid profile email",
          state,
          nonce: attempt.nonce,
          code_challenge: generators.codeChallenge(attempt.verifier),
          code_challenge_method: "S256",
        }),
      );
    },
    callback: async (req: Request, res: Response) => {
      const provider = providerByKey(req);
      const state = typeof req.query.state === "string" ? req.query.state : "";
      const attempt = attempts.get(state);
      const browser = req.headers.cookie
        ?.split(";")
        .map(c => c.trim())
        .find(c => c.startsWith(`${COOKIE}=`))
        ?.slice(COOKIE.length + 1);
      if (
        !attempt ||
        attempt.key !== provider.key ||
        attempt.expires <= Date.now() ||
        !browser ||
        digest(browser) !== attempt.browser
      ) {
        throw new BadRequestError("Invalid or expired OIDC sign-in; please try again");
      }
      // Consume on the server before exchange. Replaying the browser cookie
      // cannot replay a completed (or failed) transaction.
      attempts.delete(state);
      res.clearCookie(COOKIE, cookieOptions);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      const client = await getClient(provider);
      let claims;
      try {
        const tokens = await client.callback(
          redirectURI(provider),
          client.callbackParams(req),
          {
            state: attempt.state,
            nonce: attempt.nonce,
            code_verifier: attempt.verifier,
            response_type: "code",
          },
        );
        claims = tokens.claims();
      } catch {
        throw new UnauthorizedError(
          "OIDC sign-in could not be verified; please try again",
        );
      }
      if (
        typeof claims.sub !== "string" ||
        !/^[\x21-\x7e]{1,255}$/.test(claims.sub) ||
        typeof claims.email !== "string" ||
        claims.email.length > 254 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(claims.email)
      ) {
        throw new BadRequestError(
          "OIDC provider must supply a subject and valid email in the ID token",
        );
      }
      if (provider.requireVerifiedEmail !== false && claims.email_verified !== true) {
        throw new UnauthorizedError("OIDC email must be verified", "email_not_verified");
      }
      const email = normalizeEmail(claims.email);
      if (!isIdentityAllowed(email))
        throw new UnauthorizedError(
          "Account is not in the allowlist",
          "account_not_allowed",
        );
      // Issuer, rather than configurable display key, namespaces the subject.
      const identityProvider = `oidc:${provider.issuer}` as const;
      const { user } = await upsertUserIdentity({
        provider: identityProvider,
        providerUserId: claims.sub,
        email,
      });
      return completeCloudLogin(
        req,
        res,
        {
          userId: user.id,
          provider: identityProvider,
          providerUserId: claims.sub,
          email,
        },
        attempt.deviceId,
        attempt.returnTo,
      );
    },
  };
}
