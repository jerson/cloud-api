import type { Request, Response } from "express";
import { createHash, randomBytes } from "node:crypto";
import { generators, Issuer, type Client } from "openid-client";
import {
  OIDC_ID_TOKEN_ALGORITHMS,
  OIDC_PROVIDERS,
  allowsOIDCURL,
  type OIDCProvider,
} from "../oidc-config";
import { BadRequestError, ForbiddenError, UnauthorizedError } from "../errors";
import { normalizeEmail } from "../email";
import { isIdentityAllowed } from "../auth";
import { upsertUserIdentity } from "../user-identities";
import { completeCloudLogin } from "./cloud-login";
import { fetchOIDCJSON } from "./oidc-json";
import { isMLDSAAlgorithm, verifyMLDSAIDToken } from "./oidc-ml-dsa";
import {
  authenticateSession,
  assertLoginSession,
  clearSessionUser,
  getSessionID,
  getSessionUser,
} from "../session";

const COOKIE = "jetkvm_oidc_browser";
const LOGOUT_COOKIE = "jetkvm_oidc_logout_browser";
const LOGOUT_CALLBACK = "/auth/oidc/logout-complete";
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
  previousSessionId?: string;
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

// Use bounded, non-redirecting JSON fetches so UserInfo never forwards the bearer token.
async function fetchOIDCUserInfo(endpoint: string, accessToken: unknown) {
  if (typeof accessToken !== "string" || !accessToken)
    throw new Error("Missing UserInfo access token");
  return fetchOIDCJSON(
    endpoint,
    { Accept: "application/json", Authorization: `Bearer ${accessToken}` },
    ["application/json"],
  );
}

export function createOIDCAuth(providers = OIDC_PROVIDERS, env = process.env) {
  const attempts = new Map<string, Attempt>();
  const logoutAttempts = new Map<
    string,
    { key: string; issuer: string; clientId: string; browser: string; expires: number }
  >();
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
        if (
          issuer.metadata.userinfo_endpoint !== undefined &&
          (typeof issuer.metadata.userinfo_endpoint !== "string" ||
            !allowsOIDCURL(
              issuer.metadata.userinfo_endpoint,
              env.NODE_ENV === "production",
            ))
        ) {
          throw new Error("Invalid OIDC UserInfo endpoint");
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
        const advertised = (alg: string) =>
          Array.isArray(signingAlgorithms) && signingAlgorithms.includes(alg);
        if (p.idTokenSigningAlg && !advertised(p.idTokenSigningAlg))
          throw new Error(
            "OIDC provider does not advertise the configured ID token signing algorithm",
          );
        const signingAlgorithm =
          p.idTokenSigningAlg ?? OIDC_ID_TOKEN_ALGORITHMS.find(advertised);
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

  const logoutCookieOptions = { ...cookieOptions, path: LOGOUT_CALLBACK };
  const associatedProvider = (req: Request) => {
    let session;
    try {
      session = getSessionUser(req);
    } catch {
      return undefined;
    }
    return providers.find(
      p =>
        p.key === session.oidcProviderKey &&
        p.clientId === session.oidcClientId &&
        session.provider === `oidc:${p.issuer}`,
    );
  };
  const logoutEndpoint = (client: Client) => {
    const raw = client.issuer.metadata.end_session_endpoint;
    return typeof raw === "string" && allowsOIDCURL(raw, env.NODE_ENV === "production")
      ? raw
      : undefined;
  };
  const logoutProvider = async (req: Request) => {
    const p = associatedProvider(req);
    if (!p) return undefined;
    try {
      return logoutEndpoint(await getClient(p)) ? p.label : undefined;
    } catch {
      return undefined;
    }
  };

  return {
    logoutProvider,
    logout: async (req: Request, res: Response) => {
      // SameSite alone is not the logout CSRF boundary. Accept only the exact
      // configured UI/API origin and JSON, never cross-site form submissions.
      if (
        ![new URL(env.APP_HOSTNAME).origin, new URL(env.API_HOSTNAME).origin].includes(
          req.get("Origin") ?? "",
        ) ||
        req.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !==
          "application/json"
      )
        throw new ForbiddenError("Invalid logout origin or encoding");
      const body = req.body ?? {};
      if (
        !body ||
        typeof body !== "object" ||
        Array.isArray(body) ||
        Object.keys(body).some(key => key !== "providerLogout") ||
        (body.providerLogout !== undefined && typeof body.providerLogout !== "boolean")
      )
        throw new BadRequestError("Invalid logout request");
      try {
        await authenticateSession(req);
      } catch (error) {
        if (!(error instanceof UnauthorizedError)) throw error;
      }
      const p = associatedProvider(req);
      // Revoke authoritative state before clearing the cookie or contacting SSO.
      await clearSessionUser(req);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      const local = () => res.json({ message: "Logged out" });
      if (!body.providerLogout || !p) return local();
      for (const [key, attempt] of logoutAttempts)
        if (attempt.expires <= Date.now()) logoutAttempts.delete(key);
      if (logoutAttempts.size >= 1000) return local();
      try {
        const endpoint = logoutEndpoint(await getClient(p));
        if (!endpoint) return local();
        const state = randomBytes(32).toString("base64url");
        const browser = randomBytes(32).toString("base64url");
        const target = new URL(endpoint);
        target.searchParams.delete("id_token_hint");
        target.searchParams.delete("logout_hint");
        // Exact application-owned return destination; no submitted return URL,
        // access token, refresh token or ID-token hint is persisted or exposed.
        target.searchParams.set("client_id", p.clientId);
        if (p.logoutReturn === false) {
          // Explicit compatibility for providers that require an ID-token hint
          // for return URLs. End SSO without requesting a callback or storing JWTs.
          target.searchParams.delete("post_logout_redirect_uri");
          target.searchParams.delete("state");
          return res.json({ message: "Logged out", redirectTo: target.href });
        }
        target.searchParams.set(
          "post_logout_redirect_uri",
          `${env.API_HOSTNAME}${LOGOUT_CALLBACK}`,
        );
        target.searchParams.set("state", state);
        logoutAttempts.set(digest(state), {
          key: p.key,
          issuer: p.issuer,
          clientId: p.clientId,
          browser: digest(browser),
          expires: Date.now() + TTL,
        });
        res.cookie(LOGOUT_COOKIE, browser, { ...logoutCookieOptions, maxAge: TTL });
        return res.json({ message: "Logged out", redirectTo: target.href });
      } catch {
        return local();
      }
    },
    logoutCallback: async (req: Request, res: Response) => {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      const state = typeof req.query.state === "string" ? req.query.state : "";
      const browser = req.headers.cookie
        ?.split(";")
        .map(c => c.trim())
        .find(c => c.startsWith(`${LOGOUT_COOKIE}=`))
        ?.slice(LOGOUT_COOKIE.length + 1);
      const attempt = /^[A-Za-z0-9_-]{43}$/.test(state)
        ? logoutAttempts.get(digest(state))
        : undefined;
      // Do not let an attacker consume a legitimate browser's pending state.
      if (
        !attempt ||
        attempt.expires <= Date.now() ||
        !browser ||
        digest(browser) !== attempt.browser
      )
        throw new BadRequestError("Invalid or expired logout return");
      logoutAttempts.delete(digest(state));
      res.clearCookie(LOGOUT_COOKIE, logoutCookieOptions);
      const current = providers.find(
        p =>
          p.key === attempt.key &&
          p.issuer === attempt.issuer &&
          p.clientId === attempt.clientId,
      );
      if (!current) throw new BadRequestError("Logout provider configuration changed");
      // Does not clear a new local account/session established in another tab.
      return res.redirect(new URL("/login", env.APP_HOSTNAME).href);
    },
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
      let previousSessionId: string | undefined;
      if (req.session?.sid) {
        try {
          await authenticateSession(req);
          previousSessionId = getSessionID(req);
        } catch (error) {
          if (!(error instanceof UnauthorizedError)) throw error;
        }
      }
      const attempt: Attempt = {
        previousSessionId,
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
      await assertLoginSession(req, attempt.previousSessionId);
      res.clearCookie(COOKIE, cookieOptions);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      const client = await getClient(provider);
      let claims;
      try {
        const uri = redirectURI(provider);
        const params = client.callbackParams(req);
        const checks = {
          state: attempt.state,
          code_verifier: attempt.verifier,
          response_type: "code",
        };
        const alg = client.metadata.id_token_signed_response_alg;
        const mlDsa = alg && isMLDSAAlgorithm(alg) ? alg : undefined;
        // openid-client v5 cannot validate an ML-DSA ID token, and oauthCallback
        // rejects any ID token. Validate the code response, then use its grant
        // method for client authentication and the PKCE exchange.
        if (
          mlDsa &&
          (params.state !== attempt.state ||
            typeof params.code !== "string" ||
            !params.code ||
            "error" in params ||
            "response" in params ||
            "id_token" in params ||
            ((params.iss !== undefined ||
              client.issuer.metadata.authorization_response_iss_parameter_supported) &&
              params.iss !== provider.issuer))
        )
          throw new Error("Invalid OIDC authorization response");
        const tokens = mlDsa
          ? await client.grant({
              grant_type: "authorization_code",
              code: params.code,
              redirect_uri: uri,
              code_verifier: attempt.verifier,
            })
          : await client.callback(uri, params, { ...checks, nonce: attempt.nonce });
        claims = mlDsa
          ? await verifyMLDSAIDToken(tokens.id_token, {
              alg: mlDsa,
              issuer: provider.issuer,
              clientId: provider.clientId,
              jwksUri: client.issuer.metadata.jwks_uri!,
              nonce: attempt.nonce,
            })
          : tokens.claims();
        if (client.issuer.metadata.userinfo_endpoint) {
          // TokenSet does not validate token_type for code responses. Never
          // reinterpret DPoP, MAC, absent or malformed tokens as bearer tokens.
          if (
            typeof tokens.token_type !== "string" ||
            !/^Bearer$/i.test(tokens.token_type)
          )
            throw new Error("UserInfo requires a Bearer access token");
          const info = await fetchOIDCUserInfo(
            client.issuer.metadata.userinfo_endpoint,
            tokens.access_token,
          );
          if (info.sub !== claims.sub)
            throw new Error("UserInfo subject does not match the verified ID token");
          // Profile/email come from one authoritative response. In particular,
          // missing/false verification must never borrow a true ID-token value.
          claims = { ...claims, email: info.email, email_verified: info.email_verified };
        }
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
        throw new BadRequestError("OIDC provider must supply a subject and valid email");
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
          oidcProviderKey: provider.key,
          oidcClientId: provider.clientId,
        },
        attempt.deviceId,
        attempt.returnTo,
        { previousSessionId: attempt.previousSessionId },
      );
    },
  };
}
