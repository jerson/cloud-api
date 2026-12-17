<div align="center">
    <img alt="JetKVM logo" src="https://jetkvm.com/logo-blue.png" height="28">

### Cloud API

[Discord](https://jetkvm.com/discord) | [Website](https://jetkvm.com) | [Issues](https://github.com/jetkvm/cloud-api/issues) | [Docs](https://jetkvm.com/docs)

[![Twitter](https://img.shields.io/twitter/url/https/twitter.com/jetkvm.svg?style=social&label=Follow%20%40JetKVM)](https://twitter.com/jetkvm)

</div>

JetKVM is a high-performance, open-source KVM over IP (Keyboard, Video, Mouse) solution designed for efficient remote management of computers, servers, and workstations. Whether you're dealing with boot failures, installing a new operating system, adjusting BIOS settings, or simply taking control of a machine from afar, JetKVM provides the tools to get it done effectively.

## Contributing

We welcome contributions from the community! Whether it's improving the firmware, adding new features, or enhancing documentation, your input is valuable. We also have some rules and taboos here, so please read this page and our [Code of Conduct](/CODE_OF_CONDUCT.md) carefully.

## I need help

The best place to search for answers is our [Documentation](https://jetkvm.com/docs). If you can't find the answer there, check our [Discord Server](https://discord.gg/8MaAhua7NW).

## I want to report an issue

If you've found an issue and want to report it, please check our [Issues](https://github.com/jetkvm/cloud-api/issues) page. Make sure the description contains information about the firmware version you're using, your platform, and a clear explanation of the steps to reproduce the issue.

## Development

This project is built with Node.js, Prisma, and Express.

```bash
# Start the database and the S3-compatible store the e2e tests use
docker compose -f compose.development.yaml up -d

# Copy and configure environment variables
cp .env.example .env

# Install dependencies
npm install

# Run database migrations
npm run prisma-dev-migrate

# Seed development data (optional)
npm run seed

# Start the development server with hot reload
npm run dev

# Run tests
npm test
```

### End-to-end tests

`npm run test:e2e` builds the API and starts it as the container does, against a
database (`jetkvm_e2e`) and a bucket that only the e2e run uses. It needs the
services from `compose.development.yaml`. Override them with `E2E_DATABASE_URL`
and `E2E_S3_ENDPOINT`.

### Comparing two deployments

`npm run compare` sends the same requests to two deployments of the API and
reports where the answers differ, grouped by cause. In a terminal it asks you to
mark each group as expected or not, and exits with 0 only when you mark them all:

```bash
npm run compare -- --candidate local
npm run compare -- --candidate staging --only releases,redirects
npm run compare -- --help
```

The reference defaults to `https://api.jetkvm.com`. Update checks that depend
on the rollout table differ unless both databases have the same rollout
percentages.

## Self-Hosting

For self-hosting, use the default compose file which runs the complete stack:

```bash
# Copy and configure environment variables
cp .env.example .env

# Start everything (database, migrations, and app)
docker compose up -d
```

The app will be available on port 3000. Configure a reverse proxy (nginx, Caddy, etc.) for TLS termination.

### Updating

```bash
git pull
docker compose up -d --build
```

Database migrations run automatically on startup.

### Container images

From this repository, `make images-build` builds and loads the API image locally;
`make images-push` builds and publishes it. The default image is
`ghcr.io/your-account/cloud-api:latest` for `linux/amd64`. Authenticate with
`docker login ghcr.io` before pushing, and set `REGISTRY` to your own registry
namespace.

Override settings with `make images-push TAG=oidc-v1 REGISTRY=ghcr.io/your-account`
or add build options with `IMAGE_ARGS="--pull --no-cache"`. Use
`make -n images-push` to preview commands and `make images-help` for usage.
Build and publish the UI separately with the same targets from the `kvm` repository.

### OIDC sign-in

Generic OpenID Connect providers use the same JSON format as Mycalidraw. Providers
are loaded from `OIDC_PROVIDERS_FILE` at startup. See
[`oidc-providers.example.json`](oidc-providers.example.json) for Authentik and a
generic OIDC provider; keep only the entries you use and replace their issuer and
client details.

For example, a generic OIDC provider can be configured as:

```json
[
  {
    "key": "sso",
    "label": "SSO",
    "issuer": "https://auth.example.com",
    "clientId": "jetkvm",
    "clientSecretEnv": "JETKVM_OIDC_CLIENT_SECRET",
    "requireVerifiedEmail": true,
    "icon": "https://auth.example.com/provider-logo.svg"
  }
]
```

Register a confidential authorization-code client for JetKVM in your identity
provider, with PKCE S256 and scopes `openid profile email`. Register this exact
redirect URI for each provider key:

```text
https://YOUR_CLOUD_API/auth/oidc/sso/callback
https://YOUR_CLOUD_API/auth/oidc/authentik/callback
```

Set `API_HOSTNAME` and `APP_HOSTNAME` to your API and UI origins (without trailing
slashes), and include the UI origin in `CORS_ORIGINS` so the browser can load the
provider buttons. After validating the signed ID token, the API fetches the
advertised UserInfo endpoint using the access token and requires its `sub` to
exactly match the verified ID-token subject. Profile/email and verification come
from that one UserInfo response; the provider no longer needs to put email in
its ID token or enable an equivalent compatibility option. An advertised
UserInfo failure, malformed response, redirect, or subject mismatch rejects
sign-in without falling back to ID-token profile data. Only providers advertising
no UserInfo endpoint retain verified ID-token profile compatibility.

Advertised UserInfo requires a valid Bearer access token (token type matching
is case-insensitive); unsupported or missing token types fail before any request.
UserInfo endpoints must use HTTPS in production (HTTP is permitted only on
loopback in development). Requests never follow redirects, use an eight-second
whole-request deadline, and cap the decoded JSON response at 128 KiB. JSON
UserInfo is supported; signed/encrypted UserInfo registration is not configured.
Signed-token issuer, audience, expiry, nonce, state, and PKCE validation always
apply. `requireVerifiedEmail` defaults to `true`;
setting it to `false` explicitly trusts that provider's email authority for
provisioning and automatic email-based linking, as in Mycalidraw's Authentik setup.
The `ALLOWED_IDENTITIES` allowlist applies to OIDC too.

Set `"idTokenSigningAlg": "ML-DSA-65"` in a provider entry to pin that provider's
ID-token signing algorithm. `ML-DSA-44`, `ML-DSA-87`, `RS256`, `EdDSA`, and the
other supported RSA and ECDSA algorithms can also be pinned. The provider's
discovery document must advertise the pinned algorithm and the JetKVM client
registration at the provider must use it. If the field is omitted, the app
keeps its existing preference order for advertised algorithms, with ML-DSA as
a fallback (`ML-DSA-65`, then `ML-DSA-44`, then `ML-DSA-87`). Unsigned and
shared-secret ID tokens are not accepted.

For [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) ML-DSA tokens, the
protected token header must include a `kid`. The discovered JWKS must publish
a matching public key with `kty: "AKP"`, the same `alg`, and the base64url public
key in `pub`. The JWKS can also contain RSA and EdDSA keys. ML-DSA applies to ID
tokens returned by the token endpoint in the authorization-code flow; it does
not change UserInfo validation. The optional OIDC `at_hash` check is not performed
for ML-DSA because RFC 9964 does not define a hash mapping for it.

Set these environment variables through your protected environment or secret
manager; the JSON contains only the name of the secret variable:

```dotenv
AUTH_PROVIDERS=
OIDC_PROVIDERS_FILE=/etc/jetkvm/oidc-providers.json
JETKVM_OIDC_CLIENT_SECRET=replace-with-your-jetkvm-client-secret
```

Set `AUTH_PROVIDERS=` for generic OIDC only. To also retain the built-in Google
login, use `AUTH_PROVIDERS=google` and configure Google's existing credentials.
When no OIDC entries are configured, the default remains Google. At least one
sign-in method must be enabled.

PocketBase login has been removed. When upgrading, remove `POCKETBASE_URL` and
`POCKETBASE_AUTH_COLLECTION` and replace any `AUTH_PROVIDERS=pocketbase` setting
with the OIDC-only setting above. Existing accounts, identities, and device
ownership remain in the database. OIDC links a matching account email under the
configured verification policy. Existing PocketBase browser sessions must sign
in again through OIDC.

With Compose, mount the provider file in an override (the `.env` file supplies
the environment above):

```yaml
services:
  app:
    volumes:
      - ./oidc-providers.json:/etc/jetkvm/oidc-providers.json:ro
```

Restart the API after config or secret changes. The UI fetches enabled options
from `GET /auth/providers`; no provider secrets, client IDs, or issuer metadata
are exposed by that endpoint. Deploy the updated UI to get the provider buttons.
Legacy APIs returning 404 use the existing `CLOUD_AUTH_PROVIDERS` UI setting.

The optional `icon` supports `authentik`, `google`, `generic`, a local image under
`/oidc-icons/`, an HTTP(S) image URL, or a base64 `data:image/png`, `image/jpeg`,
`image/webp`, or `image/svg+xml` URI. Omitted icons use the provider key if it
matches a built-in logo, otherwise a generic icon. Broken images fall back to
the generic icon. Local files must be served by the **UI** under `/oidc-icons/`
(add to `kvm/ui/public/oidc-icons/` before building, or mount there in the UI
server). External URLs load directly in the browser without a referrer. If your
UI reverse proxy sets a Content Security Policy, allow the icon origins and
`data:` in `img-src`. HTTPS pages require HTTPS remote icons. The JSON file is
limited to 64 KiB, including any embedded icons.

Returning users are identified by exact issuer and subject, independent of the
display key. First sign-in creates an account or links an account with the same
normalized email. A different subject from an already-linked issuer is rejected.
Cloud device ownership and adoption use the existing cloud identity protocol;
provider tokens are not sent to devices. Existing Google-specific device
identities retain their existing behavior. Devices adopted under the older
Google-only identity scheme need firmware supporting `CloudIdentity` and
re-adoption before using non-Google sign-in for remote access.

Sign-in transactions are browser-bound, one-use, and expire after five minutes.
They are stored in API memory: run one API instance or use sticky routing for
`/auth/oidc/*`; restarts require pending sign-ins to start again. Production
requires HTTPS for secure cookies and provider endpoints. Local development
permits HTTP OIDC endpoints only on loopback. The separate OIDC transaction
cookie uses SameSite=Lax; the main session cookie remains SameSite=Strict.

### OIDC tokens, sessions and sign-out

See the [verification record](docs/oidc-session-logout-verification.md) for actual
checks and the independent device/P2P transport boundary.

Generic OIDC starts a local server-side cloud session and makes no later provider
API calls. Access/ID tokens are transient and offline access is not requested, so
refresh tokens are unnecessary. The browser cookie contains a random session ID
only. PostgreSQL stores its SHA-256 digest, identity association, absolute 24-hour
expiry and revocation state. Every authenticated HTTP request and browser
WebSocket authorization reads current session/account authority from the server;
unsafe cookie-authenticated methods require an exact configured APP/API Origin.
Cookie-supplied identity/role fields are ignored. Logout revokes the current
record before clearing its cookie, so copied cookies fail afterward. It does not
revoke other browser sessions. Browser signaling rechecks both directions and on
heartbeat, and closes revoked connections. Device-secret channels remain separate.

**Upgrade:** run the additive Prisma migration before the API. Existing users,
identities, devices and ownership remain unchanged; old profile-only cookies
require one fresh sign-in. No secrets, identities or devices need regeneration.
The built-in Google flow keeps any legacy device assertion server-side, never
in the authenticated cookie. Google pending nonce/PKCE/return data likewise live
in a bounded, one-use, five-minute server-memory transaction; only opaque proof
is in the browser. Protect database backups as authentication data.

The cloud account menu retains **Log out** for local-only logout and adds
**Log out of <provider>** when the current signed-in provider advertises a valid
`end_session_endpoint`. Choosing that separate action revokes the local session,
then navigates the browser to the provider. It may end SSO access used by other
applications. Provider failure or removal never prevents local logout. No ID-token
hint, access token or refresh token is persisted by generic OIDC.

`POST /logout` requires an exact configured UI/API Origin and JSON. Its default
body `{}` returns `{message:"Logged out"}`. Explicit `{providerLogout:true}` may
also return `redirectTo` for a validated provider endpoint. The caller cannot
choose a provider or return address. The provider registration must allow this
exact API-owned post-logout redirect:

```text
https://YOUR_CLOUD_API/auth/oidc/logout-complete
```

The return uses a random single-use state and opaque browser proof, expires after
five minutes and redirects only to the configured UI `/login`. A late callback
never clears a new local session. Provider association comes from the verified
login, not browser-submitted provider metadata. Sessions issued before this
association was introduced use local-only logout until a fresh sign-in.

Providers that require an ID-token hint for registered return URLs need the
explicit provider option `"logoutReturn": false`. It defaults to `true`.
False sends the validated end-session endpoint plus `client_id`, without a return
URL, state, callback cookie or pending callback. The user completes SSO sign-out
at the provider and can return to JetKVM manually. Current
[Authentik behavior](https://github.com/goauthentik/authentik/blob/main/authentik/providers/oauth2/views/end_session.py)
requires a hint when a registered return URL is requested; this mode avoids token
storage while preserving logout. Providers that support client-ID-based logout
can use the default return flow. Test the configured provider's logout policy;
this implementation does not claim front/back-channel single logout or immediate invalidation of independent
local sessions when the provider account is disabled.

The local cloud login browser suite lives in `../kvm/ui`: run
`npx playwright install chromium webkit`, then `npm run test:cloud-auth`.
It uses disposable provider metadata and a local form receiver, with no live
identity-provider account or JetKVM device required. Backend `npm test` includes
signed-token, PKCE, nonce, replay, email-policy, linking, and adoption checks;
point `TEST_DATABASE_URL` at a migrated disposable PostgreSQL database.
