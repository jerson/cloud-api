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
provider buttons. The provider must include `sub`, `email`, and, when required,
`email_verified: true` in its signed ID token. Authentik should have **Include
claims in ID token** enabled. Signed-token issuer, audience, expiry, nonce, state,
and PKCE validation always apply. `requireVerifiedEmail` defaults to `true`;
setting it to `false` explicitly trusts that provider's email authority for
provisioning and automatic email-based linking, as in Mycalidraw's Authentik setup.
The `ALLOWED_IDENTITIES` allowlist applies to OIDC too.

The client selects an advertised asymmetric ID-token signing algorithm, including
EdDSA and RS256. Unsigned and shared secret ID tokens are not accepted.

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

The local cloud login browser suite lives in `../kvm/ui`: run
`npx playwright install chromium webkit`, then `npm run test:cloud-auth`.
It uses disposable provider metadata and a local form receiver, with no live
identity-provider account or JetKVM device required. Backend `npm test` includes
signed-token, PKCE, nonce, replay, email-policy, linking, and adoption checks;
point `TEST_DATABASE_URL` at a migrated disposable PostgreSQL database.
