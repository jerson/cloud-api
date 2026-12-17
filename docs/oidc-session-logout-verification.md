# Cloud session and provider logout verification

This records the subsequent approved security/session and RP-initiated logout
work after the [UserInfo update](oidc-userinfo-verification.md). No existing
application database, account, identity, device or deployed configuration was
changed. All qualification databases and accounts were disposable.

## Server authority

Migration `20261127145000_server_cloud_sessions` adds `CloudSession` without
rewriting any existing migration or changing users/devices/identities. The browser
holds only a random SID, with its SHA-256 digest as the registry primary key.
The server records identity association, issue/absolute-expiry/revocation times
and optional legacy Google assertion. Authenticated cookies contain no roles,
email, user ID or provider tokens. Old profile-only signed cookies require a
fresh sign-in, as approved for the upgrade.

Authenticated HTTP requests load the current account/identity and session, check
absolute 24-hour expiry/revocation, and apply the existing identity allowlist.
Unsafe cookie-authenticated methods also require an exact configured APP/API
Origin before database or action work. Device bearer/temporary-token routes stay
independent. Database failures deny access with generic diagnostics, never fall
back to cookie profile fields. A private request-principal map keeps controllers
from reading browser claims directly.

Logout marks the current registry record revoked and clears its Google assertion
before clearing its cookie or creating an optional provider navigation. Copied
cookies then fail; other browser sessions remain active. Fresh sign-in rotates
and revokes the start-captured session. A callback carrying a different valid
current SID is rejected without clearing or revoking it. Cross-site callbacks
without the Strict cookie can revoke only the trusted start-captured SID; an
unseen newer session is not inferred or revoked. An expired cookie is not treated
as an active competing account and can sign in again.

Browser WebSocket upgrades require an exact APP/API Origin and registry-backed
current ownership. Both signaling directions and a heartbeat recheck authority;
revocation closes only sockets belonging to that session. Signaling is bounded
to 256 KiB per message and 64 queued messages, with protocol errors handled
without stopping the API. The intended single-browser-per-device signaling slot
is enforced. Device-secret channels remain connected independently.

Google pending state, nonce, PKCE verifier and device/return information moved
out of the readable cookie into bounded one-use server memory, with a five-minute
TTL and opaque hashed browser proof. Invalid/replayed proofs are rejected before
provider discovery. The original Strict-cookie bridge uses a fixed local path,
escaped query and no-store/no-referrer headers. The provider/device compatibility
flow remains; Google assertions needed by legacy devices are stored server-side
and nulled on session revocation. Generic OIDC retains no provider tokens.

## Explicit provider logout

The cloud menu offers local **Log out** and a separate **Log out of <provider>**
when the verified session and configured/discovered capability match. Labels are
translated in all 15 existing UI catalogs. The action is available at desktop
and 390px widths, with 44px touch targets. Ordinary/device logout remains local.

`POST /logout` requires exact APP/API Origin and JSON. Only explicit
`{providerLogout:true}` enables provider navigation, after local revocation.
The client cannot supply a provider or return URL. Current provider key, issuer
and client ID must match server session metadata. Missing/changed/unsupported
configuration or discovery failure completes local logout safely.

The default uses discovered HTTPS `end_session_endpoint`, public client ID,
fixed API return `/auth/oidc/logout-complete`, and a random one-use state plus
separate opaque Lax browser cookie, expiring after five minutes. Callback consumes
proof and returns only to configured UI `/login`; it does not mutate any newer
local session. No ID-token hint is retained or sent.

Explicit provider `logoutReturn:false` omits the return URL, state and callback
cookie/record. This supports providers such as current Authentik that require a
hint for registered post-logout returns: the user completes provider logout and
returns manually. The protocol fixture exercises this compatibility contract;
no live Authentik or real user account was used. This does not implement
front/back-channel logout or promise that provider disablement ends already
independent application sessions.

## Device transport boundary

Revocation denies cloud HTTP access and signaling under the revoked session.
An already-established peer-to-peer WebRTC data channel has separate device/peer
authority; cloud-only revocation cannot guarantee its termination without device
protocol participation. Device-secret channels are intentionally independent.
No firmware or device credential rewrite was performed.

Legacy Google device adoption still carries the existing Google assertion and
temporary adoption token through its device handoff protocol. This update removes
provider assertions and pending PKCE secrets from the new session cookie; it does
not claim that the legacy device protocol never transports an assertion. No new
provider assertion is added to generic OIDC logout or its callback URL.

## Actual checks

- On a fresh local PostgreSQL 17.12 tmpfs fixture, applied the original migrations
  then migration 13. `prisma migrate diff` from the migrated database to the
  datamodel returned **No difference detected**.
- `TEST_DATABASE_URL=<owned disposable database> npm test`: **240 passed** in
  11 files on the host runtime. Cases include 17 HTTP session/security tests,
  eight real WebSocket tests, eight Google pending-flow tests, and 55 OIDC tests.
- `npm run build`: passed TypeScript compilation.
- UI `npm run test:cloud-auth`: **20 Chromium/WebKit passes**, including six
  logout cases at 1440/390px and local-only capability fallback. A focused six-case
  rerun after touch-target refinement also passed.
- UI `npm run build`: passed translation generation, TypeScript and production
  build. Existing bundler/deprecation warnings remain.
- `git diff --check` passed in both repositories; source formatting and all
  15 added translation placeholders were checked.

An independent security reviewer applied the original 12 migrations, seeded a
synthetic user, identity and owned device, then applied migration 13 in a separate
PostgreSQL fixture. All seeded records and ownership survived the upgrade and
the final test run. On the declared Node 22.23.4 runtime, all **240 tests in 11
files passed**, as did `tsc --noEmit`, with no unhandled errors or rejections.
The reviewer confirmed the scoped async DELETE, Origin, WebSocket and callback
findings were resolved. Both temporary databases were removed only after exact
container ID and ownership-label checks; existing databases were not touched.

No build publishes images implicitly. No live rollout, registry push, real
Google account, physical JetKVM, or existing database reset was performed.

## Live navigation follow-up (2026-11-27)

The provider logout action now reads and validates its redirect before clearing
client auth, uses document replace, and pauses device-list background revalidation
while leaving. The server still revokes the opaque session first. Failed logout
resumes polling; ordinary local/device logout stays local.

Extended browser cases return 401 from `/me` after logout and delay the provider
page by 5.5 seconds, beyond the normal four-second refresh interval. The prior
flow navigated to local login while provider navigation was pending. The final
suite passed **22 Chromium/WebKit cases** at desktop/390px, including local-only
logout and polling recovery after a 503. Increased the confirmation assertion's
timeout to exceed the deliberate delay; the original short assertion also failed
against the corrected pending navigation. `npm run build:prod` passed, as did
TypeScript checks. The cloud API's 240 tests and build passed on host Node 26.12.1
with a new owned PostgreSQL fixture; its declared deployment runtime remains
Node 22. The first empty-fixture test attempt failed before migration, then all
13 existing migrations were applied to that disposable database and tests passed.
No backend source, production schema, or session policy was changed here.

Live browser qualification used an existing JetKVM session with a configured
OIDC provider: provider logout reached its confirmation page, confirmation ended
the provider session, and the protected application required fresh authentication.
The same browser's API `/me` returned Unauthorized / Sign in again. When the UI
origin is also protected by ForwardAuth, the final destination is the identity
provider's sign-in screen. Register the API's exact `/auth/oidc/logout-complete`
callback with the chosen provider before enabling logout returns.

No physical KVM session or device state was manipulated. Private database backups
were archived and list-validated, and user/device/identity counts matched before
and after. Existing database/API pods and storage were preserved; only the UI
application was replaced. Removed only the precisely owner-labelled tmpfs test
database.
