# OIDC UserInfo update verification

The generic OIDC callback verifies the ID token using the existing openid-client
flow before fetching advertised UserInfo. It requires exact subject equality and
uses profile email/verification from one response. Unavailable or invalid UserInfo
never falls back to ID-token email. Providers without an advertised endpoint retain
the previous verified ID-token profile behavior. Issuer/subject linkage, email
verification policy, allowlisting and device ownership are unchanged.

The endpoint uses the existing HTTPS/loopback development URL policy. UserInfo
requests reject redirects, have an eight-second whole-request deadline and cap
JSON responses at 128 KiB. No provider tokens are retained by this generic flow.
The UserInfo change alone required no schema migration or new dependency. The
subsequent session implementation adds migration 13 and requires one fresh
sign-in for old cookies; see the current verification record below.

Implementation provenance: original changes within the existing GPL-2.0 JetKVM
cloud API, using its existing openid-client verification and Node fetch. The
installed openid-client v5 UserInfo helper buffers responses without a size bound;
the bounded JSON request is implemented locally rather than modifying dependency
files. No sibling-project implementation, credentials, accounts, deployment
configuration or application-specific logic was copied.

## Checks run on 2026-11-27

A new local PostgreSQL 17.12 container was created with a task-only label and a
loopback port, using tmpfs database storage. All 12 existing Prisma migrations
were applied to `jetkvm_userinfo_test`. No existing deployment/database was used.

- `TEST_DATABASE_URL=<disposable local database> npm test -- test/oidc.test.ts test/oidc-config.test.ts`:
  **61 passed**.
- `TEST_DATABASE_URL=<disposable local database> npm test`: **191 passed** across
  all eight test files.
- `npm run build`: passed TypeScript compilation.
- `npx prettier --check src/providers/oidc.ts test/oidc.test.ts`: passed.
- `git diff --check`: passed.

The standard test issuer now omits profile/email from ID tokens and supplies
real fixture values through UserInfo. Regression cases cover subject mismatch,
HTTP failure, redirects, oversized or malformed JSON, missing verification,
conflicting ID-token profile, invalid discovered endpoint, absent-endpoint legacy
compatibility, and rejection before any UserInfo call when token verification
fails. Additional cases reject missing/null/non-string, DPoP/MAC and whitespace
token types before any UserInfo request, and accept case-insensitive Bearer.
Existing PKCE, nonce, replay, allowlist, first-login linking, adoption and
EdDSA cases also passed.

The disposable test container/data was removed after checking its exact ID and
ownership label. No registry publication, deployment update or real device test
was performed. Existing accounts, device ownership and databases were untouched.

## Logout and refresh boundary

The initial UserInfo verification did not change logout. The subsequent approved
server-session and RP-initiated logout implementation is described in
[the session/logout verification record](oidc-session-logout-verification.md).
Generic OIDC still makes no later provider API calls; refresh/offline access stays
unnecessary. Legacy Google device assertion delivery remains compatible, with
credentials now retained server-side instead of in readable cookies.


Final review also inspected the installed openid-client TokenSet behavior:
code-response token types are assigned rather than validated. The callback now
requires an exact case-insensitive Bearer type before fetching advertised
UserInfo, without changing the no-endpoint ID-token-only compatibility path.
That phase's 191-test run, TypeScript build and formatting checks passed after this
hardening, using another fresh task-labeled tmpfs PostgreSQL instance; it too was
removed after exact-ID and label validation.
