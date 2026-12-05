---
name: passkey-e2e
description: Write, run and debug Playwright end-to-end tests for iam's passkey flows (enrollment and re-enrollment links, usernameless login, sessions, /authorize with prompt=none/login and max_age, silent renewal, logout, My passkeys, admin actions) using Playwright's built-in virtual WebAuthn authenticator. Use when adding or changing authn, session, oidc redirect behaviour or any UI page, and when E2E tests fail.
---

# Passkey E2E tests (Playwright)

PRD §9 requires Playwright E2E tests with a virtual authenticator. Go table tests cover protocol rules and anything time-based (expiry, timeouts). E2E covers what only a browser shows: ceremonies, cookies, redirects, CSP, CSRF and the UI.

## Layout

```
web/playwright.config.ts
web/e2e/auth.setup.ts        enrolls one admin per parallel slot (testInfo.parallelIndex) through the CLI + real UI
web/e2e/fixtures.ts          iam server env, seeded-credential context, fake RP, helpers
web/e2e/*.spec.ts            one file per area: enroll, login, oidc, renewal, passkeys, admin, logout, security
web/playwright/.auth/        captured credentials (gitignored)
```

`@playwright/test` is pinned at ≥ 1.64. The virtual authenticator needs 1.61; the `signCount` seed option needs 1.64.

## Virtual authenticator facts (`context.credentials`)

- `await context.credentials.install()` must run **before** the first page touches `navigator.credentials`.
- Seed with `await context.credentials.create(rpId, { id, userHandle, privateKey, publicKey, signCount })`.
- Capture with `await context.credentials.get({ rpId })`; the result includes the keys and the current `signCount`. Remove with `await context.credentials.delete(id)`.
- Behaviour:
  - Platform authenticator, discoverable credentials.
  - **ES256 only (alg −7)**, attestation `fmt: "none"`, all-zero AAGUID.
  - Flags UP|UV; BE/BS are not set.
  - Honours `excludeCredentials` (throws `InvalidStateError`) and `allowCredentials` (throws `NotAllowedError`).
  - The counter increases by 1 per assertion.
- It is a JavaScript shim that replaces `navigator.credentials`. The server's checks (challenge, origin, rpIdHash, UV, counter) really run; the browser's own native WebAuthn checks do not.
- iam's `pubKeyCredParams` must include −7.

## Running iam for tests

No test-only endpoints, flags or env vars in the binary (§9). Bootstrap only through the CLI and the real UI.

1. Build: `npm --prefix web run build && CGO_ENABLED=0 go build -o bin/iam ./cmd/iam`.
2. TLS: `__Host-` cookies need `Secure`. Generate a throwaway P-256 cert per run, outside the repo:
   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
     -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
     -keyout key.pem -out cert.pem
   ```
3. Master key: `head -c 32 /dev/urandom | base64 > master.key`, then set `IAM_MASTER_KEY_FILE=master.key`.
4. Env (PRD §8 only): `IAM_ISSUER=https://localhost:8443`, `IAM_LISTEN=127.0.0.1:8443`, `IAM_DB=<tmp>/iam.db`, `IAM_MASTER_KEY_FILE`, `IAM_TLS_CERT`, `IAM_TLS_KEY`.
5. In `playwright.config.ts`, `webServer` runs `bin/iam serve` and waits for `https://localhost:8443/readyz`. Set `use.baseURL` to the issuer, `ignoreHTTPSErrors: true` and `trace: 'retain-on-failure'`.
6. Browsers must use the exact issuer origin (`localhost`, not `127.0.0.1`). The RP ID is `localhost`.

## Credentials and the sign counter

- The `setup` project (`auth.setup.ts`):
  1. Runs `bin/iam admin create e2e-admin-<i>` for each of `config.workers` parallel slots with the same env.
  2. Reads the `/enroll#<token>` link from stdout and opens it in a context with `credentials.install()`.
  3. Completes enrollment, which ends signed in.
  4. Saves `credentials.get()` to `playwright/.auth/admin-<i>.json`; specs load the one for `testInfo.parallelIndex` (not `workerIndex`, which changes when a worker restarts after a failure).

  Spec projects depend on `setup`.
- iam logs a decreasing non-zero counter but does not block it (§5.2). Still, write the updated `signCount` back to the worker's file in fixture teardown, so logs stay clean. One test sets a stale counter on purpose and asserts the login still succeeds.
- Non-admin users are created through the admin UI/API with the admin session, then enrolled in a fresh context.

## Required coverage (map each spec to its PRD section)

| Area | Assert |
|---|---|
| Enrollment §5.1/§5.2 | link page shows the username; enrolling ends signed in; reused link rejected; issuing a new link makes the earlier one fail |
| Re-enrollment §5.2 | re-enroll link works; afterwards the old credential no longer logs in and the user's other sessions are gone |
| Login §5.2 | usernameless login with a seeded credential; no credential → accessible error, no session; disabled user can't log in |
| Session §5.3 | session cookie is `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`; a new ID after each login |
| Code flow §5.4/§5.5 | redirect carries `code`, `state` and `iss`; `/token` with the PKCE verifier; ID token has `auth_time` and `preferred_username` (even without `profile`); access token header `typ: at+jwt`; `roles` holds this client's roles only; `client_id=iam` → error page |
| Re-authentication §5.4 | `prompt=login` and `max_age=0` run the passkey ceremony again despite a session, and `auth_time` increases |
| Silent renewal §5.4/§8 | `prompt=none` with a session → bare redirect with a code; without a session → `error=login_required`; works in a hidden iframe (same-site project below) |
| Redirect safety §5.4 | unregistered or near-miss `redirect_uri` → error page, **no** redirect |
| My passkeys §5.2/§5.7 | single-passkey nudge; add a second; rename; remove; removing the last one is blocked in the UI and API |
| Admin §5.1/§5.7 | create user + link and QR; edit description; disable → their session ends and login fails; re-enable; delete; end sessions; remove one of a user's passkeys; role change shows in the next token; last admin can't be disabled |
| Logout §5.3 | matching `id_token_hint` + exact `post_logout_redirect_uri` → redirect with `state`; no hint → confirmation page; bad URI → signed-out page; session gone |
| CSRF §6 | a `fetch` POST to `/api/*` from the fake RP origin is rejected |
| CSP §6 | no `securitypolicyviolation` or CSP console error in any flow (including the QR page) |
| Home NAV §5.1 | `/` → `/passkeys` signed in, `/login` signed out; direct `/login` with a session → `/passkeys`; direct sign-in lands on `/passkeys`; `/login?request=` still asks for a passkey |
| Top bar NAV §5.2/§5.7 | bar only on `/passkeys` and `/admin/*`; Admin only for admins; username; `aria-current`; focus on the `<h1>` after each in-app navigation |
| Sign out NAV §5.4 | bar Sign out → `/signed-out`, the session is gone, the logout is audited |
| Home link NAV §5.5 | "Home" on every enrollment state, `/error` and 404, right destination signed in and out; none on `/login?request=`, the second-passkey prompt, `/sign-out`, direct `/login`; `/signed-out` has only "Sign in again" |
| Phones NAV §5.6 | `narrow` project: no sideways scroll at 320/390 px, targets ≥ 24 px (bar ≥ 44 px), bar items in the viewport, admin tables stacked, dialogs fit |
| Revoked admin NAV §6 | with an admin page open and no reload, after the role is revoked the next write and read are refused and nothing changes |
| Colour schemes NAV §5.8 | `emulateMedia({ colorScheme })` light → dark → light recolours page, card, bar and buttons without a reload; the QR stays dark on white |
| Session end NAV §5.9 | My passkeys shows `session_ends_at`; admin pages don't |
| Language choice LANG §5.1 | each row of the LANG §5.1 table: `<html lang>`, the `/login` heading and the document title (several languages via an init script that sets `navigator.languages`) |
| Polish pages LANG §5.2/§8 | every page and state in Polish: heading, title, `lang="pl"`, Polish dates; API errors and verification sentences in Polish; new passkeys named "Klucz dostępu" (English: "Passkey"); `narrow` checks repeat in Polish |

Time-based rules (link expiry, idle and absolute timeouts) belong in Go tests with an injected clock, not E2E.

Patterns:
- **Fake relying party:** a real HTTP server on `127.0.0.1:<random port>` in each worker (`rp`, `callback`, `afterLogout` in `fixtures.ts`), with its URIs registered exactly, port included. Read `code`, `state` and `iss` from `page.url()` after `appRedirect`, and exchange the code with `request.post('/token', { form })`. Don't fake the app with `context.route`: Playwright (checked with 1.65) does not route the request that follows a server redirect, so iam's 302 to a routed origin still goes to the network, and an unresolvable app host leaves a failed navigation that interrupts the next `goto` in Firefox.
- **Many redirects on one page (WebKit):** the fourth iam→app redirect on a page that ran a ceremony fails inside Playwright with `Assertion error`. `codeFlow` opens a new tab per round trip.
- **Second passkey on "another device":** capture the current credential and `credentials.delete(id)` it before using Add passkey. Otherwise `excludeCredentials` correctly refuses.
- **Same-site project for iframe renewal (Chromium only):**
  - Launch with `--host-resolver-rules=MAP iam.example.test 127.0.0.1, MAP app.example.test 127.0.0.1`.
  - Use issuer `https://iam.example.test:8443` and a cert for that name, so RP ID = `iam.example.test`.
  - Also pass `--disable-features=LocalNetworkAccessChecks`: the routed app page counts as a public address and iam as loopback, so Chromium blocks the iframe (`ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS`).
  - Route `https://app.example.test/`, load it, and run `/authorize?prompt=none` in a hidden iframe. The callback after the redirect isn't routed (see above), so read its URL from the iframe's navigation request.
  - iam itself runs as a second `webServer` (issuer `https://iam.example.test:8444`, own DB); the test enrolls its own admin through `cliWith(sameSiteEnv, ...)`.
- Locate elements by role and label, and use web-first assertions. No `waitForTimeout`.

## Browsers

PRD §9 targets Chrome, Edge, Firefox and Safari. CI runs the `chromium`, `firefox` and `webkit` projects. Add `msedge` (channel) where Edge is installed. The `narrow` project (Chromium, no device emulation) runs the phone-width checks at 320 and 390 px (NAV §5.6, §8), in English and Polish. Every project pins `locale: "en-US"` (so is the conformance driver), so specs that select by English text work on any machine; Polish specs switch with `test.use({ locale: "pl-PL" })`. Contexts a test opens inherit its locale. `signIn`, `appSignIn`, `newUser` and `addPasskey` follow the page language through `e2e/words.ts`, the English and Polish text the specs select by; specs write expected text out rather than import the UI catalogs, so a changed translation fails.

## Running

```bash
cd web
npx playwright install --with-deps chromium firefox webkit   # once; needs network approval for the browser CDN
npx playwright test
npx playwright test e2e/login.spec.ts --project=chromium --debug
npx playwright show-trace test-results/<test>/trace.zip
```

## When something fails

| Symptom | Likely cause |
|---|---|
| `NotAllowedError` on login | `install()` ran after the page loaded, wrong rpId when seeding, or no credential for this user |
| `InvalidStateError` on create | `excludeCredentials` matched. Delete the virtual credential first |
| Server rejects registration (algorithm) | `pubKeyCredParams` lacks −7 (ES256) |
| Ceremony fails with "challenge" error | the ceremony cookie was missing (another context or origin), or more than 5 min passed |
| "Counter decreased" in iam logs | stale `signCount` in the `.auth` file; teardown didn't write it back (harmless, but fix it) |
| No session cookie | not HTTPS, or the browser used `127.0.0.1` while `IAM_ISSUER` says `localhost` |
| Origin or RP ID mismatch | `IAM_ISSUER` differs from `baseURL` |
