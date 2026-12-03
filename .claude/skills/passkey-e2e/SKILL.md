---
name: passkey-e2e
description: Write, run and debug Playwright end-to-end tests for iam's passkey flows (invite enrollment, usernameless login, sessions, /authorize and prompt=none, logout, My passkeys, admin actions) using Playwright's built-in virtual WebAuthn authenticator. Use when adding or changing authn, session, oidc redirect behaviour or any UI page, and when E2E tests fail.
---

# Passkey E2E tests (Playwright)

PRD §9 requires Playwright E2E tests with a virtual authenticator. Go table tests cover protocol rules and time-based expiry. E2E covers what only a browser shows: ceremonies, cookies, redirects, CSP and the UI.

## Layout

```
web/playwright.config.ts
web/e2e/auth.setup.ts        enrolls one admin per worker through the CLI + real UI
web/e2e/fixtures.ts          iam server env, seeded-credential context, helpers
web/e2e/*.spec.ts            one file per area: enroll, login, oidc, passkeys, admin, logout
web/playwright/.auth/        captured credentials (gitignored)
```

`@playwright/test` is a dev dependency in `web/package.json`, pinned at ≥ 1.64 (the virtual authenticator needs 1.61, the `signCount` seed option needs 1.64).

## Virtual authenticator facts (`context.credentials`)

- `await context.credentials.install()` must run **before** the first page touches `navigator.credentials`.
- Seed: `await context.credentials.create('localhost', { id, userHandle, privateKey, publicKey, signCount })`. Capture: `await context.credentials.get({ rpId: 'localhost' })` returns the keys and the current `signCount`. Remove: `await context.credentials.delete(id)`.
- Behaviour: platform authenticator, discoverable credentials, **ES256 only (alg −7)**, attestation `fmt: "none"`, all-zero AAGUID, flags UP|UV (BE/BS not set). It honours `excludeCredentials` (throws `InvalidStateError`) and `allowCredentials` (throws `NotAllowedError` if no match). The counter increases by 1 on every assertion.
- It is a JavaScript shim that replaces `navigator.credentials`. Server-side checks (challenge, origin, rpIdHash, UV, counter) are really exercised; the browser's own native WebAuthn checks are not.
- Server implications: `pubKeyCredParams` must include −7, and the attestation preference must accept `none`.

## Running iam for tests

No test-only endpoints, flags or env vars in the binary. Bootstrap goes only through the CLI and the real UI.

1. Build: `npm --prefix web run build && CGO_ENABLED=0 go build -o bin/iam ./cmd/iam`.
2. TLS: the `__Host-` cookie requires `Secure`. Generate a throwaway P-256 cert for `localhost` once per run (outside the repo, for example in the Playwright output dir):
   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
     -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
     -keyout key.pem -out cert.pem
   ```
3. Env (PRD §8 only): `IAM_ISSUER=https://localhost:8443`, `IAM_LISTEN=127.0.0.1:8443`, `IAM_DB=<tmp>/iam.db`, `IAM_TLS_CERT`, `IAM_TLS_KEY`, and `IAM_MASTER_KEY` freshly generated per run in the format `internal/keys` defines.
4. `playwright.config.ts`: `webServer` runs `bin/iam serve` and waits on `https://localhost:8443/readyz`. Set `use.baseURL` to the issuer, `ignoreHTTPSErrors: true`, `trace: 'retain-on-failure'`.
5. The browser must use the exact issuer origin (`localhost`, not `127.0.0.1`). The RP ID is `localhost`.

## Credentials and the sign counter

- The `setup` project (`auth.setup.ts`) runs `bin/iam admin create e2e-admin-<workerIndex>` with the same env, reads the enrollment URL from stdout, opens it in a context with `credentials.install()`, completes enrollment, then saves `credentials.get()` to `playwright/.auth/admin-<workerIndex>.json`. Spec projects depend on `setup`.
- The server stores the counter and flags a clone if an assertion's count is not higher than the stored one. A seeded test must therefore **write the updated `signCount` back** to its worker's file in fixture teardown. One file per worker means no races.
- Tests that need a non-admin user create one through the admin API with the admin session, then enroll it in a fresh context.

## Required coverage (map each spec to its PRD section)

| Area | Assert |
|---|---|
| Enrollment §5.2 | invite link → passkey → signed in; reused link rejected; link bound to its username |
| Login §5.2 | usernameless login with a seeded credential; no credential → accessible error, no session |
| Session §5.3 | cookie is `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain` (`context.cookies()`) |
| Code flow §5.4 | `/authorize` → redirect has `code`, matching `state`, `iss`; `/token` with the PKCE verifier returns JWTs whose `roles` are this client's only |
| Silent renewal §5.4 | `prompt=none` with a live session → code; without one → `error=login_required` |
| Redirect safety §5.4 | unregistered or near-miss `redirect_uri` → error page, **no** redirect |
| My passkeys §5.2/§5.7 | single-passkey nudge shown; add second; rename; remove; removing the last one is blocked in UI and API |
| Admin §5.7 | create user + link; disable user → their session ends and login fails; role assignment shows in the next token |
| Logout §5.3 | exact `post_logout_redirect_uri` redirects; mismatch does not; session gone |
| CSP §6 | no `securitypolicyviolation` or CSP console errors during any flow |

Patterns:
- **Fake relying party:** `context.route('https://rp.test/**', r => r.fulfill({ body: 'ok' }))`, register `https://rp.test/cb` as the client's redirect URI, then read `code`/`state`/`iss` from `page.url()`. Exchange the code with `request.post('/token', { form })`. No extra server needed.
- **Second passkey on "another device":** capture the current credential, `credentials.delete(id)` it from the virtual authenticator, then use Add passkey. Otherwise `excludeCredentials` correctly refuses.
- Locate elements by role and label (`getByRole`, `getByLabel`). Use web-first assertions and no `waitForTimeout`.

## Running

```bash
cd web
npx playwright install --with-deps chromium firefox webkit   # once; needs network approval for the browser CDN
npx playwright test                       # all projects
npx playwright test e2e/login.spec.ts --project=chromium --debug
npx playwright show-trace test-results/<test>/trace.zip
```

## When something fails

| Symptom | Likely cause |
|---|---|
| `NotAllowedError` on login | `install()` ran after the page loaded; credential seeded for the wrong rpId; no credential for this user |
| `InvalidStateError` on create | `excludeCredentials` matched. Delete the existing virtual credential first (see "another device") |
| Server rejects registration (algorithm) | `pubKeyCredParams` lacks −7 (ES256) |
| Login rejected as possible clone | stale `signCount` in the `.auth` file; teardown did not write it back |
| No session cookie | not HTTPS, or the browser used `127.0.0.1` while `IAM_ISSUER` says `localhost` |
| Origin or RP ID mismatch | `IAM_ISSUER` differs from `baseURL` |
