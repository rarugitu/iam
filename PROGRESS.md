# Progress

STATUS: RUNNING

`STATUS` is `RUNNING`, `DONE` (every PLAN.md task is `[x]` or `[!]` and nothing more can be built) or `BLOCKED` (every remaining `[ ]` task depends on a `[!]` one). The loop script stops on `DONE` or `BLOCKED`.

## Handoff notes

Newest first. Each round adds 3–5 lines: task, commit, what's next, anything the next round must know (gotchas, measured numbers, half-made decisions).

### 2026-12-04 M2.02b Admin API: clients, redirect URIs, roles, assignments (7ca9487)
- Done: `internal/api/admin_clients.go`. Routes: `GET|POST /api/admin/clients` (create → 201 `{client}`), `DELETE …/clients/{client}`, `POST|DELETE …/{client}/redirect_uris` and `…/post_logout_redirect_uris` (add body `{uri}`; **remove takes `?uri=<exact>`**, so M3.03's UI must use `URLSearchParams`/`encodeURIComponent`), `POST …/{client}/roles {name}`, `PUT|DELETE …/roles/{role}` (rename body `{name}`), `PUT|DELETE /api/admin/users/{sub}/roles/{client}/{role}` (grant is idempotent, body ignored). Changes answer 204. `GET /api/admin/users/{sub}` gains `roles:[{client_id, role}]`. The list includes `iam` (roles `["admin"]`); the UI must hide the URI/role editing for it (the API answers 409 `msgBuiltIn`).
- `rbac.ListClients(ctx, *sql.Tx)` → `[]Client{ID, RedirectURIs, PostLogoutRedirectURIs, Roles}` and `rbac.UserRoles(ctx, *sql.Tx, sub)` → `[]Assignment` (sorted, never nil). `AddURI(kind)`/`RemoveURI(kind)` are factories returning `AdminHandler`; server.go now imports rbac for the kinds.
- Tests: `internal/api/admin_clients_test.go` (near-miss URIs on add and remove, iam refusals, last admin revoking own admin, non-admin snapshot via the new `e.dumpRows(queries...)`/`auditHead` helpers in enroll_test.go). `TestAdminClientRoutesWiring` (server_test.go) runs a real mux round trip with a seeded admin session, so a wrong `{name}` in a pattern fails. Mutation checks (wrong kind on a route, last-admin check removed) fail the tests.
- Next: M2.03 Signing keys (see the M1.R4 note for the /readyz hook).

### 2026-12-04 M1.R4 Cheap /readyz (1997b16)
- Done: `internal/server/ready.go`: `readiness` (`newReadiness(check, now, logger)`, an `http.Handler`) runs `check` at most once per `readyInterval` (5 s); concurrent callers wait on its mutex and share the result, 503s included. The check ctx is detached from the request (`WithoutCancel` + `readyTimeout` 2 s). "not ready" is logged once per check, not per request. The old `readyz` func in server.go is gone.
- M2.03: add the active-key check by passing a combined `func(ctx) error` (CheckWritable, then active key) to `newReadiness` in `routes`; keep the 503 body generic or extend it. Note: a /readyz can lag a fixed DB or a new key by up to 5 s.
- Tests: `internal/server/ready_test.go`: 100-call bursts with a fake clock (1 check, 1 write seen via `PRAGMA data_version` on a second `store.Store`; 0 within the interval), routes wiring cached, failure cached then recovers, hung-up caller. Mutations (no cache; unlock before check) fail them.
- For M4.02 chart: `readyTimeout` is 2 s but kubelet's default probe `timeoutSeconds` is 1 s; set the readiness probe timeout ≥ 3 s. Next: M2.02b Admin API: clients, redirect URIs, roles, assignments (M2.03 and M2.10 also unblocked).

### 2026-12-04 M1.R3 Re-enroll rollback tests (18f1c43)
- Done (tests only, no production change): `TestReenrollRefusedRollsBack` (internal/authn) and `TestReenrollFinishRefused` (internal/api), for bob and carol, both active with 2 passkeys and 2 sessions. Failures tested: a credential ID registered to carol, a link expired mid-ceremony, and carol's link. Users, passkeys, sessions, invites and the audit head are byte-equal afterwards (`dump()` helper in both test packages), no `"msg":"audit"` line reaches slog, sessions stay signed in, and the old passkey and the link still work.
- Only the credential-ID failure reaches the deletes; the other two fail earlier (ConsumeLink and the sub check). The authn test probes counts inside the transaction to prove that, so it can't pass vacuously. Mutation check: committing on error in `store.Write` fails both tests.
- Next: M1.R4 Cheap /readyz (then M2.02b).

### 2026-12-04 M1.R2 Server witnesses CLI-written audit entries (026420e)
- Done: `internal/audit/witness.go`: `(*Log).Witness(ctx, store, audit.WitnessPoll)` → `stop`, called in `server.Run` (deferred stop runs before serveCmd closes the store). Emits the chain head at start, then every entry above the cursor (last seq + hash) after each server `Log.Write` and on a 2 s poll, read back from the DB in order, each once. A Log without Witness (CLI, api tests) behaves as before. The poll ignores ctx cancel (keeps witnessing during the SIGTERM drain); stop does a final catch-up.
- If the last witnessed entry is gone or has a different hash, it logs `audit witness: last witnessed entry changed or is gone` (error) and emits the DB's current entries from there. M3.05 pruning deletes only old entries, so it never trips this; a restore needs a restart anyway.
- Gap, by design: entries written while no server runs get no line of their own; the head emitted at the next start covers them through the chain. Every server write now does one extra read after commit (/token doesn't audit, so the M2.06 p95 is unaffected).
- Tests: `internal/audit/witness_test.go` (`newWitnessEnv`: server and CLI Logs on two `store.Store`s over one file); TestServe waits for the CLI's `user.created` in the server log (up to 5 s). Next: M1.R3 Re-enroll rollback test.

### 2026-12-03 M1.R1 No audit entries from unproven logins (34d1649)
- Done: `authn.FinishLogin` returns the new `ErrPasskeyRefused` (with the user, no credential) only when go-webauthn refused an assertion that still passes `verified()`: the same `parsed.Verify(...)` call as go-webauthn v0.18.2's `validateLogin`, plus an exact user-handle match. Everything else is `ErrCeremonyFailed`, which the API logs to slog with `claimed_user` and never audits. `authn.LoginRejected` (actor system) became `LoginRefused(ctx, tx, ip, sub, credID)`: actor = the user, details `reason=refused passkey=<row id>`. In practice it fires only for a changed BE flag or BS without BE.
- If go-webauthn is upgraded, diff `validateLogin` against `verified()` in ceremony.go: a weaker copy would let forged requests write audit entries again. If an MDS is ever configured, add its check there too.
- Tests: `TestLoginUnverifiedPasskey` (10 forgeries incl. replayed assertion, disabled user + wrong key: audit_log count unchanged) and `TestLoginRefusedPasskey` in internal/api; `TestCeremonyPasskeyRefused` in internal/authn. PR body: the M1.14 "accepted" item is replaced by a "fixed in M1.R1" line.
- Next: M1.R2 Witness for CLI-written audit entries (then M1.R3, M1.R4, then M2.02b).

### 2026-12-03 M2.02a Admin API: guard and users (03f868d)
- Split M2.02 into M2.02a (done) and M2.02b (clients, redirect URIs, roles, assignments; next). Admin handlers are `api.AdminHandler` (`func(w, r, by audit.Actor)`), registered in server.go via the local `admin(pattern, h)` helper, which wraps `ui.Admin`. Error mapping is `a.adminError` in `internal/api/admin.go`; M2.02b adds `ErrExists`/`ErrBuiltIn`/`ErrInvalidClientID`/`ErrInvalidRoleName`/`ErrInvalidRedirectURI` there, and adds new routes to `TestAdminRoutes` in server_test.go.
- Routes: `GET|POST /api/admin/users`, `GET|DELETE /api/admin/users/{sub}`, `PUT …/{sub}/description`, `POST …/{sub}/disable|enable|link`, `DELETE …/{sub}/passkeys/{id}`, `DELETE …/{sub}/sessions`. Create answers 201 `{user, link:{url, kind, expires_at}}`; link 201 `{link}`; changes 204; 409 for wrong status, last admin and links for disabled users. `api.New(issuer, …)` builds `<issuer>/enroll#<token>`.
- Decision: an admin may remove a user's last passkey (lost device), except the last admin's own (409). `checkNotLastAdmin` now counts only active admins **with a passkey**. M3.01 self-service removal must refuse every last passkey itself (`authn.RemovePasskey` does not). The auth check runs in its own read transaction before the change's write transaction; a subagent review rated that window 2/10, so it stays.
- Tests: `browser.send(h, method, path, body, pathValues...)` sets `r.PathValue` without the mux; `b.admin(h, …)` goes through the guard; `e.enrolledAdmin(name)`, `e.linkToken(link)` (also feeds the no-secrets-in-logs check).

### 2026-12-03 M2.01 Clients, redirect URIs, roles (89cf2db)
- Done: migration `0002_redirect_uris.sql`; `internal/rbac/clients.go`: `CreateClient`, `DeleteClient` (audits `assignments_removed=N`), `AddRedirectURI`/`RemoveRedirectURI(ctx, tx, by, clientID, kind, uri)` with `KindLogin`/`KindPostLogout`, `CreateRole`/`RenameRole`/`DeleteRole`, and `RedirectURIAllowed(ctx, *sql.Tx, clientID, kind, uri)` (works in `store.Read`). Errors: `ErrExists`, `ErrBuiltIn` (anything on client `iam` except grant/revoke), `ErrInvalidClientID`/`ErrInvalidRoleName`/`ErrInvalidRedirectURI`, `ErrNotFound` (also wraps an unknown kind). M2.02 maps these to HTTP statuses.
- Matching: exact string; login URIs on `127.0.0.1`/`[::1]`/`localhost` match any port. Post-logout URIs match exactly, port included (PRD §5.3). client_id and role names use the username rule `[a-z0-9._-]{1,64}` (my call: the PRD says "slug").
- For M2.05/M2.06: `/token` must compare `redirect_uri` with the exact string sent to `/authorize` (store it in the code row), not re-run the any-port match. When appending `code`/`state`/`iss`, keep the registered URI's own query. An unknown client and `iam` have no URIs, so `RedirectURIAllowed` is false for both. /authorize still needs its own "client exists" check for the error page.
- No listing functions yet (M2.02 adds what the admin API needs). An unanchored subagent review found no bypass. It led to rejecting backslashes and out-of-range https ports.
- Next: M2.02 Admin JSON API (M2.03 and M2.10 are also unblocked).

### 2026-12-03 M1.99 Close M1 (293cfcd)
- Done: `/security-review` on `main...build/iam` (64336ae) found nothing at confidence >= 8, so no code changed. PR #6 body: M1 ticked, areas checked listed, and the accepted M1.14 item (an unauthenticated login request with a known credential ID + sub writes `login.failed`; by design per PRD §5.8/§6).
- Keep for M2/M3: never expose raw credential IDs (admin passkey list in M2.02/M3.02, My passkeys in M3.01); use the passkey row id instead. At each later `Mx.99`, append a new `### Mx` subsection under "Security review findings not fixed" in the PR body rather than rewriting M1's.
- The review ran as one subagent over the whole diff (~100 s); with no findings, step 2 (per-finding false-positive subagents) had nothing to check.
- Next: M2.01 Clients, redirect URIs, roles, assignments (first M2 task; M2.03 and M2.10 are also unblocked now).

### 2026-12-03 M1.18 Footprint gates (e365254)
- Done: `test/footprint/footprint.sh [bin/iam]` (run from repo root after the web build and static build) checks binary < 20 MiB, login bundle < 200 KB gz, startup to `/readyz` < 1 s and idle RSS < 30 MB (decimal), on an empty DB and on a seeded one. CI's "Footprint gates (PRD §9)" step replaces the old inline binary-size step. Port 18443, so it can run alongside E2E (8443).
- Seeder: `IAM_DB=… IAM_MASTER_KEY_FILE=… go run ./test/footprint/seed [-entries N]`: 3,000 users + 2 M audit entries over the past year via real rbac/audit code (valid chain). Reuse it in M3.05 to time incremental verification/pruning at scale.
- Numbers (arm64): binary 13,500,576 B; login bundle 83,702 B gz; empty DB startup 20 ms / RSS 15.9 MB; seeded DB (411 MB) startup 7 ms / RSS 15.6 MB. Seeding ~20 s, script ~42 s. Watch startup once M2.03 adds RSA-2048 first-run key generation and M3.05 adds verification at startup.
- Next: M1.99 Close M1 (`/security-review` on the M1 diff, fix findings with negative tests, list the rest in the PR body incl. the M1.14 credential-ID note, tick M1).

### 2026-12-03 M1.17 Playwright E2E (5c5bd32)
- Done: `web/playwright.config.ts` (projects setup/chromium/firefox/webkit), `web/e2e/{iam,fixtures,auth.setup,teardown}.ts`, `enroll.spec.ts`, `login.spec.ts`. @playwright/test 1.65.2 = browser revs already in `~/.cache/ms-playwright` (chromium-1255, firefox-1572, webkit-2388). 31 tests green on all three in ~6 s; 91/91 with `--repeat-each=3`. CI runs them after the static build.
- Run: `npm --prefix web run build && CGO_ENABLED=0 go build -o bin/iam ./cmd/iam && cd web && npx playwright test`. Fixed port 8443 (one run at a time). Server log: `web/playwright/iam.log` (gitignored); the temp dir with cert/master key/DB is deleted by the global teardown. Helpers: `cli`, `createUser`, `reenroll` (iam.ts), `admin` fixture (seeds the slot's passkey, writes signCount back), `freshContext(browser)`, `session(context)`, `uniqueName`.
- e2e/*.ts is NOT type-checked (`tsc -b` covers src only; type-checking it would need `@types/node`, not allowlisted). Playwright transpiles it, so a type error only shows at run time.
- Fixed in the UI: pasting a new link into the tab holding an old one is a hash-only navigation; Enroll now reloads on `hashchange`. Skill `passkey-e2e` corrected: parallelIndex, not workerIndex. Not covered yet (needs M2): "other sessions gone after re-enroll" and "disabled user can't log in" (no endpoint shows a session, no admin API): add them in M2.09/M3.06.
- Next: M1.18 Footprint gates (skill `iam-release`). Login bundle 84 KB gz.

### 2026-12-03 M1.16 SPA serving (d935d64)
- Done: `internal/server/spa.go` on mux `/` (not `GET /`: ServeMux panics on that next to `/api/`, so spa returns 405 `Allow: GET, HEAD` itself). `/assets/*` → file with `public, max-age=31536000, immutable`, else 404 (never HTML). Any other non-dotfile dist file, else `index.html`, both `no-cache`. No dist index (binary built without UI) → 404. `routes(s, logger, ui, dist fs.FS)`; `Run` passes `fs.Sub(web.Dist, "dist")`; tests use `testDist` (fstest.MapFS) in `spa_test.go`, and `TestEmbeddedDist` checks the real build (skips if unbuilt).
- M2 must keep `serverPaths`/`serverPrefixes` in spa.go in step with new OIDC routes: they make e.g. `GET /token` a 404 instead of index.html. If M2.08 adds SPA pages for logout confirmation / signed-out, give them paths other than exactly `/logout` (e.g. `/logout/confirm`, `/signed-out`): `/logout` itself is reserved as an exact path, not a prefix.
- Behaviour changes in old tests: `POST /<unknown>` is now 405 (was 404); `GET /api` is a 307 to `/api/`. Release binary 12.9 MiB stripped (13,500,576 B). Smoke-tested with curl against `iam serve`.
- Next: M1.17 Playwright setup and first E2E (skill `passkey-e2e`).

### 2026-12-03 M1.15 Web scaffold (a7cc805)
- Done: `web/` (React 19.3.1, react-router 8.5.3 declarative `BrowserRouter`, TypeScript 7.0.2 = native `tsc`, Vite 8.4.1 = rolldown, plugin-react 6.3.1), lockfile + `.npmrc` save-exact. Routes `/` → `/login`, `/login`, `/enroll`, `/error?reason=client|redirect_uri` (fixed messages only), `*` → "Page not found". `api.post<T>(path, body)` throws `ApiError{status, message}` (server's `{"error"}` text), 401 → `/login`. `webauthn.ts`: `createPasskey`/`getPasskey` convert go-webauthn JSON; `passkeyError(err)` maps to user text.
- Pages prefetch begin on mount so the WebAuthn call stays in the click's user gesture (Safari); after any failure they fetch a fresh ceremony. Login success just shows "Signed in": M2.05 replaces that with resuming the pending /authorize request. Enroll reads the token from `location.hash`, never the URL path/query.
- Build: `emptyOutDir` wipes `web/dist`; `web/public/.gitkeep` restores the committed `dist/.gitkeep`. Login bundle 264 KB raw / 84 KB gz (one chunk). Binary 12.6 MiB stripped with the UI embedded. `tsconfig.json` uses `types: ["vite/client"]` (no `@types/node`: not allowlisted, so `vite.config.ts` must not use Node APIs).
- CI gained an npm allowlist + exact-version step and a no-inline-code check on `dist/index.html` (inline node scripts; add the QR encoder to the runtime list in M3.02, `@playwright/test` is already allowed). `npm audit` clean. Python here has no `yaml`: use `uv run --with pyyaml python` to parse the workflow.
- Next: M1.16 SPA serving (serve `web.Dist` sub-FS `dist`; hashed files live under `/assets/`).

### 2026-12-03 M1.14 Login API (72e4bc6)
- Done: `POST /api/login/begin` (body ignored) → `{options}` for `navigator.credentials.get` (no allowCredentials). `POST /api/login/finish {credential}` → 204 + session cookie. Errors: 400 `msgStartAgain` (no/expired/used ceremony), 400 `msgLoginRejected` (unknown or unverifiable passkey; same message), 403 `msgNotActive` (disabled/invited user whose passkey verified). The UI (M1.15) shows `error` and calls begin again.
- authn: `PasskeyOwner(ctx, tx, credID, userHandle)` (read-tx lookup for go-webauthn, any status), `Login(ctx, *audit.Tx, ip, sub, cred)` (rechecks owner+status in the write tx, `sign_count = max(...)`, audits `login.succeeded passkey=<row id>`; `ErrUserNotActive` after auditing `login.failed reason=<status>`: return nil from the Write fn so it commits), `LoginRejected` (actor `system`, `reason=rejected`). M2.05 resumes the pending /authorize request after finish: extend the 204, don't fork the handler.
- For M1.99: go-webauthn calls the lookup **before** checking the challenge/signature, so a request with a registered credential ID + the user's sub (sub is in ID tokens) adds a `login.failed` entry. This is what PRD §5.8 says to do. It is safe only while credential IDs stay private, so the admin passkey list (M2.02/M3.02) must not expose raw credential IDs. List it in the PR body.
- Tests: `internal/api/login_test.go` (`e.enrolled(name)` → sub, soft key, signed-in browser; `b.login(k)`; `e.audited(actor, action, target, details)`). Next: M1.15 Web scaffold (first `web/package.json`: from then on the done check includes `npm --prefix web run build`).

### 2026-12-03 M1.13 Enrollment API (74352d3)
- Done: `POST /api/enroll/begin {token}` → `{username, kind, options}` (options = `{"publicKey":…}` for `navigator.credentials.create`), `POST /api/enroll/finish {token, credential}` → 204 + session cookie. Errors: 404 bad link, 400 missing/expired/rejected ceremony (`msgStartAgain`/`msgRejected`: the UI should call begin again), 409 passkey already registered. On every error the link stays usable. `api.New(store, auditLog, ceremonies, logger, now)` and handler methods; `server.Config` now has `Issuer` and `Audit`; `routes(s, logger, ui)`.
- authn: `User{Sub, Username, Credentials}` implements `webauthn.User` (reuse it in M1.14 lookup), `LookupLink` (read tx, no consume), `Enroll(ctx, tx, clientIP, now, token, sub, cred)` (audits `user.enrolled kind=… passkeys_removed=N`), and `storePasskey` (unique credential_id check → `ErrPasskeyRegistered`; reuse it for M3.01's add-passkey).
- `session.End` now takes a reason: use `"logout"` in M2.08 and `"signin"` when a login replaces the session the browser presented (M1.14 must do this, as EnrollFinish does). The soft passkey moved to `internal/authn/authntest` (`authntest.New(t, userHandle)`, `.Create`, `.Get`, exported knobs `Flags/Origin/RPID/Typ/CrossOrigin/TopOrigin/Count/UserHandle/ID/Priv`). It is imported only by tests.
- Tests: `internal/api/enroll_test.go` has a `testEnv` with a steppable clock (`e.step`), a browser cookie jar, and a cleanup check that no link token or session ID reaches the logs. Copy it for M1.14's login tests. Binary 12.5 MiB stripped; govulncheck clean.
- Next: M1.14 Login API.

### 2026-12-03 M1.12 WebAuthn ceremonies (6031401)
- Done: `internal/authn/ceremony.go`: `NewCeremonies(issuer, now)`, `BeginRegistration(w, r, user)` / `FinishRegistration(w, r, user, respJSON) (*webauthn.Credential, error)`, `BeginLogin(w, r)` / `FinishLogin(w, r, respJSON, lookup webauthn.DiscoverableUserHandler) (user, cred, error)`. Errors: `ErrNoCeremony` (no/garbage/used/expired/evicted/wrong-kind cookie: "start again"), `ErrCeremonyFailed` wrapping the library error (and the lookup's error, so M1.14 can tell an unknown passkey, slog only, from a failed registered one, audited). Cookie `__Host-iam_ceremony`, Lax, Max-Age 300; cap `MaxCeremonies` 10,000. Not wired into `server.routes` yet (no issuer there): M1.13 passes the issuer in and constructs it once.
- For M1.13/M1.14: `webauthn.User.WebAuthnID()` must be `[]byte(sub)` (36-byte user handle). excludeCredentials = whatever `WebAuthnCredentials()` returns, so for enroll/re-enroll pass a user with none. Take the response as `json.RawMessage` inside the request struct (decodeJSON's DisallowUnknownFields applies to the outer object only). Store `cred.Flags.BackupEligible` (login fails if BE differs). On `CloneWarning` log to slog and keep going; a counter of 0 never warns and leaves `SignCount` unchanged.
- Test authenticator: `internal/authn/softkey_test.go` (`newSoftKey`, `.create`, `.get`; knobs for flags/origin/rpID/crossOrigin). It is package-internal: if M1.13's handler tests live in `internal/api`, move it to a test helper package there or test via authn.
- Gotchas: go-webauthn pulls in indirect modules (x/crypto, go-tpm, cbor, jwt, msgp); govulncheck flags GO-2026-5932 (x/crypto/openpgp) at module level only, exit 0. `/usr/bin/gofmt` differs from the toolchain's gofmt on closures with anonymous struct params; avoid them. Direct modules now 2 of 3 (EXACT stays false until go-jose in M2.03).
- Next: M1.13 Enrollment API.

### 2026-12-03 M1.11 Sessions (22b9da6)
- Done: `internal/session`: `Create(ctx, *sql.Tx, now, sub) (id, error)` (pass `tx.Tx` from an `audit.Tx`; no audit entry of its own, since the login/enrollment records it; also sweeps all expired rows), `Get(ctx, store, now, r) (Session{UserSub, AuthTime, LastActive, CreatedAt}, error)` (one write per request: updates last_active), `End(ctx, *audit.Tx, by, id)` (logout, audits `session.ended reason=logout`), `EndAll(ctx, *audit.Tx, by, sub, reason)` (admin/re-enroll), `Cookie(id, now)`, `ClearCookie()`. `ErrNoSession` covers every "not signed in" case.
- Decisions: cookie `__Host-iam_session` has Max-Age 7 d (not a browser-session cookie), so SSO survives a browser restart up to the absolute limit. Absolute expiry counts from `created_at`. Every login creates a new row, so `auth_time == created_at`. Get also requires the user to be `active` (defence in depth). Expiry is to the second: dead at exactly +8 h idle or +7 d.
- For M1.13/M1.14: create the session in the same `log.Write` as the audit entry; on login, call `End` on the session the browser presented, if any (new ID per login, no fixation). Re-enroll: `EndAll(..., "reenroll")`. On `ErrNoSession` with a cookie present, send `ClearCookie()`. `rbac.DisableUser` still deletes sessions inline, which is fine. No HTTP routes yet.
- Next: M1.12 WebAuthn ceremonies (first use of go-webauthn: add it to go.mod).

### 2026-12-03 M1.10 HTTP server (a55cf7d)
- Done: `internal/server`: `Run(ctx, Config{Listen, TLSCert, TLSKey, Store, Logger})`; `routes(store, logger)` is the one registration function (add OIDC routes to `mux`, UI JSON routes to the `api` submux, which already has `no-store` + `CrossOriginProtection`). `outer()` = security headers + 64 KiB body cap. `internal/api/json.go`: `decodeJSON(w, r, &v) bool` (415/413/400 written for you), `writeJSON`, `writeError` (`{"error": msg}`). `iam serve` (`cmd/iam/serve.go`) loads all six env vars and logs slog JSON to stderr.
- Store: `migrate` now takes the write lock only when a migration is pending; `Store.CheckWritable` rewrites `user_version` (no-op writes and bare `BEGIN IMMEDIATE` succeed on a read-only file). M2.03 adds the key check to `readyz` in server.go.
- Gotchas: CSP deliberately has no `form-action` (Chrome applies it to post-form redirects: would break /authorize and /logout). Read-only tests skip as root; CI runs as non-root. Pre-existing: two processes creating a brand-new DB file at the same instant can get SQLITE_BUSY during the WAL switch (only on first install; not fixed).
- Next: M1.11 Sessions. Release binary 10.6 MiB (stripped, CGO_ENABLED=0); govulncheck clean.

### 2026-12-03 M1.09 Admin CLI (43286dc)
- Done: `cmd/iam/admin.go`: `adminCreate` (CreateUser + GrantRole(iam, admin) + IssueLink in one `log.Write`, actor `cli`) and `adminReenroll` (any user by username: active → 1 h reenroll, invited → fresh 24 h enroll, disabled/unknown refused). Link alone on stdout; description + slog JSON audit witness on stderr. Added `rbac.UserByUsername`.
- `run(ctx, args, getenv, stdout, stderr)`; commands are `func(ctx, command, env{getenv, stdout, stderr}) error`. `withAudit` loads config, opens store + audit log: reuse its shape for `keys rotate`/`backup`. Tests: `cmd/iam/admin_test.go` `cliEnv` helper (temp DB + key file, `token`, `consume`, `verify`).
- Gotcha: SQLite's write lock isn't fair. A writer holding it ~100 % of the time starves another process past busy_timeout 5 s (SQLITE_BUSY; modernc busy handler backs off up to 100 ms). Keep server write txs short: M3.05 pruning and M4.04 seeding should batch, not hold one long tx while the CLI may run.
- Next: M1.10 HTTP server. Binary 11.4 MB (CGO_ENABLED=0, unstripped).

### 2026-12-03 M1.08 Enrollment and re-enroll links (61c4341)
- Done: `internal/authn/links.go`: `IssueLink(ctx, *audit.Tx, by, now, sub) (IssuedLink{Token, Kind, ExpiresAt}, error)` and `ConsumeLink(ctx, *audit.Tx, now, token) (Link{UserSub, Username, Kind}, error)`. Errors: `rbac.ErrNotFound`, `ErrLinkDisabledUser`, `ErrInvalidLink` (one error for malformed/unknown/used/revoked/expired/disabled).
- Decision: the kind comes from the user's status, not the caller: invited → `enroll` 24 h, active → `reenroll` 1 h, disabled → refused. So `iam admin reenroll` on a still-invited admin hands out a fresh 24 h enrollment link (M1.09: just call IssueLink).
- ConsumeLink deletes the row but audits nothing: M1.13 calls it in the tx that stores the passkey, sets `invited`→`active` (enroll) or deletes old passkeys + sessions (reenroll), and records the enrollment. M1.13 also needs a non-consuming lookup to show the username on `/enroll`; add it there (hash via `tokenHash`).
- Next: M1.09 Admin CLI. Token = 43-char base64url; print `<issuer>/enroll#<token>`.

### 2026-12-03 M1.07 Users and lifecycle (1ef08ea)
- Done: `internal/rbac/users.go`: `CreateUser`, `SetDescription`, `DisableUser`, `EnableUser`, `DeleteUser`, `GrantRole`, `RevokeRole`, all `func(ctx, *audit.Tx, audit.Actor, ...)`: wrap them in `log.Write` and combine freely (M1.09: CreateUser + GrantRole(IAMClient, AdminRole) + link in one tx). Errors: `ErrNotFound`, `ErrInvalidUsername`, `ErrUsernameTaken`, `ErrInvalidTransition`, `ErrLastAdmin`. `rbac.ValidUsername` for CLI arg checks.
- `audit` gained `Actor{ID, ClientIP}` and `tx.Record(ctx, by, action, target, details)`; use it everywhere instead of building `Event`s.
- Decisions: invited users can be disabled (not literally in the §5.1 table; it revokes their link). Last-admin counts only **active** holders, so an invited admin from `iam admin create` can be disabled/deleted. GrantRole of a held role is a silent no-op. No user lookup by username yet: M1.09 adds what it needs.
- Next: M1.08 Enrollment and re-enroll links (`invites` has one row per user; refuse `disabled` users; audit `link.issued`).

### 2026-12-03 M1.06 Audit write path (431527a)
- Done: `internal/audit`: `audit.New(masterKey, *slog.Logger, now)`, `log.Write(ctx, *store.Store, func(tx *audit.Tx) error)` (wraps `Store.Write`; `audit.Tx` embeds `*sql.Tx`, so do the change and `tx.Append(ctx, audit.Event{Actor, Action, Target, ClientIP, Details})` in the same fn), `log.Verify(ctx, store, from, to)` → `*audit.ChainError{Seq, Reason}`. Witness goes to slog only **after commit** (msg `audit`, hex `hash`/`prev_hash`).
- Actor must be `audit.ActorCLI`, `audit.ActorSystem` or a canonical lowercase UUID string; Action is non-empty. Action names aren't fixed yet: pick dotted `noun.verb` (`user.created`, `session.ended`) and stay consistent. Details are free text: never put tokens/codes/link tokens in them.
- MAC = HMAC-SHA-256(HKDF(master, info "iam audit-log HMAC-SHA-256 v1")) over "iam-audit-v1" ‖ seq ‖ time (8-byte BE) ‖ length-prefixed strings ‖ prev_hash; genesis prev_hash = 32 zero bytes. Changing this encoding breaks verification of existing logs.
- Added `store.Read(ctx, fn(*sql.Tx))` (read-only snapshot, doesn't block writers). Verify(from>1) needs row from-1 as its anchor; M3.05 adds checkpoints/pruning anchors on top.
- Next: M1.07 Users and lifecycle (use `audit.Log.Write` for every change). Concurrent test (2 stores × 2 goroutines × 40 appends) runs in about 2 s under -race.

### 2026-12-03 M1.05 Schema for M1 (f2abe7b)
- Done: `internal/store/migrations/0001_m1_schema.sql` (STRICT tables): `users(sub TEXT pk len 36, username UNIQUE + CHECK, status, description '')`, `passkeys(id INTEGER pk, credential_id BLOB UNIQUE, user_sub, public_key, sign_count 0..2^32-1, backup_eligible 0/1, name, created_at)`, `invites(user_sub pk, token_hash UNIQUE 32 B, kind 'enroll'|'reenroll', expires_at)`, `sessions(id_hash pk 32 B, user_sub, auth_time, last_active, created_at)`, `clients(client_id pk)`, `roles(id pk, client_id, name, UNIQUE(client_id,name))`, `user_roles(user_sub, role_id) pk both`, `audit_log(seq pk, time, actor, action, target, client_ip, details, prev_hash 32 B, hash 32 B)`. Seeds `iam` + `admin`.
- invites has one row per user (pk `user_sub`): M1.08 issues with `INSERT … ON CONFLICT(user_sub) DO UPDATE` (or delete + insert) and consumes with `DELETE … WHERE token_hash = ? RETURNING`. audit_log text columns are NOT NULL ('' when not applicable) so M1.06's hashed encoding has one form; `seq` is assigned explicitly by M1.06 (no AUTOINCREMENT).
- `backup_eligible` is stored because go-webauthn v0.18.2 refuses a login whose BE flag differs from the credential record; set `Credential.Flags.BackupEligible` from it in M1.14. No transports/AAGUID/attestation columns (not needed by any PRD rule).
- Guarding `iam`/`admin` from delete/rename and the last-admin rule are left to code (M1.07, M2.01), no triggers. Deleting a client cascades to its roles and assignments.
- Next: M1.06 Audit write path. Test helpers in `internal/store/schema_test.go` (`seedUser`, `exec`, `count`) are package-internal.

### 2026-12-03 M1.04 Store and migrations (d6b1bee)
- Done: `internal/store`: `Open(ctx, path)` (pragmas + `_txlock=immediate` in the DSN, `SetMaxOpenConns(1)`, migrations in one write tx, refuses a DB whose `user_version` is newer than the binary), `Close`, `Write(ctx, func(*sql.Tx) error)`. No read helper or `DB()` accessor yet: add store methods as tasks need them. Tests use `open(ctx, path, fstest.MapFS)` for synthetic migrations.
- modernc.org/sqlite v1.64.0 (first §7 module in go.mod) supports `_txlock=immediate`; read-only `BeginTx` stays `BEGIN`. Recorded in the iam-conventions skill. Removing the option makes the two-store tests fail at once with SQLITE_BUSY, so they really test it.
- `migrations/` has only `.gitkeep`; embed is `all:migrations` and dot-files are skipped. M1.05 can add `0001_*.sql` (versions must run 0001, 0002, … with no gaps). DB path must not contain `?` (the driver splits there).
- Next: M1.05 Schema for M1. govulncheck clean.

### 2026-12-03 M1.03 Config (36b5aab)
- Done: `cmd/iam/config.go`: `loadConfig(os.Getenv, need...)` validates only the vars a command names (consts `envIssuer`…`envTLSKey`) and returns `config{issuer, rpID, db, listen, masterKey, tlsCert, tlsKey}`. Not wired into any command yet: M1.09/M1.10 call it from their `run` (serve: all six; admin: issuer, DB, master key; keys: DB, master key; backup: DB, plus master key if M4.01 audits it).
- Issuer allows a port (`https://localhost:8443`, `https://iam.test:9443`) but refuses a trailing `/`, IP hosts and uppercase; `rpID` = host without port. TLS cert/key are only checked as non-empty; M1.10 loads the files.
- CI on GitHub works: M1.02's runs completed green (the earlier "no runs" was just a delay).
- Next: M1.04 Store and migrations.

### 2026-12-03 M1.02 CI workflow (41285e7)
- Done: `.github/workflows/ci.yml`, one job; actions pinned by SHA (checkout v7.0.1, setup-go v7.1.0 reading `go.mod`, setup-node v7.2.0 / Node 24). Every `run:` step passed locally (runner: extract steps with PyYAML via `uv run --with pyyaml`; system python has no yaml). Binary: 1664 KiB.
- Module check: modules outside the §7 allowlist fail; missing allowlisted ones only warn until `EXACT: "true"` (noted in PLAN M2.03). Web build and `npm audit` steps skip until `web/package.json` exists.
- Right after the push, `gh run list --branch build/iam` showed no runs. Actions may be disabled on the repo or just slow to start; check again next round. If there are still no runs, the owner may need to enable Actions.
- Next: M1.03 Config.

### 2026-12-03 M1.01 Scaffold (4b1443f)
- Done: `go.mod` with no requirements yet (the §7 modules get added by the tasks that import them; `go mod tidy` would drop unused ones). `cmd/iam/main.go`: `run(ctx, args, stdout, stderr) int` → `parse` → `command{name, arg, emergency, run}`; a nil `run` prints "not implemented" and exits 1, usage errors exit 2. Later tasks set `run` in `parse` for their command.
- `web/embed.go` exports `web.Dist` (`embed.FS`, rooted at `dist/`); use `fs.Sub(web.Dist, "dist")` in M1.16.
- Draft PR opened: https://github.com/rarugitu/iam/pull/6 (milestone checklist in the body).
- Next: M1.02 CI workflow (skill `iam-release`). The module check currently prints nothing (0 modules), so make it compare against the expected list only once deps exist, or allow ⊆ until M1.04.

### 2026-12-03 Preflight (set up by hand, before M1.01)
- Tools: Go 1.27.4 (`/usr/bin/go`), Node 24.23 + npm 12.2.3, govulncheck v1.10.0 and kubeconform in `~/go/bin`, Helm v4.3.2, Docker 29.10 + Compose v5.8, Python 3.14 with httpx + pyparsing.
- Playwright: browsers for **`@playwright/test` 1.65.2** are installed (chromium 159, firefox 159, webkit 27.2; all three launch, `context.credentials` present). Pin exactly 1.65.2 so no browser download is needed.
- Conformance suite: **`release-v5.3.5`** (use it for `SUITE_VERSION`). Images pulled; runner files cached unpatched at `~/.cache/iam/conformance-runner/release-v5.3.5`. A preflight `up` answered `/api/runner/available` in 9 s.
- Base images pulled (pin these digests in the Dockerfile): `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5`, `golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5`, `node:24@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f`.
- Sandbox proxy: outbound traffic goes through an HTTP proxy. `NO_PROXY` already includes `.test` and `localhost.emobix.co.uk`, so browsers using `--host-resolver-rules` for `iam.test`, `*.example.test` and the suite host reach 127.0.0.1 directly. If another test hostname gets a 403 "Approval required", add it to `NO_PROXY` in the test command; don't route test traffic through the proxy. Containers have no proxy env.
- Network: Go proxy, npm, PyPI, GitHub, GitLab (+ registry CDN), Docker Hub, gcr.io and the Playwright CDNs are allowed. Anything else needs approval: log it in BLOCKED.md.
