---
name: iam-conventions
description: Coding conventions and YAGNI guardrails for iam, the passkey-only OIDC provider (Go, SQLite, embedded React UI). Use before writing, changing or reviewing any code in this repo - Go packages, SQL migrations, HTTP handlers, CLI commands, tests, dependencies, or web/ UI code - and before adding any endpoint, table, column, claim, setting or dependency.
---

# iam conventions

`prd/prd-iam.md` (v3.3, cite `PRD §5.4`), `prd/prd-navigation.md` (navigation and phone layouts for v0.2.0, and the installable app, NAV §5.10, for v0.4.0; cite `NAV §5.2`) and `prd/prd-lang.md` (English and Polish UI for v0.3.0, cite `LANG §5.3`) are the source of truth. Every change must trace to a section of one of them; cite it in the commit or PR body. If no section asks for it, don't build it.

## Repository layout

```
cmd/iam/             main + CLI: serve, admin create, admin reenroll, backup, keys rotate [--emergency]
internal/store/      concrete type over database/sql + modernc SQLite; migrations/NNNN_name.sql (embedded)
internal/authn/      WebAuthn ceremonies, enrollment/re-enroll links, self-service passkeys
internal/session/    session rows, __Host- cookies, auth_time, idle/absolute expiry
internal/oidc/       discovery, authorize, token, userinfo, jwks, logout
internal/keys/       RSA-2048 RS256 keys: next/active/retired, rotation, AES-256-GCM at rest
internal/rbac/       clients, redirect URIs, roles, assignments, last-admin rule
internal/audit/      HMAC-chained audit_log, slog witness, pruning, verification
internal/api/        /api/* JSON handlers for the UI (no OpenAPI document, PRD §5.7)
internal/server/     mux, middleware (headers, CrossOriginProtection, CORS), TLS reload, SPA, graceful shutdown
web/                 React app; web/embed.go holds //go:embed all:dist
deploy/helm/iam/     Helm chart (M4)
test/conformance/    conformance config, PKCE proxy, runner patch, expected results (see oidc-conformance)
```

Adding a package outside this list needs a one-line reason in the PR.

## Dependencies (PRD §7 allowlists)

Go has **exactly three** direct modules: `modernc.org/sqlite`, `github.com/go-webauthn/webauthn` and `github.com/go-jose/go-jose/v4`. Everything else comes from the stdlib. Check:

```bash
go list -m -f '{{if and (not .Main) (not .Indirect)}}{{.Path}}{{end}}' all
```

npm:
- Runtime: `react`, `react-dom`, `react-router`, and one zero-dependency QR encoder that loads only with the admin routes.
- Build/test: `typescript`, `vite`, `@vitejs/plugin-react`, `@types/react`, `@types/react-dom`, `@playwright/test`.

Nothing else is allowed. In particular there is no UI kit, no CSS framework, no state or HTTP library, and no WebAuthn library.

## Go

- Stdlib first: `net/http` ServeMux method patterns, `http.CrossOriginProtection`, `log/slog` (JSON), `crypto/rsa`, `crypto/aes` + `crypto/cipher` (GCM), `crypto/hkdf`, `crypto/hmac`, `crypto/rand`, `crypto/subtle`, `uuid` (UUIDv7), `embed`, `database/sql`.
- Pass dependencies through constructors. No package-level mutable state outside `main`. `context.Context` is the first parameter of anything that does I/O.
- Wrap errors with `%w`. The HTTP layer maps errors and never leaks internals. OAuth errors follow RFC 6749 §5.2 and §4.1.2.1, except that an invalid `client_id` or `redirect_uri` shows an error page and never redirects.
- No interfaces with a single implementation. `store` is a concrete type (PRD §3), and tests use real SQLite.
- Inject `now func() time.Time` wherever expiry matters.
- **No in-memory copies of database state.** CLI commands write to the live DB while the server runs (§7). The only in-memory state is pending authorization requests (10 min) and WebAuthn challenges (5 min). Both maps are **capped**, evicting the oldest entries first, because there is no rate limiting (§6).
- Env vars are exactly `IAM_ISSUER`, `IAM_DB`, `IAM_LISTEN`, `IAM_MASTER_KEY_FILE`, `IAM_TLS_CERT` and `IAM_TLS_KEY`. At startup, check that the issuer is `https://<host>` with no path. There are no runtime settings.

### Constants, not settings (PRD §5, §8)

| Constant | Value |
|---|---|
| Access token / ID token / auth code | 10 min / 10 min / 60 s |
| Session idle / absolute | 8 h / 7 d |
| Enrollment link / re-enroll link | 24 h / 1 h |
| WebAuthn challenge / pending authorize request | 5 min / 10 min |
| Passkeys per user | max 10 |
| Key rotation / publish before and after signing | 90 d / ≥ 24 h |
| JWKS `Cache-Control` | 1 h |
| Audit retention / backup copies | 1 y / 14 |

### Security-critical rules

- Random values come only from `crypto/rand`. Bearer secrets are 32 random bytes, base64url. The DB stores only their SHA-256: session IDs, auth codes, enrollment and re-enroll tokens. Every login issues a new session ID.
- Compare secrets with `subtle.ConstantTimeCompare`.
- Single-use values are consumed atomically (`DELETE … RETURNING`, or a conditional `UPDATE` plus an affected-row check). The enrollment token is consumed in the same transaction that stores the first passkey. Re-enrollment deletes the old passkeys and sessions in that transaction too.
- Link tokens travel only in the URL fragment (`/enroll#<token>`), never in a path or query.
- Redirect and post-logout URIs use exact string match. The only exception is the loopback any-port rule (§5.4, RFC 8252 §7.3). `/authorize` rejects `client_id=iam`.
- WebAuthn:
  - The RP ID is the issuer host.
  - Attestation `none`, user verification required, discoverable credentials.
  - Send `excludeCredentials` when adding a passkey.
  - A sign counter of 0 is ignored. A decreasing non-zero counter is logged, not blocked.
  - Challenges are single-use, last 5 min, and are bound to the browser by a short-lived `__Host-` cookie.
- CSRF: wrap `/api/*` in `http.CrossOriginProtection`. No CSRF tokens. OIDC endpoints are not wrapped, and `/logout` relies on its confirmation step.
- CORS: `Access-Control-Allow-Origin: *`, without credentials, **only** on discovery, `/jwks.json`, `/token` and `/userinfo`.
- No rate limiting (§6). Behind Traefik TLS passthrough, `r.RemoteAddr` is Traefik's address: record it in audit entries as-is, and never derive client IPs from headers.
- Admin access requires role `admin` on client `iam`, checked on every request. The last active admin can't be disabled, deleted or lose the role.
- Never log tokens, codes, session IDs, link tokens or the master key.
- Set `Cache-Control: no-store` on `/token`, `/userinfo` and `/api/*`. Limit request bodies with `http.MaxBytesReader`; decode JSON with `DisallowUnknownFields`.
- `/authorize?prompt=none` always answers with a bare redirect, never HTML.

## SQLite and migrations

- Every connection sets `_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)`. The image has no writable temp dir. Driver name: `sqlite`.
- Write transactions are `BEGIN IMMEDIATE` (§5.8, §12): server and CLI must never fork the audit chain. modernc.org/sqlite (checked at v1.64.0) supports the `_txlock=immediate` DSN option: every non-read-only `BeginTx` then issues `BEGIN IMMEDIATE` (read-only ones stay `BEGIN`). `internal/store` sets it; use `Store.Write`. Without it, the second process's read-then-write fails at once with `SQLITE_BUSY` instead of waiting.
- `db.SetMaxOpenConns(1)`. Inside a transaction use only the `*sql.Tx`; calling `db.*` deadlocks.
- Migrations are embedded, applied at startup inside a transaction, versioned with `PRAGMA user_version`, and forward-only.
- Tables are exactly those in §7. A new table or column cites a requirement. Times are `INTEGER` unix seconds UTC. `sub` is a stdlib UUIDv7.
- Backups use `VACUUM INTO` (`iam backup <file|dir>`; a directory gets `iam-<UTC date>.db` and keeps 14).

## HTTP, API and audit

- All routes are registered in one function in `internal/server`.
- `/api/*` is the UI's private JSON API over the session cookie. It has no OpenAPI document and no other consumer.
- Every event listed in §5.8 appends an audit entry **in the same transaction** as the change it records. The entry's HMAC-SHA-256 uses a key derived with HKDF from the master key, and covers the entry plus the previous hash. Each entry is also emitted to slog, hash included.
- Every response gets the security headers: CSP self with no inline code, HSTS, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `nosniff`.

## Tests

- Table-driven `t.Run` tests, real SQLite in `t.TempDir()`, and `httptest`. No mocking libraries.
- Every MUST-style rule gets a negative test. Examples:
  - `plain` or missing PKCE; expired or reused code; near-miss redirect URI; `client_id=iam`.
  - An ID token presented to `/userinfo` (`typ` must be `at+jwt`); wrong `aud`.
  - Removing the last passkey; an 11th passkey; a flood of ceremony starts stays within the in-memory caps.
  - Disabled user; removing the last admin; cross-origin `/api` POST; idle and absolute expiry.
  - Decreasing counter (logged, not blocked); `prompt=login` and `max_age` forcing a ceremony; `id_token_hint` naming another user.
- `go vet ./...` and `go test ./...` must pass. Add `go test -race ./...` in CI; the release build is `CGO_ENABLED=0`.
- Browser flows: `passkey-e2e` skill. Protocol: `oidc-conformance` skill. Gates: `iam-release` skill.

## Web (web/)

- TypeScript `strict`. A single `web/src/api.ts` wraps `fetch` and handles 401. Same-origin requests pass `CrossOriginProtection` with no extra header.
- WebAuthn uses `navigator.credentials` directly, plus a small local base64url helper.
- CSP is self-only: no inline `<script>`/`<style>`, no `eval`, no CDN. Prefer classes over `style={{}}`.
- Plain CSS with custom properties. Light/dark via `prefers-color-scheme`.
- Languages (LANG §5): English (default) and Polish, picked once per page load from `navigator.languages` in `web/src/i18n.ts`. No library, no server-side negotiation, no manual switch, `ui_locales` ignored.
  - Every UI string lives in a catalog next to its code: `const t = messages({ en: {...}, pl: {...} })`. `pl` must match `en`'s keys and types, so a missing translation fails `tsc -b`. Never write literal text in JSX or in `aria-label`, `title`, `alt`, `placeholder` or `data-label`: the build's literal-text check fails on it.
  - Values are function parameters; markup inside a sentence is a function returning JSX. Never build HTML strings.
  - `/api/*` errors are codes (`{"error": "last_admin"}`, LANG §5.4); the UI holds their text. A new error needs a new code and its text in both languages.
  - Dates use the `i18n.ts` formats (page language, browser time zone). Data (usernames, passkey names, client IDs, audit entries) is never translated.
  - Polish follows LANG §5.7 and Appendix A: gender-neutral (impersonal -no/-to forms, present tense; statuses agree with *konto*), informal imperative, capitalized "Ty"/"Twój", „…” quotes, a non-breaking space (`\u00a0`, or `&nbsp;` in JSX) after one-letter words, "klucz dostępu" for passkey. Write the no-break space as an escape, never as the raw character, so it stays visible.
  - Claude owns the Polish (LANG §8, §10): write it and review it yourself; the owner doesn't approve messages one by one. Ask the owner, with options, only for a wording choice you can't settle.
- Phones (NAV §5.6): one breakpoint at 40rem. Admin tables stack rows as labelled blocks: each cell gets a `data-label`, and the table gets explicit ARIA table roles. Text in the card may break anywhere. The `narrow` E2E project checks every page at 320 and 390 px.
- Signed-in pages live under the `SignedIn` layout route (top bar, `useMe()`). Every other page uses `Page homeLink` unless it is part of an app's sign-in or logout (NAV §5.5).
- The installable app (NAV §5.10): `web/public/manifest.webmanifest`, its icons and the `index.html` tags; colours there are copies of the theme variables, kept equal by `pwa.spec.ts`. The service worker `web/src/sw.ts` (built to the fixed `/sw.js` by `vite.sw.config.ts`) handles only GET navigations to UI pages, passes responses through, answers only with the offline page when the network fails, and stores nothing. Never let it handle a server path (its list must equal `spa.go`'s; `TestServiceWorkerServerPaths`), cache anything, or use navigation preload.
- The login route stays under 200 KB gzipped. Admin and passkey routes use `React.lazy`, and the QR encoder lives only in the admin chunk.
- Target current and previous major versions of Chrome, Edge, Firefox and Safari. Meet WCAG 2.2 AA: labelled controls, logical focus order, errors announced via `aria-live`.
- Check with `npm run build`: `tsc -b`, the literal-text check (`web/scripts/check-text.mjs`, which also fails on a Polish one-letter word before a plain space), then `vite build`.

## YAGNI check (run before finishing any change)

1. Which PRD section requires this? If none, remove it.
2. New dependency, env var, setting, endpoint, table, column, claim or scope? Each needs a citation.
3. Interface, plugin point or generic layer with fewer than two implementations? Remove it.
4. Does it prepare for a non-goal? Examples: rate limiting, refresh tokens, revocation, federation, tenants, Postgres, consent, client secrets, step-up beyond `prompt=login`/`max_age`, bulk import, languages beyond English and Polish (LANG §3), a metrics endpoint, OpenAPI. Remove it.
5. Could a setting be a constant, or code be deleted rather than configured? Do that.
