---
name: iam-conventions
description: Coding conventions and YAGNI guardrails for iam, the passkey-only OIDC provider (Go, SQLite, embedded React UI). Use before writing, changing or reviewing any code in this repo - Go packages, SQL migrations, HTTP handlers, CLI commands, tests, dependencies, or web/ UI code - and before adding any endpoint, table, column, claim, setting or dependency.
---

# iam conventions

`prd/prd-iam.md` is the source of truth. Every change must trace to a PRD section; cite it (`PRD §5.4`) in the commit or PR body. If no section asks for it, don't build it.

## Repository layout

```
cmd/iam/             main + CLI: serve, admin create, admin reenroll, backup, keys rotate
internal/store/      database/sql + modernc SQLite; migrations/NNNN_name.sql (embedded)
internal/authn/      WebAuthn ceremonies, invites/enrollment links, self-service passkeys
internal/session/    session rows, __Host- cookie, CSRF token
internal/oidc/       discovery, authorize, token, userinfo, jwks, logout
internal/keys/       Ed25519 signing keys, 90-day rotation, encryption with IAM_MASTER_KEY
internal/rbac/       clients, redirect URIs, roles, assignments
internal/audit/      hash-chained audit_log + slog emit
internal/api/        /api/* JSON handlers + openapi.yaml (hand-written)
internal/server/     mux, middleware (headers, rate limit, CORS), TLS reload, SPA serving
web/                 React app; web/embed.go holds //go:embed all:dist
deploy/              Kubernetes delivery (M4)
```

Adding a package outside this list needs a one-line reason in the PR.

## Dependencies

Go direct modules (PRD §3, §7): `modernc.org/sqlite`, `github.com/go-webauthn/webauthn`, `github.com/go-jose/go-jose/v4`. Nothing else without a written reason in the PR; the hard cap is 4. Check:

```bash
go list -m -f '{{if and (not .Main) (not .Indirect)}}{{.Path}}{{end}}' all
```

Web: `react`, `react-dom`, `react-router`; dev only: `vite`, `@vitejs/plugin-react`, `typescript`, `@playwright/test`. No UI kit, CSS framework, state library, HTTP client or WebAuthn helper library.

## Go

- Stdlib first: `net/http` ServeMux method patterns (`"POST /token"`), `log/slog` (JSON handler), `crypto/ed25519`, `crypto/rand`, `crypto/subtle`, `embed`, `database/sql`.
- Pass dependencies through constructors. No package-level mutable state outside `main`.
- `context.Context` is the first parameter of anything that does I/O.
- Wrap errors with `%w`. The HTTP layer maps errors to responses and never leaks internal text. OAuth errors follow RFC 6749 §5.2 (JSON) and §4.1.2.1 (redirect), except that an invalid `client_id` or `redirect_uri` never redirects.
- Interfaces: only the `store` seam (PRD §3), with a single SQLite implementation. No interface for anything with one implementation, and no mocks of the store.
- Clock: inject `now func() time.Time` where expiry matters, so tests control time.
- Lifetimes are constants, not settings: access token 10m, ID token 10m, auth code 60s, session idle 8h / absolute 7d, invite link 24h, key rotation 90d, audit retention 1y.
- Env vars are exactly those in PRD §8. Don't add flags or env vars for anything else.

### Security-critical rules

- Random values come only from `crypto/rand`. Bearer secrets (session IDs, invite tokens, auth codes) are 32 random bytes, base64url, and the DB stores only their SHA-256.
- Compare secrets and hashes with `subtle.ConstantTimeCompare`.
- Single-use values are consumed atomically: `DELETE ... RETURNING` or `UPDATE ... WHERE used_at IS NULL`, then check the affected row. Never read-then-write.
- Redirect URIs, post-logout URIs and CORS origins use exact string match against registered values. Never use prefix, wildcard or normalisation.
- WebAuthn RP ID = issuer host; origins = issuer origin. Store `rpId` with each credential. Write back sign count and flags after every successful login (see go-webauthn README, "Credential Record").
- Never log tokens, cookies, codes, invite links, CSRF tokens or `IAM_MASTER_KEY`. Log `sub`, `client_id` and event names instead.
- Responses from `/token`, `/userinfo` and `/api/*` set `Cache-Control: no-store`.
- Request bodies: `http.MaxBytesReader` plus `json.Decoder.DisallowUnknownFields`.

## SQLite and migrations

- DSN pragmas: `_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)`; driver name `sqlite`.
- Start with `db.SetMaxOpenConns(1)`. Inside a transaction, use only the `*sql.Tx`. Calling `db.*` while a tx is open deadlocks with one connection.
- Migrations live in `internal/store/migrations/NNNN_name.sql`, embedded, applied in order inside a transaction, with the version in `PRAGMA user_version`. They are forward-only: never edit a migration that has merged.
- Tables are only those in PRD §7. A new table or column must cite the requirement that needs it.
- Times are `INTEGER` unix seconds UTC. User `sub` is a UUIDv7 string. Use the stdlib generator if the pinned Go has one, otherwise a small helper in `internal/store`; don't add a dependency.

## HTTP and API

- All routes are registered in one function in `internal/server`, so the full surface is visible in one place.
- Every state-changing `/api/*` call requires the CSRF header and a valid session. Admin endpoints require role `admin` on client `iam` (PRD §5.6).
- When a handler or JSON shape changes, update `internal/api/openapi.yaml` in the same change.
- Every action listed in PRD §5.8 writes an audit event in the same transaction as the change it records.

## Tests

- Table-driven tests with `t.Run`. Use a real SQLite file in `t.TempDir()` and `httptest` for handlers. No mocking libraries.
- Every numbered or MUST-style rule gets a negative test, for example: expired or reused code, missing or `plain` PKCE, near-miss redirect URI, wrong `aud`, last passkey removal, disabled user, CSRF missing, idle and absolute session expiry.
- `go vet ./...` and `go test ./...` must pass. Also run `go test -race ./...` where a C toolchain exists (CI); the release build itself is `CGO_ENABLED=0`.
- Browser flows: see the `passkey-e2e` skill. Protocol conformance: see the `oidc-conformance` skill.

## Web (web/)

- TypeScript `strict`. A single `web/src/api.ts` wraps `fetch`, adding the CSRF header and handling 401. Components never call `fetch` directly.
- WebAuthn calls use native `navigator.credentials`. Base64url conversion is a small local helper.
- CSP is self-only (PRD §6): no inline `<script>`/`<style>` in `index.html`, no `eval`, no CDN assets. Prefer CSS classes over `style={{}}`.
- Plain CSS with custom properties in one tokens file. Light/dark via `prefers-color-scheme`.
- The login route stays under 200 KB gzipped. Admin and passkey-management routes load with `React.lazy`.
- WCAG 2.2 AA: label every control, keep focus order, and announce errors in an `aria-live` region.
- Check with `npm run build`, which runs `tsc -b` before `vite build`.

## YAGNI check (run before finishing any change)

1. Which PRD section requires this? If none, remove it.
2. Does it add a dependency, env var, setting, endpoint, table, column, claim or scope? Each one needs a citation.
3. Does it add an interface, plugin point or generic layer with fewer than two real implementations? Remove it.
4. Does it prepare for a non-goal (refresh tokens, federation, tenants, Postgres, consent, client secrets, step-up)? Remove it.
5. Could a setting be a constant, or could code be deleted instead of configured? Do that.
