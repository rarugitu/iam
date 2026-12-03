# PRD: iam: a minimal passkey-only OIDC provider

| | |
|---|---|
| **Status** | Draft v2 (decisions agreed point by point) |
| **Date** | 2026-12-03 |
| **Backend** | Go, latest stable (1.27.x believed current; verify at scaffold and pin in `go.mod`) |
| **Frontend** | React latest stable + TypeScript + Vite + React Router (verify and pin at scaffold) |
| **Hosting** | Kubernetes, single replica, SQLite on a PVC, TLS from cert-manager |
| **Footprint target** | 1 static binary, 1 SQLite file, ≤ 4 direct Go modules, no external services |

---

## 1. Summary

`iam` is a small OAuth2 / OpenID Connect **provider** for first-party apps. Users authenticate **only with passkeys** (no passwords, no email). It ships as one Go binary that embeds a React UI and keeps all state in one SQLite file.

## 2. Problem

Keycloak-class systems need heavy infrastructure and configuration for features a small first-party estate does not use. Per-app auth is inconsistent and weak. Passwords and email add attack surface that passkeys remove.

## 3. Scope

### In scope (v1)
- OIDC provider: authorization code + PKCE, ID tokens, userinfo, discovery, JWKS, RP-initiated logout.
- Passkey-only authentication, admin-invited users.
- Flat per-client roles delivered as a `roles` claim.
- Admin UI (users, roles, clients, audit log), login and enrollment pages.
- Hash-chained audit log, backup CLI, Kubernetes delivery.

### Non-goals (v1)
- Role of authorization server only: no proxying, no per-request policy decisions (apps verify JWTs locally).
- Third-party clients, consent screen, dynamic client registration.
- Multiple tenants/realms (one issuer, one user pool).
- Upstream federation (social, SAML, LDAP).
- Passwords, email, SMS, TOTP, recovery codes.
- Refresh tokens, token revocation/introspection, back-channel logout, DPoP, PAR.
- Client credentials grant / service accounts, device flow, implicit and ROPC grants.
- Custom API scopes, permission strings, role inheritance.
- Step-up re-authentication.
- HA clustering, Postgres.

### Design principle: YAGNI

Implementation must follow YAGNI: build only what this PRD requires, nothing for a hypothetical future need. Anything in the non-goals list stays out until a later PRD revision adds it. Reviewers should reject changes that break these rules:

- No feature, endpoint, config option, table column or claim that no requirement in this PRD asks for.
- No abstraction (interface, plugin point, generic layer) with fewer than two real implementations. The `store` interface is allowed only as a plain seam, with a single SQLite implementation.
- No new direct dependency beyond the agreed Go modules without a written reason in the PR; prefer the stdlib.
- No speculative extension hooks for deferred items (refresh tokens, federation, tenants, Postgres).
- Prefer deleting code to configuring it: a setting needs a requirement and a user who will change it.

## 4. Personas

| Persona | Need |
|---|---|
| **Admin** | Invite users, assign roles per client, register clients, review audit log |
| **User** | Sign in with a passkey in one step |
| **Developer** | Point a standard OIDC library at the discovery URL, verify JWTs with JWKS, read `roles` |

## 5. Functional requirements

### 5.1 Identity model
- **User:** `sub` (UUIDv7, immutable), `username` (unique, login handle), `status` (`invited`, `active`, `disabled`), `description` (free text). No email, no other profile data.
- **Credential:** one or more passkeys per user (WebAuthn).
- **Client:** public client registered by an admin. **Role:** named flat role belonging to one client. **Assignment:** user ↔ role.
- Built-in client `iam` (the admin UI itself) with role `admin`; the same mechanism as any other app.

### 5.2 Authentication
- Passkeys only. **Discoverable credentials, user verification required** (usernameless login).
- **Enrollment:** admin creates a user and receives a single-use link (and QR) valid **24 h**, bound to the username, stored hashed, consumed on first passkey registration.
- **Self-service passkeys:** a signed-in user can add, rename and remove their own passkeys. Adding a second passkey (on another device or a security key) is the primary recovery path, and the UI prompts users with only one passkey to add one. The last remaining passkey cannot be removed.
- **Recovery:** if a user loses all passkeys, an admin issues a re-enroll link (same rules as an invite).
- **First admin:** `iam admin create <username>` prints a one-time enrollment link; the admin registers a passkey in the browser. `iam admin reenroll <username>` is the host-level recovery path. Shell access to the host is the root of trust.
- No password, no email, no public signup.

### 5.3 Sessions
- Server-side session row, opaque ID in a `__Host-` `HttpOnly` `Secure` `SameSite=Lax` cookie.
- Idle timeout **8 h**, absolute **7 d**. Instantly revocable by deleting the row.
- Apps share SSO via this session. No step-up re-authentication.
- **RP-initiated logout** (`end_session_endpoint`): ends the iam session; `post_logout_redirect_uri` must exactly match a registered URI. No back-channel logout.

### 5.4 OAuth2 / OIDC
- **Grants:** authorization code with **PKCE (S256, required)** only.
- **Endpoints:** `/.well-known/openid-configuration`, `/authorize`, `/token`, `/userinfo`, `/jwks.json`, `/logout`.
- **Scopes:** `openid`, `profile` only.
- **Clients:** public only (no secrets). Auto-approve, no consent screen.
- **Redirect URIs:** exact string match, `https` only; loopback (`http://127.0.0.1` / `localhost`, any port) allowed for native apps. No wildcards.
- **Protections:** `state` and `nonce` validated; `iss` parameter in authorization responses (RFC 9207).
- **Silent renewal:** apps call `/authorize?prompt=none` while the iam session is alive. No refresh tokens.
- **CORS:** allowed origins derived from each client's registered redirect URIs, applied to `/token`, `/userinfo`, `/jwks.json`, discovery.

### 5.5 Tokens
- Access token and ID token are **signed JWTs**, **EdDSA (Ed25519)**. Apps verify locally; iam is never on the request path.
- Lifetimes: access **10 min**, ID **10 min**, authorization code **60 s** (single use).
- Claims: `iss`, `sub`, `aud` (client_id), `exp`, `iat`, `nonce` (ID token), `preferred_username`, `roles`. Userinfo mirrors these claims.
- `roles` contains only the **requesting client's** roles.
- Signing keys auto-rotate every **90 days**; the previous key stays in JWKS until its tokens expire. Private keys are encrypted at rest with `IAM_MASTER_KEY`.
- No revocation: the short lifetime is the control. Disabling a user stops new tokens and ends their session; existing tokens expire within 10 minutes.

### 5.6 Authorization model
- Flat roles per client, no permission strings, no inheritance. Apps map roles to their own rules.
- iam's own admin API requires role `admin` on client `iam`.

### 5.7 Admin and user UI (React)
- **Login** (passkey) and **invite enrollment** pages.
- **My passkeys:** list, add, rename, remove (not the last one).
- **Admin:** users (create, disable, issue enrollment/re-enroll link), roles per client and assignments, clients (client_id, redirect URIs, post-logout URIs), audit log viewer with chain-verification status.
- Admin UI uses the same JSON API (OpenAPI-documented) over the session cookie.

### 5.8 Audit
- Events: login success/failure, enrollment, passkey added, role and client changes, user status changes, session end, key rotation, admin CLI actions.
- Append-only table, each entry includes the hash of the previous entry (tamper-evident). Retention **1 year**. Also emitted as structured JSON via `log/slog`.

## 6. Security requirements
- **Rate limiting:** in-memory per-IP and per-username token buckets on login, token and enrollment endpoints.
- **Headers:** strict CSP (self, no inline scripts), HSTS, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`.
- **CSRF:** token on all state-changing API calls, on top of `SameSite` cookies.
- **At rest:** invite/enrollment tokens hashed; signing keys encrypted with `IAM_MASTER_KEY` (provided as a Kubernetes Secret).
- **Supply chain:** `govulncheck` and `npm audit` in CI; minimal, pinned dependencies.
- **Known trade-off:** users who never add a second passkey depend on admin re-enrollment; for the sole admin that means host CLI recovery.

## 7. Architecture

```
            ┌────────────── iam (single Go binary, HTTPS) ──────────────┐
 Browser ──▶│ net/http ServeMux ─┬─ /api/*  JSON API (admin)             │
 Apps    ──▶│                    ├─ OIDC endpoints                       │
            │                    └─ /*  embedded React SPA (go:embed)    │
            │ internal: authn · oidc · rbac · session · audit · keys     │
            │ store: database/sql ─▶ SQLite (modernc, WAL, one file)     │
            └────────────────────────────────────────────────────────────┘
```

- **Backend dependencies:** stdlib `net/http`, `modernc.org/sqlite`, `go-webauthn/webauthn`, `go-jose`. OIDC/OAuth handlers are written in-house (small surface: one grant).
- **Layout:** `cmd/iam`, `internal/...`, `web/` (React source), `web/dist` embedded.
- **Frontend:** React + TypeScript (strict) + Vite + React Router, native `fetch`, plain CSS with variables, no UI kit. Login path under 200 KB gzipped; admin routes code-split. WCAG 2.2 AA; light/dark via `prefers-color-scheme`.
- **Data tables:** `users`, `passkeys`, `invites`, `sessions`, `clients`, `redirect_uris`, `roles`, `user_roles`, `auth_codes`, `signing_keys`, `audit_log`.

## 8. Operations and deployment
- **Config:** env vars only: `IAM_ISSUER`, `IAM_DB`, `IAM_LISTEN`, `IAM_MASTER_KEY`, `IAM_TLS_CERT`, `IAM_TLS_KEY`. All other settings live in the DB and are managed in the UI.
- **TLS:** built-in HTTPS using cert-manager's mounted Secret; certificate files re-read on change. Passkeys require HTTPS and an RP ID matching the issuer host.
- **Kubernetes:** StatefulSet (or Deployment with `Recreate`), **exactly one replica**, PVC for SQLite, cert-manager `Certificate`, Secret for `IAM_MASTER_KEY`, Service/Ingress, backup CronJob. Delivered as a Helm chart or plain manifests, with a distroless/scratch image.
- **Backup:** `iam backup <file>` using SQLite online backup; restore by replacing the DB file. Master key must be backed up separately.
- **CLI:** `iam serve`, `iam admin create`, `iam admin reenroll`, `iam backup`, `iam keys rotate`.
- **Probes and metrics:** `/healthz`, `/readyz`.

## 9. Non-functional requirements

| Area | Target |
|---|---|
| Footprint | Binary < 20 MB, idle RAM < 30 MB, startup < 1 s |
| Performance | p95 `/token` < 50 ms on 2 vCPU |
| Scale | Up to tens of thousands of users, single node |
| Testing | Go table tests; OIDC conformance suite (basic OP profile, public client, code flow); Playwright E2E with virtual authenticator |
| Accessibility | WCAG 2.2 AA |

## 10. Milestones

| Phase | Scope |
|---|---|
| **M1** | Store, users, passkey enrollment/login, sessions, bootstrap CLI, UI shell |
| **M2** | OIDC endpoints, clients, roles, JWT signing and key rotation |
| **M3** | Admin UI (users, roles, clients), My passkeys page, audit log with hash chain and viewer |
| **M4** | Rate limiting, security headers/CSRF, backup CLI, Helm chart, conformance and E2E tests |
| **1.0** | External security review, docs, sample apps (Go, React) |

## 11. Success metrics
- A new app integrates with a stock OIDC library in under 10 minutes.
- Passes the OIDC conformance suite for the targeted profile.
- Zero critical findings in the external review.
- Footprint targets in §9 hold in CI.

## 12. Risks and open items

| Risk / item | Mitigation |
|---|---|
| Hand-written OP is security-sensitive | Single grant, conformance suite, external review before 1.0 |
| Users with a single passkey can be locked out | Self-service second passkey, UI nudge, admin re-enroll link, host CLI for sole admin |
| 10-minute window after disabling a user | Accepted; short token lifetime |
| EdDSA support in some older client libraries | Verify target apps' libraries; ES256 is the fallback |
| SQLite on PVC, single writer | One replica enforced by manifest; Postgres is a future option behind the `store` interface |
| Go and React "latest" versions unconfirmed | Check `go.dev/dl` and `npm view react version` at scaffold |
