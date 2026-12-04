# PRD: iam: a minimal passkey-only OIDC provider

| | |
|---|---|
| **Status** | Draft v3.3 (v3.2 plus the §12.3 lost-key and loopback decisions, all agreed) |
| **Date** | 2026-12-04 |
| **Backend** | Go 1.27.x (current stable, released Aug 2026; pin the patch release in `go.mod` at scaffold) |
| **Frontend** | React latest stable + TypeScript + Vite + React Router (verify and pin at scaffold) |
| **Hosting** | Kubernetes, single replica, SQLite on a PVC, Traefik TLS passthrough, iam terminates TLS with a cert-manager certificate |
| **Footprint target** | 1 static binary, 1 SQLite file, 3 direct Go modules (§7), no external services |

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
- Admin UI (users, roles, clients, audit log), My passkeys page, login and enrollment pages.
- Hash-chained audit log, backup CLI, Kubernetes delivery.

### Non-goals (v1)
- Policy enforcement or proxying: iam is an authorization server only; apps verify JWTs locally and make their own per-request decisions.
- Third-party clients, consent screen, dynamic client registration.
- Multiple tenants/realms (one issuer, one user pool).
- Upstream federation (social, SAML, LDAP).
- Passwords, email, SMS, TOTP, recovery codes.
- Refresh tokens, token revocation/introspection, back-channel logout, DPoP, PAR.
- Client credentials grant / service accounts, device flow, implicit and ROPC grants.
- Custom API scopes, permission strings, role inheritance.
- Step-up re-authentication, beyond the standard `prompt=login` / `max_age` parameters (§5.4).
- Rate limiting (§6).
- HA clustering, Postgres.
- Bulk user import; localization (the UI is English-only).

### Design principle: YAGNI

Implementation must follow YAGNI: build only what this PRD requires, nothing for a hypothetical future need. Anything in the non-goals list stays out until a later PRD revision adds it. Reviewers should reject changes that break these rules:

- No feature, endpoint, config option, table column or claim that no requirement in this PRD asks for.
- No abstraction (interface, plugin point, generic layer) with fewer than two real implementations. `store` is a concrete type with a single SQLite implementation; tests run against real SQLite.
- No direct dependency beyond the allowlists in §7 without a written reason in the PR; prefer the stdlib.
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
- **User:** `sub` (UUIDv7 from the stdlib `uuid` package, immutable), `username`, `status` (`invited`, `active`, `disabled`), `description` (free text, admin-editable). No email, no other profile data.
- **Username:** unique and immutable; lowercase `[a-z0-9._-]{1,64}`. It identifies the user to admins, in passkey prompts and in `preferred_username`; it is never typed at login (login is usernameless). Apps key users on `sub`.
- **Credential:** one or more passkeys per user (WebAuthn), at most 10.
- **Client:** public client registered by an admin, identified by an admin-chosen, immutable `client_id` slug (it is the token `aud` and the role namespace). **Role:** named flat role belonging to one client. **Assignment:** user ↔ role.
- **Built-in client `iam`** with role `admin`. It is only a role namespace: the iam UI uses the session cookie (§5.7), not OIDC, and `/authorize` rejects `client_id=iam`. The client and its `admin` role cannot be deleted or renamed.
- **User lifecycle:**

| From | Event | To |
|---|---|---|
| (none) | admin creates the user (UI or `iam admin create`) | `invited`, with an enrollment link |
| `invited` | first passkey registered through the link | `active`, signed in |
| `active` | admin disables | `disabled`; sessions ended, unused links revoked |
| `disabled` | admin re-enables | `active` (`invited` if the user has no passkey) |
| any | admin deletes | removed with passkeys, sessions, links and role assignments; audit entries kept until they age out |

- Issuing a link revokes any earlier unused link for that user; no links for `disabled` users.
- The last active holder of `admin` on `iam` cannot be disabled, deleted or lose the role.

### 5.2 Authentication
- Passkeys only. **Discoverable credentials, user verification required** (usernameless login).
- **WebAuthn options:** attestation `none` (no authenticator allow-list); existing credentials sent as `excludeCredentials` when adding a passkey; a sign counter of 0 is ignored (synced passkeys), and a decreasing non-zero counter is logged, not blocked.
- **Ceremony state:** challenges are single-use, expire after 5 min and are bound to the requesting browser by a short-lived `__Host-` cookie, so an attacker can't complete a login in a victim's browser.
- **Enrollment:** admin creates a user and receives a single-use link (and QR) valid **24 h**. The token (≥ 128 random bits) sits in the URL fragment (`/enroll#<token>`), so it never reaches server or proxy logs; it is stored hashed and consumed in the same transaction that stores the first passkey. The page shows the username being enrolled, and enrollment ends with the user signed in.
- **Self-service passkeys:** a signed-in user can add, rename and remove their own passkeys. Adding a second passkey (on another device or a security key) is the primary recovery path, and the UI prompts users with only one passkey to add one. The last remaining passkey cannot be removed. Removing a passkey, by the user or by an admin, ends all of that user's sessions except the one making the change, in the same transaction, so a lost device that is still signed in loses access.
- **Recovery:** if a user loses a device or all passkeys, an admin issues a re-enroll link: same rules as an invite, but valid **1 h**. Using it deletes all of the user's existing passkeys and sessions, in the same transaction that stores the new passkey. Admins can also remove single passkeys, except an active user's last one (disable the user or issue a re-enroll link instead), and end a user's sessions without re-enrolling (§5.7).
- **First admin:** `iam admin create <username>` creates the user with role `admin` on client `iam` and prints a one-time enrollment link; the admin registers a passkey in the browser. `iam admin reenroll <username>` is the out-of-band recovery path.
- **Root of trust:** whoever can run the binary against the data. On Kubernetes that is `pods/exec` in iam's namespace plus access to its PVC and master-key Secret; restrict both with namespace RBAC.
- No password, no email, no public signup.

### 5.3 Sessions
- Server-side session row, opaque random ID in a `__Host-` `HttpOnly` `Secure` `SameSite=Lax` cookie. The database stores only the ID's SHA-256 hash. Every login issues a new ID.
- Each session records `auth_time` (last passkey ceremony), last activity and creation time.
- Idle timeout **8 h**, absolute **7 d**. Any request that presents the session counts as activity, including silent renewal (`/authorize?prompt=none`), so an open app tab keeps the session alive up to the 7-day limit.
- Instantly revocable by deleting the row: logout, disable, delete, admin "end sessions", re-enrollment, passkey removal (§5.2).
- Apps share SSO via this session.
- **RP-initiated logout** (`end_session_endpoint`, GET and POST):
  - Parameters: `id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`. An expired `id_token_hint` is accepted if its signature verifies; one that can't be verified counts as missing.
  - Without an `id_token_hint` that matches the session's user, iam asks the user to confirm before ending the session (required by the spec; stops cross-site forced logout).
  - `post_logout_redirect_uri` must exactly match a URI registered for the client named by `client_id` or `id_token_hint` (they must agree), and `state` is passed back. Otherwise iam shows a "signed out" page.
  - Ends the iam session only (no back-channel logout); other apps notice at their next renewal (≤ 10 min).

### 5.4 OAuth2 / OIDC
- **Grants:** authorization code with **PKCE (S256, required)** only; `plain` is rejected.
- **Endpoints:** `/.well-known/openid-configuration`, `/authorize` (GET and POST), `/token`, `/userinfo`, `/jwks.json`, `/logout`.
- **Discovery** advertises only what is implemented: response type `code`, grant `authorization_code`, PKCE `S256`, token endpoint auth `none`, ID token alg `RS256`, scopes `openid` and `profile`, subject type `public`, `authorization_response_iss_parameter_supported: true`, `end_session_endpoint`. It states `request_uri_parameter_supported: false` explicitly, because the field defaults to `true` when omitted. It lists `claims_supported`: `sub`, `iss`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `preferred_username`, `roles`.
- **Scopes:** `openid` (required), `profile`. `profile` is granted when requested, for library compatibility, but changes nothing: `preferred_username` is always sent (§5.5). Unknown scopes are ignored, not rejected (OIDC Core: "SHOULD be ignored"); the token response returns the granted `scope`.
- **Clients:** public only (no secrets). Auto-approve, no consent screen.
- **Redirect URIs:** exact string match, `https` only. For native apps and local development, loopback URIs (`http://127.0.0.1`, `http://[::1]` and, discouraged by RFC 8252 §8.3, `http://localhost`) match any port (RFC 8252 §7.3). No wildcards. iam can't tell which local program listens on a loopback port, so a request with a loopback redirect URI always runs a passkey ceremony, even with a valid session, and the login page shows the `client_id` and the redirect host; with `prompt=none` it returns `login_required` (RFC 8252 §8.6, RFC 9700 §4.1). Loopback URIs belong on separate dev or native clients, and the developer docs say so. `https` URIs on loopback hosts (e.g. `https://localhost:8443/cb`) are ordinary `https` URIs: exact match and silent SSO; the developer docs say to register them only on dev clients.
- **Authorization requests:**
  - `prompt=none` never shows UI; without a valid session for an active user it returns `login_required`.
  - `prompt=login`, or a `max_age` shorter than the time since the session's `auth_time`, runs a new passkey ceremony even with a valid session. These are standard OIDC parameters, not app step-up.
  - An `id_token_hint` naming a different user than the session gives `login_required` with `prompt=none`, otherwise a new login.
  - `nonce` is optional and copied into the ID token when sent; `state` is returned unchanged. Validating both is the app's job, and the developer docs say so.
  - `iss` parameter in authorization responses (RFC 9207).
  - `request` gets `request_not_supported` and `request_uri` gets `request_uri_not_supported`; `claims`, `login_hint`, `acr_values`, `display`, `ui_locales` and other `prompt` values are ignored.
  - An invalid `client_id` or `redirect_uri` shows an error page and never redirects.
- **Token endpoint:** checks the code (single use, 60 s), `client_id`, `redirect_uri` and `code_verifier`.
- **Silent renewal:** apps call `/authorize?prompt=none` while the iam session is alive. The response is always a bare redirect, never an HTML page, so it works in a hidden iframe despite `frame-ancestors 'none'`. Requires the same-site rule (§8). Not available to loopback redirect URIs (above). No refresh tokens.
- **CORS:** `Access-Control-Allow-Origin: *`, without credentials, on discovery, `/jwks.json`, `/token` and `/userinfo`. None of them uses cookies, so restricting origins would add code but no security.

### 5.5 Tokens
- Access token and ID token are **signed JWTs**, **RS256** (RSA-2048), with `kid` in every header. RS256 is mandatory-to-implement for OPs (OIDC Core §15.1) and every OIDC library supports it. Apps verify locally, so iam is not on the per-request path, but apps need it for renewal every ≤ 10 min (§9 availability).
- Lifetimes: access **10 min**, ID **10 min**, authorization code **60 s** (single use).
- **ID token** claims: `iss`, `sub`, `aud` (client_id), `exp`, `iat`, `auth_time`, `nonce` (when sent), `preferred_username`, `roles`.
- **Access token** follows RFC 9068: header `typ: at+jwt`; claims `iss`, `sub`, `aud` (client_id), `client_id`, `exp`, `iat`, `jti`, `scope`, `preferred_username`, `roles`. APIs must check `typ`, `iss`, `aud` and `exp`, so an ID token is never accepted as an access token.
- **Userinfo** (GET and POST) takes a bearer access token, in the `Authorization` header or in a form-encoded POST body (RFC 6750 §2.1, §2.2), never a cookie. It returns `sub`, `preferred_username` and `roles`; it returns `401` once the user is no longer active.
- `roles` contains only the **requesting client's** roles. Role changes apply from the next token (≤ 10 min).
- **Signing keys** are encrypted at rest with `IAM_MASTER_KEY` (AES-256-GCM) and go through these states: *next* (published in JWKS, not signing), *active*, *retired* (published, not signing), deleted. A key is published ≥ 24 h before it signs and stays published ≥ 24 h after it stops; `/jwks.json` is cacheable for 1 h.
- **Rotation** is automatic every **90 days**. `iam keys rotate` starts one now (the new key signs after 24 h). `iam keys rotate --emergency` activates a new key at once and drops all others from JWKS, for a compromised key or a master key that can no longer decrypt them.
- If `IAM_MASTER_KEY` cannot decrypt the stored keys, `iam serve`, `iam backup` and `iam admin` refuse to run and name `--emergency` as the fix, so nothing writes audit entries under a new key before the re-keying anchor (§5.8). The daily backup therefore fails loudly during a lost-key incident.
- No revocation: the short lifetime is the control. Disabling or deleting a user stops new tokens and ends their sessions; existing tokens expire within 10 minutes.

### 5.6 Authorization model
- Flat roles per client, no permission strings, no inheritance. Apps map roles to their own rules.
- One client per app: an app's frontend and its own API share one `client_id`, so its tokens carry that `aud` and that app's roles. APIs shared by several clients are out of scope.
- iam's admin operations require role `admin` on client `iam`, checked on every request, so role changes apply immediately.

### 5.7 Admin and user UI (React)
- **Pages:** login (passkey), invite enrollment, logout confirmation, signed out, and an error page for an invalid client or redirect URI.
- **My passkeys:** list, add, rename, remove (not the last one; ends the user's other sessions, §5.2).
- **Admin:**
  - users: create, edit description, disable, re-enable, delete, issue enrollment/re-enroll link (copyable link and QR), list and remove a user's passkeys (not an active user's last; ends the user's sessions, §5.2), end a user's sessions;
  - roles per client and assignments;
  - clients: `client_id`, redirect URIs, post-logout redirect URIs;
  - audit log viewer (paginated) with chain-verification status.
- The UI uses iam's JSON API over the session cookie. The API has no other consumer, so it has no OpenAPI document.

### 5.8 Audit
- **Events:** login success; login failure with a registered passkey (failures with unknown passkeys go to slog only); enrollment; passkey added, renamed, removed; link issued; user created, edited, disabled, re-enabled, deleted; role granted or revoked; role and client changes; session ended (logout, admin, disable); key rotation; audit pruning; audit re-keying; admin CLI actions.
- **Entry:** sequence number, time, actor (`sub`, `cli` or `system`), action, target, client IP, details, the previous entry's hash, and its own hash: HMAC-SHA-256 over the entry and the previous hash, keyed by a key derived from `IAM_MASTER_KEY` with HKDF. Without the master key nobody can forge entries or recompute the chain.
- **Append-only** is enforced by iam's code (SQLite can't). Entries are appended inside `BEGIN IMMEDIATE` transactions, so the server and the CLI can't fork the chain.
- **Witness:** every entry is also emitted as structured JSON via `log/slog`, including its hash and a non-secret fingerprint of the master key (derived with HKDF, separate from the audit and sealing keys), so the cluster's log pipeline holds an independent copy of the chain head and can reveal deleted or rolled-back entries.
- **Retention 1 year.** Pruning deletes older entries and appends an `audit.pruned` entry recording the last pruned sequence number and hash; verification starts from that anchor.
- **Re-keying:** when `iam keys rotate --emergency` runs and the newest entry doesn't verify under the current master key (the key was lost or replaced), it appends an `audit.rekeyed` anchor in the same transaction, recording the last sequence number and its stored hash, HMAC-keyed under the new key. Verification and pruning start from the newest anchor; the viewer says that entries before it were written under a replaced master key and can't be verified, and pruning deletes them by age. An emergency rotation under an unchanged key appends no anchor. `--emergency` prints the current master-key fingerprint next to the anchor's last sequence number: if the witness line of that entry shows the same fingerprint, the key was not replaced, so the mismatch means the database was changed, and the operator restores a backup instead.
- **Verification** is incremental from the last verified checkpoint. The viewer shows the result and what it cannot detect: removal of the newest entries (compare with the slog copy), and anything done by someone holding the master key.
- Unauthenticated requests can't add audit entries: login failures with unknown passkeys go to slog only. Behind Traefik TLS passthrough (§8) the client IP field records Traefik's address, not the user's.

## 6. Security requirements
- **No rate limiting.** Passkey assertions and link tokens of ≥ 128 bits can't be guessed, and behind TLS passthrough iam sees only Traefik's address (§8). Instead, the in-memory stores (§7) are capped, evicting the oldest entries first, so request floods can't exhaust memory. Per-IP connection limits, if ever needed, belong in Traefik (`InFlightConn` TCP middleware).
- **Headers:** strict CSP (self, no inline scripts), HSTS, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`; `Cache-Control: no-store` on token, userinfo and API responses (RFC 6749 §5.1).
- **CSRF:** Go's `http.CrossOriginProtection` (stdlib, Fetch Metadata) on `/api/*`, on top of `SameSite` cookies; no CSRF tokens. OIDC endpoints are cross-origin by design and are not wrapped; `/logout` is protected by its confirmation step.
- **At rest:** session IDs, authorization codes and enrollment/re-enroll tokens stored as SHA-256 hashes; signing keys encrypted with `IAM_MASTER_KEY`.
- **Master key:** 32 random bytes, base64, mounted from a Kubernetes Secret as a file (`IAM_MASTER_KEY_FILE`) rather than passed as an env value. It encrypts the signing keys and derives the audit HMAC key.
- **Logs** never contain codes, tokens, session IDs, link tokens or the master key.
- **Supply chain:** `govulncheck` and `npm audit` in CI; minimal, pinned dependencies (allowlists in §7).
- **Known trade-off:** users who never add a second passkey depend on admin re-enrollment; for the sole admin that means CLI recovery.

## 7. Architecture

```
            ┌────────────── iam (single Go binary, HTTPS) ───────────────┐
 Browser ──▶│ net/http ServeMux ─┬─ /api/*  JSON API for the UI          │
 Apps    ──▶│                    ├─ OIDC endpoints                       │
            │                    └─ /*  embedded React SPA (go:embed)    │
            │ internal: authn · oidc · rbac · session · audit · keys     │
            │ store: database/sql ─▶ SQLite (modernc, WAL, one file)     │
            └────────────────────────────────────────────────────────────┘
```

- **Go modules (exactly these direct dependencies):** `modernc.org/sqlite`, `github.com/go-webauthn/webauthn`, `github.com/go-jose/go-jose/v4`. Everything else is stdlib, including `uuid` (UUIDv7), `crypto/hkdf` and `http.CrossOriginProtection`. OIDC/OAuth handlers are written in-house (small surface: one grant).
- **npm allowlist:** runtime `react`, `react-dom`, `react-router` and one zero-dependency QR encoder (picked at scaffold, loaded only with the admin routes); build and test `typescript`, `vite`, `@vitejs/plugin-react`, `@types/react`, `@types/react-dom`, `@playwright/test`. WebAuthn uses the browser API directly, without an npm library.
- **Layout:** `cmd/iam`, `internal/...`, `web/` (React source), `web/dist` embedded.
- **Frontend:** React + TypeScript (strict) + Vite + React Router, native `fetch`, plain CSS with variables, no UI kit. Login path under 200 KB gzipped; admin routes code-split. WCAG 2.2 AA; light/dark via `prefers-color-scheme`.
- **Store:** a concrete type over `database/sql`. CLI commands write to the same database while the server runs, so the server keeps no in-memory copies of database state. Every connection enables `foreign_keys` (off by default in SQLite) and sets `busy_timeout` and `temp_store=MEMORY` (the image has no writable temp directory).
- **Schema migrations:** embedded SQL applied at startup; the version lives in `PRAGMA user_version`.
- **Data tables:** `users`, `passkeys`, `invites` (enrollment and re-enroll links), `sessions`, `clients`, `redirect_uris` (kind: login or post-logout), `roles`, `user_roles`, `auth_codes`, `signing_keys`, `audit_log`.
- **In memory** (lost on restart, acceptable with one replica): pending authorization requests during login (10 min), WebAuthn challenges (5 min). Both are capped in size (§6).

## 8. Operations and deployment
- **Config:** env vars only: `IAM_ISSUER`, `IAM_DB`, `IAM_LISTEN`, `IAM_MASTER_KEY_FILE`, `IAM_TLS_CERT`, `IAM_TLS_KEY`. There are no runtime settings: lifetimes and limits are constants in code.
- **Issuer:** `IAM_ISSUER` must be `https://<dedicated-host>` without a path; iam checks this at startup. The host is permanent: it is the passkey RP ID, so changing it invalidates every passkey and all users must re-enroll. Nothing else may be served on that host, because `__Host-` cookies are sent to every path on it.
- **Same-site rule:** every browser app shares iam's registrable domain (e.g. `iam.example.com` and `app.example.com`). Silent renewal runs in a hidden iframe, and browsers send the `SameSite=Lax` cookie there only on same-site requests (Safari and Firefox also block or partition cross-site cookies). Apps outside the domain renew with a full-page redirect or a backend-for-frontend.
- **TLS:** iam terminates HTTPS with the certificate cert-manager writes to a mounted Secret. Kubernetes updates mounted Secrets by swapping a `..data` symlink, so iam reloads by polling the files, not by watching them. Passkeys require HTTPS.
- **Network path:** Traefik routes the issuer host to iam with an `IngressRouteTCP` (`HostSNI`, `tls.passthrough: true`), and iam terminates TLS itself. iam sees Traefik's address, not the client's, and nothing in iam depends on client IPs (§6).
- **Kubernetes:** Helm chart with a StatefulSet of **exactly one replica**, a `ReadWriteOnce` PVC on block storage (SQLite WAL is unsafe on NFS), a cert-manager `Certificate`, the master-key Secret mounted as a file, a `ClusterIP` Service, the Traefik `IngressRouteTCP` above and a backup CronJob. Image: distroless static, non-root, read-only root filesystem.
- **Availability:** graceful shutdown on SIGTERM (drain in-flight requests). A deploy causes seconds of downtime while the pod restarts on its node; if it moves to another node, the volume's detach and attach adds to that (often 10–60 s on cloud disks; see the runbook). After a node failure the StatefulSet pod stays down until the node is declared dead or the pod is force-deleted (runbook). Apps retry silent renewal before signing the user out.
- **Backup:** a daily CronJob runs `iam backup <dir>` (`VACUUM INTO`, consistent while the server runs), which writes `iam-<UTC date>.db` there and deletes the oldest `iam-*.db` copies beyond 14 (a constant in code; the image has no shell). It needs pod affinity to iam's node, because the RWO volume attaches to one node, and writes to a separate backup volume on encrypted storage. Getting copies off the cluster is the job of the cluster's backup tooling.
- **Restore:** scale the StatefulSet to 0, replace the DB file, delete its `-wal` and `-shm` files, scale back to 1. The restore is rehearsed before 1.0.
- **Master key:** backed up separately from the database. Losing it loses only the signing keys (`iam keys rotate --emergency` replaces them; tokens in flight become invalid), but earlier audit entries can no longer be verified. The emergency rotation appends an `audit.rekeyed` anchor (§5.8), so later entries verify and retention keeps running.
- **CLI:** `iam serve`, `iam admin create <username>`, `iam admin reenroll <username>`, `iam backup <file|dir>` (a directory gets dated copies, 14 kept), `iam keys rotate [--emergency]`. Commands run inside the pod (`kubectl exec`) against the live database and are audited.
- **Probes:** `/healthz` (process up), `/readyz` (database writable, active signing key loaded). No metrics endpoint: the slog JSON logs are the observability source.

## 9. Non-functional requirements

| Area | Target |
|---|---|
| Footprint | Binary < 20 MB, idle RAM < 30 MB, startup < 1 s; checked in CI from M1 (modernc SQLite and go-webauthn make the binary target tight) |
| Performance | p95 `/token` < 50 ms on 2 vCPU |
| Scale | Hundreds to a few thousand users, single node |
| Availability | 99.9 % per month; recovery ≤ 15 min after a node failure; deploy downtime < 10 s when the pod restarts on its node (a move to another node adds the volume's attach time, §8). Every app needs iam at least every 10 min (renewal), so a longer outage signs users out of every app. |
| Data loss | ≤ 24 h (daily backups) |
| Audit volume | About 1–2 audited events per user per day: for 3,000 users, 1–2 M entries (≈ 0.5–1 GB) per year; size the PVC for it |
| Browsers | Current and previous major versions of Chrome, Edge, Firefox and Safari |
| Testing | Go table tests; OIDC conformance suite: the Config OP plan, and the comprehensive `oidcc-test-plan` (which contains every Basic OP test module) run as a public client (`client_auth_type=none`) with the code flow; RP-initiated logout tested by Go and Playwright tests; Playwright E2E with a virtual authenticator |
| Accessibility | WCAG 2.2 AA |

The conformance suite's browser automation fills in forms and can't use passkeys, so its login step is driven by Playwright with a virtual authenticator, or the suite is run by hand before each release. The release binary never contains a test-only login bypass.

Three limits of the conformance suite shape this plan:
- The certification plans for Basic OP and RP-Initiated Logout OP hard-code client-secret authentication, and iam has public clients only. iam therefore runs the comprehensive plan, which is not certifiable, and **iam is not formally OIDF-certified**.
- The suite's OIDC test modules send PKCE only in their PKCE test, while iam requires it on every request (§5.4, RFC 9700 §2.1.1).
  - The test harness adds PKCE for the suite: a small test-only proxy in front of iam adds an S256 `code_challenge` to authorization requests that lack one, and the matching `code_verifier` to token requests that lack one.
  - iam itself is unchanged and still verifies PKCE on every request.
  - The suite runs from its published container image; nothing is written in Java or fetched from Maven.
  - A small patch to the suite's Python runner triggers `iam keys rotate` for the key-rotation test.
- Five SHOULD-level warnings come from deliberate choices in this PRD and are the accepted results, each listed in `expected-failures.json` with its reason:
  - `oidcc-codereuse-30seconds`: tokens from a reused code should be revoked; iam has no revocation (§3).
  - `oidcc-server` (`EnsureIdTokenDoesNotContainNonRequestedClaims`): the ID token always carries `preferred_username` and `roles` (§5.4, §5.5).
  - `oidcc-claims-essential` (`EnsureUserInfoContainsName`): the `claims` parameter is ignored and iam has no `name` (§5.1, §5.4).
  - `oidcc-scope-profile` (`VerifyScopesReturnedInUserInfoClaims`): `profile` is granted but adds no claims (§5.4).
  - `oidcc-ensure-request-with-acr-values-succeeds` (`ValidateIdTokenACRClaimAgainstAcrValuesRequest`): `acr_values` is ignored and there is no `acr` claim (§5.4, §5.5).

## 10. Milestones

| Phase | Scope |
|---|---|
| **M1** | Store and migrations, users, passkey enrollment/login, sessions, bootstrap CLI, UI shell; audit write path (HMAC chain, slog); security headers, CSP and CSRF protection; footprint checks in CI |
| **M2** | OIDC endpoints, clients, roles, JWT signing and key rotation; first conformance suite run (Config OP plan and `oidcc-test-plan`, §9) |
| **M3** | Admin UI (users, roles, clients), My passkeys page, audit viewer with incremental verification, audit pruning |
| **M4** | Backup CLI and CronJob, restore drill, Helm chart, E2E tests, conformance automation |
| **1.0** | External security review, docs, sample apps (Go, React) |

## 11. Success metrics
- A new app integrates with a stock OIDC library in under 10 minutes, including its client registration (measured with the sample apps' libraries).
- Passes the OIDC conformance suite as set out in §9 (Config OP plan and `oidcc-test-plan`, public client, code flow), with no failures and no warnings beyond the five accepted results in §9.
- Zero critical findings in the external review.
- Footprint targets in §9 hold in CI.

## 12. Risks and open items

| Risk / item | Mitigation |
|---|---|
| Hand-written OP is security-sensitive | Single grant, conformance suite from M2, external review before 1.0 |
| Users with a single passkey can be locked out | Self-service second passkey, UI nudge, admin re-enroll link, CLI recovery for the sole admin |
| 10-minute window after disabling a user | Accepted; short token lifetime |
| Every app depends on iam for renewal every ≤ 10 min, with one replica | §9 availability targets, graceful shutdown, node-failure runbook, apps retry renewal |
| Apps outside iam's registrable domain can't renew silently | Same-site rule (§8); those apps use a full-page redirect or a backend-for-frontend |
| No formal OIDF certification (certification plans need client secrets) | Comprehensive `oidcc-test-plan` and the Config OP plan, run through a test proxy that adds PKCE (§9); RP-initiated logout covered by our own tests |
| No rate limiting | Passkeys and link tokens can't be guessed; in-memory stores are capped; Traefik `InFlightConn` if abuse appears |
| No re-authentication for passkey changes: anyone at an unlocked, signed-in browser can add a passkey and keep access | Accepted (§12.1); passkey additions are audited and listed in My passkeys and the admin UI |
| RS256 tokens are larger than EdDSA ones | Accepted for compatibility: mandatory for OPs and supported by every library |
| SQLite on PVC, single writer | StatefulSet with one replica; CLI writers coordinated by `BEGIN IMMEDIATE` and no server-side caches |
| Issuer host can never change | Dedicated hostname, checked at startup, documented at install |
| Master key lost | `--emergency` key replacement; earlier audit entries become unverifiable, and an `audit.rekeyed` anchor keeps later verification and retention working (§5.8); key backed up separately |
| React "latest" version unconfirmed | Check `npm view react version` at scaffold (Go 1.27 is confirmed current) |

### 12.1 Choices agreed for v3.1
- RS256 is the only signing algorithm (replaces EdDSA).
- Network path: Traefik `IngressRouteTCP` with TLS passthrough; iam terminates TLS.
- No rate limiting; in-memory stores are capped instead (§6).
- Silent renewal counts as session activity, so an open tab keeps a session alive up to 7 days.
- Users can be deleted (not only disabled).
- `preferred_username` is always sent; the `profile` scope is still advertised and granted.
- Scale target: hundreds to a few thousand users; bulk import stays out.
- CORS `*` on the OIDC endpoints.
- Re-enroll links valid 1 h; at most 10 passkeys per user; no re-authentication needed to add or remove a passkey.
- Availability 99.9 % with recovery ≤ 15 min; daily backups kept 14 days.

### 12.2 Choices agreed for v3.2
Decisions on gaps found while building M1–M4 (BLOCKED.md on branch `build/iam`):
- Conformance: the four claim-design warnings join `oidcc-codereuse-30seconds` as accepted results (§9, §11).
- Loopback redirect URIs always need a passkey ceremony; no silent SSO for them (§5.4).
- `iam backup <dir>` writes dated copies and keeps 14 (§8).
- Removing a passkey ends the user's other sessions (§5.2, §5.3).
- An active user's last passkey can't be removed by an admin either (§5.2, §5.7).
- An emergency rotation after a master-key replacement appends an `audit.rekeyed` anchor (§5.8, §8).
- Deploy downtime < 10 s applies when the pod restarts on its node (§8, §9).

### 12.3 Choices agreed for v3.3
Decisions from the independent review of M5 (BLOCKED.md on branch `build/iam`):
- Every audit witness line carries a non-secret master-key fingerprint, and `--emergency` prints the current one, so an operator can tell a real key replacement from a tampered database (§5.8).
- `iam backup` and `iam admin` refuse to run, like `iam serve`, when the master key can't decrypt the signing keys (§5.5).
- `https` redirect URIs on loopback hosts are ordinary `https` URIs (silent SSO); the developer docs say to keep them on dev clients (§5.4).
