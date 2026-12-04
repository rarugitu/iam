---
name: oidc-conformance
description: Run the OpenID Foundation conformance suite against a local iam as PRD §9 sets out (Config OP plan + oidcc-test-plan, public client, code flow) using the suite's prebuilt container image, a Go proxy that adds PKCE, and a Playwright driver that answers passkey logins; read results and keep expected-failures honest. Use when changing anything in internal/oidc, discovery metadata, tokens, keys or /authorize behaviour, before closing M2/M4, and when a conformance module fails.
---

# OIDC conformance

PRD §9 and §11: iam passes the conformance suite's **Config OP plan** and the comprehensive **`oidcc-test-plan`** as a public client (`client_auth_type=none`) with the code flow, with no unexpected failures or warnings. The suite runs from its **prebuilt container images**. No Java code is written and nothing comes from Maven (CLAUDE.md). Its built-in HtmlUnit browser can't do WebAuthn, so a Playwright driver answers the login pages.

## Agreed decisions (PRD §9, from the suite's source)

1. **No certification plan.** `oidcc-basic-certification-test-plan` and `oidcc-rp-initiated-logout-certification-test-plan` hard-code client-secret auth, and iam has public clients only.
   - iam runs `oidcc-test-plan` instead. It contains every Basic OP module, but isn't certifiable.
   - It also runs `oidcc-config-certification-test-plan`, which checks only discovery and JWKS.
   - RP-initiated logout is covered by Go tests and `passkey-e2e`. iam is not formally OIDF-certified.
2. **PKCE proxy, not a suite patch.** OIDC test modules send PKCE only in `oidcc-ensure-request-with-valid-pkce-succeeds`, while iam requires S256 everywhere (§5.4). The suite talks to iam through `test/conformance/pkceproxy`, a stdlib-only Go reverse proxy:
   - `/authorize` (GET query or POST form) without `code_challenge`: it adds `code_challenge=S256(V)` and `code_challenge_method=S256` for a fixed test verifier `V`.
   - `/token` without `code_verifier`: it adds `code_verifier=V`.
   - Requests that already carry PKCE, and every other path, pass through untouched.

   iam still verifies PKCE on every request. Never relax PKCE in iam and never add a test-only bypass to the binary.

   The runner (`scripts/run-test-plan.py`) starts `oidcc-server-rotate-keys` without rotating anything. A small **Python** patch (`test/conformance/runner.patch`) runs `$CONFORMANCE_ROTATE_KEYS_CMD` just before `start_test`.
3. **Five accepted warnings** (PRD §9, v3.2): `oidcc-codereuse-30seconds` (no revocation, §3) and four from the claim design: `oidcc-server` / `EnsureIdTokenDoesNotContainNonRequestedClaims`, `oidcc-claims-essential` / `EnsureUserInfoContainsName`, `oidcc-scope-profile` / `VerifyScopesReturnedInUserInfoClaims`, `oidcc-ensure-request-with-acr-values-succeeds` / `ValidateIdTokenACRClaimAgainstAcrValuesRequest`. These are the only entries in `expected-failures.json`.
4. **Must pass:** `oidcc-prompt-login`, `oidcc-max-age-1`, `oidcc-max-age-10000`, `oidcc-id-token-hint` and `oidcc-prompt-none-*`. PRD §5.3–§5.5 require re-authentication, `auth_time` and the `id_token_hint` rules.

## What iam must expose (PRD §5.4, §5.5)

Discovery:
- `response_types_supported: ["code"]` and `grant_types_supported: ["authorization_code"]`. The refresh-token modules skip.
- `scopes_supported: ["openid","profile"]`. The email, address, phone and all-scope modules skip.
- `id_token_signing_alg_values_supported: ["RS256"]`. With no `none`, the unsigned-ID-token module skips.
- `token_endpoint_auth_methods_supported: ["none"]`, `code_challenge_methods_supported: ["S256"]`, `subject_types_supported: ["public"]`.
- `request_uri_parameter_supported: false`, stated explicitly because it defaults to `true`. Leave `request_parameter_supported` out (default `false`).
- `claims_supported`: `sub`, `iss`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `preferred_username`, `roles`. Without it the Config plan warns.
- `authorization_response_iss_parameter_supported: true`, `end_session_endpoint`, `userinfo_endpoint`, `jwks_uri`, all `https`.

Behaviour:
- Ignore `display`, `ui_locales`, `claims_locales`, `login_hint`, `acr_values`, `claims` and unknown parameters.
- Answer `request` with `request_not_supported` and `request_uri` with `request_uri_not_supported`.
- `prompt=login` and `max_age` run a new passkey ceremony; the ID token carries `auth_time`. An `id_token_hint` naming another user → `login_required` with `prompt=none`, otherwise a new login.
- Userinfo: Bearer header on GET or POST, **and** `access_token` in a POST form body (RFC 6750 §2.2). Reject ID tokens (`typ` must be `at+jwt`).
- JWKS: every key has a distinct `kid`. RSA keys must be ≥ 2048 bits.
- Key rotation: plain `iam keys rotate` publishes a *next* key at once and keeps the active one, which is what `oidcc-server-rotate-keys` checks. Don't use `--emergency` here: it drops the old key and the test warns. The running server must see the new key without a restart (no caches, §7).
- Redirect URIs match exactly, including a registered query string. (`oidcc-redirect-uri-query-OK` is not in `oidcc-test-plan` with `client_registration=static_client` at release-v5.3.5; only `oidcc-redirect-uri-query-added` runs, and it expects the error page.)

## Topology

```
host ── Playwright driver (Chromium, --host-resolver-rules) ──┐
                                                             ▼
compose network:  nginx:8443 (localhost.emobix.co.uk) ── server ── mongodb      (prebuilt suite images)
                  pkceproxy:9443 (alias iam.test) ──▶ iam:9443                  (suite and browser both go through the proxy)
```

- **Suite:** `docker-compose-prebuilt.yml`, with the three suite images (server, nginx, mongo) pinned by digest in `compose.iam.yml`; `SUITE_VERSION` names the release they came from. Images come from `registry.gitlab.com`, mongo from Docker Hub. Nothing is built locally.
- **iam:** `test/conformance/compose.iam.yml` adds two services on the suite network.
  - `iam`, from the repo Dockerfile: `IAM_ISSUER=https://iam.test:9443`, `IAM_LISTEN=:9443`, master key mounted as a file (`IAM_MASTER_KEY_FILE`).
  - `pkceproxy`, with network alias `iam.test` and port 9443 published. It forwards to `https://iam:9443` and keeps the incoming `Host`. The suite owns 8443/8444.
- **TLS:** self-signed P-256 certs for `iam.test`. The suite trusts all certificates; the proxy skips verification towards iam; the driver sets `ignoreHTTPSErrors`.
- **Browser:** must use the issuer origin exactly. Launch Chromium with `--host-resolver-rules=MAP iam.test 127.0.0.1, MAP localhost.emobix.co.uk 127.0.0.1`.
- **Network approvals:** `registry.gitlab.com` and its blob storage (check on the first pull), Docker Hub, `gitlab.com` for the runner's Python files, and `pypi.org` + `files.pythonhosted.org` for its dependencies. No Maven.

## Files in this repo

```
test/conformance/SUITE_VERSION            suite release tag (run.sh pins the commit it pointed to, compose.iam.yml the image digests)
test/conformance/runner.sha256           sha256 of the runner files fetched from GitLab, checked on every run
test/conformance/requirements.txt        the runner's Python packages with hashes (pip --require-hashes)
test/conformance/runner.patch             Python: rotate-keys hook (decision 2)
test/conformance/pkceproxy/main.go        Go, stdlib only: adds PKCE (decision 2); never part of the iam binary
test/conformance/compose.iam.yml          iam + pkceproxy on the suite network
test/conformance/iam.json                 suite config (alias, discoveryUrl, client, client2)
test/conformance/expected-failures.json   the five accepted results of PRD §9 (decision 3)
test/conformance/expected-skips.json      modules skipped by design, each with a reason
web/e2e/conformance-driver.mjs            Playwright driver
```

`iam.json`:
```json
{
  "alias": "iam",
  "description": "iam local",
  "server": { "discoveryUrl": "https://iam.test:9443/.well-known/openid-configuration" },
  "client":  { "client_id": "conformance-1" },
  "client2": { "client_id": "conformance-2" }
}
```

Register `conformance-1` and `conformance-2` through the admin API, with these redirect URIs:
- `https://localhost.emobix.co.uk:8443/test/a/iam/callback` (the only one the static-client plan needs at release-v5.3.5).

Copy the exact strings from the first run's logs; never guess them.

## The browser driver

`web/e2e/conformance-driver.mjs` uses Playwright ≥ 1.64 and the same credential pattern as `passkey-e2e`.
1. Bootstrap once: `docker compose exec iam /iam admin create conformance`, open the `/enroll#…` link, enroll, and save the credential to `web/playwright/.auth/conformance.json`.
2. Poll every second: `GET {suite}/api/runner/running` returns test IDs. For each, `GET /api/runner/browser/{id}` returns `urls` and `visited`.
3. For each unvisited URL:
   - `POST /api/runner/browser/{id}/visit?url=<url>`;
   - open it in **that test's own context**: one context per test ID, so `prompt=none` sees a session only when that test made one;
   - seed the credential and call `install()` first.
4. Whenever iam shows its login page, including on `prompt=login` and `max_age`, sign in with the passkey. Then wait for `**/test/**/callback*` and `#submission_complete` (a **hidden** span: wait for `attached`, not visible), or for an iam error page. Entries in `urlsWithMethod` can be `POST`: submit a form built from the URL's query, as the suite's own "Visit URL" button does.
5. Tests waiting for a screenshot list pending placeholders as `upload` in `GET /api/log/{id}/images`. Upload a PNG as `data:image/png;base64,…` (text/plain) to `POST /api/log/{id}/images/{placeholder}`. The error-page tests want iam's error page; `oidcc-prompt-login` and `oidcc-max-age-1` (`ExpectSecondLoginPage`) want the login page of the second authorization, so capture it before signing in.
6. When a context closes, write the new `signCount` back to the file. `alias` makes the runner sequential, so there are no races.

## Running

`test/conformance/run.sh` does the whole run: it fetches the runner's Python files and the compose file at the pinned commit into `~/.cache/iam/conformance-runner/<commit>/src` once, checks them against `runner.sha256` on every run (exit 2 on a mismatch, before anything starts), copies exactly those files to a fresh working copy and applies `runner.patch`, installs `requirements.txt` with `--require-hashes --only-binary :all:` into a fresh venv there (rebuilt every run, so the hashes are checked every run), makes a throwaway cert and master key, starts the suite plus `compose.iam.yml` (project `iam-conformance`), runs the driver's `bootstrap` and then the driver, runs both plans with `CONFORMANCE_DEV_MODE=1` and `CONFORMANCE_ROTATE_KEYS_CMD`, and tears everything down. Extra arguments go to `run-test-plan.py` before the plans (`run.sh --rerun 2:6`); `CONFORMANCE_KEEP=1` leaves the containers up.

Facts the script relies on (checked against `release-v5.3.5`):
- `run-test-plan.py` calls `os.listdir(scripts/certs-keys/)` at start and crashes if it is missing; an empty directory is enough.
- With several `-f` files, compose resolves relative paths against the first file's directory (the runner cache), so `compose.iam.yml` takes `IAM_REPO` and `IAM_CONFORMANCE_SECRETS` as absolute paths.
- The host's tools (curl, the Python runner) need `localhost.emobix.co.uk` and `iam.test` → `127.0.0.1` in `/etc/hosts`; the browser maps them itself.
- `--export-dir` must exist before the runner exports.

- Exit code 0 means no unexpected failures, warnings or skips, and every expected entry actually happened.
- `--list` numbers plans and modules. `--rerun 2:6` reruns one module. `--verbose` prints templates for expected entries.
- Each plan prints `https://localhost.emobix.co.uk:8443/plan-detail.html?plan=<id>` with per-condition logs.

## Expected results discipline

- `expected-failures.json` holds exactly the five accepted results of PRD §9, each citing its PRD section. Any other failure means fixing iam or proposing a PRD change, never a new entry.
- `expected-skips.json` lists modules that skip because iam doesn't advertise the feature: refresh tokens, extra scopes, unsigned ID tokens, request objects, client-assertion and dynamic-registration modules. Build the list from the first run, and give each entry a comment naming the PRD non-goal.
- Entry shape follows the suite's `.gitlab-ci/expected-*-oidcc.json`: `test-name`, `variant`, `configuration-filename`, plus `current-block`, `condition`, `expected-result` and `comment` for failures.
- When the suite version changes, update `SUITE_VERSION`, the `commit` in `run.sh` (`git ls-remote https://gitlab.com/openid/conformance-suite.git 'refs/tags/<tag>*'`: the `^{}` line if the tag is annotated), `runner.sha256`, the image digests in `compose.iam.yml` (`docker buildx imagetools inspect`) and, if needed, `requirements.txt`; re-apply `runner.patch`, rerun, and commit the results in one change.
