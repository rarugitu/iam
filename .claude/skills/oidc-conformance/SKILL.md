---
name: oidc-conformance
description: Run the OpenID Foundation conformance suite against a local iam (OIDCC plan, public client, code flow) with a Playwright driver that answers passkey logins, read the results, and keep the expected-failures list honest. Use when changing anything in internal/oidc, discovery metadata, tokens, keys or /authorize behaviour, before closing M2/M4, and when a conformance module fails.
---

# OIDC conformance

PRD §9 and §11: iam must pass the conformance suite for "basic OP profile, public client, code flow". The suite runs in Docker. Its built-in headless browser (HtmlUnit) cannot do WebAuthn, so a Playwright driver answers the login pages instead.

## Read first: known gaps (decide before M2 closes)

Facts below were checked against the suite source (master, Dec 2026).

1. **PKCE.** OIDCC test modules send PKCE only in `oidcc-ensure-request-with-valid-pkce-succeeds`. iam requires S256 on every request (PRD §5.4), so every other module fails at `/authorize`. Fix in the suite, not in iam: keep a small patch that, for `client_auth_type=none`, adds `SetupPkceAndAddToAuthorizationRequest` to `AbstractOIDCCServerTest.createAuthorizationRequestSequence()` and `AddCodeVerifierToTokenEndpointRequest` to the token request. Build the suite from source with that patch. RFC 9700 §2.1.1 requires PKCE for public clients, which justifies offering the patch upstream as a merge request. Never relax PKCE in iam to pass a test.
2. **No certification plan fits.** `oidcc-basic-certification-test-plan` hard-codes `client_secret_basic`/`client_secret_post`, and `oidcc-rp-initiated-logout-certification-test-plan` hard-codes `client_secret_basic`. iam has public clients only, so it runs the non-certifiable `oidcc-test-plan` (Comprehensive) with `client_auth_type=none`, and cannot be formally certified. RP-initiated logout is covered by Go tests and `passkey-e2e`.
3. **`prompt=login` / `max_age`.** `oidcc-prompt-login` and `oidcc-max-age-1` expect re-authentication. OIDC Core §3.1.2.1 makes re-authentication after `max_age` a MUST and requires `auth_time` when `max_age` is requested. PRD §3 excludes step-up and §5.5 has no `auth_time`. Either the PRD adds forced re-authentication (repeat the passkey ceremony, emit `auth_time`), or both modules go in expected-failures with that reason. A PRD revision decides; don't decide it in code.
4. **Code reuse revocation.** `oidcc-codereuse-30seconds` checks that tokens from a reused code are revoked (a SHOULD). iam has no revocation (PRD §3), so it is an expected *warning*.

## What iam must expose to pass

Discovery (`/.well-known/openid-configuration`):
- `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code"]` (refresh-token modules skip).
- `scopes_supported: ["openid","profile"]` (email/address/phone/all scope modules skip).
- `id_token_signing_alg_values_supported: ["EdDSA"]`. No `none`, so the unsigned-token module skips. The suite verifies Ed25519 signatures.
- `token_endpoint_auth_methods_supported: ["none"]`, `code_challenge_methods_supported: ["S256"]`, `subject_types_supported: ["public"]`.
- `request_parameter_supported: false` **and** `request_uri_parameter_supported: false`. The latter defaults to `true` when omitted, so it must be explicit.
- `authorization_response_iss_parameter_supported: true` (RFC 9207), `end_session_endpoint`.

Behaviour:
- Ignore unknown or unsupported authorize parameters (`display`, `ui_locales`, `claims_locales`, `login_hint`, `acr_values`, `id_token_hint`). They must not cause errors.
- If `request` or `request_uri` is present, return `request_not_supported` / `request_uri_not_supported` to the redirect URI.
- Userinfo accepts a Bearer header on GET, a Bearer header on POST, **and** `access_token` in a POST form body (RFC 6750 §2.2; `oidcc-userinfo-post-body`).
- Every JWKS key has a `kid`, and the kids are distinct.
- `oidcc-server-rotate-keys`: when the test asks, run `iam keys rotate`. The running server must pick the new key up from the DB without a restart.
- Redirect URIs match exactly, including a registered query string (`oidcc-redirect-uri-query-OK`).

## Topology

```
host ── Playwright driver (Chromium, --host-resolver-rules) ──┐
                                                             ▼
compose network:  nginx:8443 (localhost.emobix.co.uk) ── server ── mongodb
                  iam:9443   (alias iam.test)  ◀── suite calls discovery/token/jwks/userinfo
```

- Start from the suite's `docker-compose-prebuilt.yml` with `IMAGE_TAG` pinned. With the PKCE patch, use the source build (`builder-compose.yml` → `docker compose up`) instead. Add `test/conformance/compose.iam.yml`, which runs iam from the repo Dockerfile on the same network with alias `iam.test`, publishes 9443, and uses `IAM_ISSUER=https://iam.test:9443` and `IAM_LISTEN=:9443`. The suite owns 8443/8444.
- TLS: self-signed P-256 cert for `iam.test` (see the openssl line in `passkey-e2e`). The suite trusts all certificates; the driver sets `ignoreHTTPSErrors`.
- The browser must use the issuer origin exactly: launch Chromium with `--host-resolver-rules=MAP iam.test 127.0.0.1, MAP localhost.emobix.co.uk 127.0.0.1`.
- Network approvals needed: `gitlab.com`, `registry.gitlab.com` (suite images), Docker Hub (mongo), `pypi.org` and `files.pythonhosted.org` (runner deps).

## Files in this repo

```
test/conformance/compose.iam.yml          iam service on the suite network
test/conformance/iam.json                 suite config (alias, discoveryUrl, client, client2)
test/conformance/expected-failures.json   only entries backed by "Known gaps" above
test/conformance/expected-skips.json      modules skipped by design (refresh, request objects, extra scopes)
test/conformance/pkce-public-client.patch suite patch from gap 1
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
Register `conformance-1` and `conformance-2` in iam through the admin API, with the redirect URIs the suite shows for alias `iam`: `https://localhost.emobix.co.uk:8443/test/a/iam/callback`, plus the query variant from `oidcc-redirect-uri-query-OK`. Copy the exact strings from the first run's logs and never guess them.

## The browser driver

`web/e2e/conformance-driver.mjs` uses Playwright ≥ 1.64 and the same credential pattern as `passkey-e2e`:
1. Bootstrap once: `docker compose exec iam /iam admin create conformance`, open the link, enroll, and save the credential to `web/playwright/.auth/conformance.json`.
2. Loop every second: `GET {suite}/api/runner/running` returns test IDs. For each ID, `GET /api/runner/browser/{id}` returns `urls` and `visited`.
3. For each unvisited URL: `POST /api/runner/browser/{id}/visit?url=<url>`, then open it in **that test's own context**. Use one context per test ID, so `prompt=none` sees a session only when the test created one. Seed the credential and `install()` before opening the page.
4. If iam shows its login page, sign in with the passkey. Then wait for `**/test/**/callback*` and the element `#submission_complete`, or for an iam error page.
5. Tests that need an error-page screenshot wait in REVIEW. Upload `page.screenshot()` as `data:image/png;base64,…` (text/plain) to `POST /api/log/{id}/images/{placeholder}`.
6. When a context closes, write the credential's new `signCount` back to the file. Tests run sequentially (`alias` forces this), so there are no races.

## Running

```bash
# suite checkout outside the repo, pinned to the image tag in use
git clone --depth 1 --branch <tag> https://gitlab.com/openid/conformance-suite.git ~/.cache/iam/conformance-suite
python3 -m pip install -r ~/.cache/iam/conformance-suite/scripts/requirements.txt   # httpx, pyparsing

docker compose -f <suite>/docker-compose-prebuilt.yml -f test/conformance/compose.iam.yml up -d
node web/e2e/conformance-driver.mjs &                               # answers logins

cd ~/.cache/iam/conformance-suite
CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/ CONFORMANCE_DEV_MODE=1 \
python3 scripts/run-test-plan.py --export-dir <repo>/test/conformance/out \
  --expected-failures-file <repo>/test/conformance/expected-failures.json \
  --expected-skips-file <repo>/test/conformance/expected-skips.json \
  "oidcc-test-plan[client_auth_type=none][response_type=code][response_mode=default][client_registration=static_client]" \
  <repo>/test/conformance/iam.json
```

- Exit code 0 means no unexpected failures, warnings or skips, and every expected entry actually happened.
- `--rerun 1:6` reruns a single module, and `--verbose` prints a template for expected-failure entries.
- Each run prints a plan link: `https://localhost.emobix.co.uk:8443/plan-detail.html?plan=<id>`. Open it for per-condition logs.

## Expected-failures discipline

- Every entry must cite a "Known gaps" item or a PRD non-goal in its `comment`. Never add an entry to make CI green. Fix iam, or raise a PRD change.
- Entry shape (same as the suite's own `.gitlab-ci/expected-failures-oidcc.json`): `test-name`, `variant`, `configuration-filename`, `current-block`, `condition`, `expected-result` (`failure`/`warning`), `comment`.
- When a gap is resolved, delete its entries. The runner fails if an expected failure no longer happens.
