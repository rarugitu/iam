---
name: oidc-conformance
description: Run the OpenID Foundation conformance suite against a local iam as PRD §9 sets out (Config OP plan + oidcc-test-plan, public client, code flow) using a patched suite build and a Playwright driver that answers passkey logins; read results and keep expected-failures honest. Use when changing anything in internal/oidc, discovery metadata, tokens, keys or /authorize behaviour, before closing M2/M4, and when a conformance module fails.
---

# OIDC conformance

PRD §9 and §11: iam passes the conformance suite's **Config OP plan** and the comprehensive **`oidcc-test-plan`** as a public client (`client_auth_type=none`) with the code flow, with no unexpected failures or warnings. The suite runs in Docker. Its built-in HtmlUnit browser can't do WebAuthn, so a Playwright driver answers the login pages.

## Agreed decisions (PRD §9, from the suite's source)

1. **No certification plan.** `oidcc-basic-certification-test-plan` and `oidcc-rp-initiated-logout-certification-test-plan` hard-code client-secret auth, and iam has public clients only.
   - iam runs `oidcc-test-plan` instead. It contains every Basic OP module, but isn't certifiable.
   - It also runs `oidcc-config-certification-test-plan`, which checks only discovery and JWKS.
   - RP-initiated logout is covered by Go tests and `passkey-e2e`. iam is not formally OIDF-certified.
2. **Suite patch** (`test/conformance/suite.patch`, offered upstream). Two changes:
   - Java: OIDCC modules send PKCE only in `oidcc-ensure-request-with-valid-pkce-succeeds`, but iam requires S256 everywhere. The patch makes `AbstractOIDCCServerTest` do two things when `client_auth_type=none` (RFC 9700 §2.1.1):
     - append `SetupPkceAndAddToAuthorizationRequest` to `createAuthorizationRequestSequence()`;
     - add `AddCodeVerifierToTokenEndpointRequest` in `createAuthorizationCodeRequest()`.

     Guard it so the dedicated PKCE module doesn't add PKCE twice.
   - Runner: `scripts/run-test-plan.py` starts `oidcc-server-rotate-keys` without rotating anything. The patch runs `$CONFORMANCE_ROTATE_KEYS_CMD` (e.g. `docker compose exec -T iam /iam keys rotate`) just before `start_test`.

   Never relax PKCE in iam to pass a test, and never add a test-only bypass to the binary.
3. **One accepted warning.** `oidcc-codereuse-30seconds` expects tokens from a reused code to be revoked (a SHOULD). iam has no revocation (§3). This is the only entry in `expected-failures.json`.
4. **Must pass:** `oidcc-prompt-login`, `oidcc-max-age-1`, `oidcc-max-age-10000`, `oidcc-id-token-hint` and `oidcc-prompt-none-*`. PRD v3 §5.3–§5.5 requires re-authentication, `auth_time` and the `id_token_hint` rules.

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
- Redirect URIs match exactly, including a registered query string (`oidcc-redirect-uri-query-OK`).

## Topology

```
host ── Playwright driver (Chromium, --host-resolver-rules) ──┐
                                                             ▼
compose network:  nginx:8443 (localhost.emobix.co.uk) ── server ── mongodb
                  iam:9443   (alias iam.test)  ◀── suite calls discovery/token/jwks/userinfo
```

- The suite is built from source at a pinned tag, with `suite.patch` applied: `builder-compose.yml` (Maven in Docker), then `docker compose up`.
- `test/conformance/compose.iam.yml` runs iam from the repo Dockerfile on the same network:
  - alias `iam.test`, port 9443 published (the suite owns 8443/8444);
  - `IAM_ISSUER=https://iam.test:9443`, `IAM_LISTEN=:9443`;
  - master key mounted as a file (`IAM_MASTER_KEY_FILE`).
- TLS: a self-signed P-256 cert for `iam.test` (openssl line in `passkey-e2e`). The suite trusts all certificates, and the driver sets `ignoreHTTPSErrors`.
- The browser must use the issuer origin exactly. Launch Chromium with `--host-resolver-rules=MAP iam.test 127.0.0.1, MAP localhost.emobix.co.uk 127.0.0.1`.
- Network approvals needed:
  - `gitlab.com` (suite source);
  - Maven Central (`repo.maven.apache.org`, `repo1.maven.org`) for the build;
  - Docker Hub for the Maven builder and mongo images;
  - `pypi.org` and `files.pythonhosted.org` for the runner dependencies.

## Files in this repo

```
test/conformance/suite.patch              PKCE for public clients + rotate-keys hook (decision 2)
test/conformance/SUITE_VERSION            suite tag/commit the patch applies to
test/conformance/compose.iam.yml          iam service on the suite network
test/conformance/iam.json                 suite config (alias, discoveryUrl, client, client2)
test/conformance/expected-failures.json   only oidcc-codereuse-30seconds (decision 3)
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
- `https://localhost.emobix.co.uk:8443/test/a/iam/callback`;
- the query variant from `oidcc-redirect-uri-query-OK`.

Copy the exact strings from the first run's logs; never guess them.

## The browser driver

`web/e2e/conformance-driver.mjs` uses Playwright ≥ 1.64 and the same credential pattern as `passkey-e2e`.
1. Bootstrap once: `docker compose exec iam /iam admin create conformance`, open the `/enroll#…` link, enroll, and save the credential to `web/playwright/.auth/conformance.json`.
2. Poll every second: `GET {suite}/api/runner/running` returns test IDs. For each, `GET /api/runner/browser/{id}` returns `urls` and `visited`.
3. For each unvisited URL:
   - `POST /api/runner/browser/{id}/visit?url=<url>`;
   - open it in **that test's own context**: one context per test ID, so `prompt=none` sees a session only when that test made one;
   - seed the credential and call `install()` first.
4. Whenever iam shows its login page, including on `prompt=login` and `max_age`, sign in with the passkey. Then wait for `**/test/**/callback*` and `#submission_complete`, or for an iam error page.
5. Tests waiting in REVIEW for an error-page screenshot: upload `page.screenshot()` as `data:image/png;base64,…` (text/plain) to `POST /api/log/{id}/images/{placeholder}`.
6. When a context closes, write the new `signCount` back to the file. `alias` makes the runner sequential, so there are no races.

## Running

```bash
SUITE=~/.cache/iam/conformance-suite
git clone https://gitlab.com/openid/conformance-suite.git $SUITE && git -C $SUITE checkout $(cat test/conformance/SUITE_VERSION)
git -C $SUITE apply $PWD/test/conformance/suite.patch
(cd $SUITE && MAVEN_CACHE=./m2 docker compose -f builder-compose.yml run builder)
python3 -m pip install -r $SUITE/scripts/requirements.txt          # httpx, pyparsing

docker compose -f $SUITE/docker-compose.yml -f test/conformance/compose.iam.yml up -d
node web/e2e/conformance-driver.mjs &

cd $SUITE && CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/ CONFORMANCE_DEV_MODE=1 \
CONFORMANCE_ROTATE_KEYS_CMD="docker compose -f $SUITE/docker-compose.yml -f $OLDPWD/test/conformance/compose.iam.yml exec -T iam /iam keys rotate" \
python3 scripts/run-test-plan.py --export-dir $OLDPWD/test/conformance/out \
  --expected-failures-file $OLDPWD/test/conformance/expected-failures.json \
  --expected-skips-file $OLDPWD/test/conformance/expected-skips.json \
  oidcc-config-certification-test-plan $OLDPWD/test/conformance/iam.json \
  "oidcc-test-plan[client_auth_type=none][response_type=code][response_mode=default][client_registration=static_client]" \
  $OLDPWD/test/conformance/iam.json
```

- Exit code 0 means no unexpected failures, warnings or skips, and every expected entry actually happened.
- `--list` numbers plans and modules. `--rerun 2:6` reruns one module. `--verbose` prints templates for expected entries.
- Each plan prints `https://localhost.emobix.co.uk:8443/plan-detail.html?plan=<id>` with per-condition logs.

## Expected results discipline

- `expected-failures.json` holds exactly one entry, the `oidcc-codereuse-30seconds` revocation warning, citing PRD §3 and §9. Any other failure means fixing iam or proposing a PRD change, never a new entry.
- `expected-skips.json` lists modules that skip because iam doesn't advertise the feature: refresh tokens, extra scopes, unsigned ID tokens, request objects, client-assertion and dynamic-registration modules. Build the list from the first run, and give each entry a comment naming the PRD non-goal.
- Entry shape follows the suite's `.gitlab-ci/expected-*-oidcc.json`: `test-name`, `variant`, `configuration-filename`, plus `current-block`, `condition`, `expected-result` and `comment` for failures.
- When the suite version changes, re-apply the patch, rerun, and update `SUITE_VERSION` in the same commit.
