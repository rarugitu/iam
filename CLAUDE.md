# iam

A passkey-only OAuth2/OIDC provider: one Go binary that embeds a React UI and stores everything in one SQLite file. The spec, and the source of truth, is `prd/prd-iam.md`.

## Rules

- YAGNI (PRD §3): build only what a PRD section requires, and cite the section in the commit or PR. Non-goals stay out.
- Exactly three direct Go modules (PRD §7): `modernc.org/sqlite`, `go-webauthn/webauthn`, `go-jose/v4`. npm deps follow the §7 allowlist.
- No Java: never write Java code or scripts, and never download from Maven. Tools that are Java inside a prebuilt container image (the OpenID conformance suite) are fine.
- Security-sensitive packages (`authn`, `oidc`, `session`, `keys`): every rule gets a negative test, and run `/security-review` before merging.

## Skills

- `iam-conventions`: layout; Go, SQL, HTTP and React style; the YAGNI checklist. Load before writing or reviewing code.
- `passkey-e2e`: Playwright E2E tests with the built-in virtual WebAuthn authenticator, the required coverage, and debugging.
- `iam-release`: build, footprint/perf/supply-chain gates, distroless image, Helm chart, release checklist.
- `oidc-conformance`: OpenID conformance suite per PRD §9 (Config OP + oidcc-test-plan, public client), PKCE proxy, Playwright login driver, expected-results rules.
