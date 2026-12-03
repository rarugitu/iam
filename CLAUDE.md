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

## Build state

- `PLAN.md`: ordered tasks for M1–M4 with done checks. Do tasks in order; cite the task ID and PRD section in commits.
- `PROGRESS.md`: run status and handoff notes, newest first. Read it before starting work, and add a note when you stop.
- `BLOCKED.md`: decisions only the owner can make. When blocked, add an entry, mark the task `[!]` and move on; never work around the PRD.
- Build work happens on branch `build/iam` with one draft PR into `main`. Never merge or force-push; CODEOWNERS review is required.
- Unattended runs: `.claude/loop.sh` runs `.claude/loop-prompt.md` once per round, logging to `.loop/`.
