# iam

A passkey-only OAuth2/OIDC provider: one Go binary that embeds a React UI and stores everything in one SQLite file. The specs, and the source of truth, are `prd/prd-iam.md` (v1, cite `PRD §n`), `prd/prd-navigation.md` (navigation and phone layouts for v0.2.0, and the installable app, NAV §5.10, for v0.4.0; cite `NAV §n`) and `prd/prd-lang.md` (English and Polish UI for v0.3.0, cite `LANG §n`).

## Rules

- YAGNI (PRD §3): build only what a PRD section requires, and cite the section in the commit or PR. Non-goals stay out, in every PRD. LANG §3 lifts PRD §3's localization non-goal for the web UI only.
- Exactly three direct Go modules (PRD §7): `modernc.org/sqlite`, `go-webauthn/webauthn`, `go-jose/v4`. npm deps follow the §7 allowlist.
- No Java: never write Java code or scripts, and never download from Maven. Tools that are Java inside a prebuilt container image (the OpenID conformance suite) are fine.
- Security-sensitive packages (`authn`, `oidc`, `session`, `keys`): every rule gets a negative test, and run `/security-review` before merging.

## Skills

- `iam-conventions`: layout; Go, SQL, HTTP and React style; the YAGNI checklist. Load before writing or reviewing code.
- `passkey-e2e`: Playwright E2E tests with the built-in virtual WebAuthn authenticator, the required coverage, and debugging.
- `iam-release`: build, footprint/perf/supply-chain gates, distroless image, Helm chart, release checklist.
- `oidc-conformance`: OpenID conformance suite per PRD §9 (Config OP + oidcc-test-plan, public client), PKCE proxy, Playwright login driver, expected-results rules.

## Build state

- `PLAN.md`: ordered tasks for M1–M5 and milestone N (done), milestone L (languages), and milestone W (the installable app) with done checks. Do tasks in order; cite the task ID and PRD section in commits.
- `PROGRESS.md`: run status and handoff notes, newest first. Read it before starting work, and add a note when you stop.
- `BLOCKED.md`: decisions only the owner can make. When blocked, add an entry, mark the task `[!]` and move on; never work around the PRD.
- Milestone W (the installable app) happens on branch `pwa` with one PR into `main`, set to squash auto-merge with branch delete once it is ready (it merges only after approval). M1–M5 used `build/iam`, milestone N `navi`, milestone L `lang`. Never merge by hand or force-push; CODEOWNERS review is required.
- Unattended runs: `.claude/loop.sh` runs `.claude/loop-prompt.md` once per round, logging to `.loop/`.
