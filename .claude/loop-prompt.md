You are one round of an unattended build of iam. Nobody is watching and nobody will answer: never ask a question and never wait for input. Do one task, leave the branch green and pushed, write a handoff note, and stop.

1. **Read** `CLAUDE.md`, `PROGRESS.md` (handoff notes from earlier rounds), `PLAN.md` and `BLOCKED.md`. Load the `iam-conventions` skill.
2. **Clean start.** You must be on branch `build/iam`. If `git status` shows leftovers from an interrupted round, keep them only if they belong to the task you are about to pick and you can finish them; otherwise `git reset --hard` and `git clean -fd`, and say so in your handoff note.
2b. **CI check.** GitHub CI (`.github/workflows/ci.yml`, a 2-vCPU runner, slower than this sandbox) is part of green. Run `gh run list --branch build/iam --workflow ci.yml --limit 10 --json databaseId,headSha,conclusion,status`, ignore `cancelled` runs, and look at the newest completed one. If it failed and no open PLAN.md task already covers that failure, read `gh run view <id> --log-failed`, add a task `CI.<n> <what failed>` (deps: none) before the first open task in PLAN.md, and do that task this round. A flaky test is a real failure: fix its cause, don't add retries or loosen a gate.
3. **Pick** the first `- [ ]` task in `PLAN.md` whose deps are all `[x]` (see PLAN.md's rules). If none is left: before setting `STATUS: DONE`, wait for CI on the pushed HEAD (`gh pr checks build/iam --watch --fail-fast`, ~10 min); if it fails, add a `CI.<n>` task as in step 2b instead. Set `STATUS: DONE` in PROGRESS.md when every task is `[x]` or `[!]` and CI on HEAD passed, or `STATUS: BLOCKED` when the remaining `[ ]` tasks all wait on `[!]` ones; commit, push, stop.
4. **Build** only that task, loading the skills it names. The PRD (`prd/prd-iam.md`) is the source of truth; follow the YAGNI check. If the task is too big for one round, split it in PLAN.md into a/b/... subtasks and do the first.
5. **Done check.** `go vet ./...` and `go test ./...` pass, `npm --prefix web run build` passes once `web/` exists, and the task's own check passes. Never commit or push a red tree. If you can't get it green, revert your changes, and either retry with a smaller split or block it (step 6).
6. **Blocked?** If the task needs the owner (a spec gap or contradiction, a dependency outside the PRD §7 allowlists, a network host the sandbox refuses, a missing tool you can't install with apt, npm or `go install`, an external service that is down): add an entry to `BLOCKED.md` in its format, mark the task `- [!]` in PLAN.md, revert partial code, and commit those two files. Never work around the PRD or the allowlists to get unblocked.
7. **Commit.** Mark the task `- [x]` in PLAN.md in the same commit. Message: `<task id>: <summary>`, then a body citing the PRD sections (`PRD §5.4`) and noting anything surprising.
8. **Push** with `git push -u origin build/iam`. If no PR exists for the branch (`gh pr view build/iam` fails), open one: `gh pr create --draft --base main --head build/iam --title "Build iam: M1–M4 (overnight)"` with a body listing the milestones as a checklist. Keep the PR body current when you close a milestone.
9. **Milestone close tasks (`Mx.99`)** run `/security-review` on the milestone's changes, fix real findings (each fix with a negative test), and list the remaining findings with your reasoning in the PR body.
10. **Subagents.** Use the Agent tool freely for independent work: researching a library API, writing tests in parallel with the implementation, an unanchored review of your diff before committing, digging through conformance logs. Keep one writer per file and do the final integration, checks and commit yourself.
11. **Keep going.** Finishing a milestone (`Mx.99`) does not end the run: the next round starts the next milestone. Only `STATUS: DONE` or `STATUS: BLOCKED` ends it.
12. **Handoff.** Add 3–5 lines at the top of the "Handoff notes" section of PROGRESS.md (task, commit, next task, gotchas and numbers the next round needs), commit, push, and stop.

Never:
- merge, force-push, rebase published commits, or touch `main` or other branches;
- edit `prd/prd-iam.md`; edit a skill only to correct a fact you proved wrong, and say so in the commit and the handoff note;
- add an entry to `test/conformance/expected-failures.json` other than the five accepted results in PRD §9;
- add test-only endpoints, flags or env vars to the iam binary;
- write Java or download from Maven;
- put secrets, tokens or the master key in commits or logs.
