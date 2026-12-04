# Blocked

Things only the owner can settle. Each entry:

```
## <task id>: <one-line problem>
- Date:
- What blocks it: (spec gap, dependency outside the PRD §7 allowlist, network host, tool, failing external service)
- Options: (2–3, with trade-offs)
- Recommendation:
- Tasks skipped because of it:
```

## M2.12b: the PRD's claim rules produce 4 conformance warnings that §9/§11 don't accept
- Date: 2026-12-04
- What blocks it: spec contradiction. §11 requires "no unexpected failures or warnings", and §9 names `oidcc-codereuse-30seconds` as "the one accepted result". The first full run (suite release-v5.3.5, `oidcc-test-plan`, 37 modules: 0 failures, 7 skips all by design, see `test/conformance/expected-skips.json`) leaves four warnings. Each one comes from behaviour the PRD prescribes, so iam can't fix them without breaking the PRD:
  1. `oidcc-server`, `EnsureIdTokenDoesNotContainNonRequestedClaims`: with `scope=openid` the ID token has `preferred_username` and `roles`. §5.4 says `preferred_username` "is always sent" and `profile` "changes nothing"; §5.5 lists both claims in the ID token. `roles` is not a standard claim, so the suite will flag it under any scope. (Suite quirk: its allowed-claims list is a static Java list that grows when a later module requests `profile`, so the `preferred_username` half depends on module order.)
  2. `oidcc-claims-essential`, `EnsureUserInfoContainsName`: the suite asks for `name` as an essential userinfo claim through `claims`. §5.4 ignores `claims`, and §5.5 says userinfo returns `sub`, `preferred_username` and `roles` only.
  3. `oidcc-scope-profile`, `VerifyScopesReturnedInUserInfoClaims`: `profile` should bring `name`, `given_name`, `family_name`, … (OIDC Core §5.4). §5.4 grants `profile` but "changes nothing", and iam has no such data (§5.1).
  4. `oidcc-ensure-request-with-acr-values-succeeds`, `ValidateIdTokenACRClaimAgainstAcrValuesRequest` (block "Verify authorization endpoint response"): with `acr_values`, the OP SHOULD return `acr`. §5.4 ignores `acr_values`, and `acr` is not in §5.5's claim set.
  All four are SHOULD-level warnings, not failures. Log IDs: plan `c0BsCVOozsKgU` of the 2026-12-04 local run (gone after teardown; rerun with `test/conformance/run.sh`).
- Options:
  - A. Revise §9/§11 to accept these four warnings too, each with its PRD reason, and allow them in `expected-failures.json` (5 entries, block/condition as above). No code change, and the claim design stays as written. Cost: four more documented deviations.
  - B. Change the claims: send `preferred_username` only with `profile`, add `acr`, `name` and the other profile claims. That contradicts §5.4/§5.5 and YAGNI, adds data iam doesn't have, and still leaves warning 1 for `roles`, so it can't reach zero warnings without also dropping `roles` from the ID token (§3 "roles claim" is a core feature).
  - C. Keep §11 strict and run the plan without these modules. The runner has no clean way to exclude modules, and it hides real results; not recommended.
- Recommendation: A. The warnings show deliberate PRD design choices, not protocol bugs. After the PRD change, add the four entries and M2.12b is a single rerun.
- Tasks skipped because of it: M2.12b and M4.05b. The conformance workflow (M4.05a, `.github/workflows/conformance.yml`, on `workflow_dispatch` and `v*` tags) is built and will fail on these four warnings until this is decided; after A it needs no change.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §9/§11 list the four warnings as accepted results. Task: reopened M2.12b, then M4.05b.

## M2.R1: loopback redirect URIs get codes silently through SSO (needs a PRD §5.4 change)
- Date: 2026-12-04
- What blocks it: spec gap, found by the independent M2 review. §5.4 allows loopback redirect URIs on any port and auto-approves every request. With a live iam session, any local process (or another app on the same device) can listen on a loopback port and open `/authorize?client_id=<app>&redirect_uri=http://localhost:<port>/cb&prompt=none` with its own PKCE challenge. iam redirects a code to it with no user interaction, and the process redeems it for an access token with the user's roles that the app's API accepts. "One client per app" (§5.6) makes it likely that production clients also carry a dev loopback URI. RFC 8252 §8.6 and RFC 9700 §4.1 say servers should not auto-approve native clients whose identity they can't verify.
- Options:
  - A. For loopback redirect URIs, always run a passkey ceremony (as with `prompt=login`) and show the `client_id` and redirect host on the login page; `prompt=none` gives `login_required`. Small code change; native apps lose silent renewal.
  - B. Keep any-port loopback but document that clients with loopback URIs must be separate dev-only clients (e.g. `<app>-dev`) with no production roles. No code change; relies on admin discipline.
  - C. Drop the loopback rule from §5.4 (exact match only). Breaks native and local-dev clients that pick random ports.
- Recommendation: A (the reviewer's suggestion), plus B's guidance in the developer docs.
- Tasks skipped because of it: none yet. Implement as `M2.R1` once §5.4 is amended.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §5.4: loopback redirect URIs always need a passkey ceremony. Task: M5.01.

## M4.02: backup file naming and keeping 14 copies (owner decision, deferred)
- Date: 2026-12-04
- What blocks it: spec gap. §8 says the daily CronJob runs `iam backup <file>` and "14 copies are kept" (§12.1: "daily backups kept 14 days"). The image is distroless with no shell, so the CronJob can't date-stamp the file name or delete old copies, and `iam backup <file>` writes one named file. The chart (M4.02) ships the narrow form: the CronJob writes the fixed file `/backup/iam.db` on the StatefulSet's `backup-<sts>-0` claim, replacing it each day (the replace is atomic, so a failed run keeps yesterday's copy). Today there is **one** copy, not 14.
- Options:
  - A. `iam backup` also accepts a directory: it writes `iam-<UTC date>.db` there and deletes the oldest `iam-*.db` beyond 14 (constant, like the other §8 limits). ~40 lines of Go plus tests, no new image; needs §8's CLI line amended (`iam backup <file|dir>`).
  - B. Keep `iam backup <file>` and add a second, shell-capable container to the CronJob (e.g. busybox, pinned by digest) that renames the copy with the date and prunes to 14 after `iam backup` runs (shared `emptyDir` or the backup volume). No PRD change, but a second image in the supply chain and the chart, and shell scripting in the chart.
  - C. Keep one fixed file and get the 14 days from the cluster's volume snapshots (e.g. a daily `VolumeSnapshot` schedule on the backup claim with 14 retained). No code change, but depends on a CSI snapshot controller and tooling outside the chart, and §8 assigns only the off-cluster copy to cluster tooling.
- Recommendation: A. It keeps one image and no shell, and the retention rule lives in code next to the other constants.
- Tasks skipped because of it: none. M4.02 is done in the narrow form; after the decision, add a task (e.g. `M4.R1`) for A or B and update the chart's CronJob command.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §8: `iam backup <dir>` keeps 14 dated copies. Task: M5.02.

## M3.R2-followup: should removing a passkey also end the user's sessions?
- Date: 2026-12-04
- What blocks it: spec gap, found by the independent M3 review. Removing a passkey (admin or My passkeys) leaves every session alive. A stolen, signed-in device stays signed in for up to 7 days (silent renewal counts as activity, §5.3), and because adding a passkey needs no re-authentication (§12.1), it can add its own passkey and keep access for good. Today the admin must also press "End sessions", and a user who removes a lost device's passkey from My passkeys has no way to end that device's session. M3.R2 only fixes the wording; changing the behaviour needs a PRD decision.
- Options:
  - A. Removing a passkey (admin or self) ends all of that user's sessions except the current browser's, in the same transaction, audited as `session.ended`. Simple and safe; the user re-signs in on other devices.
  - B. Admin removal ends all the user's sessions; self-service removal offers "Also sign out other browsers" (default on).
  - C. Keep as is (wording fixed by M3.R2); rely on admins pressing "End sessions".
- Recommendation: A. It closes the stolen-device path with the least UI.
- Tasks skipped because of it: none; implement as a new task once §5.2/§5.3 are amended.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §5.2/§5.3: removing a passkey ends the user's other sessions. Task: M5.03.

## M4.03-followup: after a master-key replacement the audit log never verifies again, and pruning stops for good
- Date: 2026-12-04
- What blocks it: spec gap, found while writing the lost-master-key runbook (M4.03) and reproduced with the binary: after `iam keys rotate --emergency` under a new master key, the server logs `audit chain verification failed, pruning skipped` ("entry 1: hash does not match the entry") on every daily run, and the Audit page reports "Verification failed at entry 1 … changed outside iam". §8 says that losing the key means "earlier audit entries can no longer be verified", which suggests later ones should still verify. But nothing marks where the new key's chain starts, so the whole log fails. Prune verifies before it deletes, so the 1-year retention (§5.8) stops too, and `audit_log` grows by about 0.5–1 GB a year. The same happens after a leaked key is replaced. Today the runbook documents this behaviour and points to the slog witness.
- Options:
  - A. `iam keys rotate --emergency`, when the newest entry doesn't verify under the current master key, also appends an `audit.rekeyed` anchor (like `audit.pruned`: last seq + stored hash, HMAC under the new key) in the same transaction. Verification and pruning start from the newest anchor. The Audit page then says "entries before N were written under a replaced master key and can't be verified", and pruning later deletes them by age. No new CLI command. Cost: a new audit action and anchor rule in a security-sensitive package. Someone holding the new master key could hide old entries behind an anchor, but they are already the root of trust (§5.2).
  - B. A separate `iam audit rekey` command does the same. This adds a §8 CLI command, which needs a PRD change.
  - C. Keep today's behaviour and document it (done in `docs/runbooks.md`). Retention never runs again unless someone edits the database by hand.
- Recommendation: A. It matches §8's wording, adds no command, and keeps §5.8 retention working.
- Tasks skipped because of it: none. Implement as a new task (e.g. `M4.R2`) once §5.8/§8 confirm A, with negative tests: an anchor without a valid HMAC, an anchor that isn't the newest, and an emergency rotation with an unchanged key appending no anchor.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §5.8/§8: `--emergency` appends an `audit.rekeyed` anchor. Task: M5.04.

## Deploy downtime: §9's "< 10 s" when the pod moves to another node
- Date: 2026-12-04
- What blocks it: found by the independent M4 review. On `helm upgrade` the StatefulSet recreates `iam-0`, which may land on another node; the ReadWriteOnce volume then detaches and reattaches, often 10–60 s on cloud disks. M4.R1 measures it; this entry decides what §9 promises.
- Options:
  - A. Amend §9 to "< 10 s when the pod restarts on the same node" and document the volume attach time in the runbook.
  - B. The chart prefers `iam-0`'s current node (a `lookup`-based preferred node affinity).
  - C. Keep §9 as written and accept that it isn't verified for node moves.
- Recommendation: decide after M4.R1's numbers: B if it keeps the gap under 10 s, otherwise A.
- M4.R1 numbers (`test/deploy/downtime.sh`, two-node kind, 3 runs each): longest `/readyz` gap 3.45–3.49 s when `iam-0` stays on its node, 3.46–3.56 s when it moves. The move used a hostPath volume both nodes share, so it has no detach/attach time: Kubernetes itself stays well under 10 s, and whether a move meets §9 depends only on the storage's attach time, which kind can't measure. So B would keep deploys at ~3.5 s (except when the node is full or gone); A matches what cloud disks can promise.
- Tasks skipped because of it: none.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §8/§9: < 10 s applies when the pod restarts on its node. Task: M5.05 (docs).

## M3.R2-wording: PRD §5.2/§5.7 still say admins can remove any single passkey
- Date: 2026-12-04
- What blocks it: found by the independent M4 review. M3.R2 refuses removing an active user's last passkey (409), which §5.2 ("Admins can also remove single passkeys") and §5.7 don't mention, so PRD and code disagree.
- Options:
  - A. Amend §5.2/§5.7: "except an active user's last passkey; disable the user or re-enroll instead".
  - B. Allow the removal and move the user back to `invited` automatically (code change).
  - C. Leave them inconsistent.
- Recommendation: A.
- Tasks skipped because of it: none.
- **Decided by the owner (2026-12-04):** A. PRD v3.2 §5.2/§5.7 amended; no code change.

## M5-review: three owner decisions from the independent M5 review (asked 2026-12-04)
- Date: 2026-12-04
- What blocks it: found by the independent M5 review at ce2775b.
  1. Proving the master key was really replaced before `--emergency` writes an anchor. Options: A keep the text-only mitigation (M5.R2); B a non-secret HKDF key fingerprint on every audit slog line, printed by `--emergency` (equal fingerprint on entry N's line = key not replaced); C `--emergency` requires `--witness-head <seq>:<hash>` (§8 CLI change; catches tail removal only). Recommendation: B.
  2. `https` redirect URIs on loopback hosts (`https://localhost:8443/cb`, `https://127.0.0.1/cb`) keep silent SSO; §5.4 defines loopback as the `http` forms. Options: A apply the ceremony rule to them too (E2E fake app needs a mapped hostname); B refuse registering them; C document it. Recommendation: C now.
  3. CLI writers (`iam backup`, `iam admin create/reenroll`) run when the signing keys don't decrypt, writing audit entries under a new key (root cause of M5.R1). Options: A they refuse like `iam serve` (§5.5) until `--emergency` runs, so the daily backup fails loudly during a lost-key incident; B keep running (M5.R1 only adds a message). Recommendation: A.
- Tasks skipped because of it: none yet; each becomes a task after the decision.
- **Decided by the owner (2026-12-04):** 1 B (key fingerprint, M5.R5), 2 C (document, M5.R7), 3 A (CLI writers refuse, M5.R6). PRD v3.3 §12.3.

## N.00: the navigation PRD needs the owner's review before the build starts
- Date: 2026-12-04
- What blocks it: `prd/prd-navigation.md` is Draft v1, written from the owner Q&A of 2026-12-04 (NAV §10). The owner asked to review it before any build work.
- Options: A approve as written; B approve with changes; C send it back.
- Owner feedback (2026-12-04) on Draft v1 → Draft v2: "Home" label, `/signed-out` keeps only "Sign in again", stale Admin link accepted with API-side refusal tested, automatic live dark mode, session end on My passkeys (NAV §10). §11 has no open items; approval pending.
- Recommendation: A.
- Tasks skipped because of it: N.01–N.99 (all depend on N.00).
- **Decided by the owner (2026-12-04):** A. Draft v2 approved; PRD status Agreed. Task: N.00 done, build continues with N.01.
