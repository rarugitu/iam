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
- Tasks skipped because of it: M2.12b. M4.05 (conformance in CI) can be built, but its "same command passes locally" check needs this decision.
