# 0028 — Verification outcomes "protected" and "needs review"; level "confirmed by a test in isolation"

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decisions D3 and D5), Claude (proposal; the mapping table, the
  nonce-based proof and the test review are Claude's and open to revision)

## Context
A Critic verdict is not just "real" or "not real": a flaw can be real but blocked by another control,
or the Critic can fail to decide. The brief's verification levels (code only, Critic, live test) had
nothing between the Critic and a live test, and OpenAnt warns that generated reproductions can
"confirm" with a weak design.

## Decision
- Two **verification outcomes** (not lifecycle states; the lifecycle stays as in the brief):
  - **protected:** the flaw is real but another control blocks exploitation. Shown apart from open
    findings, with lowered severity, naming the protecting control; does not count toward the PR
    threshold; every scan re-checks the control and reopens the finding at its original severity
    when the control is gone.
  - **needs review:** the Critic could not decide. An open finding marked undecided with the reason;
    a resolver can confirm, mark false positive, or request re-verification.
- A new **verification level, "confirmed by a test in isolation"**, already in stage 2: an agent
  writes a small test that triggers the flaw in the project's code and runs it in the scan sandbox;
  per-project opt-in; only for high and critical findings; only when the project builds in the
  sandbox. A test that does not demonstrate the flaw proves nothing (the finding stays at the Critic
  level and is never rejected for that reason). The test is attached to the finding and reused to
  confirm a fix. Other severities and the link with live verification come in stage 4.
- Details (Claude): outcomes `exploitable | protected | needs_review`, levels
  `code_only | critic | isolated_test | live`; technical failures map to `needs_review`, never to
  safe; protected lowers severity by two levels (not below low); a control's fingerprint covers the
  control and the place where it is applied to the exploit path; the test must make the flaw emit a
  per-run nonce (passed in the environment at run time, never in the prompt or the source) through the
  vulnerable call and passes a static review before it runs; a stored test
  that still demonstrates the flaw blocks closing it as fixed. See `docs/design/stage2.md` § 2,
  § 11, § 13.

## Consequences
- Three independent dimensions per finding (state, outcome, level) in the schema and the UI.
- A control fingerprint per protected finding, re-checked every scan.
- Isolated tests need a working build of the project in the sandbox (Node and Go toolchains in
  stage 2) and budget left after the hunt.

## Alternatives considered
- Adding "protected" and "needs review" as lifecycle states: mixes the scanner's opinion with the
  resolver's workflow.
- Treating an undecided verdict as rejected: silent false negatives.
- OpenAnt-style generated Docker reproductions that do not run the project's code: weaker evidence.

## Review update (2026-12-19, Claude)
Two details corrected in review: a control fingerprint that covered only the control's own body
missed the common case of a control being removed from a route while its code stays unchanged, so it
now includes the application site; and the proof nonce is per run instead of per test, so a stored
test re-run for a fix check cannot replay an old marker. Re-verification requested by a resolver runs
as a small scan of kind `reverify`. See `docs/design/stage2.md` § 11.4, § 11.5, § 13.
