# 0041 — Quick-scan coverage rule and per-scan LLM circuit breaker

- **Status:** Proposed (implemented; awaiting the user's review)
- **Note (2026-12-21):** the per-scan LLM circuit breaker (connection rule) is replaced by the
  instance-wide model health of [0049](0049-model-failover-and-reworked-llm-settings.md); the
  quick-scan coverage rule is unchanged.
- **Date:** 2026-12-20
- **Deciders:** Claude (implementation of ADR 0040); to be confirmed by Ladislav Soukup

## Context
ADR 0040 says a quick scan must never close a finding that only a full scan can detect, but not how
the scanner knows which findings the analysers "cover". Findings carry a CWE class, not the tool
that found them, and one class (for example SQL injection) can be found by Hunters in one place
and by a semgrep rule in another.

Separately, record 26 of the stage-2 design lists a known gap: an unreachable LLM provider is
retried per call and per job attempt for every task, so such a scan runs for hours before it ends
`partial`.

## Decision
- **Coverage is recorded per finding, per tool.** `findings.analyser_rules` holds the
  `tool:rule_id` of the analyser hits of the finding's class, in the finding's own file, that a
  Critic verified (in full and quick scans, at most 50). A quick scan covers a finding when one of
  these rules belongs to a tool whose run completed (`done`) in that scan. Hits in another file do
  not count: a Hunter's cited hit ids are model output, and a hit elsewhere does not show that the
  tool can detect this finding.
- A quick scan re-examines, reuses a verdict for, marks changed, or marks seen **only covered
  findings**. `verdicts::apply` also refuses the `fixed` effect for an uncovered finding of a quick
  scan (defence in depth). Absence of a hit never changes a finding.
- Coverage by CWE class alone, or by "the tool ran", was rejected: a semgrep run says nothing about
  a flaw in the same class that semgrep has no rule for.
- Findings verified before this change have no rules, so the first quick scans after an upgrade
  only touch what they find again. This errs on the side of keeping findings open.
- **Circuit breaker per scan and connector.** After 5 consecutive connection failures (timeouts,
  refused or failed connections; an HTTP answer resets the count) a connector is no longer called
  for the rest of the scan; its models fall through to the next model of the group. Open circuits
  are written to `scans.config_snapshot.llm_unreachable` so other worker replicas skip the
  connector too. Tasks with no reachable model are not retried; the scan ends `partial` with the
  reason `llm_unreachable`. There is no global connector health state: the next scan tries again.

## Consequences
- Quick scans can be run often without silently closing findings they cannot see.
- A finding found by a Hunter and never reported by an analyser is only ever closed by a full scan
  or a re-verification.
- `findings.analyser_rules` is a new column that full scans now fill as well.
- A provider outage costs at most a handful of calls per connector and replica, and the scan detail
  names the unreachable connectors.
