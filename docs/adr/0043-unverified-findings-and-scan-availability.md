# 0043 — Unverified findings, tool severity, scan availability and the tools-only cap

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** Claude (implementation of ADR 0042); to be confirmed by the project owner

## Context
ADR 0042 (D15) added the tools-only scan: analyser hits become findings marked "unverified",
with the tool's severity, kept out of the main counts except leaked secrets and vulnerable
dependencies, and verified later by a quick or full scan. Scan types that need a model are
disabled until one is configured. ADR 0042 left open how this is represented, how a later Critic
verdict replaces it, which reasons the UI gets, and how tools-only scans are capped (D10).

## Decision
- **"Unverified" is a verification outcome, not a lifecycle state.** `findings.outcome` gains
  `unverified` (ADR 0028 keeps lifecycle, outcome and level apart). Its level is always
  `code_only` (CHECK). The state of a new unverified finding is `new`, as for every finding.
- **Tool severity is stored apart from the rule severity.** `findings.severity_source` is `rule`
  or `tool`; `tool` is allowed only with outcome `unverified` (CHECK). `findings.severity_estimate`
  keeps the basis `{tool, rule_id, label, cvss_score}`. The UI says "tool estimate" when the
  source is `tool`. Mapping per hit: the advisory's CVSS base score when the tool reports one
  (trivy: highest V4/V3 score of its sources; osv-scanner: the group's maximum severity), by the
  CVSS bands (0 info, 0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high, 9.0–10 critical); else the
  tool's label (`CRITICAL` → critical; `HIGH`/`ERROR` → high; `MEDIUM`/`MODERATE`/`WARNING` →
  medium; `LOW`/`INFO`/`NOTE` → low); else the tool default (gitleaks high, all others medium).
  One finding takes the most severe of its hits. A Critic verdict always sets
  `severity_source = rule` and the fixed-rule severity (ADR 0029); the estimate stays as history.
  A severity override is refused on an unverified finding (`conflict`).
- **What counts is one generated column.** `findings.counted` =
  `outcome <> 'unverified' OR cwe_class IN ('hardcoded_secret', 'vulnerable_dependency')`. Main
  counts (list totals, `findings.counts`, scan summaries, `finding.created` events) read it.
  `findings.list` takes `scope` (`counted` default, `unverified`, `all`); `findings.counts` returns
  the counted open findings by severity, `not_model_verified` (counted but unverified) and the
  unverified findings by severity as their own counter.
- **The Critic dismisses a refuted unverified finding.** A refutation of an open `new` unverified
  finding closes it as `false_positive` with the Critic's reason and no acting user (audit
  `finding.dismissed`, history `state_changed` with `dismissed_by: critic`). This is the only
  false positive the scanner sets (it extends § 15, which reserved false positives for users),
  because nobody decided on such a finding and leaving refuted tool noise open would defeat the
  separation. A refutation that says "fixed" with changed code closes it as `fixed`. A
  confirmation turns it into a regular finding in place. A user-confirmed unverified finding is
  never dismissed by the scanner (it becomes `needs_review` on refutation, as before). A quick
  scan dismisses only findings its completed analysers cover (ADR 0041).
- **A tools-only scan never changes a decision.** It creates unverified findings, marks existing
  ones seen, and records analyser rules only on unverified ones. It never closes, fixes, reopens
  or downgrades a finding; a `fixed` finding the tools report again stays fixed until a Critic
  verdict reopens it. A decided Critic verdict cached for the same identity and code (§ 14.3) is
  applied without a model call. A later full or quick scan always re-examines open unverified
  findings (never reuses a verdict into them).
- **Availability has one backend source.** `app_core::availability` defines which agent groups a
  scan type calls and whether a usable model exists. `scans.start`, the new member method
  `scans.availability` and the scheduler all use it. Reasons: `no_connector` (no enabled LLM
  connector at all), `no_usable_models` (with the first missing group), `project_not_ready`,
  `cap_reached` (with seconds until UTC midnight), `scan_active`, `not_allowed` (reader).
  `scans.start` refuses with `validation_failed` field `models` reason `no_connector` or
  `no_usable_models` (the first was `no_usable_models` before). A schedule of a type that cannot
  run is skipped and audited (`scan.schedule_skipped`, reason as above, with the kind). "No
  worker running" is not reported: the backend has no cheap, reliable signal for it.
- **D10 for tools-only scans: a separate, higher cap.** `tools_only_scans_per_day` (default 24,
  0–1000, admin-adjustable globally and per project) counts user-started tools-only scans only;
  they do not use `manual_scans_per_day`. Admins are not capped. Tools-only scans share the
  one-active-scan rule with full and quick scans and have a cost ceiling of 0.

## Consequences
- The UI can show model scan types inactive with the exact reason before the user clicks.
- Existing UI code that counts findings by outcome must move to `findings.counts`, or it misses
  counted unverified secrets and dependencies and sees unverified noise in lists that pass
  `scope: all`.
- The scanner can now close a finding as a false positive; the reason, the audit entry and the
  history make it visible and a user can reopen it.
