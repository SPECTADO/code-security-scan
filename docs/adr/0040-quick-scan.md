# 0040 — Quick scan: classic analysers find, the Critic verifies

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Ladislav Soukup (decision D14), Claude (proposal and details)

## Context
A full scan spends most of its cost on the agents that search for flaws. The classic analysers
(semgrep with our own rules, gitleaks, trivy; ADR 0037) already run in the sandbox without any
model call, but their hits are only input and priority signals for those agents, never findings by
themselves. The user asked whether the tool can run static analysis with existing open-source
tools and use a stronger model only to verify the results.

## Decision
- **D14 A third scan type, "quick scan", is added at the end of stage 2**, next to the full scan
  and the pull-request scan (stage 3).
- A quick scan runs the source, index and analyser phases, turns analyser hits into candidates and
  sends each candidate to the Critic. The searching agents (Mapping, Planner, Hunters) are not
  called. Secrets and vulnerable dependencies follow the same path as in a full scan.
- Findings from quick and full scans share one lifecycle, fingerprints, verdict cache, severity
  rule and cost ceiling. A quick scan never closes a finding that only a full scan can detect:
  absence in a quick scan proves nothing for classes the analysers do not cover (D6 still holds).
- The scan detail states plainly that a quick scan does not look for logic and access-control
  flaws.
- The analyser set grows by **gosec** (Go, Apache 2.0) and **osv-scanner** (dependencies,
  Apache 2.0), run as pinned images in the sandbox like the others. CodeQL is not used: its licence
  does not allow free use on non-public code. Semgrep registry rules stay unbundled (ADR 0037).
- Schedules may choose the scan type, so a project can run a quick scan often and a full scan
  rarely. Who may start a quick scan follows D10.

## Consequences
- Cheap, frequent coverage of pattern-type flaws; cost is bounded by the number of hits.
- Recall is limited to what the rules cover. The benchmark reports quick and full scans
  separately; the 80 % / 20 % threshold (D7) applies to the full scan only.
- More rules and tools mean more hits to verify; hits are deduplicated across tools before the
  Critic is called.
