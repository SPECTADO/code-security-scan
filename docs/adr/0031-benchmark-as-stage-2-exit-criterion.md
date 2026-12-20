# 0031 — Planted-vulnerability benchmark as the stage-2 exit criterion

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision D7), Claude (proposal; thresholds are Claude's estimate and
  may be adjusted after first measurements; the layout, key format and scoring rules are Claude's and
  open to revision)

## Context
"A full scan of a real repository producing triaged findings" has no measured quality bar. OpenAnt's
own published numbers measure what survives its filters, not detection quality, and its maintainers
retracted a perfect score after the scanner read labels in the fixture. Public research shows recall
without discrimination is easy to fake (flag everything), and that misleading comments and noise
collapse accuracy.

## Decision
- A benchmark of small applications with deliberately planted vulnerabilities and decoys (code that
  looks vulnerable but is safe); answer key stored outside the scanned code; no giveaway comments.
- Measured: share of planted flaws found, share of decoys wrongly reported, cost.
- Threshold for finishing stage 2 with the recommended model setup: at least 80 % found and at most
  20 % of decoys reported (Claude's estimate, may be adjusted after first measurements).
- Re-run on prompt or model changes; also used to measure the optional decision layer before enabling
  it. Plus one full scan of a real repository of the user's.
- Details (Claude): `bench/apps/` (scanned) and `bench/keys/` (never uploaded), robustness variants
  and patched twins, matching by CWE equivalence class plus file and symbol, extra metrics (precision,
  MCC, coverage of planted flaws in unscanned parts, call-graph coverage for TS and Go, first-pass
  retention), runner and scorer in `scanctl bench`, scored summaries stored in the `bench_runs` table
  (which the decision-layer gate reads), confidence intervals reported next to the shares, planted
  and decoy entries in distinct units. See `docs/design/stage2.md` § 20.

## Consequences
- Benchmark apps are written early (first wave of work packages) and are original code under
  Apache-2.0.
- Public apps will eventually be seen by models in training; a private holdout set is recommended
  (open question for the user).
- The decision layer cannot be set to `active` without a recorded benchmark run for its model.

## Alternatives considered
- Existing vulnerable apps (Juice Shop, NodeGoat): well known and very likely in training data; fine
  only as smoke tests.
- Real CVE datasets (ArenaJS and others): licences unclear or non-reusable; no decoys.
- Only the real-repository scan: no ground truth.
