-- Stage 2, quick scan (ADR 0040, decision D14; docs/design/stage2.md § 6.8, § 29.1 item 27).
--
-- * scans.kind gains 'quick': classic analysers find, the Critic verifies; no Mapping, Planner
--   or Hunters. A quick and a full scan of one project and branch never run at once (they share
--   the lifecycle of the same findings), so the one-active-scan index covers both kinds.
-- * scans.partial_reasons gains 'llm_unreachable': the per-scan circuit breaker stopped calling
--   an LLM connector after repeated connection failures (§ 4.4).
-- * analyser_runs.tool / analyser_hits.tool gain 'gosec' and 'osv_scanner' (§ 19).
-- * scan_schedules.kind: a schedule starts a full or a quick scan (§ 17).
-- * findings.analyser_rules: the analyser rules (`tool:rule_id`) whose hits of the finding's
--   CWE class were verified into it. A quick scan re-examines, and so can close, only findings
--   that name a rule of a tool that completed in that scan (D6: absence in a quick scan proves
--   nothing for classes the analysers do not cover).
-- * bench_runs.scan_kind: the benchmark reports quick and full scans separately; the D7
--   threshold and the decision-layer gate read full-scan runs only (§ 20.4).

ALTER TABLE scans DROP CONSTRAINT scans_kind_check;
ALTER TABLE scans ADD CONSTRAINT scans_kind_check CHECK (kind IN ('full', 'reverify', 'quick'));

DROP INDEX scans_one_active_uq;
CREATE UNIQUE INDEX scans_one_active_uq ON scans (project_id, branch)
    WHERE status IN ('queued', 'running') AND kind IN ('full', 'quick');

ALTER TABLE scans DROP CONSTRAINT scans_partial_reasons_check;
ALTER TABLE scans ADD CONSTRAINT scans_partial_reasons_check
    CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'token_limit', 'time_limit', 'tasks_failed',
                                    'llm_unreachable']::text[]);

ALTER TABLE analyser_runs DROP CONSTRAINT analyser_runs_tool_check;
ALTER TABLE analyser_runs ADD CONSTRAINT analyser_runs_tool_check
    CHECK (tool IN ('semgrep', 'gitleaks', 'trivy', 'gosec', 'osv_scanner'));
ALTER TABLE analyser_hits DROP CONSTRAINT analyser_hits_tool_check;
ALTER TABLE analyser_hits ADD CONSTRAINT analyser_hits_tool_check
    CHECK (tool IN ('semgrep', 'gitleaks', 'trivy', 'gosec', 'osv_scanner'));

ALTER TABLE scan_schedules
    ADD COLUMN kind text NOT NULL DEFAULT 'full' CHECK (kind IN ('full', 'quick'));

ALTER TABLE findings
    ADD COLUMN analyser_rules text[] NOT NULL DEFAULT '{}'
    CONSTRAINT findings_analyser_rules_check CHECK (cardinality(analyser_rules) <= 50);

ALTER TABLE bench_runs
    ADD COLUMN scan_kind text NOT NULL DEFAULT 'full' CHECK (scan_kind IN ('full', 'quick'));
