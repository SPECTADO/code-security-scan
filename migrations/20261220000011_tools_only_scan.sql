-- Stage 2, tools-only scan (ADR 0042, decision D15; ADR 0043; docs/design/stage2.md § 6.9,
-- § 29.1 item 30).
--
-- * scans.kind, scan_schedules.kind and bench_runs.scan_kind gain 'tools_only': the classic
--   analysers run and their hits are stored as findings without any model call. A tools-only
--   scan shares the one-active-scan rule with full and quick scans (it writes the same findings).
-- * findings.outcome gains 'unverified': a finding reported by the analysers only, not verified
--   by a model. It is a verification outcome (ADR 0028: outcomes and levels are not lifecycle
--   states); its level is always 'code_only'. A Critic verdict in a later quick or full scan
--   replaces it.
-- * findings.severity_source: 'tool' while the severity is the analyser's estimate
--   (findings.severity_estimate keeps its basis: tool, rule, label, CVSS score of the advisory),
--   'rule' once the Critic's facts set it by the fixed rule (ADR 0029). Only an unverified
--   finding carries a tool estimate.
-- * findings.counted: whether the finding counts among the regular findings (main counts on the
--   project overview, list totals, summaries). Unverified findings do not, except leaked secrets
--   and vulnerable dependencies (ADR 0042), which count with a "not verified by a model" marker.
--   A generated column, so every query reads one definition.
-- * analyser_hits.cvss_score: the CVSS base score of the advisory a dependency hit names
--   (trivy: highest V4/V3 score of its sources; osv-scanner: the group's max severity), the
--   input of the tool estimate.
-- * scan_settings / project_scan_configs.tools_only_scans_per_day: the separate daily cap of
--   user-started tools-only scans (D10, ADR 0043; NULL in a project = inherit).

ALTER TABLE scans DROP CONSTRAINT scans_kind_check;
ALTER TABLE scans ADD CONSTRAINT scans_kind_check
    CHECK (kind IN ('full', 'reverify', 'quick', 'tools_only'));

DROP INDEX scans_one_active_uq;
CREATE UNIQUE INDEX scans_one_active_uq ON scans (project_id, branch)
    WHERE status IN ('queued', 'running') AND kind IN ('full', 'quick', 'tools_only');

ALTER TABLE scan_schedules DROP CONSTRAINT scan_schedules_kind_check;
ALTER TABLE scan_schedules ADD CONSTRAINT scan_schedules_kind_check
    CHECK (kind IN ('full', 'quick', 'tools_only'));

ALTER TABLE bench_runs DROP CONSTRAINT bench_runs_scan_kind_check;
ALTER TABLE bench_runs ADD CONSTRAINT bench_runs_scan_kind_check
    CHECK (scan_kind IN ('full', 'quick', 'tools_only'));

ALTER TABLE findings DROP CONSTRAINT findings_outcome_check;
ALTER TABLE findings ADD CONSTRAINT findings_outcome_check
    CHECK (outcome IN ('exploitable', 'protected', 'needs_review', 'unverified'));
ALTER TABLE findings ADD CONSTRAINT findings_unverified_code_only
    CHECK (outcome <> 'unverified' OR level = 'code_only');

ALTER TABLE findings
    ADD COLUMN severity_source text NOT NULL DEFAULT 'rule'
        CONSTRAINT findings_severity_source_check CHECK (severity_source IN ('rule', 'tool')),
    ADD COLUMN severity_estimate jsonb NULL
        CONSTRAINT findings_severity_estimate_check
        CHECK (severity_estimate IS NULL OR jsonb_typeof(severity_estimate) = 'object'),
    ADD COLUMN counted boolean GENERATED ALWAYS AS
        (outcome <> 'unverified' OR cwe_class IN ('hardcoded_secret', 'vulnerable_dependency')) STORED;
ALTER TABLE findings ADD CONSTRAINT findings_tool_severity_unverified
    CHECK (severity_source = 'rule' OR outcome = 'unverified');

CREATE INDEX findings_counted_idx ON findings (project_id, counted, state, severity);

ALTER TABLE analyser_hits
    ADD COLUMN cvss_score text NULL
        CONSTRAINT analyser_hits_cvss_score_check
        CHECK (cvss_score ~ '^(10(\.0)?|[0-9](\.[0-9])?)$');

ALTER TABLE scan_settings
    ADD COLUMN tools_only_scans_per_day smallint NOT NULL DEFAULT 24
        CHECK (tools_only_scans_per_day BETWEEN 0 AND 1000);
ALTER TABLE project_scan_configs
    ADD COLUMN tools_only_scans_per_day smallint NULL
        CHECK (tools_only_scans_per_day BETWEEN 0 AND 1000);
