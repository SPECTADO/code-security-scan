-- The automatic tools-only scan is a *first* scan (ADR 0045, docs/design/stage2.md § 31.10).
--
-- A project becomes ready again after it was not ready (the repository turned private and public,
-- or a project admin removed and re-assigned the credential). Each such transition gets a new
-- readiness_seq; without this outcome every flap would start another automatic scan, which counts
-- toward no daily cap. The handler now records `skipped_scanned` when the project already has any
-- scan, so an automatic scan starts at most once in a project's life unless no scan ever ran.

ALTER TABLE project_auto_scans DROP CONSTRAINT project_auto_scans_outcome_check;
ALTER TABLE project_auto_scans ADD CONSTRAINT project_auto_scans_outcome_check
    CHECK (outcome IN ('started', 'skipped_active', 'skipped_not_ready', 'skipped_disabled',
                       'skipped_scanned'));
