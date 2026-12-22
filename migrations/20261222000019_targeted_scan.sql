-- Targeted scan with check packs and the preliminary threat model
-- (docs/design/stage2.md § 36; ADR 0048, ADR 0050; decisions D22-D25, D30).
--
-- * scans.kind, scan_schedules.kind and bench_runs.scan_kind gain 'targeted': a quick scan plus
--   the checks of the packs that apply (§ 36.1). It shares the one-active-scan rule and the
--   daily cap manual_scans_per_day with full and quick scans, is continued like them (ADR 0046),
--   and is never marked threat_model_unapproved (D25).
-- * scan_settings / project_scan_configs.targeted_cost_ceiling_micros: the ceiling of a targeted
--   scan. NULL in scan_settings = half of the effective full-scan ceiling (lead's default,
--   ADR 0048 note of 2026-12-22); NULL in a project = inherit.
-- * scan_target_plans: one row per targeted scan, written when its checks are chosen: the
--   profile version used, whether it was computed at scan start, the threat model that ordered
--   the questions, the digest of the embedded pack set and the technologies not covered.
-- * scan_packs and scan_checks: the packs that applied (id, version, the signals that matched)
--   and the state of each of their checks (§ 36.3), with a snapshot of the check's title, kind,
--   CWE, class and hint so an old scan reads the same after a pack changes.
-- * scan_check_findings: the findings a check produced or confirmed in that scan.
-- * candidates.check_id: the pack check a Hunter candidate answers (question checks).
-- * threat_model_versions: origin 'profile' is the preliminary threat model built from the
--   project profile (ADR 0050). It is a 'draft' with a threat list (threats) and the profile
--   version it came from; at most one preliminary draft per project. The worker may insert it
--   and move an older one to 'superseded'; approval stays with project admins.
--
-- Grants: scanner_app reads the new tables; scanner_worker writes them.

-- ---------------------------------------------------------------------------------------------
-- The scan kind (§ 36.1)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE scans DROP CONSTRAINT scans_kind_check;
ALTER TABLE scans ADD CONSTRAINT scans_kind_check
    CHECK (kind IN ('full', 'reverify', 'quick', 'tools_only', 'targeted'));

DROP INDEX scans_one_active_uq;
CREATE UNIQUE INDEX scans_one_active_uq ON scans (project_id, branch)
    WHERE status IN ('queued', 'running') AND kind IN ('full', 'quick', 'tools_only', 'targeted');

ALTER TABLE scans DROP CONSTRAINT scans_continuation_shape;
ALTER TABLE scans ADD CONSTRAINT scans_continuation_shape CHECK (
    (continues_scan_id IS NULL) = (chain_root_id IS NULL)
    AND (continues_scan_id IS NULL OR (
        continues_scan_id <> id AND chain_root_id <> id
        AND kind IN ('full', 'quick', 'targeted') AND trigger = 'manual' AND commit_sha IS NOT NULL)));

-- D25: a targeted scan never generates a threat model and an unapproved draft never marks it.
ALTER TABLE scans ADD CONSTRAINT scans_targeted_not_marked
    CHECK (kind <> 'targeted' OR NOT threat_model_unapproved);

ALTER TABLE scan_schedules DROP CONSTRAINT scan_schedules_kind_check;
ALTER TABLE scan_schedules ADD CONSTRAINT scan_schedules_kind_check
    CHECK (kind IN ('full', 'quick', 'tools_only', 'targeted'));

ALTER TABLE bench_runs DROP CONSTRAINT bench_runs_scan_kind_check;
ALTER TABLE bench_runs ADD CONSTRAINT bench_runs_scan_kind_check
    CHECK (scan_kind IN ('full', 'quick', 'tools_only', 'targeted'));

-- ---------------------------------------------------------------------------------------------
-- The cost ceiling (§ 36.9)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE scan_settings
    ADD COLUMN targeted_cost_ceiling_micros bigint NULL
        CONSTRAINT scan_settings_targeted_ceiling_check CHECK (targeted_cost_ceiling_micros >= 0);
ALTER TABLE project_scan_configs
    ADD COLUMN targeted_cost_ceiling_micros bigint NULL
        CONSTRAINT project_scan_configs_targeted_ceiling_check CHECK (targeted_cost_ceiling_micros >= 0);

-- ---------------------------------------------------------------------------------------------
-- Plans, packs and checks of a targeted scan (§ 36.3, § 36.9)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_target_plans (
    scan_id                  uuid        PRIMARY KEY REFERENCES scans (id) ON DELETE CASCADE,
    profile_version_id       uuid        NULL REFERENCES project_profiles (id) ON DELETE SET NULL,
    -- The model-free profile layer was missing for the commit and computed at scan start.
    profile_computed         boolean     NOT NULL DEFAULT false,
    -- What ordered the question tasks (§ 36.5): the approved version, the newest preliminary
    -- draft, or nothing (severity_hint only). Never written to scans.threat_model_version_id.
    threat_model             text        NOT NULL
                             CONSTRAINT scan_target_plans_threat_model_check
                             CHECK (threat_model IN ('approved', 'preliminary', 'none')),
    threat_model_version_id  uuid        NULL REFERENCES threat_model_versions (id) ON DELETE SET NULL,
    -- sha256 of the embedded pack set (app_core::packs::PackSet::digest).
    packs_digest             text        NOT NULL CHECK (packs_digest ~ '^[0-9a-f]{64}$'),
    -- UncoveredTech[] (§ 36.4), untrusted names.
    not_covered              jsonb       NOT NULL DEFAULT '[]'
                             CHECK (jsonb_typeof(not_covered) = 'array'
                                    AND octet_length(not_covered::text) <= 65536),
    created_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT scan_target_plans_tm_fits
        CHECK (threat_model <> 'none' OR threat_model_version_id IS NULL)
);

CREATE TABLE scan_packs (
    scan_id       uuid        NOT NULL REFERENCES scan_target_plans (scan_id) ON DELETE CASCADE,
    pack_id       text        NOT NULL
                  CHECK (char_length(pack_id) <= 64 AND pack_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    pack_version  integer     NOT NULL CHECK (pack_version >= 1),
    -- Run order of the packs that apply (0 first).
    position      smallint    NOT NULL CHECK (position >= 0),
    -- LocalText {en, cs} snapshot.
    title         jsonb       NOT NULL CHECK (jsonb_typeof(title) = 'object'),
    -- PackSignalMatch[] (§ 36.4); evidence paths are untrusted text.
    because       jsonb       NOT NULL CHECK (jsonb_typeof(because) = 'array'
                                              AND octet_length(because::text) <= 16384),
    PRIMARY KEY (scan_id, pack_id),
    UNIQUE (scan_id, position)
);

CREATE TABLE scan_checks (
    scan_id         uuid        NOT NULL,
    pack_id         text        NOT NULL,
    check_id        text        NOT NULL
                    CHECK (char_length(check_id) <= 129
                           AND check_id ~ '^[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$'),
    -- Manifest order inside the pack.
    position        smallint    NOT NULL CHECK (position >= 0),
    kind            text        NOT NULL CHECK (kind IN ('rule', 'question', 'both')),
    title           jsonb       NOT NULL CHECK (jsonb_typeof(title) = 'object'),
    cwe             text[]      NOT NULL CHECK (cardinality(cwe) BETWEEN 1 AND 10),
    agent_class     text        NOT NULL CHECK (agent_class IN ('injection', 'authz', 'secrets_crypto',
                                                                'dependencies', 'configuration', 'business_logic')),
    severity_hint   text        NOT NULL CHECK (severity_hint IN ('low', 'medium', 'high', 'critical')),
    -- Semgrep rule ids of a rule / both check.
    rule_ids        text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(rule_ids) <= 20),
    state           text        NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'running', 'passed', 'finding', 'not_applicable', 'not_run')),
    reason          text        NULL
                    CHECK (reason IN ('condition_not_met', 'superseded', 'nothing_selected', 'no_matching_files',
                                      'budget', 'time', 'models_out_of_rotation', 'task_failed',
                                      'analyser_failed', 'cancelled')),
    superseded_by   text        NULL CHECK (char_length(superseded_by) <= 129),
    incomplete      boolean     NOT NULL DEFAULT false,
    units_selected  integer     NULL CHECK (units_selected >= 0),
    units_checked   integer     NULL CHECK (units_checked >= 0),
    units_over_cap  integer     NOT NULL DEFAULT 0 CHECK (units_over_cap >= 0),
    rule_hits       integer     NULL CHECK (rule_hits >= 0),
    refuted         integer     NOT NULL DEFAULT 0 CHECK (refuted >= 0),
    -- Threats of the ordering threat model that moved the check up (§ 36.5).
    threat_ids      text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(threat_ids) <= 50),
    -- Order of the check's question tasks when the budget is short (§ 36.3); lower runs first.
    priority        integer     NOT NULL DEFAULT 0,
    cost_micros     bigint      NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    PRIMARY KEY (scan_id, check_id),
    UNIQUE (scan_id, pack_id, position),
    FOREIGN KEY (scan_id, pack_id) REFERENCES scan_packs (scan_id, pack_id) ON DELETE CASCADE,
    CONSTRAINT scan_checks_in_pack CHECK (starts_with(check_id, pack_id || '.')),
    CONSTRAINT scan_checks_reason_fits CHECK (
        (state = 'not_applicable'
            AND reason IN ('condition_not_met', 'superseded', 'nothing_selected', 'no_matching_files'))
        OR (state = 'not_run'
            AND reason IN ('budget', 'time', 'models_out_of_rotation', 'task_failed', 'analyser_failed',
                           'cancelled'))
        OR (state NOT IN ('not_applicable', 'not_run') AND reason IS NULL)),
    CONSTRAINT scan_checks_superseded_fits
        CHECK ((reason IS NOT DISTINCT FROM 'superseded') = (superseded_by IS NOT NULL)),
    CONSTRAINT scan_checks_incomplete_fits CHECK (NOT incomplete OR state = 'finding'),
    CONSTRAINT scan_checks_rule_rules CHECK ((kind = 'question') = (cardinality(rule_ids) = 0)),
    -- Unit counts belong to questions, hit counts to rules.
    CONSTRAINT scan_checks_units_fit CHECK (
        (kind <> 'rule' OR (units_selected IS NULL AND units_checked IS NULL AND units_over_cap = 0))
        AND (units_checked IS NULL OR (units_selected IS NOT NULL AND units_checked <= units_selected))),
    CONSTRAINT scan_checks_hits_fit CHECK (kind <> 'question' OR rule_hits IS NULL)
);
CREATE INDEX scan_checks_order_idx ON scan_checks (scan_id, priority);

CREATE TABLE scan_check_findings (
    scan_id     uuid  NOT NULL,
    check_id    text  NOT NULL,
    finding_id  uuid  NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, check_id, finding_id),
    FOREIGN KEY (scan_id, check_id) REFERENCES scan_checks (scan_id, check_id) ON DELETE CASCADE
);
CREATE INDEX scan_check_findings_finding_idx ON scan_check_findings (finding_id);

ALTER TABLE candidates
    ADD COLUMN check_id text NULL
        CONSTRAINT candidates_check_id_check
        CHECK (char_length(check_id) <= 129
               AND check_id ~ '^[a-z0-9]+(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$');

-- ---------------------------------------------------------------------------------------------
-- The preliminary threat model (§ 36.5, ADR 0050)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE threat_model_versions DROP CONSTRAINT threat_model_versions_origin_check;
ALTER TABLE threat_model_versions ADD CONSTRAINT threat_model_versions_origin_check
    CHECK (origin IN ('mapping', 'admin_edit', 'change_request', 'profile'));

ALTER TABLE threat_model_versions
    -- The profile version a preliminary draft was built from.
    ADD COLUMN profile_version_id uuid NULL REFERENCES project_profiles (id) ON DELETE SET NULL,
    -- threat_list.v1: [{id, title, cwe[], rank, tech[], origin: rule | model}], ordered by rank.
    ADD COLUMN threats jsonb NULL
        CONSTRAINT threat_model_versions_threats_check
        CHECK (threats IS NULL OR (jsonb_typeof(threats) = 'array'
                                   AND octet_length(threats::text) <= 65536)),
    -- How a preliminary draft was made: fixed rules only, or rules filled in by the cheap model.
    ADD COLUMN preliminary_fill text NULL
        CONSTRAINT threat_model_versions_preliminary_fill_check
        CHECK (preliminary_fill IN ('rules', 'rules_and_model')),
    ADD CONSTRAINT threat_model_versions_profile_shape CHECK (
        (origin = 'profile') = (preliminary_fill IS NOT NULL)
        AND (origin <> 'profile' OR (threats IS NOT NULL AND generated_by_scan_id IS NULL)));

-- At most one live preliminary draft per project.
CREATE UNIQUE INDEX tm_one_preliminary_uq ON threat_model_versions (project_id)
    WHERE status = 'draft' AND origin = 'profile';

-- D2 in the database, extended by ADR 0050: the worker inserts proposed versions from Mapping or
-- preliminary drafts from the profile, and only moves a proposed version or a preliminary draft
-- to superseded. Approval and rejection stay with project admins (scanner_app).
CREATE OR REPLACE FUNCTION threat_model_versions_worker_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    unchanged threat_model_versions;
BEGIN
    IF current_user <> 'scanner_worker' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.decided_by IS NOT NULL OR NEW.decided_at IS NOT NULL
           OR NOT ((NEW.status = 'proposed' AND NEW.origin = 'mapping')
                   OR (NEW.status = 'draft' AND NEW.origin = 'profile')) THEN
            RAISE EXCEPTION 'the worker may only insert proposed threat model versions from Mapping or preliminary drafts from the profile'
                USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'threat_model_versions_worker_guard';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: only proposed -> superseded or a preliminary draft -> superseded, nothing else.
    unchanged := NEW;
    unchanged.status := OLD.status;
    IF NEW.status <> 'superseded' OR unchanged IS DISTINCT FROM OLD
       OR NOT (OLD.status = 'proposed' OR (OLD.status = 'draft' AND OLD.origin = 'profile')) THEN
        RAISE EXCEPTION 'the worker may only move a proposed version or a preliminary draft to superseded'
            USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'threat_model_versions_worker_guard';
    END IF;
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- Grants: the complete list again (docs/design/stage2.md § 3.9, § 30.2, § 31.2, § 33.9, § 34.19,
-- § 35.4, § 36.9).
-- Runs only when the service roles exist (deploy/postgres/db-roles.sh creates them).
-- ---------------------------------------------------------------------------------------------

DO $$
DECLARE
    stmt text;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_app')
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_worker') THEN
        RETURN;
    END IF;

    -- Start from nothing.
    FOR stmt IN
        SELECT format('REVOKE ALL ON %s FROM PUBLIC, scanner_app, scanner_worker', c.oid::regclass)
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    LOOP
        EXECUTE stmt;
    END LOOP;

    -- BEGIN GRANTS (identical in deploy/postgres/db-roles.sh)
    FOR stmt IN
        SELECT format('GRANT %s ON %I TO %I', g.privileges, g.tbl, g.role)
          FROM (VALUES
            -- scanner_app: api and scanctl --------------------------------------------------
            ('users',                        'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('password_credentials',         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('totp_credentials',             'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('recovery_codes',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('passkey_credentials',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('webauthn_challenges',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('sessions',                     'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('setup_tokens',                 'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('login_attempts',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('login_shadow_lockouts',        'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('master_key_checks',            'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('secrets',                      'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('github_credentials',           'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('projects',                     'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_members',              'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('jobs',                         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('audit_log',                    'scanner_app', 'SELECT, INSERT'),
            ('llm_connectors',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_models',                   'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('agent_group_configs',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_settings',                'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_scan_configs',         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_registries',           'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_schedules',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scans',                        'scanner_app', 'SELECT, INSERT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('scan_phases',                  'scanner_app', 'SELECT'),
            ('scan_tasks',                   'scanner_app', 'SELECT'),
            ('scan_submodules',              'scanner_app', 'SELECT'),
            ('llm_calls',                    'scanner_app', 'SELECT, INSERT'),
            ('llm_call_payloads',            'scanner_app', 'SELECT, DELETE'),
            ('index_snapshots',              'scanner_app', 'SELECT'),
            ('code_files',                   'scanner_app', 'SELECT'),
            ('code_units',                   'scanner_app', 'SELECT'),
            ('code_edges',                   'scanner_app', 'SELECT'),
            ('entry_points',                 'scanner_app', 'SELECT'),
            ('code_sinks',                   'scanner_app', 'SELECT'),
            ('code_markers',                 'scanner_app', 'SELECT'),
            ('analyser_runs',                'scanner_app', 'SELECT'),
            ('analyser_hits',                'scanner_app', 'SELECT'),
            ('scan_unit_coverage',           'scanner_app', 'SELECT'),
            ('candidates',                   'scanner_app', 'SELECT'),
            ('findings',                     'scanner_app', 'SELECT, UPDATE'),
            ('finding_events',               'scanner_app', 'SELECT, INSERT'),
            ('finding_comments',             'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_evidence',             'scanner_app', 'SELECT'),
            ('protecting_controls',          'scanner_app', 'SELECT'),
            ('verdict_cache',                'scanner_app', 'SELECT, DELETE'),
            ('severity_override_requests',   'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_tests',                'scanner_app', 'SELECT'),
            ('finding_test_runs',            'scanner_app', 'SELECT'),
            ('threat_model_versions',        'scanner_app', 'SELECT, INSERT, UPDATE'),
            ('threat_model_change_requests', 'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('bench_runs',                   'scanner_app', 'SELECT, INSERT'),
            ('llm_provider_models',          'scanner_app', 'SELECT'),
            ('llm_probe_runs',               'scanner_app', 'SELECT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('llm_probe_results',            'scanner_app', 'SELECT'),
            ('llm_setup_proposals',          'scanner_app', 'SELECT, INSERT, UPDATE (status, applied_by, applied_at)'),
            ('llm_settings',                 'scanner_app', 'SELECT, UPDATE'),
            ('llm_model_health',             'scanner_app', 'SELECT, UPDATE (state, soft_failures, out_count, reason_class, reason_http_status, reason_message, out_since, out_until, trial_token, trial_lease_until, back_via, back_at, back_by)'),
            ('llm_connector_health',         'scanner_app', 'SELECT, UPDATE (state, out_count, reason_class, reason_http_status, reason_message, out_since, out_until, trial_token, trial_lease_until, back_via, back_at, back_by)'),
            ('scan_model_events',            'scanner_app', 'SELECT'),
            ('project_auto_scans',           'scanner_app', 'SELECT'),
            ('project_profiles',             'scanner_app', 'SELECT'),
            ('project_profile_runs',         'scanner_app', 'SELECT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('repo_access_manual_checks',    'scanner_app', 'SELECT, INSERT'),
            ('scan_target_plans',            'scanner_app', 'SELECT'),
            ('scan_packs',                   'scanner_app', 'SELECT'),
            ('scan_checks',                  'scanner_app', 'SELECT'),
            ('scan_check_findings',          'scanner_app', 'SELECT'),
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT, UPDATE (repo_visibility, repo_visibility_checked_at, readiness_seq, repo_access_state, repo_access_reason, repo_access_http_status, repo_access_checked_at, repo_access_changed_at)'),
            ('github_credentials',           'scanner_worker', 'SELECT, UPDATE (check_status, check_details, last_checked_at, reported_expires_at)'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at, models_list_status, models_list_error, models_listed_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at, price_as_of, param_sources, evaluation_status, evaluation_reason, evaluation_error_class, evaluation_requested_at, evaluation_ceiling_micros, evaluation_run_id, evaluation_version, evaluation_decision_version, evaluated_at)'),
            ('agent_group_configs',          'scanner_worker', 'SELECT'),
            ('scan_settings',                'scanner_worker', 'SELECT'),
            ('project_scan_configs',         'scanner_worker', 'SELECT'),
            ('project_registries',           'scanner_worker', 'SELECT'),
            ('scan_schedules',               'scanner_worker', 'SELECT, UPDATE (next_run_at, last_run_at, last_scan_id)'),
            ('scans',                        'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('scan_phases',                  'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_tasks',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_submodules',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_calls',                    'scanner_worker', 'SELECT, INSERT'),
            ('llm_call_payloads',            'scanner_worker', 'INSERT, DELETE, SELECT (call_id, expires_at)'),
            ('index_snapshots',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_files',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_units',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_edges',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('entry_points',                 'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_sinks',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_markers',                 'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('analyser_runs',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('analyser_hits',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_unit_coverage',           'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('candidates',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('findings',                     'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('finding_events',               'scanner_worker', 'SELECT, INSERT'),
            ('finding_comments',             'scanner_worker', 'SELECT'),
            ('finding_evidence',             'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('protecting_controls',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('verdict_cache',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('severity_override_requests',   'scanner_worker', 'SELECT, UPDATE (status)'),
            ('finding_tests',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_test_runs',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('threat_model_versions',        'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('threat_model_change_requests', 'scanner_worker', 'SELECT, UPDATE (status)'),
            ('llm_provider_models',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_probe_runs',               'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_probe_results',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_setup_proposals',          'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_settings',                 'scanner_worker', 'SELECT'),
            ('llm_model_health',             'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_connector_health',         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('scan_model_events',            'scanner_worker', 'SELECT, INSERT'),
            ('project_auto_scans',           'scanner_worker', 'SELECT, INSERT'),
            ('project_profiles',             'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_profile_runs',         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('repo_access_manual_checks',    'scanner_worker', 'SELECT, DELETE'),
            ('scan_target_plans',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_packs',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_checks',                  'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_check_findings',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE')
          ) AS g (tbl, role, privileges)
         WHERE to_regclass(format('public.%I', g.tbl)) IS NOT NULL
    LOOP
        EXECUTE stmt;
    END LOOP;
    -- END GRANTS

    -- Row-level security on secrets: the worker reads the tokens it uses for a scan (GitHub
    -- clone, LLM calls, private registries in the install step), never TOTP seeds.
    DROP POLICY IF EXISTS secrets_app ON secrets;
    DROP POLICY IF EXISTS secrets_worker ON secrets;
    CREATE POLICY secrets_app ON secrets FOR ALL TO scanner_app USING (true) WITH CHECK (true);
    CREATE POLICY secrets_worker ON secrets FOR SELECT TO scanner_worker
        USING (purpose IN ('github_token', 'llm_api_key', 'registry_token'));
END
$$;
