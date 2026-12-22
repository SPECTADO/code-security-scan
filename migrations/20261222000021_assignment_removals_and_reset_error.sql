-- LLM settings in three tabs: models out for good leave the global assignment, and a provider's
-- past error can be reset (docs/design/stage2.md § 34.29, ADR 0057, decision D33).
--
-- * llm_assignment_removals: one row per place of a global agent group configuration (or the
--   global decision model) that lost its model because the provider was disabled or deleted, the
--   model was deleted, or a hard refusal took the model or its provider out of rotation. Names are
--   snapshots. A row is open until a person writes that group again (resolved_*).
-- * llm_connectors.failure_cleared_at / failure_cleared_by: "Reset error" hides the provider's
--   error from before that time (llm_calls stays append-only).
-- * agent_group_configs_worker_guard: the worker may take models out of global rows (and delete a
--   global row left without a model), never put a model in or touch a project override.
-- * Grants: the complete list again, with the new table and the worker's column grant on
--   agent_group_configs.

CREATE TABLE llm_assignment_removals (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_group     text        NOT NULL CHECK (agent_group IN (
                                    'mapping', 'planner', 'first_pass', 'hunters', 'critic',
                                    'reporter', 'test_writer', 'decision')),
    place           text        NOT NULL CHECK (place IN ('primary', 'backup_1', 'backup_2', 'ensemble')),
    model_id        uuid        NULL REFERENCES llm_models (id) ON DELETE SET NULL,
    model_name      text        NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 200),
    connector_id    uuid        NULL REFERENCES llm_connectors (id) ON DELETE SET NULL,
    connector_name  text        NOT NULL CHECK (char_length(connector_name) BETWEEN 1 AND 128),
    reason          text        NOT NULL CHECK (reason IN (
                                    'provider_disabled', 'provider_deleted', 'model_deleted',
                                    'insufficient_credit', 'auth', 'model_not_found')),
    removed_at      timestamptz NOT NULL DEFAULT now(),
    -- NULL: removed by the system (a hard refusal or the start-up reconciliation).
    removed_by      uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    resolved_at     timestamptz NULL,
    resolved_by     uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    resolved_via    text        NULL CHECK (resolved_via IN ('hand_edit', 'proposal_applied', 'decision_model_set')),
    CONSTRAINT llm_assignment_removals_resolved CHECK ((resolved_at IS NULL) = (resolved_via IS NULL)),
    CONSTRAINT llm_assignment_removals_ensemble_groups
        CHECK (place <> 'ensemble' OR agent_group IN ('hunters', 'critic')),
    CONSTRAINT llm_assignment_removals_decision_primary
        CHECK (agent_group <> 'decision' OR place = 'primary')
);

CREATE INDEX llm_assignment_removals_open_idx
    ON llm_assignment_removals (agent_group, removed_at DESC) WHERE resolved_at IS NULL;

ALTER TABLE llm_connectors
    ADD COLUMN failure_cleared_at timestamptz NULL,
    ADD COLUMN failure_cleared_by uuid        NULL REFERENCES users (id) ON DELETE SET NULL;

-- The worker takes models out of global rows only: the new chain is a subset of the old chain,
-- the new ensemble a subset of the old ensemble, and nothing else changes (updated_at follows its
-- own trigger). Other roles are not affected.
CREATE FUNCTION agent_group_configs_worker_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    unchanged agent_group_configs;
BEGIN
    IF current_user <> 'scanner_worker' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.project_id IS NOT NULL THEN
        RAISE EXCEPTION 'the worker may only change global agent group configurations'
            USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'agent_group_configs_worker_guard';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    unchanged := NEW;
    unchanged.primary_model_id := OLD.primary_model_id;
    unchanged.backup1_model_id := OLD.backup1_model_id;
    unchanged.backup2_model_id := OLD.backup2_model_id;
    unchanged.ensemble_models := OLD.ensemble_models;
    unchanged.updated_at := OLD.updated_at;
    IF unchanged IS DISTINCT FROM OLD
       OR NOT (array_remove(ARRAY[NEW.primary_model_id, NEW.backup1_model_id, NEW.backup2_model_id], NULL)
               <@ array_remove(ARRAY[OLD.primary_model_id, OLD.backup1_model_id, OLD.backup2_model_id], NULL))
       OR NOT (NEW.ensemble_models <@ OLD.ensemble_models) THEN
        RAISE EXCEPTION 'the worker may only take models out of a global agent group configuration'
            USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'agent_group_configs_worker_guard';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_group_configs_worker_guard
    BEFORE UPDATE OR DELETE ON agent_group_configs
    FOR EACH ROW EXECUTE FUNCTION agent_group_configs_worker_guard();

-- ---------------------------------------------------------------------------------------------
-- Grants: the complete list again (docs/design/stage2.md § 3.9, § 30.2, § 31.2, § 33.9, § 34.19,
-- § 35.4, § 36.9, § 34.29).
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
            ('llm_assignment_removals',      'scanner_app', 'SELECT, INSERT, UPDATE (resolved_at, resolved_by, resolved_via)'),
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT, UPDATE (repo_visibility, repo_visibility_checked_at, readiness_seq, repo_access_state, repo_access_reason, repo_access_http_status, repo_access_checked_at, repo_access_changed_at)'),
            ('github_credentials',           'scanner_worker', 'SELECT, UPDATE (check_status, check_details, last_checked_at, reported_expires_at)'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at, models_list_status, models_list_error, models_listed_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at, price_as_of, param_sources, evaluation_status, evaluation_reason, evaluation_error_class, evaluation_requested_at, evaluation_ceiling_micros, evaluation_run_id, evaluation_version, evaluation_decision_version, evaluated_at)'),
            ('agent_group_configs',          'scanner_worker', 'SELECT, UPDATE (primary_model_id, backup1_model_id, backup2_model_id, ensemble_models), DELETE'),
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
            ('scan_check_findings',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_assignment_removals',      'scanner_worker', 'SELECT, INSERT')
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
