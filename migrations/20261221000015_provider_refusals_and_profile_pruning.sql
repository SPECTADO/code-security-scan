-- Provider refusals (docs/design/stage2.md § 33, ADR 0047) and step 2 of the project profile
-- (§ 31.3, § 33.9).
--
-- * llm_calls gains the typed error class of a failed call, the HTTP status when the provider
--   answered, and a short sanitised provider message (at most 300 characters plus an ellipsis,
--   the connector's key and anything key-like redacted, control characters removed; shown to
--   administrators only). New nullable columns: llm_calls stays append-only and rows written
--   before this migration keep NULL ("class not recorded"). The three are set only on a failed
--   call (outcome error, retryable_error or context_overflow).
-- * llm_calls_connector_failure_idx: the last classified failure per connector (connector list).
-- * scans.partial_reasons, llm_probe_runs.partial_reasons and project_profile_runs.partial_reasons
--   gain 'llm_refused': the provider refused calls in a way retrying does not heal (no credit,
--   authentication, model not found) and the run stopped calling it.
-- * llm_probe_results.outcome gains 'not_run' (the task's call never produced a model answer, or
--   the model was not called after a hard refusal) with its error_class. A 'not_run' task is not
--   a score: aptitude leaves it out (§ 33.5).
-- * project_profiles: the worker may DELETE (pruning to the newest 20 versions, § 33.9). This
--   changes grants, so the complete grant list is repeated below (identical in
--   deploy/postgres/db-roles.sh).

-- ---------------------------------------------------------------------------------------------
-- llm_calls: error class, HTTP status, sanitised provider message
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_calls
    ADD COLUMN error_class text NULL
        CONSTRAINT llm_calls_error_class_check CHECK (error_class IN (
            'insufficient_credit', 'auth', 'model_not_found', 'bad_request', 'rate_limited',
            'context_overflow', 'timeout', 'connection', 'server_error', 'malformed_response',
            'content_policy', 'blocked_by_network_policy', 'other')),
    ADD COLUMN http_status smallint NULL
        CONSTRAINT llm_calls_http_status_check CHECK (http_status BETWEEN 100 AND 599),
    ADD COLUMN error_message text NULL
        CONSTRAINT llm_calls_error_message_check CHECK (char_length(error_message) BETWEEN 1 AND 400),
    ADD CONSTRAINT llm_calls_error_only_on_failure CHECK (
        (error_class IS NULL AND http_status IS NULL AND error_message IS NULL)
        OR outcome IN ('error', 'retryable_error', 'context_overflow')),
    ADD CONSTRAINT llm_calls_error_details_need_class CHECK (
        error_class IS NOT NULL OR (http_status IS NULL AND error_message IS NULL));
CREATE INDEX llm_calls_connector_failure_idx ON llm_calls (connector_id, id DESC)
    WHERE error_class IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- 'llm_refused' as a partial reason
-- ---------------------------------------------------------------------------------------------

ALTER TABLE scans DROP CONSTRAINT scans_partial_reasons_check;
ALTER TABLE scans ADD CONSTRAINT scans_partial_reasons_check
    CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'token_limit', 'time_limit', 'tasks_failed',
                                    'llm_unreachable', 'llm_refused']::text[]);

ALTER TABLE llm_probe_runs DROP CONSTRAINT llm_probe_runs_partial_reasons_check;
ALTER TABLE llm_probe_runs ADD CONSTRAINT llm_probe_runs_partial_reasons_check
    CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'tasks_failed', 'llm_unreachable',
                                    'llm_refused']::text[]);

ALTER TABLE project_profile_runs DROP CONSTRAINT project_profile_runs_partial_reasons_check;
ALTER TABLE project_profile_runs ADD CONSTRAINT project_profile_runs_partial_reasons_check
    CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'tasks_failed', 'llm_unreachable',
                                    'context_too_large', 'llm_refused']::text[]);

-- ---------------------------------------------------------------------------------------------
-- Probe: 'not_run' with the error class
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_probe_results DROP CONSTRAINT llm_probe_results_outcome_check;
ALTER TABLE llm_probe_results ADD CONSTRAINT llm_probe_results_outcome_check
    CHECK (outcome IN ('passed', 'failed', 'schema_invalid', 'refused', 'error', 'not_run',
                       'skipped_budget', 'skipped_capability', 'cancelled'));
ALTER TABLE llm_probe_results
    ADD COLUMN error_class text NULL
        CONSTRAINT llm_probe_results_error_class_check CHECK (error_class IN (
            'insufficient_credit', 'auth', 'model_not_found', 'bad_request', 'rate_limited',
            'context_overflow', 'timeout', 'connection', 'server_error', 'malformed_response',
            'content_policy', 'blocked_by_network_policy', 'other')),
    ADD CONSTRAINT llm_probe_results_not_run_class CHECK (
        (outcome = 'not_run') = (error_class IS NOT NULL)),
    ADD CONSTRAINT llm_probe_results_not_run_score CHECK (outcome <> 'not_run' OR score = 0);

-- ---------------------------------------------------------------------------------------------
-- Grants: the complete list again (docs/design/stage2.md § 3.9, § 30.2, § 31.2, § 33.9). Runs only when
-- the service roles exist (deploy/postgres/db-roles.sh creates them).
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
            ('llm_call_payloads',            'scanner_app', 'SELECT'),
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
            ('llm_probe_runs',               'scanner_app', 'SELECT, INSERT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('llm_probe_results',            'scanner_app', 'SELECT'),
            ('llm_setup_proposals',          'scanner_app', 'SELECT, INSERT, UPDATE (status, applied_by, applied_at)'),
            ('llm_setup_state',              'scanner_app', 'SELECT, UPDATE'),
            ('project_auto_scans',           'scanner_app', 'SELECT'),
            ('project_profiles',             'scanner_app', 'SELECT'),
            ('project_profile_runs',         'scanner_app', 'SELECT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT, UPDATE (repo_visibility, repo_visibility_checked_at, readiness_seq)'),
            ('github_credentials',           'scanner_worker', 'SELECT'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at, models_list_status, models_list_error, models_listed_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at, price_as_of, param_sources)'),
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
            ('llm_probe_runs',               'scanner_worker', 'SELECT, UPDATE'),
            ('llm_probe_results',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_setup_proposals',          'scanner_worker', 'SELECT, UPDATE'),
            ('llm_setup_state',              'scanner_worker', 'SELECT'),
            ('project_auto_scans',           'scanner_worker', 'SELECT, INSERT'),
            ('project_profiles',             'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_profile_runs',         'scanner_worker', 'SELECT, INSERT, UPDATE')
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
