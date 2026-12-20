-- Stage 2 database privileges (docs/design/stage2.md § 3.9, ADR 0017, ADR 0036).
--
-- deploy/postgres/db-roles.sh applies exactly the same grants on every start (the GRANT list
-- below is the same VALUES list as in the script; crates/core/tests/privileges.rs checks that the
-- two copies are identical and that each role ends with exactly the privileges of
-- deploy/tests/expected_privileges.json). This migration covers deployments without the compose
-- helpers and fresh installs before the first db-grants run.
--
-- From this migration on, every privilege is granted by table name:
-- * the default privileges that gave scanner_app DML on every new table are dropped, so a table
--   added by a later migration has no grants until that migration (and db-roles.sh) name it;
-- * every table starts from "no privileges" (REVOKE ALL), then gets its explicit grants;
-- * no sequence grants: identity columns need none.
--
-- Row-level security on `secrets`: scanner_app sees every row; scanner_worker only
-- `github_token` and `llm_api_key` rows, so the worker, which holds the master key in stage 2,
-- cannot read TOTP seed ciphertexts. The owner (scanner_owner, migrations) is unaffected
-- (no FORCE). RLS is enabled unconditionally: a non-owner role without a policy sees no rows.
--
-- Where the roles do not exist (tests, a single-role development database) only RLS is enabled.

ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
    stmt text;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_app')
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_worker') THEN
        RETURN;
    END IF;

    -- New tables get grants only by name.
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_owner')
       AND (current_user = 'scanner_owner'
            OR (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)) THEN
        ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
            REVOKE ALL ON TABLES FROM scanner_app, scanner_worker;
        ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
            REVOKE ALL ON SEQUENCES FROM scanner_app, scanner_worker;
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
            ('scan_schedules',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scans',                        'scanner_app', 'SELECT, INSERT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('scan_phases',                  'scanner_app', 'SELECT'),
            ('scan_tasks',                   'scanner_app', 'SELECT'),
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
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT'),
            ('github_credentials',           'scanner_worker', 'SELECT'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at)'),
            ('agent_group_configs',          'scanner_worker', 'SELECT'),
            ('scan_settings',                'scanner_worker', 'SELECT'),
            ('project_scan_configs',         'scanner_worker', 'SELECT'),
            ('scan_schedules',               'scanner_worker', 'SELECT, UPDATE (next_run_at, last_run_at, last_scan_id)'),
            ('scans',                        'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('scan_phases',                  'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_tasks',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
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
            ('threat_model_change_requests', 'scanner_worker', 'SELECT, UPDATE (status)')
          ) AS g (tbl, role, privileges)
         WHERE to_regclass(format('public.%I', g.tbl)) IS NOT NULL
    LOOP
        EXECUTE stmt;
    END LOOP;
    -- END GRANTS

    -- Row-level security on secrets.
    DROP POLICY IF EXISTS secrets_app ON secrets;
    DROP POLICY IF EXISTS secrets_worker ON secrets;
    CREATE POLICY secrets_app ON secrets FOR ALL TO scanner_app USING (true) WITH CHECK (true);
    CREATE POLICY secrets_worker ON secrets FOR SELECT TO scanner_worker
        USING (purpose IN ('github_token', 'llm_api_key'));
END
$$;
