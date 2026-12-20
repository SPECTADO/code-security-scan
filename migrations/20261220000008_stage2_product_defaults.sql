-- Stage 2: product choices of 2026-12-19 (ADR 0038 D9 and D12) and public repositories without a
-- token (ADR 0039); docs/design/stage2.md § 3.1, § 3.3, § 3.4, § 3.6, § 3.9, § 7.6a, § 7.8.
--
-- * secrets.purpose gains 'registry_token' (a private package registry token, D9);
-- * project_registries: per-project private npm registries and Go module proxies (D9);
-- * project_scan_configs.submodules: fetch policy for git submodules (D12);
-- * projects.repo_visibility / repo_visibility_checked_at: what an anonymous request to GitHub
--   said about the repository (ADR 0039); a check job is enqueued for every existing project;
-- * scans.error_code: typed reason of a failed scan (ADR 0039: a repository that turned private);
-- * scan_submodules: every submodule a scan saw and what happened to it (D12, "not scanned");
-- * findings.submodule_path: the submodule a finding's file belongs to (D12);
-- * grants: the complete list again (identical in deploy/postgres/db-roles.sh), now with the new
--   tables, the worker's column grant on projects and the worker's RLS policy on secrets
--   extended to 'registry_token'.

-- ---------------------------------------------------------------------------------------------
-- secrets: new purpose
-- ---------------------------------------------------------------------------------------------

ALTER TABLE secrets DROP CONSTRAINT secrets_purpose_check;
ALTER TABLE secrets ADD CONSTRAINT secrets_purpose_check
    CHECK (purpose IN ('totp_seed', 'github_token', 'llm_api_key', 'registry_token'));

-- ---------------------------------------------------------------------------------------------
-- project_registries (D9): written by the API (admin + step-up), read by the worker, which
-- decrypts the token for the install step of a scan only (§ 7.8).
-- ---------------------------------------------------------------------------------------------

CREATE TABLE project_registries (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('npm', 'go_proxy')),
    -- Canonical https URL (net_policy::validate_base_url without private networks); its host is
    -- added to the egress allow-list of the install step.
    url              text        NOT NULL CHECK (char_length(url) BETWEEN 9 AND 2048 AND url LIKE 'https://%'),
    -- npm: the package scope ('@acme'); NULL = every package comes from this registry.
    -- go_proxy: the module path pattern served by the proxy (GONOSUMDB), required.
    scope            text        NULL,
    token_secret_id  uuid        NULL UNIQUE REFERENCES secrets (id) ON DELETE RESTRICT,
    token_hint       text        NULL CHECK (char_length(token_hint) <= 8),
    created_by       uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_by       uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT project_registries_token_hint CHECK ((token_secret_id IS NULL) = (token_hint IS NULL)),
    CONSTRAINT project_registries_scope CHECK (
        (kind = 'npm' AND (scope IS NULL OR scope ~ '^@[a-z0-9][a-z0-9._-]{0,213}$'))
        OR (kind = 'go_proxy' AND scope IS NOT NULL AND scope ~ '^[A-Za-z0-9][A-Za-z0-9._~/*-]{0,254}$')),
    CONSTRAINT project_registries_uq UNIQUE NULLS NOT DISTINCT (project_id, kind, scope)
);
CREATE INDEX project_registries_project_idx ON project_registries (project_id, kind);
CREATE TRIGGER project_registries_updated_at BEFORE UPDATE ON project_registries
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- No orphaned secrets (the rule of llm_connectors): deleting a registry, re-pointing it to another
-- token or clearing its token deletes the old secret in the same transaction.
CREATE FUNCTION project_registries_delete_secret() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.token_secret_id IS NOT NULL THEN
            DELETE FROM secrets WHERE id = OLD.token_secret_id;
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.token_secret_id IS NOT NULL AND NEW.token_secret_id IS DISTINCT FROM OLD.token_secret_id THEN
        DELETE FROM secrets WHERE id = OLD.token_secret_id;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER project_registries_secret_cleanup
    AFTER DELETE OR UPDATE OF token_secret_id ON project_registries
    FOR EACH ROW EXECUTE FUNCTION project_registries_delete_secret();

-- ---------------------------------------------------------------------------------------------
-- project_scan_configs: git submodules (D12). 'list' = do not fetch, list every submodule among
-- the parts not scanned (default); 'fetch_github' = fetch submodules hosted on github.com with
-- the project's credential (or anonymously), list the rest.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE project_scan_configs
    ADD COLUMN submodules text NOT NULL DEFAULT 'list' CHECK (submodules IN ('list', 'fetch_github'));

-- ---------------------------------------------------------------------------------------------
-- projects: repository visibility (ADR 0039). Written by the worker's github.repo_visibility job
-- (column grant below); the API resets it to 'unknown' when repo_url changes.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE projects
    ADD COLUMN repo_visibility text NOT NULL DEFAULT 'unknown'
        CHECK (repo_visibility IN ('unknown', 'public', 'private_or_missing')),
    ADD COLUMN repo_visibility_checked_at timestamptz NULL,
    ADD CONSTRAINT projects_repo_visibility_checked
        CHECK (repo_visibility = 'unknown' OR repo_visibility_checked_at IS NOT NULL);

-- Existing GitHub projects are checked once the worker runs (same job the API enqueues).
INSERT INTO jobs (queue, kind, payload, max_attempts, dedupe_key)
SELECT 'default', 'github.repo_visibility', jsonb_build_object('project_id', p.id), 6,
       'github.repo_visibility:' || p.id
  FROM projects p
 WHERE p.archived_at IS NULL AND p.source_kind = 'github'
ON CONFLICT DO NOTHING;

-- ---------------------------------------------------------------------------------------------
-- scans: typed failure reason (shown translated in the UI; `error` stays the short English text).
-- ---------------------------------------------------------------------------------------------

ALTER TABLE scans
    ADD COLUMN error_code text NULL CHECK (error_code IN (
        'repository_not_public', 'repository_visibility_unknown', 'repository_not_accessible',
        'repository_too_large', 'clone_failed', 'index_failed', 'no_usable_models', 'internal')),
    ADD CONSTRAINT scans_error_code_failed CHECK (error_code IS NULL OR status = 'failed');

-- ---------------------------------------------------------------------------------------------
-- scan_submodules (D12): one row per submodule named by the scanned commit. Only the host of the
-- URL is stored (a URL in .gitmodules may carry credentials); repo is owner/name for github.com.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_submodules (
    scan_id     uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    path        text NOT NULL CHECK (octet_length(path) BETWEEN 1 AND 1024),
    url_host    text NULL CHECK (char_length(url_host) <= 255),
    repo        text NULL CHECK (char_length(repo) <= 201),
    commit_sha  text NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    status      text NOT NULL CHECK (status IN ('fetched', 'not_fetched', 'other_host', 'not_accessible',
                                                'fetch_failed', 'nested', 'too_large')),
    PRIMARY KEY (scan_id, path)
);

-- ---------------------------------------------------------------------------------------------
-- findings: the submodule (path inside the repository) a finding's file belongs to (D12).
-- ---------------------------------------------------------------------------------------------

ALTER TABLE findings
    ADD COLUMN submodule_path text NULL CHECK (octet_length(submodule_path) BETWEEN 1 AND 1024);

-- ---------------------------------------------------------------------------------------------
-- Grants (complete list, identical in deploy/postgres/db-roles.sh) and RLS on secrets.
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
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT, UPDATE (repo_visibility, repo_visibility_checked_at)'),
            ('github_credentials',           'scanner_worker', 'SELECT'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at)'),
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
            ('threat_model_change_requests', 'scanner_worker', 'SELECT, UPDATE (status)')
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
