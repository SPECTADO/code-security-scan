#!/bin/sh
# Least-privilege PostgreSQL roles for Code Security Scan (docs/deployment.md, "Database roles").
#
# Run by the one-shot `db-roles` (before `migrate`) and `db-grants` (after it) services of
# docker-compose.yml on every `up`,
# connected as the image's superuser (libpq variables PGHOST, PGUSER, PGPASSWORD, PGDATABASE).
# Idempotent: it creates missing roles, (re)sets their attributes and passwords, and (re)applies
# every privilege, so it also upgrades an install made before the role split, where one superuser
# role owned and used everything.
#
#   scanner_owner   owns the database, the schema and every object in it; used only by `migrate`.
#                   NOSUPERUSER: it cannot bypass triggers with session_replication_role, read
#                   server files or run programs (COPY ... PROGRAM).
#   scanner_app     api and scanctl: DML on accounts, projects and configuration; read-only or
#                   append-only on what the worker produces (scans, index, findings history);
#                   SELECT/INSERT on audit_log (append-only by privilege, not only by trigger); no
#                   access to the migration history, no DDL.
#   scanner_worker  worker: reads configuration, projects and its secrets (row-level security on
#                   `secrets`: only github_token, llm_api_key and registry_token rows), writes
#                   scans, index data and findings, inserts into audit_log; nothing on users,
#                   sessions or credentials.
#
# Every table gets its privileges by name, here AND in a migration (ADR 0017; since stage 2
# the latest migration with a GRANT list, migrations/20261223000022_llm_activity_and_shared_limits.sql,
# holds the same list, and
# crates/core/tests/privileges.rs checks that both copies are identical). There are no default
# privileges: a table added by a later migration is inaccessible until both name it.
#
# Required environment: DB_OWNER_PASSWORD, DB_APP_PASSWORD, DB_WORKER_PASSWORD.
set -eu

: "${DB_OWNER_PASSWORD:?DB_OWNER_PASSWORD is not set}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD is not set}"
: "${DB_WORKER_PASSWORD:?DB_WORKER_PASSWORD is not set}"

# Wait for the server (the compose health check already did; this covers manual runs).
i=0
until pg_isready -q; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || { echo "db-roles: PostgreSQL is not reachable" >&2; exit 1; }
  sleep 1
done

# Passwords travel as psql variables (:'name' quotes them as SQL literals), never through the
# shell into SQL text. The script itself is a quoted heredoc: no shell expansion inside.
psql -X -q -v ON_ERROR_STOP=1 \
  -v owner_pw="$DB_OWNER_PASSWORD" \
  -v app_pw="$DB_APP_PASSWORD" \
  -v worker_pw="$DB_WORKER_PASSWORD" <<'SQL'
SELECT rolsuper AS am_superuser FROM pg_roles WHERE rolname = current_user \gset
\if :am_superuser
\else
  \echo 'db-roles: must run as a superuser (POSTGRES_ADMIN_USER)'
  SELECT 1/0;
\endif

BEGIN;

-- Roles ----------------------------------------------------------------------------------------
SELECT format('CREATE ROLE %I', r)
  FROM unnest(ARRAY['scanner_owner', 'scanner_app', 'scanner_worker']) AS r
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) \gexec

ALTER ROLE scanner_owner  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD :'owner_pw';
ALTER ROLE scanner_app    LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD :'app_pw';
ALTER ROLE scanner_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD :'worker_pw';

-- No role memberships besides what an administrator adds on purpose: in particular none of the
-- three may be a member of a superuser-equivalent predefined role.
SELECT format('REVOKE %I FROM %I', g.rolname, m.rolname)
  FROM pg_auth_members am
  JOIN pg_roles g ON g.oid = am.roleid
  JOIN pg_roles m ON m.oid = am.member
 WHERE m.rolname IN ('scanner_owner', 'scanner_app', 'scanner_worker') \gexec

-- Database and schema ----------------------------------------------------------------------------
SELECT format('ALTER DATABASE %I OWNER TO scanner_owner', current_database()) \gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO scanner_owner, scanner_app, scanner_worker', current_database()) \gexec

ALTER SCHEMA public OWNER TO scanner_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO scanner_app, scanner_worker;

-- Objects of an older install (owned by the former superuser) move to scanner_owner. Sequences
-- that belong to a column (serial / identity) follow their table.
SELECT format('ALTER %s %s OWNER TO scanner_owner',
              CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW'
                             WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'f' THEN 'FOREIGN TABLE'
                             ELSE 'TABLE' END,
              c.oid::regclass)
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public'
   AND c.relowner <> 'scanner_owner'::regrole
   AND (c.relkind IN ('r', 'p', 'v', 'm', 'f')
        OR (c.relkind = 'S' AND NOT EXISTS (
              SELECT FROM pg_depend d
               WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                 AND d.deptype IN ('a', 'i')))) \gexec

SELECT format('ALTER %s %s OWNER TO scanner_owner',
              CASE p.prokind WHEN 'p' THEN 'PROCEDURE' WHEN 'a' THEN 'AGGREGATE' ELSE 'FUNCTION' END,
              p.oid::regprocedure)
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public' AND p.proowner <> 'scanner_owner'::regrole \gexec

SELECT format('ALTER %s %s OWNER TO scanner_owner',
              CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, t.oid::regtype)
  FROM pg_type t
  JOIN pg_namespace n ON n.oid = t.typnamespace
 WHERE n.nspname = 'public' AND t.typowner <> 'scanner_owner'::regrole
   AND t.typtype IN ('e', 'd', 'r', 'm') \gexec

-- Default privileges -----------------------------------------------------------------------------
-- None: since stage 2 every table gets its grants by name (below and in the migration that
-- creates it), so a new table is inaccessible to the services until both name it. Removes the
-- stage-1 defaults ("DML for scanner_app on every new table") from an existing install.
ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
  REVOKE ALL ON TABLES FROM scanner_app, scanner_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM scanner_app, scanner_worker;

-- Privileges on what exists now (an empty database on the very first run) -----------------------
-- Start from nothing, so a privilege removed here is also removed from an existing install.
-- No sequence grants: identity columns need none.
SELECT format('REVOKE ALL ON %s FROM PUBLIC, scanner_app, scanner_worker', c.oid::regclass)
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') \gexec

-- The grants of docs/design/stage2.md § 3.9, by table name. Tables that do not exist yet (first
-- run, before the migrations) are skipped; db-grants applies them after the migrations.
CREATE TEMP TABLE css_grants (tbl text, role text, privileges text) ON COMMIT DROP;
-- BEGIN GRANTS (identical in migrations/20261223000022_llm_activity_and_shared_limits.sql)
INSERT INTO css_grants (tbl, role, privileges) VALUES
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
  ('llm_call_leases',              'scanner_app', 'SELECT'),
  ('llm_model_slots',              'scanner_app', 'SELECT'),
  ('llm_connector_holds',          'scanner_app', 'SELECT'),
  ('scan_llm_waits',               'scanner_app', 'SELECT'),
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
  ('llm_assignment_removals',      'scanner_worker', 'SELECT, INSERT'),
  ('llm_call_leases',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
  ('llm_model_slots',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
  ('llm_connector_holds',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
  ('scan_llm_waits',               'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE');
-- END GRANTS
SELECT format('GRANT %s ON %I TO %I', g.privileges, g.tbl, g.role)
  FROM css_grants g
 WHERE to_regclass(format('public.%I', g.tbl)) IS NOT NULL
   -- A column-level grant may name a column that a pending migration adds to an existing table
   -- (an upgrade): skip the row now, db-grants applies it after the migrations.
   AND NOT EXISTS (
     SELECT 1
       FROM regexp_matches(g.privileges, '\(([^)]*)\)', 'g') AS m,
            unnest(string_to_array(m[1], ',')) AS col
      WHERE NOT EXISTS (
        SELECT 1 FROM pg_attribute a
         WHERE a.attrelid = to_regclass(format('public.%I', g.tbl))
           AND a.attname = btrim(col) AND NOT a.attisdropped)) \gexec

-- Row-level security on secrets: the worker reads only the credentials scans need, never TOTP
-- seeds. The owner is unaffected (no FORCE).
SELECT 'ALTER TABLE secrets ENABLE ROW LEVEL SECURITY' WHERE to_regclass('public.secrets') IS NOT NULL \gexec
SELECT 'DROP POLICY IF EXISTS secrets_app ON secrets' WHERE to_regclass('public.secrets') IS NOT NULL \gexec
SELECT 'DROP POLICY IF EXISTS secrets_worker ON secrets' WHERE to_regclass('public.secrets') IS NOT NULL \gexec
SELECT 'CREATE POLICY secrets_app ON secrets FOR ALL TO scanner_app USING (true) WITH CHECK (true)'
 WHERE to_regclass('public.secrets') IS NOT NULL \gexec
SELECT 'CREATE POLICY secrets_worker ON secrets FOR SELECT TO scanner_worker USING (purpose IN (''github_token'', ''llm_api_key'', ''registry_token''))'
 WHERE to_regclass('public.secrets') IS NOT NULL \gexec

-- A table this script does not name has no grants at all: say so (a newer migration than this
-- script, or a table someone added by hand).
SELECT count(*) > 0 AS has_unlisted,
       coalesce(string_agg(c.relname, ', ' ORDER BY c.relname), '') AS unlisted
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
   AND c.relname <> '_sqlx_migrations'
   AND c.relname NOT IN (SELECT tbl FROM css_grants) \gset
\if :has_unlisted
  \echo 'db-roles: WARNING: no privileges granted on' :unlisted
\endif

COMMIT;

\echo 'db-roles: roles and privileges are up to date'
SQL
