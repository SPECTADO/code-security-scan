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
#   scanner_app     api and scanctl: SELECT/INSERT/UPDATE/DELETE on the domain tables, only
#                   SELECT/INSERT on audit_log (append-only by privilege, not only by trigger), no
#                   access to the migration history, no DDL.
#   scanner_worker  worker: SELECT/INSERT/UPDATE on jobs, nothing else (stage 1).
#
# Tables created by later migrations: default privileges give scanner_app DML on them. A new table
# that must be append-only or worker-readable needs its grants here AND in a migration (see
# migrations/20261219120000_least_privilege_roles.sql).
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

-- Default privileges: what scanner_owner creates later (migrations) ------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO scanner_app;
ALTER DEFAULT PRIVILEGES FOR ROLE scanner_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO scanner_app;

-- Privileges on what exists now (an empty database on the very first run) -----------------------
-- Start from nothing, so a privilege removed here is also removed from an existing install.
SELECT format('REVOKE ALL ON %s FROM PUBLIC, scanner_app, scanner_worker', c.oid::regclass)
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') \gexec

SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO scanner_app', c.oid::regclass)
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
   AND c.relname NOT IN ('audit_log', '_sqlx_migrations') \gexec
SELECT format('GRANT USAGE, SELECT ON SEQUENCE %s TO scanner_app', c.oid::regclass)
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind = 'S' \gexec

-- audit_log is append-only for the application, by privilege (and by trigger).
SELECT 'GRANT SELECT, INSERT ON audit_log TO scanner_app' WHERE to_regclass('public.audit_log') IS NOT NULL \gexec
-- The worker: its one table.
SELECT 'GRANT SELECT, INSERT, UPDATE ON jobs TO scanner_worker' WHERE to_regclass('public.jobs') IS NOT NULL \gexec

COMMIT;

\echo 'db-roles: roles and privileges are up to date'
SQL
