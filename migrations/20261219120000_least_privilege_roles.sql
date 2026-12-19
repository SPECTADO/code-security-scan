-- Least-privilege database roles (docs/deployment.md, "Database roles").
--
-- The roles themselves are created by the deployment (deploy/postgres/db-roles.sh, the one-shot
-- `db-roles` service of docker-compose.yml), never by a migration: migrations run as
-- scanner_owner, which cannot create roles. Where the roles do not exist (tests, a single-role
-- development database) this migration changes nothing.
--
-- On a fresh install db-roles.sh runs before the first migration, when no table exists yet; its
-- default privileges then give scanner_app SELECT/INSERT/UPDATE/DELETE on every table a migration
-- creates. This migration narrows that for the tables the defaults must not cover, and gives the
-- worker its table. db-roles.sh applies the same rules on every start, so both stay in step: a
-- later migration that adds an append-only or worker table must update both.

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_app') THEN
        -- audit_log is append-only by privilege as well as by trigger: a compromised application
        -- role can add entries but never change or remove them.
        REVOKE ALL ON audit_log FROM scanner_app;
        GRANT SELECT, INSERT ON audit_log TO scanner_app;
        -- The migration history belongs to `migrate` alone.
        IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
            REVOKE ALL ON _sqlx_migrations FROM scanner_app;
        END IF;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_worker') THEN
        GRANT SELECT, INSERT, UPDATE ON jobs TO scanner_worker;
    END IF;
END
$$;
