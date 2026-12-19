# 0017 — Least-privilege database roles; no service connects as a superuser

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Claude (deployment fix-up of the stage-1 review, finding data-1), following the
  intent already written in the first migration ("production should grant the application role
  only INSERT and SELECT on audit_log"). Open for Ladislav Soukup to revise.

## Context
The official PostgreSQL image makes `POSTGRES_USER` a superuser. Until now `api`, `worker` and
`migrate` all connected as that role (`scanner`), which also owned every table. The audit log's
append-only triggers and the integrity triggers (bootstrap admin, admin memberships, secret
cleanup) then stop only accidents: any SQL injection, compromised dependency or compromised worker
could `SET session_replication_role = replica` and rewrite or delete audit entries, disable
triggers as the owner, or run programs in the database container with `COPY ... TO PROGRAM`.
Stage 2 will analyse untrusted repositories from the worker.

## Decision
1. The image's superuser (`POSTGRES_ADMIN_USER`, default `postgres`) is for administration only.
   The one-shot compose service `db-roles` (`deploy/postgres/db-roles.sh`, postgres image, psql)
   and its twin `db-grants` are the only services that know its password. Both run the same
   idempotent script on every `up`, `db-roles` before `migrate` and `db-grants` after it: it
   creates or updates the roles, their passwords and every privilege, so tables a migration just
   created are covered before `api` and `worker` start.
2. Three NOSUPERUSER login roles:
   - `scanner_owner` owns the database, the `public` schema and all objects; used only by
     `migrate`;
   - `scanner_app` (api, scanctl): DML on the domain tables through default privileges, only
     `SELECT, INSERT` on `audit_log`, nothing on `_sqlx_migrations`, no DDL;
   - `scanner_worker`: `SELECT, INSERT, UPDATE` on `jobs` only (stage 1).
   `PUBLIC` loses `CONNECT`/`TEMP` on the database and everything on the schema.
3. Roles are a deployment concern and are never created by migrations (the migrator cannot create
   roles). Narrowing grants that must hold for tables created later on a fresh install lives in a
   migration that does nothing where the roles do not exist
   (`20261219120000_least_privilege_roles.sql`), for deployments that run migrations without the
   compose services; `db-roles.sh` repeats the same rules on every start. A future append-only or
   worker table needs both.
4. The stage-1 worker gets no master key and no internet access (network `db` only).

## Consequences
- Bypassing the audit log's append-only rule now needs the superuser password, which no
  long-running service has.
- Three more passwords in `.env` (`DB_OWNER_PASSWORD`, `DB_APP_PASSWORD`, `DB_WORKER_PASSWORD`).
- Installs from before the split upgrade in place: `POSTGRES_ADMIN_USER=scanner` plus the
  passwords; `db-roles` moves all objects to `scanner_owner`.
- Running the API with `RUN_MIGRATIONS=true` under `scanner_app` fails by design; migrations run
  as `scanner_owner`.
- Tested by `deploy/tests/test_deploy.py` (fresh install and upgrade of a single-superuser
  install, privileges checked as each role).

## Alternatives considered
- Roles from a `docker-entrypoint-initdb.d` script: runs only when the data directory is first
  created, so neither upgrades of existing installs nor password changes would be applied.
- Roles from a migration: the migrator would need `CREATEROLE`, and role names and passwords
  would end up in the schema history.
