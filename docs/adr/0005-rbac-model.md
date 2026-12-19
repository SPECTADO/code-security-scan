# 0005 — RBAC: global admin/user, per-project reader/resolver, 404 for non-members

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Projects contain vulnerability details that must only be visible to people assigned to them.
Configuration (repository, stage URL, scan settings, credentials) is security-relevant itself.

## Decision
- Global role on `users.role`: `admin` (several allowed) or `user`.
- Per-project membership `project_members(project_id, user_id, level)` with level `reader`
  (read only) or `resolver` (triage findings, comment, assign, trigger rescans and
  re-verification with admin-defined configuration — stage 2+).
- Admins have implicit full access to all projects; they are never stored as members. Adding an
  admin as a member is rejected (`validation_failed`, reason `admin_has_access`); promoting a
  user to admin deletes their memberships in the same transaction.
- Only admins create projects, manage users and memberships, set the repository URL, stage URL
  and scan configuration, and manage credentials.
- For non-members a project does not exist: every `/projects/{id}/…` request answers
  `404 not_found`. Members with an insufficient level get `403 forbidden`.
- Enforcement is backend-only, centralised in `crates/api/src/rbac.rs` (`decide` is a pure,
  unit-tested function; `require_project` must be called by every project-scoped handler).
- The role is re-read from the database on every request; disabling a user revokes sessions.
- Guards: no self-demotion/self-disable/self-delete; the bootstrap (main) admin is always a local
  account and cannot be deleted, disabled or demoted (`bootstrap_admin_protected`); the last
  active admin (enabled, role admin, confirmed TOTP) cannot be removed, demoted, disabled or have
  MFA reset (`last_admin`). Role changes revoke the target's sessions.
- Role changes, creating an admin, password/MFA resets and GitHub token changes need step-up
  re-authentication (ADR 0012).

## Consequences
- Simple model, easy to audit; finer permissions (custom roles) would need a new ADR.
- Project listings are filtered in SQL by membership; no client-side filtering.

## Alternatives considered
- Per-permission ACLs or custom roles: more flexible, unnecessary for one company deployment.
- 403 for non-members: leaks project existence (names, ids).
