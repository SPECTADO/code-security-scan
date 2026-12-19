# 0019 — The bootstrap admin is recovered only through the CLI

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). Decided by Claude during the stage-1
  security review, not in a prior discussion. Open for the user to revise.

## Context
ADR 0012 protects the bootstrap (main) admin from delete, disable and demotion. Another admin
could still use `reset-password` or `reset-mfa` on it over HTTP and so take over the most
privileged account with only an admin session plus step-up.

## Decision
- `POST /users/{id}/reset-password` and `POST /users/{id}/reset-mfa` answer
  `409 bootstrap_admin_protected` when the target is the bootstrap admin
  (`crates/auth/src/service.rs`).
- Recovery of that account is `scanctl user reset-mfa <username> --operator <name>`
  (`crates/auth/src/service/bootstrap.rs`), which needs shell access to the `api` container,
  revokes the user's sessions, may act on the last active admin, and writes a `user.mfa.reset`
  audit entry with actor kind `cli`. There is no `scanctl` command that sets a password; the
  bootstrap admin changes its own password through `/me/password`, and `scanctl user unlock`
  clears a lockout.
- The bootstrap admin can still reset other admins.
- Test: `bootstrap_admin_cannot_be_reset_over_http` in `crates/api/tests/hardening.rs`.

## Consequences
- A compromised or malicious second admin cannot lock out or impersonate the main admin over HTTP.
- A forgotten bootstrap password with no working session cannot be recovered by a command today;
  a `scanctl` password reset is a possible follow-up.
- Operations needing the main admin's recovery require host/container access, by design.

## Alternatives considered
- Allow reset by another admin with step-up: convenient, but makes any admin equal to the main one.
- Require two admins to approve: more machinery than stage 1 warrants.
