# 0012 — Step-up re-authentication; admins pass TOTP at every login

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). Points 1 and 2 below were decided
  by Claude during implementation as the stricter reading of the brief ("the main admin is
  always a local account with mandatory OTP"; accounts are high-value). They are open for the
  user to relax.

## Context
The tool holds GitHub tokens, LLM keys and vulnerability data. A stolen or unattended `full`
session (12 h absolute lifetime) should not be enough to take over an account permanently (add a
passkey, disable TOTP, print new recovery codes) or to escalate inside the deployment (create an
admin, reset another user's credentials, swap a GitHub token). ADR 0004 also let a passkey alone
give an admin a full session, which contradicts "mandatory OTP" for the main admin.

## Decision
1. **Step-up re-authentication.** The session stores `reauthenticated_at`, set when the session
   reaches `full` and by `POST /auth/reauth` (password or TOTP code) or
   `POST /auth/reauth/passkey/start|finish` (passkey with user verification). Recovery codes do
   not count. Sensitive actions need it within the last **10 minutes**, otherwise
   `403 reauthentication_required`:
   - own account: passkey register/rename/delete, TOTP disable, recovery-code regenerate
     (password change keeps its `current_password` proof and sets the time);
   - admin: creating a user with role admin, changing a role, disabling or deleting an admin,
     reset-password, reset-mfa, creating a GitHub credential, replacing its token, deleting it.

   The former inline proof (`current_password` + `totp_code` in the body of TOTP disable and
   recovery-code regenerate) is removed; one mechanism covers all sensitive actions. A successful
   re-authentication rotates the session token. Failures are throttled and count toward the
   account lockout.
2. **Admins pass TOTP at every login.** Every account with role admin must have confirmed TOTP
   (otherwise `pending_totp_enrolment`) and must complete a TOTP step (or use one of its recovery
   codes, the TOTP backup) at every login. A passkey is never an admin's second factor, and a
   passwordless passkey login only replaces the admin's password: it leads to
   `pending_second_factor` with `totp`/`recovery_code`, never directly to `full`. For users a
   user-verified passwordless passkey still yields a full session.
3. **Order of pending states:** second factor -> password change -> TOTP enrolment. The second
   factor moved before the password change so that a leaked temporary password alone never
   permits a write.
4. **Admin integrity:** the bootstrap admin cannot be deleted, disabled or demoted
   (`409 bootstrap_admin_protected`); the last active admin (enabled, role admin, confirmed TOTP)
   cannot be removed (`409 last_admin`); a role change revokes the target's sessions.

The normative login table and endpoint list are in `docs/api/stage1.md` (§ Login, § Step-up
re-authentication).

## Consequences
- The UI needs one re-authentication dialog (password / TOTP / passkey) that is shown on
  `403 reauthentication_required` and then retries the original request.
- Admins cannot log in with a passkey alone; losing the TOTP device and all recovery codes needs
  `scanctl reset-mfa` (or another admin's `reset-mfa`).
- One extra indexed lookup (`sessions.reauthenticated_at`) on sensitive requests only.
- Needs a new migration adding `sessions.reauthenticated_at timestamptz NULL`.

## Alternatives considered
- Inline proof in each sensitive request body: duplicated in every DTO, awkward for WebAuthn
  (a ceremony per action) and for admin actions.
- No step-up, rely on session lifetime: a hijacked session could plant a passkey and persist.
- Passkey as an admin second factor (or as full admin login): phishing-resistant and convenient,
  but contradicts the brief's "mandatory OTP" for the main admin; can be relaxed by the user.
- Recovery codes not accepted for admins: stricter, but turns a lost phone into a CLI-only
  recovery for every admin.

## Addendum 2026-12-19 (stage-1 security review)
Decided by Claude during implementation of the review fixes; open for Ladislav Soukup to revise.
- **Voluntary TOTP enrolment needs step-up.** `POST /me/totp/enrol` and `POST /me/totp/verify` on a
  `full` session now require `reauthenticated_at` within the 10-minute window
  (`403 reauthentication_required`). Otherwise a stolen or stale session of a user without TOTP
  could enrol an attacker's authenticator, take the recovery codes and pass `/auth/reauth` with
  it. The mandatory enrolment in `pending_totp_enrolment` follows a fresh login and is exempt.
  Test: `voluntary_totp_enrolment_needs_step_up` (`crates/api/tests/hardening.rs`).
- **Bootstrap admin recovery:** the "(or another admin's `reset-mfa`)" remark above no longer holds
  for the bootstrap admin; see ADR 0019.
