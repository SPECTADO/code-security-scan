# 0018 — Login throttling and lockout design

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). Decided by Claude during the stage-1
  security review (implementation of the review fixes), not in a prior discussion. Open for the
  user to revise.

## Context
A single failure counter per account lets anyone who knows a username lock the owner out of every
login path, and lets a stolen password be used to brute-force the second factor under the same
budget. Differing answers for unknown and locked names also reveal which accounts exist, and raw
login input (often a mistyped password) must not land in logs.

## Decision
Implemented in `crates/auth/src/throttle.rs` and `crates/auth/src/service.rs`:
1. **Per IP:** `LOGIN_IP_MAX_FAILURES` (default 30) failed attempts of any step within
   `LOGIN_IP_WINDOW_SECS` (900 s) give `429 too_many_requests`, checked before the credential.
2. **Two counters per account**, each locking at every `LOGIN_MAX_FAILURES` (5) failures for
   `LOGIN_LOCKOUT_SECS` (900 s), doubling per further lock up to `LOGIN_MAX_LOCKOUT_SECS`
   (86400 s), answer `423 account_locked`:
   - *password* (`users.failed_login_count`/`locked_until`): wrong passwords at `POST /auth/login`;
   - *factor* (`factor_failed_count`/`factor_locked_until`): failures that need a proven first
     factor or a session (second factor, step-up, password change, passwordless assertion of a
     known credential).
   A completed login resets both; an admin or `scanctl user unlock` clears them.
3. **The password lock blocks only `POST /auth/login`.** A user-verified passkey login, a pending
   second factor and session-bound steps are not blocked by it. The factor lock also blocks the
   password login after a *correct* password.
4. **Shadow lockouts:** a name that does not resolve to an enabled local account (unknown,
   disabled, deleted, non-local) gets a password counter in `login_shadow_lockouts` with the same
   policy, so it answers `401`/`423` like a real account. Every answer of `POST /auth/login`
   costs one argon2 verification (`verify_dummy` where no real hash is checked).
5. **Keyed hashes:** an unknown name is stored (audit actor label, `login_attempts`, shadow key)
   only as `unknown:<hex>`, an HMAC-SHA256 under a subkey of the active master key. The same name
   gives the same label until the active key is rotated.
6. **Passkey starts:** `POST /auth/passkey/start` never fails, so each start is recorded and capped
   per IP by `LOGIN_IP_MAX_PASSKEY_STARTS` (60 per window, `429`), limiting challenge rows an
   anonymous client can create.
Requests without a known client IP skip the per-IP checks (the account lockout still applies).

## Consequences
- Anyone who knows a username can lock that account's *password* login (and, per unknown name, its
  shadow). Passkeys and the second-factor step stay usable; unlock is by waiting, an admin, or
  `scanctl`. This denial-of-service trade-off is accepted to keep the factor counter, which
  protects TOTP, out of an attacker's reach.
- 30 failures from one IP block all logins from it; behind a shared NAT or an unsupported load
  balancer (ADR 0022) this affects every user there.
- Shadow rows exist per attempted name; their number is limited only by the per-IP throttle.
- Rotating the active master key changes the `unknown:` labels.
- Tests: `crates/auth/tests/flows_db.rs` (`locked_and_unknown_accounts_are_indistinguishable`,
  `password_lock_does_not_block_strong_factors`, `second_factor_failures_lock_the_account`,
  `per_ip_throttle_answers_429`), `crates/api/tests/hardening.rs` (`throttling_over_http`).

## Alternatives considered
- One counter per account: simpler, but a username-only attacker blocks everything or the TOTP
  budget is shared with password guesses.
- Lock only existing accounts: reveals which names exist.
- Per-IP limits only: bypassed with many IPs, no protection of a single account.
