# 0004 — Authentication: local accounts, cookie sessions, TOTP, passkeys; OIDC later

- **Status:** Accepted; amended by [0012](0012-step-up-reauth-and-admin-totp.md) (login order,
  admin TOTP at every login, step-up re-authentication)
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The tool holds GitHub tokens, LLM keys and vulnerability data, so accounts are high-value.
The brief requires local accounts with TOTP and passkeys, a main admin that is always local with
mandatory TOTP, and external SSO (OIDC) later.

## Decision
- **Passwords:** argon2id (m = 19 MiB, t = 2, p = 1, PHC strings, rehash on login when parameters
  change); policy 12–256 characters, not the username, not one repeated character.
- **Sessions:** opaque 256-bit random token in a cookie `__Host-css_session`
  (`HttpOnly; Secure; SameSite=Strict; Path=/`); only SHA-256(token) is stored in `sessions`.
  Idle timeout 30 min, absolute 12 h, pending states 10 min. The token is rotated on every state
  change (anti-fixation). Password change, disable, MFA reset revoke sessions.
- **Login state machine:** first factor (password or passwordless passkey) -> optional
  `pending_second_factor` -> optional `pending_password_change` -> optional
  `pending_totp_enrolment` -> `full`. Only `full` sessions reach normal endpoints. The normative
  table is in `docs/api/stage1.md` § Login (ADR 0012).
- **TOTP:** RFC 6238 (SHA1, 6 digits, 30 s, ±1 step), seed encrypted at rest, replay protection
  via the last used step; 10 single-use recovery codes (80 bits each, SHA-256 hashed).
- **Passkeys:** WebAuthn via `webauthn-rs`, user verification required; usable as second factor
  and for passwordless login (discoverable credentials). For users a passkey login counts as two
  factors; for admins it never replaces the TOTP step (ADR 0012).
- **Admins** must have confirmed TOTP and pass it (or a recovery code) at every login; an admin
  without it only gets `pending_totp_enrolment` (ADR 0012).
- **Step-up:** sensitive actions need a re-authentication within 10 minutes on the session
  (ADR 0012).
  Users may enable TOTP voluntarily (`MFA_REQUIRED_FOR_USERS` can enforce it).
- **Main admin:** created by `scanctl bootstrap-admin` or via `POST /setup` with a one-time
  token from `scanctl setup-token`; always local (`is_bootstrap_admin`, DB CHECK); it cannot be deleted, disabled or demoted.
- **Throttling:** per-IP failure window (`429`) and per-account lockout with doubling duration
  (`423`); second-factor failures count; unknown usernames are indistinguishable.
- **CSRF:** `SameSite=Strict` + exact `Origin` check + custom header
  `x-requested-with: code-security-scan` on every state-changing request; `Origin` check on the
  WebSocket handshake.
- **OIDC** (stage 4): only an extension point now — `auth::oidc::IdentityProvider`,
  `users.auth_source` and `users.external_subject`.
- All auth events go to the audit log.

## Consequences
- No tokens in JavaScript-accessible storage; XSS cannot exfiltrate the session.
- Server-side sessions allow instant revocation at the cost of one indexed lookup per request.
- Local development over plain HTTP needs `COOKIE_SECURE=false` (cookie name loses `__Host-`).

## Alternatives considered
- JWT access/refresh tokens: harder revocation, tokens readable by scripts or extra machinery.
- Double-submit CSRF tokens: unnecessary with same-origin + SameSite=Strict + custom header.
