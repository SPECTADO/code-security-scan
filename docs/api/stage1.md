# REST API contract — stage 1

Status: contract for stage 1 ("Foundation and prototype"). Every DTO below is mirrored in
`crates/api-types` (module in brackets). When this document and the crate disagree, fix both in
the same change.

> **Transport change (decided 2026-12-19, ADR 0024; implemented 2026-12-19).** The endpoints
> marked **WS only** below are served only as WebSocket methods; their REST routes answer
> `404 not_found`. Only the session flows, `GET /me`, health and the new `GET /config` stay REST.
> The mapping, envelope and lifecycle are in [`ws-protocol.md`](ws-protocol.md). The rules of each
> operation in this document (access, validation, errors, audit, integrity) stay normative; for a
> WS-only operation, path ids and query parameters move into the method's `params`.

## Conventions

- **Base path:** `/api/v1`. The reverse proxy serves `/api/*` from the API service and everything
  else from the frontend, so the browser sees a single origin.
- **Format:** JSON (`content-type: application/json`), UTF-8. Field names `snake_case`; enum values
  `snake_case` strings. Timestamps RFC 3339 (`2026-12-18T10:00:00Z`). IDs are UUIDs, except audit
  entries (`i64`).
- **PATCH semantics:** an absent field is left unchanged. Fields documented as "nullable" can be
  cleared with an explicit `null`.
- **Pagination:** offset (`?page=1&per_page=50`, `per_page` max 200) returning
  `Page<T> = {items, page, per_page, total}` [common]; the audit log uses keyset pagination.
- **Auth:** session cookie `__Host-css_session` (or `css_session` when `COOKIE_SECURE=false`),
  `HttpOnly; Secure; SameSite=Strict; Path=/`, no `Max-Age` (expiry is enforced server-side).
  Clients never read or send tokens explicitly; `fetch` must use `credentials: "same-origin"`.
- **CSRF:** every `POST/PUT/PATCH/DELETE` must send `Origin: <PUBLIC_ORIGIN>` (browsers do this
  automatically) **and** `x-requested-with: code-security-scan`. Otherwise
  `403 csrf_rejected`. The WebSocket handshake must carry a matching `Origin`.
- **Request id:** every response has `x-request-id` (generated unless the proxy sent one). The
  bundled proxy always sends its own UUID and drops a client-supplied value, so a client cannot
  choose the id that logs and the audit log record. The API itself keeps an incoming
  `x-request-id` only if it is 1–64 characters of `[A-Za-z0-9._-]` and otherwise generates a
  UUID (defence in depth, e.g. without the bundled proxy). The same id appears in the error
  envelope and the audit log.
- **Caching:** every API response has `cache-control: no-store`, including `408` and `413`.
- **Text input:** U+0000 (NUL) is refused in every JSON string and query value with
  `400 bad_request` (PostgreSQL cannot store it).
- **Limits:** request body at most `REQUEST_BODY_LIMIT_BYTES` (default 1 MiB, else
  `413 payload_too_large`); a request must complete within `REQUEST_TIMEOUT_SECS` (default 30,
  else `408 request_timeout`).

### Error envelope [error]

```json
{
  "error": {
    "code": "validation_failed",
    "message": "validation failed",
    "fields": [{ "field": "username", "reason": "invalid_format" }],
    "retry_after_seconds": 30,
    "request_id": "…"
  }
}
```

`fields`, `retry_after_seconds` and `request_id` are omitted when empty. Clients switch on `code`
only; `message` is English for developers. `429` and `423` also set the `Retry-After` header.

| code | HTTP | meaning |
|---|---|---|
| `bad_request` | 400 | malformed JSON, bad query parameter, NUL character in any string |
| `unknown_method` | 400 | WebSocket request whose `method` is not in the catalogue (`ws-protocol.md`) |
| `validation_failed` | 400 | see `fields[].reason` (`required`, `invalid_format`, `too_long`, `taken`, `not_found` (a referenced id such as `github_credential_id` does not exist), `admin_has_access`, `not_available`, …) |
| `password_policy` | 400 | new password rejected (`too_short`, `too_long`, `same_as_username`, `too_simple`) |
| `unauthenticated` | 401 | no/expired/revoked session |
| `invalid_credentials` | 401 | wrong username or password (never says which) |
| `invalid_totp` | 401 | wrong or replayed TOTP code |
| `invalid_recovery_code` | 401 | unknown or used recovery code |
| `passkey_failed` | 401 | WebAuthn verification failed or challenge expired |
| `invalid_setup_token` | 401 | setup token missing, wrong, expired or used |
| `forbidden` | 403 | authenticated but not allowed |
| `second_factor_required` | 403 | session is `pending_second_factor` |
| `totp_enrolment_required` | 403 | session is `pending_totp_enrolment` |
| `password_change_required` | 403 | session is `pending_password_change` |
| `csrf_rejected` | 403 | missing/foreign `Origin` or missing client header |
| `reauthentication_required` | 403 | sensitive action; no re-authentication on this session in the last 10 min (see § Step-up re-authentication) |
| `tls_required` | 403 | the request did not arrive over TLS (`X-Forwarded-Proto: https` missing) while `ALLOW_UNSECURE_WEB` is off; not for `/health` and `/config` (`ws-protocol.md` § 9) |
| `not_found` | 404 | resource missing **or invisible to the caller** |
| `request_timeout` | 408 | the request did not complete within `REQUEST_TIMEOUT_SECS` |
| `conflict` | 409 | uniqueness or state conflict |
| `setup_already_completed` | 409 | an admin exists; setup is closed |
| `last_admin` | 409 | would leave no active admin (enabled, not deleted, role `admin`, confirmed TOTP) |
| `bootstrap_admin_protected` | 409 | the bootstrap (main) admin cannot be deleted, disabled, demoted, or have its password or MFA reset by another admin |
| `payload_too_large` | 413 | request body larger than `REQUEST_BODY_LIMIT_BYTES` |
| `account_locked` | 423 | too many failures; wait `retry_after_seconds` |
| `too_many_requests` | 429 | per-IP throttling |
| `internal` | 500 | server fault (details only in logs) |
| `not_implemented` | 501 | never returned by a stage-1 method; stage-2 methods return it after their access guard until their work package implements them (`docs/design/stage2.md` § 29) |
| `service_unavailable` | 503 | database unavailable |

### Who may call (column "Access")

| label | meaning |
|---|---|
| public | no session needed |
| pending-2fa | session in state `pending_second_factor` |
| pwchange | session in `pending_password_change` or `full` |
| enrol | session in `pending_totp_enrolment` or `full` |
| enrol, +reauth if full | `enrol`; a `full` session must also have been re-authenticated within the last 10 min (else `403 reauthentication_required`) |
| any-session | any live session |
| user | `full` session, any role |
| member | `full` session, admin or member of the project (others: `404`) |
| admin | `full` session, global role `admin` (others: `403`) |
| user+reauth | `user`, and the session was re-authenticated within the last 10 min (else `403 reauthentication_required`) |
| admin+reauth | `admin`, and re-authenticated within the last 10 min (role check first: non-admins get `403 forbidden`) |
| admin, +reauth if … | `admin`; additionally `+reauth` when the stated condition holds |

Unless stated otherwise, every authenticated endpoint can also return `401 unauthenticated`,
the pending-state `403`s, `403 csrf_rejected` (writes) and `5xx`.

---

## Health

### `GET /health` — public [common]
`200 HealthResponse` `{"status":"ok"|"degraded","version":"0.1.0","database":true}`

### `GET /config` — public [config]
`200 PublicConfig` `{"insecure_transport_allowed":false,"supported_locales":["en","cs"],
"ws_path":"/api/v1/ws","ws_protocol":"css.v1","reauth_window_secs":600,
"llm_localhost_is_docker_host":false}`. Exempt from the TLS check like `/health`; see
[`ws-protocol.md`](ws-protocol.md) § 9 (the last field: ADR 0056).

## Setup (first admin)

The main admin can be created in two ways:
1. CLI: `scanctl bootstrap-admin --username admin --display-name "Admin"` (password on stdin);
2. Web: `scanctl setup-token` prints a one-time token (default 60 min), then `POST /setup`.

Either way the admin is a local account (`is_bootstrap_admin = true`) and must enrol TOTP before
getting a full session. The bootstrap admin is always local, always role `admin`, and can never be
deleted, disabled or demoted (`409 bootstrap_admin_protected`).

### `GET /setup/status` — public [setup]
`200 SetupStatusResponse` `{"initialized": false, "supported_locales": ["en","cs"]}`

### `POST /setup` — public [setup]
Request `SetupRequest`:
```json
{"setup_token":"…","username":"admin","display_name":"Admin","email":null,"password":"…","locale":"en"}
```
`200 LoginResponse` with `status: "pending_totp_enrolment"`; sets the session cookie.
Errors: `409 setup_already_completed`, `401 invalid_setup_token`, `400 validation_failed`,
`400 password_policy`, `429`.
Audit: `setup.completed`.

## Login

A login is a state machine on one session cookie. Each step answers `LoginResponse` [auth] and
**rotates** the cookie:

```json
{
  "status": "pending_second_factor",
  "second_factor_methods": ["totp", "recovery_code", "passkey"],
  "me": null
}
```

- `status` (`SessionState`): `pending_second_factor` | `pending_password_change` |
  `pending_totp_enrolment` | `full`.
- `second_factor_methods`: only for `pending_second_factor`.
- `me` (`MeResponse`, see `GET /me`): only for `full`.

### State machine (normative; ADR 0012)

Abbreviations: **2F** = `pending_second_factor`, **PC** = `pending_password_change`,
**TE** = `pending_totp_enrolment`. "TOTP" means a *confirmed* TOTP credential. "MFA_REQ" means
`MFA_REQUIRED_FOR_USERS=true`.

**First factor.** Either `POST /auth/login` (password) or `POST /auth/passkey/finish`
(passwordless, discoverable credential, user verification required). Unknown, disabled and
deleted accounts fail exactly like a wrong password (`401 invalid_credentials`) or an unknown
passkey (`401 passkey_failed`) — including the lockout: after `LOGIN_MAX_FAILURES` wrong
passwords an unknown name answers `423 account_locked` with the same `Retry-After` and timing as
a real account (see § Throttling and lockout). A login name that resolves to no account is never
stored: audit entries and `login_attempts` hold a keyed hash (`unknown:<hex>`).

**Then the pending steps, always in this order, each skipped when its condition is false:**

1. **2F — second factor**, required when:
   - role `admin` and TOTP confirmed — after a password **and** after a passwordless passkey.
     Methods: `totp`, `recovery_code` (while codes remain). **`passkey` is never offered to or
     accepted from an admin** (`/auth/login/passkey/*` answer `403 forbidden`).
   - role `user`, first factor password, and TOTP confirmed or ≥ 1 passkey. Methods: `totp` and
     `recovery_code` (TOTP confirmed; recovery code while codes remain), `passkey` (≥ 1 passkey).
   - role `user`, first factor passkey: never (a user-verified passkey counts as two factors).
2. **PC — password change**, required when `password_change_required` (admin-created account or
   admin password reset). Completed by `POST /me/password`. It comes after 2F so that a temporary
   password alone never allows a write.
3. **TE — TOTP enrolment**, required when TOTP is not confirmed and (role `admin`, or role `user`
   with MFA_REQ). Completed by `POST /me/totp/enrol` + `POST /me/totp/verify` (the verify step
   proves a TOTP code, so an admin never reaches `full` without a TOTP step). MFA_REQ is satisfied
   only by TOTP, not by a passkey.
4. **`full`.** Reaching `full` also sets the session's re-authentication time to now (the user has
   just proved their credentials; see § Step-up re-authentication).

| # | role | account condition | first factor | sequence |
|---|---|---|---|---|
| 1 | user | no TOTP, no passkey, MFA_REQ off | password | `full` |
| 2 | user | no TOTP, no passkey, MFA_REQ on | password | TE -> `full` |
| 3 | user | TOTP (± passkeys) | password | 2F [`totp`,`recovery_code`(,`passkey`)] -> `full` |
| 4 | user | passkey(s), no TOTP | password | 2F [`passkey`] -> `full` (MFA_REQ on: -> TE -> `full`) |
| 5 | user | passkey(s) | passwordless passkey | `full` (MFA_REQ on and no TOTP: TE -> `full`) |
| 6 | admin | TOTP (passkeys irrelevant) | password | 2F [`totp`,`recovery_code`] -> `full` |
| 7 | admin | TOTP + passkey(s) | passwordless passkey | 2F [`totp`,`recovery_code`] -> `full` |
| 8 | admin | no TOTP (setup, after `reset-mfa`, newly created or promoted) | password | TE -> `full` |
| 9 | admin | no TOTP, passkey(s) (promoted user) | passwordless passkey | TE -> `full` |
| 10 | any | `password_change_required` | password or passkey | [2F per rows above] -> PC -> [TE if required] -> `full` |
| 11 | admin | first admin via `POST /setup` | setup token + password | TE -> `full` |

- **Recovery code** (`POST /auth/login/recovery-code`) is accepted wherever `recovery_code` is
  listed, i.e. as the backup of TOTP, for both roles; it is consumed. For admins it is the only
  substitute for a TOTP code (otherwise `scanctl reset-mfa`).
- `session.auth_methods` records every method used, in order (e.g. `["passkey","totp"]` for row 7).
- Pending sessions expire after `SESSION_PENDING_TTL_SECS` (10 min) measured from the first
  factor.
- Throttling: per IP (`429`) and per account lockout with doubling duration (`423`); see
  § Throttling and lockout.

### Throttling and lockout

- **Per IP:** `LOGIN_IP_MAX_FAILURES` (30) failed attempts of any step within
  `LOGIN_IP_WINDOW_SECS` (15 min) -> `429 too_many_requests` on every login, step-up and setup
  step. Passwordless challenges (`POST /auth/passkey/start`) are capped separately at
  `LOGIN_IP_MAX_PASSKEY_STARTS` (60) per window.
- **Per account, two counters**, each locking for `LOGIN_LOCKOUT_SECS` (15 min) at every
  `LOGIN_MAX_FAILURES` (5) failures, doubling per further lock up to `LOGIN_MAX_LOCKOUT_SECS`
  (24 h); `423 account_locked` with `Retry-After`:
  - **password counter** — wrong passwords at `POST /auth/login`. Anyone who knows a username
    can drive it, so it blocks **only** `POST /auth/login`. It does not block a passwordless
    passkey login, a second factor already in progress, or the session-bound steps. While it is
    locked the password is not checked (an argon2 verification still runs, so a locked answer
    costs the same as any other).
  - **factor counter** — failures that need a proven first factor or a session: second factor
    (TOTP, recovery code, passkey), step-up re-authentication, `POST /me/password`, and a failed
    passwordless assertion of a known credential. It blocks those steps, a passwordless login
    (reported only after the assertion is verified) and `POST /auth/login` (reported only after
    a **correct** password, so it reveals nothing to someone without the password).
  - A completed login (all factors) resets both; `POST /users/{id}/unlock` and
    `scanctl user unlock` clear both. `User.locked_until` shows the later of the two.
- **Unknown names** (no enabled local account) have a shadow password counter with the same
  rules, so `401`/`423` and their timing never reveal whether a username exists.
- Trade-off: an attacker who knows a username can still keep its *password* login locked; the
  owner can sign in with a passkey (or finish a started second factor), and an admin can unlock.

### `POST /auth/login` — public [auth]
Request `PasswordLoginRequest` `{"username":"alice","password":"…"}`
`200 LoginResponse`. Errors: `401 invalid_credentials` (also unknown/disabled users),
`423 account_locked` (password counter locked, also for unknown names; or factor counter locked
and the password correct), `429 too_many_requests`, `400 bad_request` (NUL character).
Audit: `auth.login.password` (success and failure).

### `POST /auth/login/totp` — pending-2fa [auth]
Request `TotpLoginRequest` `{"code":"123 456"}` -> `200 LoginResponse`.
Errors: `401 invalid_totp`, `423`, `429`. Audit: `auth.login.totp`.

### `POST /auth/login/recovery-code` — pending-2fa [auth]
Request `RecoveryCodeLoginRequest` `{"code":"ABCD-EFGH-JKMN-PQRS"}` -> `200 LoginResponse`.
The code is consumed. Errors: `401 invalid_recovery_code`, `423`, `429`.
Audit: `auth.login.recovery_code`.

### `POST /auth/login/passkey/start` — pending-2fa [auth]
No body. `200 PasskeyChallengeResponse`
`{"challenge_id":"uuid","options":{"publicKey":{…}}}` — `options` is the WebAuthn
`RequestChallengeResponse` (base64url binary fields) limited to the user's passkeys.
Errors: `401 passkey_failed` (user has no passkeys), `403 forbidden` (role `admin`: a passkey is
never an admin's second factor).

### `POST /auth/login/passkey/finish` — pending-2fa [auth]
Request `PasskeyFinishRequest` `{"challenge_id":"uuid","credential":{…PublicKeyCredential…}}`
-> `200 LoginResponse`. Errors: `401 passkey_failed`, `403 forbidden` (admin), `423`, `429`.
Audit: `auth.login.passkey`.

### `POST /auth/passkey/start` — public (passwordless) [auth]
No body. `200 PasskeyChallengeResponse` for a discoverable-credential ceremony (no
`allowCredentials`). Every start is counted per client IP. Errors: `429` (per-IP failure limit,
or more than `LOGIN_IP_MAX_PASSKEY_STARTS` starts per `LOGIN_IP_WINDOW_SECS`).

### `POST /auth/passkey/finish` — public (passwordless) [auth]
Request `PasskeyFinishRequest` -> `200 LoginResponse`. User verification is required. For a user
the passkey counts as two factors; for an admin it replaces only the password. The next state
follows the state machine above (users: rows 5 and 10; admins: rows 7, 9 and 10 — never `full`
directly). The assertion is verified before any lock is consulted; only the factor counter can
block it (`423`), never the password counter. Errors: `401 passkey_failed`, `423`, `429`.
Audit: `auth.login.passwordless`.

### `POST /auth/logout` — any-session [common]
No body. `200 {"ok":true}`; revokes the session and expires the cookie. Audit: `auth.logout`.

## Step-up re-authentication

Sensitive actions (Access `user+reauth`, `admin+reauth`, or `admin, +reauth if …`) need a recent
proof of the user's credentials on **this** session. The server stores the time of the last proof
on the session (`sessions.reauthenticated_at`); it is set when the session reaches `full` and by
the endpoints below. The window is 10 minutes (`api_types::auth::REAUTH_WINDOW_SECS = 600`).
Outside the window a sensitive request fails with `403 reauthentication_required` and changes
nothing; the client then shows a re-authentication prompt, calls one of the endpoints below and
retries the original request.

Accepted proofs: current password, current TOTP code (if TOTP is confirmed), or a passkey
assertion with user verification (if the user has a passkey). Recovery codes are **not**
accepted. The UI picks the offered methods from `GET /me` (`totp_enabled`, `passkey_count`;
password always for local accounts). All three methods are valid for both roles.

| action | endpoint | rule |
|---|---|---|
| register / rename / delete own passkey | `POST /me/passkeys/register/start`, `PATCH`/`DELETE /me/passkeys/{id}` | always (`register/finish` is bound to the challenge from `start`) |
| enrol TOTP voluntarily | `POST /me/totp/enrol`, `POST /me/totp/verify` | when the session is `full` (the mandatory enrolment step of a `pending_totp_enrolment` session needs no window) |
| disable own TOTP | `POST /me/totp/disable` | always |
| regenerate own recovery codes | `POST /me/recovery-codes/regenerate` | always |
| change own password | `POST /me/password` | no window needed: `current_password` is the proof; success sets the re-authentication time |
| create a user | `POST /users` | when `role = admin` |
| change a user's role, disable/delete an admin | `PATCH /users/{id}`, `DELETE /users/{id}` | when `role` is sent and differs, or `disabled: true` / delete targets an admin |
| reset password / reset MFA | `POST /users/{id}/reset-password`, `POST /users/{id}/reset-mfa` | always (never for the bootstrap admin: `409 bootstrap_admin_protected`) |
| GitHub credential token | `POST /github-credentials`, `PATCH /github-credentials/{id}`, `DELETE /github-credentials/{id}` | create: always (it carries a token); PATCH: when `token` is sent; delete: always |

The re-authentication check runs after authentication/role checks and before validation side
effects or any write. Failed attempts are throttled like logins and count toward the account's
factor counter; the session itself is not revoked by a failure.

### `POST /auth/reauth` — user [auth]
Request `ReauthRequest`, tagged by `method`:
`{"method":"password","password":"…"}` or `{"method":"totp","code":"123 456"}`.
`200 ReauthResponse` `{"reauthenticated_until":"2026-12-18T10:10:00Z"}`; the cookie is rotated,
the state stays `full`. TOTP codes are replay-protected (a code already used, e.g. at login, is
rejected). Errors: `401 invalid_credentials` (wrong password), `401 invalid_totp`,
`400 validation_failed` (`method` `not_available`: TOTP not confirmed / no local password),
`423 account_locked`, `429`. Audit: `auth.reauth` (success and failure, summary `{"method"}`).

### `POST /auth/reauth/passkey/start` — user [auth]
No body. `200 PasskeyChallengeResponse` (`RequestChallengeResponse` limited to the user's
passkeys, user verification required; the challenge is bound to this session).
Errors: `400 validation_failed` (`method` `not_available`: no passkeys), `429`.

### `POST /auth/reauth/passkey/finish` — user [auth]
Request `PasskeyFinishRequest` -> `200 ReauthResponse` (cookie rotated). The asserted credential
must belong to the session's user. Errors: `401 passkey_failed`, `423`, `429`.
Audit: `auth.reauth` (summary `{"method":"passkey"}`).

## Current user

### `GET /me` — any-session [me]
`200 MeResponse` (works for pending sessions so the UI can route):
```json
{
  "user": {
    "id": "uuid", "username": "alice", "display_name": "Alice", "email": null,
    "role": "admin", "locale": "cs", "auth_source": "local", "is_bootstrap_admin": true,
    "totp_enabled": true, "passkey_count": 1, "recovery_codes_remaining": 9,
    "password_change_required": false
  },
  "session": {
    "id": "uuid", "state": "full", "auth_methods": ["password","totp"],
    "created_at": "…", "expires_at": "…"
  }
}
```

### `PATCH /me` — user [me]

**WS only** (method `me.update`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `UpdateMeRequest` `{"display_name":"Alice N.","locale":"cs"}` (both optional) ->
`200 MeResponse`. Locale preference drives the UI language. Errors: `400 validation_failed`.
Audit: `user.preferences.updated`.

### `POST /me/password` — pwchange [me]
Request `ChangePasswordRequest` `{"current_password":"…","new_password":"…"}` ->
`200 LoginResponse` (a `pending_password_change` session moves to the next state: TE if
required, else `full`). Needs no step-up window (the current password is the proof) and sets the
re-authentication time on success. Revokes all other sessions of the user. Errors: `401 invalid_credentials`, `400 password_policy`, `423`,
`429`. Audit: `auth.password.changed`.

### `POST /me/totp/enrol` — enrol, +reauth if full [me]
No body. A voluntary enrolment (`full` session) needs the step-up window, so a stale or stolen
session cannot enrol an attacker's authenticator and then use it as a step-up proof. Starts (or restarts) an unconfirmed enrolment; a restart deletes the previous unconfirmed TOTP
credential and its `secrets` row in the same transaction. `200 TotpEnrolStartResponse`:
```json
{"secret_base32":"JBSW…","otpauth_uri":"otpauth://totp/…","issuer":"Code Security Scan",
 "account_name":"alice","digits":6,"period_seconds":30,"algorithm":"SHA1"}
```
The UI renders the QR code locally (never via a third-party service).
Errors: `403 reauthentication_required` (`full` session outside the window), `409 conflict` (TOTP
already confirmed).

### `POST /me/totp/verify` — enrol, +reauth if full [me]
Request `TotpVerifyRequest` `{"code":"123456"}` -> `200 TotpVerifyResponse`
`{"recovery_codes":["ABCD-…", …10], "login": LoginResponse}`. Codes are shown only once.
A `pending_totp_enrolment` session becomes `full` (cookie rotated); a `full` session gets a new
token and needs the step-up window like `enrol`. Errors: `401 invalid_totp`,
`403 reauthentication_required` (`full` session outside the window), `409 conflict` (no pending
enrolment). Audit: `auth.totp.enrolled`.

### `POST /me/totp/disable` — user+reauth [me]

**WS only** (method `me.totp.disable`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
No body -> `200 {"ok":true}`. Deletes the TOTP credential, **its `secrets` row** and all recovery
codes in one transaction. Errors: `403 reauthentication_required`, `403 forbidden` (admins, or
users when `MFA_REQUIRED_FOR_USERS=true`), `409 conflict` (TOTP not enabled).
Audit: `auth.totp.disabled`.

### `GET /me/recovery-codes` — user [me]

**WS only** (method `me.recovery_codes.status`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 RecoveryCodesStatus` `{"remaining":9,"generated_at":"…"}`

### `POST /me/recovery-codes/regenerate` — user+reauth [me]

**WS only** (method `me.recovery_codes.regenerate`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
No body -> `200 RecoveryCodesResponse` `{"codes":[…10]}`; previous codes are invalidated.
Errors: `403 reauthentication_required`, `409 conflict` (TOTP not enabled).
Audit: `auth.recovery_codes.regenerated`.

### `GET /me/sessions` — user [me]

**WS only** (method `me.sessions.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 SessionSummary[]`
`[{"id","current":true,"state","auth_methods","created_at","last_seen_at","expires_at","ip","user_agent"}]`

### `DELETE /me/sessions/{id}` — user [common]

**WS only** (method `me.sessions.revoke`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 {"ok":true}`. Errors: `404` (not the caller's session). Audit: `auth.session.revoked`.

## Passkeys (own)

### `GET /me/passkeys` — user [passkeys]

**WS only** (method `me.passkeys.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 Passkey[]` `[{"id","name","backed_up":true,"created_at","last_used_at"}]`

### `POST /me/passkeys/register/start` — user+reauth [passkeys]

**WS only** (method `me.passkeys.register_start`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `PasskeyRegisterStartRequest` `{"name":"MacBook Touch ID"}` (1–64 chars) ->
`200 PasskeyChallengeResponse` (`options` = `CreationChallengeResponse`, existing credentials
excluded, user verification required, discoverable credential preferred
(`authenticatorSelection.residentKey: "preferred"`, so the passkey also works for passwordless
login where the authenticator allows it); the challenge is bound to this session, valid 5 min).
Errors: `403 reauthentication_required`, `400 validation_failed`.

### `POST /me/passkeys/register/finish` — user [passkeys]

**WS only** (method `me.passkeys.register_finish`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `PasskeyRegisterFinishRequest` `{"challenge_id":"uuid","credential":{…}}` ->
`200 Passkey`. The step-up check happened at `start`; `finish` only accepts a challenge issued to
this session. Errors: `401 passkey_failed` (also challenge from another session or expired),
`409 conflict` (credential already registered).
Audit: `auth.passkey.registered`.

### `PATCH /me/passkeys/{id}` — user+reauth [passkeys]

**WS only** (method `me.passkeys.rename`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `RenamePasskeyRequest` `{"name":"…"}` -> `200 Passkey`. Errors: `403
reauthentication_required`, `404`, `400`.
Audit: `auth.passkey.renamed`.

### `DELETE /me/passkeys/{id}` — user+reauth [common]

**WS only** (method `me.passkeys.delete`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 {"ok":true}`. Errors: `403 reauthentication_required`, `404`. Audit: `auth.passkey.deleted`.

## Users — admin

`User` [users]:
```json
{"id","username","display_name","email","role":"user","locale":"en","auth_source":"local",
 "is_bootstrap_admin":false,"disabled":false,"locked_until":null,"password_change_required":true,
 "totp_enabled":false,"passkey_count":0,"last_login_at":null,"created_at","updated_at"}
```

### `GET /users` — admin

**WS only** (method `users.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Query `UserListQuery`: `q` (substring of username/name/email), `role`, `include_disabled`
(default false), `page`, `per_page`. `200 Page<User>`. Deleted users are never listed.

### `POST /users` — admin, +reauth if `role = admin`

**WS only** (method `users.create`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `CreateUserRequest`
`{"username","display_name","email":null,"role":"user","locale":"en","initial_password":"…"}`
-> `200 User` (`password_change_required: true`). A new admin must enrol TOTP at first login
(state machine row 8 + 10). Errors: `403 reauthentication_required`, `400 validation_failed`
(`username`/`email` `taken`), `400 password_policy`. Audit: `user.created`.

### `GET /users/{id}` — admin

**WS only** (method `users.get`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 User`. Errors: `404`.

### `PATCH /users/{id}` — admin, +reauth if `role` is sent and differs, or `disabled: true` for an admin target

**WS only** (method `users.update`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `UpdateUserRequest` `{"display_name","email"(nullable),"role","locale","disabled"}` (all
optional) -> `200 User`. Rules, checked in this order:
1. step-up window when the condition above holds (`403 reauthentication_required`);
2. the bootstrap admin cannot be demoted or disabled (`409 bootstrap_admin_protected`);
3. an admin cannot demote or disable themselves (`403 forbidden`);
4. the change must not leave no active admin (`409 last_admin`).

Effects: disabling revokes the user's sessions. A role change revokes the user's sessions (a
promoted user must pass the admin login rules at once). Promotion to `admin` deletes the user's
project memberships in the same transaction (admins have implicit access; audited as
`project.member.removed` per project). Errors: `404`, `400`, `403`, `409`.
Audit: `user.updated`, `user.role.changed`, `user.disabled`, `user.enabled`.

### `DELETE /users/{id}` — admin, +reauth if the target is an admin

**WS only** (method `users.delete`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Soft delete in one transaction: frees username/e-mail, revokes sessions, removes memberships, and
deletes the user's credentials — password hash, TOTP credential **with its `secrets` row**,
recovery codes, passkeys, pending WebAuthn challenges. No `secrets` row of the user may remain.
Guards: `409 bootstrap_admin_protected` (bootstrap admin), `403 forbidden` (self),
`409 last_admin`, `403 reauthentication_required`. `200 {"ok":true}`. Audit: `user.deleted`.

### `POST /users/{id}/reset-password` — admin+reauth

**WS only** (method `users.reset_password`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `AdminResetPasswordRequest` `{"new_password":"…"}` -> `200 {"ok":true}`. Sets
`password_change_required`, revokes sessions. Not for the caller's own account (`403 forbidden`;
use `POST /me/password`) and not for the bootstrap admin (`409 bootstrap_admin_protected`; that
account is recovered with `scanctl`). Errors: `403 reauthentication_required`, `404`,
`409 bootstrap_admin_protected`, `400 password_policy`.
Audit: `user.password.reset`.

### `POST /users/{id}/reset-mfa` — admin+reauth

**WS only** (method `users.reset_mfa`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
No body. Removes the TOTP credential **with its `secrets` row**, recovery codes and passkeys in one
transaction; revokes sessions. Admin targets must re-enrol at next login (row 8). Not for the
caller's own account (`403 forbidden`) and not for the bootstrap admin
(`409 bootstrap_admin_protected`; use `scanctl user reset-mfa`). Errors:
`403 reauthentication_required`, `404`, `409 bootstrap_admin_protected`, `409 last_admin`.
Audit: `user.mfa.reset`.

### `POST /users/{id}/unlock` — admin

**WS only** (method `users.unlock`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
No body. Clears both lockout counters (password and factor). `200 {"ok":true}`.
Audit: `user.unlocked`.

## Projects

`Project` [projects]:
```json
{"id","slug":"payments-api","name":"Payments API","description":"",
 "repo_url":"https://github.com/acme/payments-api","default_branch":"main",
 "stage_url":"https://stage.acme.test","output_language":"en",
 "github_credential":{"id","name"},"repo_visibility":"public",
 "repo_visibility_checked_at":"2026-12-20T08:00:00Z","scan_ready":true,
 "my_access":"admin","created_at","updated_at"}
```
`github_credential` is shown to admins only (`null` otherwise). `my_access`:
`reader` | `resolver` | `admin`. Non-members get `404` for any project URL.
`repo_visibility` (stage 2, ADR 0039): `unknown` | `public` | `private_or_missing`, the result of
the worker's anonymous check of the GitHub repository (`repo_visibility_checked_at` is `null` while
`unknown`). Creating a project, or changing its `repo_url` or `github_credential_id`, queues a new
check; a changed `repo_url` resets the value to `unknown` at once. `scan_ready` is `true` when the
project has a GitHub credential or a verified public repository, so a public repository needs no
token.

### `GET /projects` — user

**WS only** (method `projects.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Query `ProjectListQuery` (`q`, `page`, `per_page`). Admins see all non-archived projects; users
see projects they are members of. `200 Page<Project>`.

### `POST /projects` — admin

**WS only** (method `projects.create`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `CreateProjectRequest`:
```json
{"name":"Payments API","slug":null,"description":null,"repo_url":"https://github.com/acme/payments-api",
 "default_branch":"main","stage_url":null,"output_language":"en","github_credential_id":null}
```
`slug` defaults to a slugified name; `repo_url` is normalised (trailing `/` and `.git` removed)
and must be `https://github.com/<owner>/<repo>` with GitHub's naming: owner 1–39 letters, digits
or `-` (not leading `-`), repo 1–100 of `[A-Za-z0-9_.-]` and not only dots (`.`, `..` are
refused). `stage_url` must be an absolute `http`/`https` URL with a host and no credentials, at
most 2048 characters, without any control character, whitespace or backslash; it is stored and
returned in canonical form (scheme and host lower-cased, a bare `/` path dropped, e.g.
`HTTPS://Stage.Acme.TEST/` -> `https://stage.acme.test`). Which hosts a scan may target is
decided by the stage-2 scan policy. `description` at most 4000 characters. `output_language`
matches `^[a-z]{2}(-[A-Z]{2})?$` (default `en`). `200 Project`.
Errors: `400 validation_failed` (`slug` `taken`; `github_credential_id` `not_found`; `repo_url`
/ `stage_url` `invalid_format`).
Audit: `project.created`.

### `GET /projects/{id}` — member

**WS only** (method `projects.get`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 Project`. Errors: `404`.

### `PATCH /projects/{id}` — admin

**WS only** (method `projects.update`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `UpdateProjectRequest` (all optional; `stage_url` and `github_credential_id` nullable;
`slug` is immutable; same field rules as `POST`) -> `200 Project`. Errors: `404`, `400`.
Audit: `project.updated` with before/after of changed fields.

### `DELETE /projects/{id}` — admin

**WS only** (method `projects.archive`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Archives the project (soft delete; hidden everywhere). `200 {"ok":true}`.
Audit: `project.archived`.

## Project members

`ProjectMember` [members]:
`{"user":{"id","username","display_name"},"level":"reader"|"resolver","added_by":UserRef|null,"created_at","updated_at"}`

### `GET /projects/{id}/members` — member

**WS only** (method `projects.members.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 ProjectMember[]`. Errors: `404`.

### `PUT /projects/{id}/members/{user_id}` — admin

**WS only** (method `projects.members.put`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `PutMemberRequest` `{"level":"resolver"}` -> `200 ProjectMember` (idempotent upsert).
The target must be an enabled user with role `user`. An admin target is always rejected with
`400 validation_failed`, `fields: [{"field":"user_id","reason":"admin_has_access"}]` (admins have
implicit full access and are never stored as members). Errors: `404` (project or user).
Audit: `project.member.set` (before/after level).

### `DELETE /projects/{id}/members/{user_id}` — admin

**WS only** (method `projects.members.remove`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 {"ok":true}`. Errors: `404` (also when not a member). Audit: `project.member.removed`.

## GitHub credentials — admin

Fine-grained PATs, stored encrypted. The token is **write-only**: never returned, only its last
4 characters (`token_hint`).

`GithubCredential` [github]:
```json
{"id","name":"acme-readonly","description":"","token_hint":"x9Qz","expires_at":"…",
 "expiry_warning":false,"check_status":"unchecked","last_checked_at":null,"project_count":2,
 "created_by":UserRef|null,"created_at","updated_at"}
```
`check_status`: `unchecked` | `ok` | `insufficient_permissions` | `invalid` | `expired`. The full
permission check against GitHub is added in stage 2. Stage 1 stores `unchecked`, unless the
optional live check is switched on (`GITHUB_TOKEN_CHECK=true`, `GITHUB_API_BASE` default
`https://api.github.com`, `GITHUB_TOKEN_CHECK_TIMEOUT_SECS` default 5): then saving a token
(`POST`, or `PATCH` with `token`) calls `GET {GITHUB_API_BASE}/user` with it and stores `ok`
(`200` with a JSON object holding `login` and `id`), `invalid` (`401`) or
`insufficient_permissions` (`403`), setting `last_checked_at`. An unreachable API or any other
answer leaves `unchecked`; the check never blocks saving and adds no error codes.
`expiry_warning` is true within 14 days of `expires_at` or after it.

### `GET /github-credentials` — admin

**WS only** (method `github_credentials.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 GithubCredential[]`

### `POST /github-credentials` — admin+reauth

**WS only** (method `github_credentials.create`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `CreateGithubCredentialRequest`
`{"name":"acme-readonly","description":null,"token":"github_pat_…","expires_at":"2027-06-01T00:00:00Z"}`
-> `200 GithubCredential`. Errors: `403 reauthentication_required`, `400 validation_failed`
(`name` `taken`, `token` `invalid_format`). Audit: `github_credential.created` (never the token).

### `GET /github-credentials/{id}` — admin

**WS only** (method `github_credentials.get`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
`200 GithubCredential`. Errors: `404`.

### `PATCH /github-credentials/{id}` — admin, +reauth if `token` is sent

**WS only** (method `github_credentials.update`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Request `UpdateGithubCredentialRequest` `{"name","description","token","expires_at"(nullable)}`
(all optional; `token` replaces the stored token and resets `check_status`; the previous token's
`secrets` row is deleted in the same transaction) -> `200 GithubCredential`.
Errors: `403 reauthentication_required`, `404`, `400`. Audit: `github_credential.updated`, plus
`github_credential.token_replaced` when a token is sent.

### `DELETE /github-credentials/{id}` — admin+reauth

**WS only** (method `github_credentials.delete`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Deletes the credential **and its token's `secrets` row** in one transaction. `200 {"ok":true}`.
Errors: `403 reauthentication_required`, `404`, `409 conflict` while projects use it.
Audit: `github_credential.deleted`.

## Audit log — admin

### `GET /audit-log` — admin [audit]

**WS only** (method `audit_log.list`, [`ws-protocol.md`](ws-protocol.md) § 8); the REST route answers `404`.
Query `AuditListQuery`: `actor_id`, `action` (exact, or prefix ending in `.`, e.g. `auth.`),
`target_type`, `target_id`, `from`, `to` (RFC 3339), `before_id` (cursor), `limit` (default 50,
max 200). `200 AuditListResponse`, newest first:
```json
{"items":[{"id":42,"occurred_at":"…","actor":{"kind":"user","user_id":"uuid","label":"alice"},
  "action":"project.member.set","target_type":"project","target_id":"uuid","outcome":"success",
  "summary":{"user_id":"uuid","before":null,"after":{"level":"reader"}},
  "ip":"10.0.0.5","user_agent":"…","request_id":"…"}],
 "next_before_id":41}
```
`actor.kind`: `user` | `system` | `cli` | `anonymous`; `outcome`: `success` | `failure` |
`denied`. Action names are listed in `api_types::audit::actions`. `actor.label` is the username
snapshot; for `anonymous` failures with a name that matched no account it is a keyed hash
(`unknown:<hex>`), never the typed text; for `cli` it is the `--operator` of the `scanctl`
command (whose `user_agent` records `scanctl/<version> host=<host>` and the `--reason`).
`secrets.reencrypted` is written once per committed batch (`count`, `from_key_ids`, `key_id`).

## WebSocket

### `GET /ws` — user [ws]
The WebSocket transport `css.v1`: handshake checks, `hello`, request/response envelopes, events
with subscriptions, limits and the session lifecycle (`4001` when the session ends) are specified
in [`ws-protocol.md`](ws-protocol.md). The stage-1 `ping`/`pong` and `system` event frames are
replaced by `system.ping` and the `css.v1` event envelope.

## Data integrity rules (normative)

- **No orphaned secrets.** Every code path that deletes or replaces a row owning a `secrets` row
  (TOTP credential: disable, `reset-mfa`, enrolment restart, user delete; GitHub credential:
  delete, token replacement) deletes that `secrets` row in the same transaction.
- **Admins.** An *active admin* is a user with role `admin`, enabled, not deleted, with confirmed
  TOTP. No operation may leave zero active admins (`409 last_admin`). The bootstrap admin is
  always a local admin and cannot be deleted, disabled or demoted
  (`409 bootstrap_admin_protected`; also enforced by a DB CHECK on role/auth source); another
  admin cannot reset its password or MFA over HTTP (recovery is `scanctl user reset-mfa`).
- **Master keys.** At startup the API (and `scanctl reencrypt-secrets`) checks the keyring
  against the database: every key id used in `secrets` must be configured, and every configured
  key must open its check value in `master_key_checks` (written the first time a key id is seen).
  A wrong key under a known id stops the service instead of mixing keys.
- **Memberships** only reference users with role `user`.

## Reserved for later stages (not in stage 1)

- `GET /auth/oidc/{provider}/start`, `GET /auth/oidc/{provider}/callback` (stage 4, SSO).
- `POST /github-credentials/{id}/check` (stage 2, permission check).
- Scans, findings, LLM connectors, notifications (stages 2–4).
