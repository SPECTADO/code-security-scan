# WebSocket protocol (`css.v1`) and the remaining REST surface

Status: **accepted 2026-12-19; backend implemented 2026-12-19** (`crates/api/src/ws/`,
`crates/api/src/ops/`; details that the implementation fixed are in § 11). Decisions: ADR 0023
(React frontend), ADR 0024 (WebSocket-first transport), ADR 0025 (TLS enforcement,
`ALLOW_UNSECURE_WEB`).

The browser talks to the backend over **one authenticated WebSocket** (`wss://<origin>/api/v1/ws`):
request/response RPC with correlation ids plus streamed server events. REST stays only for flows
that set or clear the session cookie, the session bootstrap, health, public configuration, file
downloads and (later) machine-to-machine calls. Every other stage-1 REST endpoint is removed and
served only as a WebSocket method.

What does **not** change: the semantics of each operation. Validation rules, error codes, audit
actions, guards (session state, role, project membership with `404` for non-members, step-up
re-authentication, admin TOTP) and the data integrity rules stay exactly as written in
[`stage1.md`](stage1.md). This document defines the transport and maps each operation to it; for
the rules of an operation, read its section in `stage1.md`.

**One implementation per operation.** Each operation is a function in the API crate's operation
layer, taking the authenticated caller, the request context and typed params, returning a typed
result or an `AppError`. The WebSocket dispatcher and the remaining REST handlers both call it; no
permission check lives only in a transport layer. See § Implementation notes.

---

## 1. Remaining REST endpoints

Base path `/api/v1`. Conventions, error envelope, CSRF rules (`Origin` + `x-requested-with` on
writes), limits and caching are unchanged from `stage1.md` § Conventions.

| endpoint | access | why it stays REST |
|---|---|---|
| `GET /health` | public | container and proxy health checks (no browser, no session) |
| `GET /config` | public | **new**; the UI needs transport mode and locales before sign-in (§ 9) |
| `GET /setup/status` | public | before any session exists |
| `POST /setup` | public | sets the session cookie |
| `POST /auth/login` | public | sets the session cookie |
| `POST /auth/login/totp` | pending-2fa | rotates the cookie |
| `POST /auth/login/recovery-code` | pending-2fa | rotates the cookie |
| `POST /auth/login/passkey/start` | pending-2fa | step of a login ceremony on a pending session (no WS for pending sessions) |
| `POST /auth/login/passkey/finish` | pending-2fa | rotates the cookie |
| `POST /auth/passkey/start` | public | first step of passwordless login (no session yet) |
| `POST /auth/passkey/finish` | public | sets the session cookie |
| `POST /auth/logout` | any-session | clears the cookie |
| `POST /auth/reauth` | user | rotates the cookie (step-up) |
| `POST /auth/reauth/passkey/start` | user | belongs to the step-up ceremony |
| `POST /auth/reauth/passkey/finish` | user | rotates the cookie |
| `GET /me` | any-session | **session bootstrap**: tells the UI whether it has a session and in which state, also for pending sessions, which cannot open the socket |
| `POST /me/password` | pwchange | rotates the cookie and advances a pending session |
| `POST /me/totp/enrol` | enrol, +reauth if full | first half of the mandatory enrolment step of a pending session; kept next to `verify` so one implementation serves pending and voluntary enrolment |
| `POST /me/totp/verify` | enrol, +reauth if full | rotates the cookie and advances a pending session |
| `GET /ws` | user | the WebSocket upgrade itself |

Reserved for later stages (REST by category): file downloads (stage 3: PDF report, SARIF export),
machine-to-machine calls (stage 3: PR scan trigger with a project token), OIDC
`GET /auth/oidc/{provider}/start|callback` (stage 4). A new REST endpoint outside these categories
needs an ADR.

Removed: every other stage-1 route (account, sessions, passkeys, users, projects, members, GitHub
credentials, audit log). They answer `404 not_found`, and so does any method not listed for a kept
path (e.g. `PATCH /me`, `GET /auth/login`): never `405`. Writes still need the CSRF headers first,
so a removed `POST` without them answers `403 csrf_rejected`.

## 2. Connection and authentication

### Handshake

```
GET /api/v1/ws
Origin: https://scanner.example.com          (must equal PUBLIC_ORIGIN, else 403 csrf_rejected)
Cookie: __Host-css_session=…                 (sent automatically: same origin, SameSite=Strict)
Sec-WebSocket-Protocol: css.v1               (required; browsers: new WebSocket(url, ["css.v1"]))
X-Forwarded-Proto: https                     (set by the proxy; § 9)
```

Checks, in this order; any failure answers an HTTP error **before** the upgrade:

1. transport: `X-Forwarded-Proto: https` unless `ALLOW_UNSECURE_WEB=true` -> `403 tls_required`;
2. `Origin` equals `PUBLIC_ORIGIN` -> else `403 csrf_rejected` (blocks cross-site WebSocket
   hijacking; the cookie alone is not enough);
3. session cookie resolves to a live session -> else `401 unauthenticated`;
4. session state is `full` -> else the pending-state `403` (`second_factor_required`,
   `password_change_required`, `totp_enrolment_required`). **Pending sessions never get a socket**;
   they finish the login over REST;
5. subprotocol `css.v1` offered -> else `400 bad_request`;
6. the user has fewer than `WS_MAX_SOCKETS_PER_USER` (default 10) open sockets -> else
   `429 too_many_requests`.

Browsers do not expose the HTTP status of a failed handshake to JavaScript. After a failed
connection attempt the client calls `GET /me`: `401` -> sign-in screen; a pending state -> the
matching login step; `200` with `full` -> retry with backoff (§ 6).

The socket is bound to the **session id**, not to the cookie token, so cookie rotation (step-up,
login steps) does not end it. Client IP and user agent are captured at the upgrade (same rules as
`ClientContext`: last `X-Forwarded-For` entry when `TRUST_PROXY_HEADERS=true`) and used for every
audit entry written through this socket.

### `hello`

First server message after the upgrade:

```json
{"type":"hello","protocol":"css.v1","user_id":"uuid","session_id":"uuid",
 "server_time":"2026-12-19T10:00:00Z","reauthenticated_until":"2026-12-19T10:10:00Z",
 "heartbeat_secs":25,"limits":{"max_message_bytes":65536,"max_in_flight":16,"max_subscriptions":64}}
```

`reauthenticated_until` is `null` when the step-up window is closed. The client may send requests
as soon as the socket is open; it should wait for `hello` before showing "connected".

## 3. Message envelopes

Text frames carrying one JSON object each, UTF-8. Binary frames are a protocol violation. Every
message has a `type` discriminator (serde `tag = "type"`), so both sides decode without guessing.

### Request (client -> server)

```json
{"type":"request","id":"r-42","method":"projects.get","params":{"id":"uuid"}}
```

- `id`: 1–64 characters of `[A-Za-z0-9._-]`, unique among the client's **in-flight** requests on
  this socket (reuse after completion is allowed). A duplicate in-flight id -> error response
  `bad_request`. The id is for correlation only; it is never logged as the request id.
- `method`: a name from § 8. Unknown -> `unknown_method`.
- `params`: object; omit or `{}` for methods without params. Decoded into the method's params
  type with the same rules as REST bodies: unknown fields are ignored, a NUL (U+0000) in any string
  or key -> `bad_request`, a type mismatch -> `bad_request`.

### Response (server -> client)

Success:

```json
{"type":"response","id":"r-42","ok":true,"result":{ … Project … }}
```

Failure (the `error` object is exactly `ApiErrorBody` of the REST envelope):

```json
{"type":"response","id":"r-42","ok":false,
 "error":{"code":"validation_failed","message":"validation failed",
          "fields":[{"field":"slug","reason":"taken"}],"request_id":"uuid"}}
```

Each request gets exactly one response. Responses may arrive **out of order** (the server processes
up to `max_in_flight` requests of one socket concurrently); clients match on `id`.

### Event (server -> client)

```json
{"type":"event","event":"project.updated","topic":"project:uuid","subscription_id":"s-3",
 "data":{"project_id":"uuid","changed":["name","stage_url"]},"occurred_at":"2026-12-19T10:00:00Z"}
```

`subscription_id` is absent for events of the implicit `user` topic; their `topic` is `"user"`.
Connection notices (`subscription.ended`, `events.lagged`) carry no `topic`. `occurred_at` is
always present.

### Protocol error (server -> client, no request id)

For a frame that cannot be attributed to a request (invalid JSON, `type` other than `request`,
missing or invalid `id`, binary frame):

```json
{"type":"error","error":{"code":"bad_request","message":"invalid message"}}
```

After 10 protocol errors within 60 s the server closes with `1008`. A request with a valid `id` but
no `method` (or with `params` that are not an object) gets a normal error response
`bad_request`.

### Error codes

The REST codes of `stage1.md` § Error envelope apply unchanged (switch on `code`; `message` is for
developers). Codes that make no sense on a socket are never sent in a response: `csrf_rejected`
(checked at the handshake), `payload_too_large` (oversized frames close the socket with `1009`),
the pending-state `403`s (a pending session has no socket). New codes, also added to
`api_types::ErrorCode`:

| code | HTTP equivalent | meaning |
|---|---|---|
| `unknown_method` | 400 | `method` is not in the catalogue |
| `tls_required` | 403 | REST or upgrade request that did not arrive over TLS while `ALLOW_UNSECURE_WEB` is off (§ 9) |

`unauthenticated` in a response means the session ended while the request was in flight; the
server closes the socket with `4001` right after it.

## 4. Per-message authorisation

Every request is authorised **when it arrives**, independently of earlier messages:

1. **Session:** load the session by id joined with its user, requiring: not revoked, not expired,
   state `full`, not idle (`last_seen_at` within `SESSION_IDLE_TIMEOUT_SECS`), user enabled and not
   deleted; read the current role. The same statement refreshes `last_seen_at` (requests count as
   activity, exactly like REST requests do today). Failure -> response `unauthenticated`, then close
   `4001`.
2. **Operation guard:** the access rule from § 8 (role, project membership via
   `rbac::require_project` with `404` for non-members, step-up window read fresh from
   `sessions.reauthenticated_at`, conditional step-up inside the operation). This is the same code
   the REST guards used; the operation layer receives an `Authenticated` built in step 1.
3. **Validation, writes, audit** inside the operation, as today.

Role and membership are never cached across requests (the per-event audience cache in § 7 is
separate and is cleared on every access change). Heartbeats (`system.ping`) and subscription
management do not refresh `last_seen_at`; an open but unused tab therefore still reaches the idle
timeout and is signed out.

Each request gets a fresh server-generated request id (UUID v4). It appears in the error envelope
(`request_id`), in logs and in audit entries written by that request.

## 5. Step-up re-authentication with an open socket

Sensitive methods (marked `+reauth` in § 8) fail with `reauthentication_required` outside the
10-minute window and change nothing. Re-authentication itself stays REST, because it rotates the
cookie:

1. client receives `reauthentication_required` for request `r-7`;
2. UI shows the re-auth dialog (methods from `me.get` / `GET /me`: password for local accounts,
   `totp` if `totp_enabled`, passkey if `passkey_count > 0`);
3. `POST /auth/reauth` (or the passkey pair) -> `200 ReauthResponse`, cookie rotated; the socket
   stays open because it is bound to the session id;
4. the server publishes `session.reauthenticated` `{"session_id","reauthenticated_until"}` to the
   sockets of **that session only** (new audience `Audience::Session`);
5. client re-sends the original request with a new id.

The WebSocket does not need the event to authorise step 5: the window is read from the database on
every sensitive request. The event only lets every open tab of the session update its "re-auth
valid until" state.

## 6. Lifecycle, heartbeat, limits

### Server-side session checks

Besides the per-request check, the server re-validates the session every 60 s (`ws_revalidate`) and
immediately when an own `session.revoked` or `project.access.changed` event arrives, so a socket
without traffic is still closed when its session ends.

### Close codes

| code | sent when | client behaviour |
|---|---|---|
| `1000` | normal close (client or server) | none |
| `1001` | server shutting down / restarting | reconnect with backoff |
| `1008` | protocol violation: 10 protocol errors (invalid frames, binary frames) within 60 s | reconnect with backoff; report as a bug |
| `1009` | client message larger than 64 KiB (`WS_MAX_MESSAGE_BYTES`) | reconnect; the client must not resend it |
| `1011` | internal error | reconnect with backoff |
| `1013` | server overloaded (event bus closed, too many sockets server-wide) | reconnect with longer backoff |
| `4001` | **session ended**: logout, revocation (own or by an admin), expiry, idle timeout, user disabled/deleted, role change, re-validation failed (including a database outage) | **do not reconnect blindly**: call `GET /me` and route (sign-in, pending step, or reconnect if still `full`) |
| `4008` | sustained flooding after `too_many_requests` responses | reconnect after at least 30 s |

Before closing with `4001` the server sends
`{"type":"event","event":"session.ended","data":{"reason":"revoked"|"expired"|"idle"|"logout"|"account_disabled"}}`
when it knows the reason. `reason` is informational only.

### Heartbeat

- Server: WebSocket ping frame every `heartbeat_secs` (25 s); a connection with no frame from the
  client for 60 s is dropped.
- Client: browsers cannot send ping frames, so the client calls `system.ping` every 25 s while the
  socket is open; no response within 10 s -> close and reconnect. This keeps proxies from idling the
  connection out and detects half-open sockets after sleep or network changes.

### Reconnect guidance

Exponential backoff with full jitter, 0.5 s doubling to a 30 s cap, reset after a connection stays
up for 60 s. Reconnect immediately on `online` and on `visibilitychange` to visible. After a
reconnect: re-subscribe every active topic and refetch (invalidate) all cached server data, because
events may have been missed. Requests in flight when the socket dropped fail locally with a
`connection_lost` client error; **mutations are never retried automatically** (the outcome is
unknown); reads may be.

### Limits (per socket unless noted; configurable, defaults shown)

| limit | default | on violation |
|---|---|---|
| client message size | 64 KiB (`WS_MAX_MESSAGE_BYTES`) | close `1009` (above 4x the limit the library drops the connection without a close code) |
| requests in flight | 16 (`WS_MAX_IN_FLIGHT`) | response `too_many_requests` |
| request rate | token bucket 20/s, burst 40 (`WS_RATE_PER_SEC`, `WS_RATE_BURST`) | response `too_many_requests` with `retry_after_seconds: 1` |
| `too_many_requests` responses | 200 within 60 s | close `4008` |
| subscriptions | 64 (`WS_MAX_SUBSCRIPTIONS`) | response `too_many_requests` |
| request duration | `REQUEST_TIMEOUT_SECS` (30 s) | response `request_timeout`; the operation is cancelled (an uncommitted transaction rolls back, as with REST) |
| sockets per user | 10 (`WS_MAX_SOCKETS_PER_USER`) | upgrade answers `429` |
| server messages | no frame limit; lists are paginated (`per_page` max 200) | - |

Login-style throttling (per-IP and per-account counters) stays where it is: on the REST login and
step-up endpoints.

## 7. Subscriptions and events

Events are **invalidation hints**: payloads carry ids and the names of changed fields, never
secrets and never data the recipient could not read through an RPC. The client reacts by
refetching through an authorised method. (Existing payloads that carry field values must be reduced
to this shape when the events are moved to the new envelope.)

### Methods

- `events.subscribe` `SubscribeParams {"topic"}` -> `SubscribeResult {"subscription_id","topic"}`.
  An unknown topic answers `validation_failed` (field `topic`). Subscribing again to a topic the
  socket already has returns the existing subscription.
- `events.unsubscribe` `UnsubscribeParams {"subscription_id"}` -> `OkResponse`; an unknown id
  answers `not_found`.

### Topics

| topic | who may subscribe | events (stage 1) |
|---|---|---|
| `user` | implicit for every socket, no subscribe needed | `session.revoked` (`{session_id}` or `{all: true}`), `session.reauthenticated` (own session only), `session.ended`, `project.access.changed` (`{project_id, level}`), `me.updated` (`{changed}`) |
| `projects` | any user | `project.created`, `project.updated`, `project.archived`, `project.restored`, `project.deleted` (admins only, § 35.2), `project.repo_visibility.updated` (stage 2, ADR 0039), `project.repo_access.updated` (§ 35.1) — only for projects the caller can see at delivery time |
| `project:<uuid>` | caller passes `rbac::require_project(Need::Read)` at subscribe time, else `not_found` | `project.updated` (`{project_id, changed}`), `project.archived`, `project.member.set`, `project.member.removed`; stage 2: every project event of the closed schema below |
| `admin` | global role `admin`, else `forbidden` | `user.created`, `user.updated`, `user.deleted`, `github_credential.created`, `github_credential.updated`, `github_credential.deleted`, `project.member.set`, `project.member.removed`; stage 2: the admin events below and the project events also meant for admins (`threat_model.proposed`, `severity_override.updated`) of every project |

### Stage-2 events (`docs/design/stage2.md` § 21.2, ADR 0036)

Stage-2 events have a closed schema in `crates/core/src/events.rs` (`app_core::events::SPECS`):
an allow-listed name, typed fields, no other keys, at most 1 KiB. The audience follows from the
**name**, never from the payload. Every project event carries `project_id` in `data`.

| event | data | topics |
|---|---|---|
| `scan.created` | `{scan_id, continues_scan_id?}` (`continues_scan_id`: the earlier scan of a continuation, `docs/design/stage2.md` § 32.10) | `project:<id>` |
| `scan.updated` | `{scan_id, status, phase}` | `project:<id>` |
| `scan.progress` | `{scan_id, phase, done, total}` | `project:<id>` |
| `scan.finished` | `{scan_id, status}` | `project:<id>` |
| `finding.created` | `{finding_id}` | `project:<id>` |
| `finding.updated` | `{finding_id, changed?}` (`changed`: `state`, `outcome`, `severity`, `assignee`, `history`) | `project:<id>` |
| `finding.commented` | `{finding_id}` | `project:<id>` |
| `threat_model.proposed` | `{version_id}` | `project:<id>`, `admin` |
| `threat_model.updated` | `{version_id}` | `project:<id>` |
| `threat_model.change_request.updated` | `{change_request_id}` | `project:<id>` |
| `severity_override.updated` | `{finding_id, request_id}` | `project:<id>`, `admin` |
| `project.scan_config.updated` | `{}` (also after a registry change) | `project:<id>` |
| `project.schedule.updated` | `{schedule_id}` | `project:<id>` |
| `project.repo_visibility.updated` | `{}` (refetch `projects.get`) | `projects`, `project:<id>` |
| `llm_connector.created` / `.updated` / `.deleted` / `.tested` | `{connector_id}` | `admin` |
| `llm_model.updated` | `{connector_id, model_id}` | `admin` |
| `agent_config.updated` | `{scope_project_id?}` | `admin` |
| `scan_settings.updated` | `{}` | `admin` |
| `llm_connector.models_listed` | `{connector_id}` (§ 30.3) | `admin` |
| `llm_probe.updated` | `{run_id}` (§ 30.7; also the runs of automatic evaluation, § 34.9) | `admin` |
| `llm_assignment.updated` | `{proposal_id?}` (§ 34.13; was `llm_setup.updated`) | `admin` |
| `llm_health.changed` | `{connector_id, model_id?}` (§ 34.5: a model or connector went out of rotation or came back; no `model_id` for a connector) | `admin` |
| `llm_settings.updated` | `{}` (§ 34.10: auto-evaluation, ceiling or decision model changed) | `admin` |
| `project.profile.updated` | `{profile_id}` (§ 31.11) | `project:<id>` |
| `project.repo_access.updated` | `{}` (§ 35.1: the repository access check stored a result; refetch `projects.get` and `scans.availability`) | `projects`, `project:<id>` |
| `github_credential.access_updated` | `{credential_id}` (§ 35.1: the credential's check or the access state of one of its projects changed) | `admin` |

Delivery: an API operation writes its event with `pg_notify('css_events', ...)` inside its
transaction and puts it on the in-process bus after the commit; the worker only uses
`pg_notify`. Every API replica keeps **one** `LISTEN css_events` connection
(`crates/api/src/events_listener.rs`, its own one-connection pool) and turns each notification
into a bus event after validating it against the schema; malformed or unknown payloads are dropped
and logged by error kind only (never the payload). A replica drops the echo of its own events by
`event_id`. After the LISTEN connection was lost (it reconnects with backoff 1 s to 30 s),
notifications sent meanwhile are gone, so the server sends `events.lagged` to **every** socket,
outside any topic; clients refetch what they show.

### Per-event authorisation

An event reaches a socket only if **both** hold at delivery time:

1. its `Audience` matches the socket's user (existing `Connection::may_see`: own user, admins,
   project members; the membership cache is cleared on every re-validation and on every own
   access event), and
2. the socket has a subscription whose topic covers the event (the `user` topic is implicit).

When access to a subscribed topic is lost (membership removed, project archived, demotion — a role
change also revokes the sessions), the server drops the subscription and sends
`{"type":"event","event":"subscription.ended","subscription_id":"s-3","data":{"reason":"not_found"}}`
(`not_found` also for a lost membership: never reveal more than the RPC would). If the in-process
bus lags and drops events, the server sends `{"type":"event","event":"events.lagged","data":{}}`;
the client then refetches everything it shows.

Audiences as implemented: `project.updated`, `project.archived`, `project.member.set` and
`project.member.removed` go to `Audience::Project` (members and admins; for this audience a
membership of an archived project still counts, so members learn about the archive);
`project.created`, `project.deleted` (`{project_id}`, § 35.2), `user.*` and `github_credential.*`
to `Audience::Admins`; `project.restored` (`{project_id}`, § 35.2) to `Audience::Project`;
`session.reauthenticated` to `Audience::Session(id)`; the other `user`-topic events to
`Audience::User`. `project.access.changed` and `session.revoked` re-validate the socket before
delivery; lost subscriptions end right after the event that caused it.

## 8. Method catalogue

Naming: `<area>.<action>`, snake_case. Types are named after `crates/api-types` (module in
brackets); **new** marks a params wrapper to add there (an id plus, where needed, the unchanged
REST request type under `patch`, so `null`-clearing fields keep their `double_option` encoding).
Access labels as in `stage1.md` § Who may call, plus **project-admin** = `rbac::require_project`
with `Need::Admin` (admins pass; members get `forbidden`; non-members `not_found`).

| method | replaces | params | result | access |
|---|---|---|---|---|
| `system.ping` | WS `ping` | `PingParams {nonce?}` new [ws] | `PongResult {nonce, server_time}` new [ws] | user (no activity refresh) |
| `events.subscribe` | - | `SubscribeParams {topic}` new [ws] | `SubscribeResult` new [ws] | per topic (§ 7) |
| `events.unsubscribe` | - | `UnsubscribeParams {subscription_id}` new [ws] | `OkResponse` [common] | user |
| `me.get` | `GET /me` (full sessions; REST `GET /me` stays for bootstrap) | - | `MeResponse` [me] | user |
| `me.update` | `PATCH /me` | `UpdateMeRequest` [me] | `MeResponse` [me] | user |
| `me.recovery_codes.status` | `GET /me/recovery-codes` | - | `RecoveryCodesStatus` [me] | user |
| `me.recovery_codes.regenerate` | `POST /me/recovery-codes/regenerate` | - | `RecoveryCodesResponse` [me] | user+reauth |
| `me.totp.disable` | `POST /me/totp/disable` | - | `OkResponse` | user+reauth |
| `me.sessions.list` | `GET /me/sessions` | - | `Vec<SessionSummary>` [me] | user |
| `me.sessions.revoke` | `DELETE /me/sessions/{id}` | `IdParams {id}` new [common] | `OkResponse` | user; revoking the current session closes this socket with `4001` after the response |
| `me.passkeys.list` | `GET /me/passkeys` | - | `Vec<Passkey>` [passkeys] | user |
| `me.passkeys.register_start` | `POST /me/passkeys/register/start` | `PasskeyRegisterStartRequest` [passkeys] | `PasskeyChallengeResponse` [auth] | user+reauth |
| `me.passkeys.register_finish` | `POST /me/passkeys/register/finish` | `PasskeyRegisterFinishRequest` [passkeys] | `Passkey` | user (challenge bound to the session) |
| `me.passkeys.rename` | `PATCH /me/passkeys/{id}` | `RenamePasskeyParams {id, name}` new [passkeys] | `Passkey` | user+reauth |
| `me.passkeys.delete` | `DELETE /me/passkeys/{id}` | `IdParams` | `OkResponse` | user+reauth |
| `users.list` | `GET /users` | `UserListQuery` [users] | `Page<User>` [common, users] | admin |
| `users.get` | `GET /users/{id}` | `IdParams` | `User` | admin |
| `users.create` | `POST /users` | `CreateUserRequest` [users] | `User` | admin, +reauth if `role = admin` |
| `users.update` | `PATCH /users/{id}` | `UpdateUserParams {id, patch: UpdateUserRequest}` new [users] | `User` | admin, +reauth if `role` changes or `disabled: true` for an admin target |
| `users.delete` | `DELETE /users/{id}` | `IdParams` | `OkResponse` | admin, +reauth if the target is an admin |
| `users.reset_password` | `POST /users/{id}/reset-password` | `AdminResetPasswordParams {id, new_password}` new [users] | `OkResponse` | admin+reauth |
| `users.reset_mfa` | `POST /users/{id}/reset-mfa` | `IdParams` | `OkResponse` | admin+reauth |
| `users.unlock` | `POST /users/{id}/unlock` | `IdParams` | `OkResponse` | admin |
| `projects.list` | `GET /projects` | `ProjectListQuery` [projects] | `Page<Project>` | user (admins: all; users: memberships) |
| `projects.get` | `GET /projects/{id}` | `IdParams` | `Project` [projects] | member |
| `projects.create` | `POST /projects` | `CreateProjectRequest` [projects] | `Project` | admin |
| `projects.update` | `PATCH /projects/{id}` | `UpdateProjectParams {id, patch: UpdateProjectRequest}` new [projects] | `Project` | project-admin |
| `projects.archive` | `DELETE /projects/{id}` | `IdParams` | `OkResponse` | project-admin |
| `projects.members.list` | `GET /projects/{id}/members` | `ProjectIdParams {project_id}` new [members] | `Vec<ProjectMember>` [members] | member |
| `projects.members.put` | `PUT /projects/{id}/members/{user_id}` | `PutMemberParams {project_id, user_id, level}` new [members] | `ProjectMember` | project-admin |
| `projects.members.remove` | `DELETE /projects/{id}/members/{user_id}` | `MemberRefParams {project_id, user_id}` new [members] | `OkResponse` | project-admin |
| `github_credentials.list` | `GET /github-credentials` | - | `Vec<GithubCredential>` [github] | admin |
| `github_credentials.get` | `GET /github-credentials/{id}` | `IdParams` | `GithubCredential` | admin |
| `github_credentials.create` | `POST /github-credentials` | `CreateGithubCredentialRequest` [github] | `GithubCredential` | admin+reauth |
| `github_credentials.update` | `PATCH /github-credentials/{id}` | `UpdateGithubCredentialParams {id, patch: UpdateGithubCredentialRequest}` new [github] | `GithubCredential` | admin, +reauth if `token` is sent |
| `github_credentials.delete` | `DELETE /github-credentials/{id}` | `IdParams` | `OkResponse` | admin+reauth |
| `audit_log.list` | `GET /audit-log` | `AuditListQuery` [audit] | `AuditListResponse` [audit] | admin |

Order of checks per method is unchanged from REST: session (§ 4) -> role -> project access ->
step-up -> validation -> write. A malformed id (not a UUID) fails params decoding with
`bad_request`; a well-formed id of a missing or invisible resource answers `not_found`.

### Pagination

Unchanged from REST, carried in `params`: offset pagination (`page`, `per_page` max 200 ->
`Page<T> {items, page, per_page, total}`) for `users.list` and `projects.list`; keyset pagination
(`before_id`, `limit` max 200 -> `next_before_id`) for `audit_log.list`. Results are never streamed
in chunks in stage 1; long-running work (stage 2 scans) reports progress through events.

### 8.1 Stage-2 methods

Defined in `docs/design/stage2.md` § 21.1 (§ 30.13 and § 34.16 for the LLM settings, § 31.11 for
the project profile, § 32.10 for continuing an unfinished scan, § 35.5 for archived projects and the
repository access check); types in the `crates/api-types` modules `llm`, `llm_setup`, `profile`,
`projects`, `settings`, `scans`, `findings` and `threat_models` (module in brackets). Methods for which
`api::ws::methods::is_pending` holds have their final guards but answer `501 not_implemented` until their
build package lands (§ 29.2, § 32.13, § 34.20, § 35.6); none is pending now. The wizard methods `llm_setup.get`, `llm_setup.update`, `llm_probe.start`,
`llm_probe.cancel` and `llm_probe.latest` were removed and `llm_setup.propose`, `llm_setup.proposal`
and `llm_setup.apply` renamed (§ 34.16); a removed name answers `unknown_method`. Every stage-2 method
runs its guard first (session, role, project access via the entity's project, step-up as listed),
then validation, then the write with its audit entry and event; the authorisation of every method
for admin, resolver, reader, non-member and unauthenticated callers is tested in
`crates/api/tests/stage2_authz.rs`, the behaviour in `crates/api/tests/stage2_ops.rs`. Details per
method (caps, refusals, what members do not see): `docs/api/stage2.md`. Operations addressed by an entity id (`scans.get {id}`)
resolve the entity's project first; a missing entity and a project the caller cannot see both
answer `not_found`. Keyset lists: `scans.list` (`before` = `created_at`), `scans.llm_calls` and
`findings.history` (`before_id`); offset lists: `findings.list`, `scans.candidates` (optional
`statuses` filter within rejected, `unverified_budget`, `unverified_time`), `scans.analyser_hits`,
`scans.coverage`.

| method | replaces | params | result | access |
|---|---|---|---|---|
| `llm_connectors.list` | - | - | `Vec<LlmConnector>` [llm] | admin |
| `llm_connectors.get` | - | `IdParams` [common] | `LlmConnector` [llm] | admin |
| `llm_connectors.create` | - | `CreateLlmConnectorRequest` [llm] | `LlmConnector` [llm] | admin+reauth |
| `llm_connectors.update` | - | `UpdateLlmConnectorParams` [llm] | `LlmConnector` [llm] | admin, +reauth if `key` is sent, `allow_private_network` is turned on, `base_url`/`kind` change, or `enabled` is set to `false` (disabling removes the connector's models from the global assignment, § 34.29) |
| `llm_connectors.delete` | - | `IdParams` [common] | `OkResponse` [common] | admin+reauth (removes the models from the global assignment; `conflict` `used_by_project_override` while a project override uses one, § 34.29) |
| `llm_connectors.test` | - | `IdParams` [common] | `JobAccepted` [llm] | admin |
| `llm_models.list` | - | `LlmModelListQuery` [llm] | `Vec<LlmModel>` [llm] | admin (`[]` for a disabled connector, § 34.29) |
| `llm_models.create` | - | `CreateLlmModelRequest` [llm] | `LlmModel` [llm] | admin |
| `llm_models.update` | - | `UpdateLlmModelParams` [llm] | `LlmModel` [llm] | admin |
| `llm_models.delete` | - | `IdParams` [common] | `OkResponse` [common] | admin (as `llm_connectors.delete` for one model, § 34.29) |
| `llm_models.import_prices` | - | `ConnectorIdParams` [llm] | `JobAccepted` [llm] | admin |
| `agent_configs.get` | - | `AgentConfigsQuery` [llm] | `AgentConfigsResponse` [llm] | admin |
| `agent_configs.put` | - | `PutAgentConfigParams` [llm] | `AgentGroupConfig` [llm] | admin (project override: project-admin) |
| `agent_configs.delete_override` | - | `DeleteAgentOverrideParams` [llm] | `OkResponse` [common] | project-admin |
| `scan_settings.get` | - | - | `ScanSettings` [settings] | admin |
| `scan_settings.put` | - | `UpdateScanSettingsRequest` [settings] | `ScanSettings` [settings] | admin |
| `projects.scan_config.get` | - | `ProjectIdParams` [common] | `ProjectScanConfig` [settings] | member |
| `projects.scan_config.put` | - | `UpdateProjectScanConfigParams` [settings] | `ProjectScanConfig` [settings] | project-admin, +reauth for custom install/build commands |
| `projects.registries.list` | - | `ProjectIdParams` [common] | `Vec<ProjectRegistry>` [settings] | project-admin |
| `projects.registries.put` | - | `PutRegistryParams` [settings] | `ProjectRegistry` [settings] | project-admin+reauth (token write-only) |
| `projects.registries.delete` | - | `IdParams` [common] | `OkResponse` [common] | project-admin |
| `projects.schedules.list` | - | `ProjectIdParams` [common] | `Vec<ScanSchedule>` [settings] | member |
| `projects.schedules.put` | - | `PutScheduleParams` [settings] | `ScanSchedule` [settings] | project-admin |
| `projects.schedules.delete` | - | `IdParams` [common] | `OkResponse` [common] | project-admin |
| `scans.list` | - | `ScanListQuery` [scans] | `ScanListResponse` [scans] | member |
| `scans.get` | - | `IdParams` [common] | `Scan` [scans] | member |
| `scans.start` | - | `StartScanParams` [scans] | `Scan` [scans] | resolver |
| `scans.availability` | - | `ScanAvailabilityQuery` [scans] | `ScanAvailability` [scans] | member |
| `scans.cancel` | - | `IdParams` [common] | `Scan` [scans] | resolver |
| `scans.continue` | - | `ContinueScanParams` [scans] | `Scan` [scans] | resolver |
| `scans.coverage` | - | `ScanCoverageQuery` [scans] | `ScanCoverageResponse` [scans] | member |
| `scans.candidates` | - | `ScanItemsQuery` [scans] | `Page<Candidate>` [scans] | member |
| `scans.analyser_hits` | - | `AnalyserHitsQuery` [scans] | `Page<AnalyserHitInfo>` [scans] | member |
| `scans.usage` | - | `IdParams` [common] | `ScanUsage` [scans] | member |
| `scans.llm_calls` | - | `LlmCallsQuery` [scans] | `LlmCallsResponse` [scans] | admin |
| `scans.llm_payload.get` | - | `LlmPayloadParams` [scans] | `LlmPayload` [scans] | admin+reauth |
| `scans.targeted_preview` | - | `TargetedPreviewQuery` [scans] | `TargetedPreview` [scans] | resolver |
| `scans.checks` | - | `ScanChecksQuery` [scans] | `ScanChecks` [scans] | member |
| `findings.list` | - | `FindingListQuery` [findings] | `Page<FindingListItem>` [findings] | member |
| `findings.counts` | - | `FindingCountsQuery` [findings] | `FindingCounts` [findings] | member |
| `findings.get` | - | `FindingGetParams` [findings] | `Finding` [findings] | member |
| `findings.history` | - | `FindingHistoryQuery` [findings] | `FindingHistoryResponse` [findings] | member |
| `findings.comments.list` | - | `IdParams` [common] | `Vec<FindingComment>` [findings] | member |
| `findings.comments.create` | - | `CreateFindingCommentParams` [findings] | `FindingComment` [findings] | resolver |
| `findings.set_state` | - | `SetFindingStateParams` [findings] | `Finding` [findings] | resolver |
| `findings.assign` | - | `AssignFindingParams` [findings] | `Finding` [findings] | resolver |
| `findings.resolve_review` | - | `ResolveReviewParams` [findings] | `Finding` [findings] | resolver |
| `findings.reverify` | - | `ReverifyParams` [findings] | `Scan` [scans] | resolver |
| `findings.severity.propose` | - | `ProposeSeverityParams` [findings] | `SeverityOverride` [findings] | resolver |
| `findings.severity.decide` | - | `DecideSeverityParams` [findings] | `SeverityOverride` [findings] | project-admin |
| `findings.severity.withdraw` | - | `IdParams` [common] | `SeverityOverride` [findings] | resolver (own request) |
| `findings.test.get` | - | `IdParams` [common] | `FindingTestResponse` [findings] | member |
| `threat_models.get` | - | `ThreatModelGetParams` [threat_models] | `ThreatModelVersion` [threat_models] | member |
| `threat_models.versions` | - | `ProjectIdParams` [common] | `Vec<ThreatModelVersionSummary>` [threat_models] | member |
| `threat_models.diff` | - | `ThreatModelDiffParams` [threat_models] | `ThreatModelDiff` [threat_models] | member |
| `threat_models.approve` | - | `ApproveThreatModelParams` [threat_models] | `ThreatModelVersion` [threat_models] | project-admin |
| `threat_models.reject` | - | `RejectThreatModelParams` [threat_models] | `ThreatModelVersion` [threat_models] | project-admin |
| `threat_models.edit` | - | `EditThreatModelParams` [threat_models] | `ThreatModelVersion` [threat_models] | project-admin |
| `threat_models.change_requests.list` | - | `ChangeRequestListQuery` [threat_models] | `Vec<ThreatModelChangeRequest>` [threat_models] | member |
| `threat_models.change_requests.create` | - | `CreateChangeRequestParams` [threat_models] | `ThreatModelChangeRequest` [threat_models] | resolver |
| `threat_models.change_requests.decide` | - | `DecideChangeRequestParams` [threat_models] | `ThreatModelChangeRequest` [threat_models] | project-admin |
| `verdict_cache.invalidate` | - | `ProjectIdParams` [common] | `VerdictCacheInvalidated` [threat_models] | project-admin+reauth |
| `llm_connectors.list_models` | - | `IdParams` [common] | `JobAccepted` [llm] | admin |
| `llm_connectors.provider_models` | - | `ProviderModelsQuery` [llm_setup] | `ProviderModelList` [llm_setup] | admin |
| `llm_models.import` | - | `ImportModelsParams` [llm_setup] | `ImportModelsResult` [llm_setup] | admin |
| `llm_probe.get` | - | `IdParams` [common] | `ProbeRun` [llm_setup] | admin |
| `llm_connectors.put_back` | - | `IdParams` [common] | `ConnectorHealth` [llm] | admin (also resets the connector's error label, § 34.29) |
| `llm_connectors.clear_failure` | - | `IdParams` [common] | `LlmConnector` [llm] | admin (pending, § 34.29: connector back in rotation, else `conflict` `connector_out`) |
| `llm_models.put_back` | - | `IdParams` [common] | `ModelHealth` [llm] | admin |
| `llm_models.evaluate` | `llm_probe.start` | `EvaluateModelsParams` [llm_setup] | `EvaluateModelsResult` [llm_setup] | admin |
| `llm_models.evaluate_missing` | - | - | `EvaluateMissingResult` [llm_setup] | admin |
| `llm_models.evaluation_cancel` | `llm_probe.cancel` | `EvaluationCancelParams` [llm_setup] | `ModelEvaluation` [llm] | admin |
| `llm_activity.get` | - | - | `LlmActivity` [llm_activity] | user (scans of projects the caller cannot read appear without scan and project, § 37) |
| `llm_settings.get` | `llm_setup.get` | - | `LlmSettings` [llm_setup] | admin |
| `llm_settings.update` | `llm_setup.update` | `UpdateLlmSettingsParams` [llm_setup] | `LlmSettings` [llm_setup] | admin |
| `llm_assignment.propose` | `llm_setup.propose` | `ProposeAssignmentParams` [llm_setup] | `AssignmentProposal` [llm_setup] | admin |
| `llm_assignment.get` | `llm_setup.proposal` | `AssignmentGetParams` [llm_setup] | `AssignmentGetResult` [llm_setup] | admin |
| `llm_assignment.apply` | `llm_setup.apply` | `ApplyAssignmentParams` [llm_setup] | `AgentConfigsResponse` [llm] | admin |
| `llm_assignment.discard` | - | `DiscardAssignmentParams` [llm_setup] | `AssignmentProposal` [llm_setup] | admin |
| `llm_assignment.removals` | - | - | `AssignmentRemovals` [llm_setup] | admin (pending, § 34.29: open removals, newest first, at most 200) |
| `llm_decision_model.set` | - | `SetDecisionModelParams` [llm_setup] | `DecisionModelSummary` [llm_setup] | admin |
| `projects.profile.get` | - | `ProfileGetParams` [profile] | `ProfileResponse` [profile] | member |
| `projects.profile.versions` | - | `ProjectIdParams` [common] | `Vec<ProfileVersionSummary>` [profile] | member |
| `projects.profile.refresh` | - | `RefreshProfileParams` [profile] | `JobAccepted` [llm] | project-admin |
| `projects.profile.cancel` | - | `ProjectIdParams` [common] | `OkResponse` [common] | project-admin |
| `projects.archived.list` | - | `ArchivedProjectListQuery` [projects] | `Page<ArchivedProject>` [common, projects] | admin |
| `projects.restore` | - | `IdParams` [common] | `Project` [projects] | admin (schedules of the project stay off) |
| `projects.delete` | - | `DeleteProjectParams` [projects] | `ProjectDeleted` [projects] | admin+reauth (archived projects only; the typed name must match) |
| `projects.repo_access.check` | - | `ProjectIdParams` [common] | `RepoAccessCheckAccepted` [projects] | resolver (1 a minute and 10 an hour per project; beyond: `too_many_requests` with `retry_after_seconds`) |

### Sensitive data on the socket

`users.create`, `users.reset_password` and `github_credentials.create|update` carry passwords and
tokens in `params`. Frames are protected by TLS only (ADR 0025). The server must **never log raw
frames or params** (log method, id, request id, outcome, duration); the client never logs them
either.

## 9. Transport security and `GET /config`

### `GET /api/v1/config` — public

`200 PublicConfig` [new module `config`]:

```json
{"insecure_transport_allowed":false,"supported_locales":["en","cs"],
 "ws_path":"/api/v1/ws","ws_protocol":"css.v1","reauth_window_secs":600,
 "llm_localhost_is_docker_host":false}
```

`llm_localhost_is_docker_host` is `LLM_LOCALHOST_IS_DOCKER_HOST` (ADR 0056): the LLM connector form
then says under the address that `localhost`, `127.0.0.1` or `[::1]` goes to the machine that runs
Docker. It is the one field that tells an anonymous visitor something about the deployment's
configuration (that it runs in Docker and allows this routing); it carries no address or secret.

Why a REST endpoint: the sign-in screen must show the insecure-transport warning before any
session exists, and the socket requires a full session, so the information cannot come over the
WebSocket. It is unauthenticated, static per deployment, holds no secret and reveals nothing an
attacker cannot observe by connecting (whether the site uses TLS). No version number (that stays in
`GET /health`). It is exempt from the TLS check (below) so the UI can explain the problem instead of
failing silently. `cache-control: no-store` like every API response.

### Enforcement when `ALLOW_UNSECURE_WEB` is `false` (default)

Chosen: **startup validation plus a per-request proxy assertion**.

1. **Startup** (`ApiConfig::from_env`): refuse to start unless `PUBLIC_ORIGIN` is `https://…`
   (the current `localhost` exception is removed; local runs use Caddy's internal CA at
   `https://localhost`), `COOKIE_SECURE=true`, and `TRUST_PROXY_HEADERS=true` (the API listens on
   plain HTTP inside the compose network; only the trusted proxy knows the browser's scheme).
2. **Per request:** every request except `GET /health` and `GET /config`, including the WebSocket
   upgrade, must carry exactly one `X-Forwarded-Proto: https`; otherwise `403 tls_required`. Caddy
   sets this header itself and, with no `trusted_proxies` configured, overwrites a client-sent one,
   so it cannot be forged from outside. A proxy accidentally run in plain-HTTP mode
   (`SITE_ADDRESS=:80`) therefore fails closed instead of serving cookies over HTTP.
3. **Proxy:** `SITE_ADDRESS` is a host name; Caddy redirects HTTP to HTTPS and sends HSTS (as
   today). For local runs `SITE_ADDRESS=localhost` makes Caddy issue a certificate from its internal
   CA automatically; trust its root once on the host to avoid browser warnings (required for
   passkeys and browser password managers to work reliably).

Rejected alternatives: startup validation alone (a misconfigured proxy would silently serve HTTP);
TLS in the API process itself (duplicates the proxy, complicates certificate renewal); HSTS alone
(only protects browsers that have already seen it).

### When `ALLOW_UNSECURE_WEB=true`

- The three startup checks and the per-request check are skipped; `COOKIE_SECURE=false` is allowed
  (cookie name `css_session`); `ws://` works. (`COOKIE_SECURE=true` with an `http` origin is still
  refused unless the host is `localhost`.)
- The API logs a `WARN` at startup and `GET /config` returns `insecure_transport_allowed: true`.
- The UI shows a permanent, non-dismissible warning bar at the top of **every** page, including
  sign-in and setup ("Insecure connection: TLS is disabled on this server (ALLOW_UNSECURE_WEB).
  Do not use real credentials."). The bar is also shown whenever `location.protocol` is `http:`.
- Passkeys need a secure context: on plain HTTP they work only on `localhost`; the UI hides passkey
  options when `window.isSecureContext` is false.
- Intended for local development only; never in production.

## 10. Implementation notes

- **Operation layer:** move each removed handler's body into `crates/api/src/ops/<area>.rs` as
  `pub async fn <op>(state: &AppState, who: &Authenticated, ctx: &RequestContext, params: P) ->
  AppResult<R>`. The function performs the guard (`require_admin`, `require_recent_auth`,
  `rbac::require_project`) itself, so no transport can skip it. The kept REST handlers call
  operations the same way.
- **Dispatcher:** one table, `method name -> op fn` (params type inferred from the op), defined
  once by the `ws_methods!` macro in `crates/api/src/ws/methods.rs`; `api::ws::methods::all()`
  lists every method. A unit test asserts that the table and § 8 list the same methods; the TS
  method map (docs/frontend.md § Types) must be generated from `all()` and is not checked yet.
- **Session by id:** add `AuthService::resolve_session_by_id(session_id, user_id)` in
  `crates/auth`, with the same liveness, `full`, idle and user checks as `resolve_session`, and the
  `last_seen_at` refresh. Today's WS re-validation does not refresh `last_seen_at`; with WS-first
  traffic that would sign out active users after the idle timeout.
- **Tests:** port `crates/api/tests/authz_matrix.rs` and `http_flows.rs` to drive the WS methods
  (every method x role x membership x re-auth window, including `404` for non-members); keep REST
  tests for the remaining endpoints; add tests for: handshake refusals, `4001` on revoke/logout/
  idle, per-request re-check after a role change, `session.reauthenticated` only to the own
  session, subscription ending on membership removal, rate limits, `tls_required`, and that removed
  REST routes answer `404`.
- **Contract docs:** the removed endpoints are marked in `stage1.md` as "WS only" with their rule
  text kept there.

## 11. Implementation notes fixed by the backend (2026-12-19)

Details the design left open, as implemented (open to revision):

- **Session check per request** (`AuthService::resolve_session_by_id`) refreshes `last_seen_at`;
  `system.ping`, `events.subscribe|unsubscribe` and the periodic re-validation use
  `check_session_by_id` (no refresh). A database error during the per-request check answers that
  request with the error (`service_unavailable`/`internal`) and leaves the socket open; a failed
  periodic or event-triggered re-validation closes it with `4001` without `session.ended`.
- **Ending a session with requests in flight:** the socket stops accepting requests (they get
  `unauthenticated`), sends the responses still in flight (at most 2 s), then `session.ended`
  and `4001`. This is how `me.sessions.revoke` of the current session delivers its response
  before the close.
- **Logout** publishes `session.revoked` `{session_id, reason: "logout"}` to the user, so the
  session's sockets close at once with `session.ended` `{reason: "logout"}`.
- **Params errors** never echo a value (params carry passwords and tokens): type or value
  mismatches answer `bad_request` "invalid params: a field has the wrong type or value"; a missing
  field names the field.
- **Request ids:** a fresh UUID per request (also for connection methods and rejected requests);
  logs carry method, request id, outcome and duration only.
- **Not implemented yet:** the server-wide socket cap (`1013` is only sent when the event bus
  closes), `1001` on shutdown (graceful shutdown waits for open sockets) and `1011`. The heartbeat
  sends a WebSocket ping every 25 s and drops a connection silent for 60 s.
- **`ALLOW_UNSECURE_WEB=true`** keeps the old rule that `COOKIE_SECURE=true` over `http` is
  accepted only for `localhost`. The `X-Forwarded-Proto` check accepts exactly one header whose
  value is `https` (case-insensitive).
