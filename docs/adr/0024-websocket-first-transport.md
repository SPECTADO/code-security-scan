# 0024 — WebSocket-first transport; REST only for session flows, health, files and machines

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision: WS as primary transport, REST exceptions, per-message
  authorisation, socket closed on session end); Claude (decision, open to revision: envelope
  shape, close codes, limits, subscriptions, method names, `GET /me` kept as session bootstrap,
  TOTP enrolment kept on REST; details in `docs/api/ws-protocol.md`).

## Context
Stage 1 serves everything over REST plus a WebSocket for events. The user wants the browser to
talk to the backend primarily over one streamed, encrypted connection, with REST only where it is
unavoidable, without weakening any security property.

## Decision
- The UI uses one WebSocket (`/api/v1/ws`, subprotocol `css.v1`) for request/response RPC with
  correlation ids and for streamed events with subscriptions.
- REST remains only for: login and session flows (password, TOTP, recovery code, passkey,
  passwordless, setup, logout, step-up re-auth, forced password change, TOTP enrolment — anything
  that sets, rotates or clears the HttpOnly cookie or runs on a pending session), the session
  bootstrap `GET /me`, `GET /health`, public `GET /config`, file downloads and machine-to-machine
  calls (later stages). All other stage-1 REST endpoints are removed.
- One implementation per operation: an operation layer called by both the WS dispatcher and the
  remaining REST handlers; guards live in the operations, not in a transport.
- The upgrade requires a `full` session cookie and an exact `Origin`. Every message is authorised
  on arrival (session live, not idle, user enabled, current role, membership, step-up window read
  fresh); requests refresh `last_seen_at`. A session that ends closes the socket with `4001`.
- Step-up re-auth stays REST; the socket is bound to the session id, so cookie rotation does not
  end it, and a `session.reauthenticated` event informs the session's tabs.
- Events are invalidation hints authorised per event (audience + subscription) at delivery time.

## Consequences
- The authorisation matrix tests move from REST to WS methods; removed routes must answer `404`.
- New `api_types` items: envelope types, params wrappers, `unknown_method` and `tls_required`
  error codes, `PublicConfig`.
- One DB round trip per message for the session check (accepted; same as REST today).
- CSRF on the socket rests on the handshake `Origin` check plus `SameSite=Strict`; messages carry
  no CSRF header.
- Secrets (passwords, GitHub tokens) travel in WS frames: frames and params are never logged.

## Alternatives considered
- Keep REST for all CRUD and WS only for events: rejected by the user.
- Everything over WS including login: the HttpOnly cookie cannot be set or rotated over a socket.
- Authorise once at connect: would keep a demoted or removed user's rights until reconnect.
