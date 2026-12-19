# Architecture

Self-hosted LLM code security scanner (see `BRIEF.md` for goals and the build order). This file
describes the structure as built; decisions and their reasons are in `docs/adr/`. Current state:
**stage 1 backend is implemented** and verified end to end (API tests against PostgreSQL and a
headless-browser run against the Docker Compose deployment, in TLS and in `ALLOW_UNSECURE_WEB`
mode): accounts, sessions, TOTP, passkeys, roles, projects, GitHub credentials, audit log,
encrypted secrets, job queue. The web UI is a React app in `web/` (ADR 0023) covering every
stage 1 screen (setup, sign-in flows, projects with members and settings, account and security,
and for administrators users, GitHub credentials and the audit log). The browser talks to the
API over one WebSocket (ADR 0024, `docs/api/ws-protocol.md`); REST is left only for session flows, health and config.
TLS is enforced unless `ALLOW_UNSECURE_WEB=true` (ADR 0025). Scans, findings and LLM connectors
(stage 2 and later) do not exist yet; the worker only runs the job loop.

## Components

```
                 browser (single origin, e.g. https://scanner.example.com)
                                   │ HTTPS + WSS (plain HTTP/WS only with ALLOW_UNSECURE_WEB)
                          ┌────────▼────────┐
                          │  reverse proxy  │  TLS (ACME or internal CA), CSP and security headers,
                          │  (Caddy)        │  X-Forwarded-For/-Proto, request size limits
                          └───┬─────────┬───┘
                   /api/*     │         │   everything else
                 ┌────────────▼──┐   ┌──▼──────────────┐
                 │  api (axum)   │   │ frontend        │  static React app (web/dist)
                 │  WS /api/v1/ws│   │ (Caddy files)   │  served as files; untrusted client
                 │  + REST: auth,│   └─────────────────┘
                 │  health,config│
                 └──────┬────────┘
                        │ SQL (sqlx)
                 ┌──────▼────────┐        ┌──────────────────┐
                 │  PostgreSQL   │◄───────┤ worker           │  job queue consumer
                 │  data + queue │  SQL   │ (scans, stage 2+)│──► Docker socket proxy ──► scan containers
                 └──────▲────────┘        └──────────────────┘──► LLM providers, GitHub
                        │ SQL
                 ┌──────┴────────┐
                 │ scanctl (CLI) │  bootstrap admin, setup token, key rotation, maintenance
                 └───────────────┘
```

| component | binary / crate | responsibility |
|---|---|---|
| API | `api` (`crates/api`) | library (`lib.rs`: router, state; also used by the integration tests in `crates/api/tests/`) plus a thin binary (`main.rs`: config, serve). `ops/`: one transport-neutral function per operation with its own guards (session state, role, step-up, `rbac::require_project`), validation and audit. `ws/`: the `css.v1` WebSocket (`connection.rs`: handshake, per-message authorisation, limits, subscriptions, session end; `methods.rs`: the method table that dispatches to `ops/`). `routes/`: the remaining REST (health, config, setup, login/re-auth flows, logout, `GET /me`, password change, TOTP enrolment). Middleware: TLS guard, CSRF, request id, timeouts, body limit. Optional GitHub token live check (`github_check.rs`) |
| Worker | `worker` (`crates/worker`) | claims jobs from `jobs`, runs handlers with leases/heartbeats; stage 2: scans |
| CLI | `scanctl` (`crates/cli`) | migrations, bootstrap admin, setup token, MFA reset, unlock, session revocation, re-encryption |
| Shared DTOs | `crates/api-types` | wire types, WebSocket envelopes (`ws.rs`) + error codes, serde only; the web UI mirrors them in `web/src/api/types.ts` |
| Core | `crates/core` (`app-core`) | config, DB pool + migrations, keyring/AEAD, secrets, audit, error model, job queue, repositories |
| Auth | `crates/auth` | passwords, TOTP, recovery codes, passkeys, sessions, throttling, OIDC trait, `AuthService` |
| Web UI | `web/` | Vite + React + TypeScript (strict) + Tailwind CSS, shadcn/ui components copied into `src/components/ui` (ADR 0023, `docs/frontend.md`). Built into static files by `deploy/frontend.Dockerfile` and served by its own Caddy container. One WebSocket client per tab (`src/api/ws/client.ts`: ids, timeouts, heartbeat, backoff, close codes, re-auth retry), a small REST client for the session flows, React Router, TanStack Query, own typed i18n (en, cs) |

Dependency direction: `api-types` <- `app-core` <- `auth` <- `api`, `cli`; `worker` -> `app-core`.
`api-types` depends on nothing internal.

## Domain model (stage 1)

| concept | table(s) | notes |
|---|---|---|
| User | `users` | global role `admin`/`user`; `locale`; `auth_source` `local`/`oidc` (stage 4); soft delete; lockout counters; one `is_bootstrap_admin` (always local admin, cannot be deleted/disabled/demoted); at least one active admin (enabled, TOTP) must remain |
| Credentials | `password_credentials`, `totp_credentials`, `recovery_codes`, `passkey_credentials` | argon2id PHC; TOTP seed in `secrets`; recovery code hashes; serialised WebAuthn passkeys |
| WebAuthn ceremony | `webauthn_challenges` | server-side state, 5 min, single use |
| Session | `sessions` | SHA-256 of the cookie token; state `pending_*`/`full`; methods used; `reauthenticated_at` for step-up (ADR 0012; added by migration `20261218000002_stage1_integrity.sql`) |
| Setup token | `setup_tokens` | one-time token for creating the first admin via the web |
| Login attempt | `login_attempts` | per-IP throttling and forensics |
| Project | `projects` | GitHub repo URL, default branch, stage URL, output language, optional GitHub credential; archived = soft delete |
| Membership | `project_members` | `reader` / `resolver`; only role `user` (admins have implicit access, promotion deletes memberships) |
| GitHub credential | `github_credentials` | named fine-grained PAT; token in `secrets`; expiry; check status |
| Secret | `secrets` | every encrypted value (XChaCha20-Poly1305, key id for rotation); deleted with its owning row, never orphaned |
| Audit entry | `audit_log` | append-only (triggers block UPDATE/DELETE/TRUNCATE) |

Integrity rules live in the database as well (migration `20261218000002_stage1_integrity.sql`): triggers delete the `secrets` row of a deleted or re-pointed TOTP/GitHub credential, protect the bootstrap admin (no delete, disable, demote), allow memberships only for non-deleted users with role `user`, and forbid promoting a user who still has memberships. Trigger errors use SQLSTATE 23514 with a named constraint and are mapped like CHECK violations.

| Job | `jobs` | queue with priority, run_at, attempts, lease, dedupe key |

Stage 2+ adds scans, findings, LLM connectors and agent configuration.

## Data flows

**REST request through the API.** proxy (sets `X-Forwarded-Proto`, `X-Forwarded-For`,
`X-Request-Id`) -> request id -> trace -> security headers -> `tls_guard` (`403 tls_required`
without `X-Forwarded-Proto: https`, except `/health` and `/config`, unless `ALLOW_UNSECURE_WEB`)
-> timeout -> body limit -> `csrf_guard` (Origin + `x-requested-with` on writes;
Origin on the WebSocket upgrade) -> extractor guards (`AnySession`/`FullSession`: cookie ->
`sessions` lookup -> user re-read) -> handler -> repository + audit in one transaction -> JSON.
Unknown paths and methods answer `404`. Errors become the envelope in `error.rs`.

**WebSocket message through the API.** `GET /api/v1/ws` (cookie, `Origin`, subprotocol `css.v1`,
full session, per-user socket limit) -> `hello` -> for every `request` frame: size and rate
limits -> session re-validated by id (refreshes `last_seen_at`, re-reads user and role) ->
`ws::methods::dispatch` -> the operation in `ops/` with the same guards as before (role,
`require_recent_auth` for the 10-minute step-up window, ADR 0012; `rbac::require_project`, which
answers `not_found` to non-members) -> repository + audit (fresh request id per message; IP and
user agent from the upgrade) -> `response` frame with the same id. Details:
`docs/api/ws-protocol.md`.

**Login.** First factor (`POST /auth/login` password, or passwordless `/auth/passkey/start|finish`)
-> throttle checks -> verify -> session in a pending state or `full` -> pending steps in fixed
order: second factor (`/auth/login/totp|recovery-code|passkey/*`; admins: TOTP or recovery code
only, also after a passkey) -> password change -> TOTP enrolment (admins without TOTP; users when
`MFA_REQUIRED_FOR_USERS`) -> `full` (sets `reauthenticated_at`). Every step goes through
`session::transition` (rotates the token). See `docs/api/stage1.md` § Login, ADR 0004 and
ADR 0012.

**Step-up.** `POST /auth/reauth` (password/TOTP) or `/auth/reauth/passkey/start|finish` sets
`sessions.reauthenticated_at` and rotates the token; sensitive handlers require it within 10 min
or answer `403 reauthentication_required`.

**GitHub token check.** Off by default. With `GITHUB_TOKEN_CHECK=true`, saving a token makes the API call `GET {GITHUB_API_BASE}/user` with it (timeout `GITHUB_TOKEN_CHECK_TIMEOUT_SECS`) and store `ok`, `invalid`, `insufficient_permissions` or leave `unchecked`. It never blocks saving; the token is sent only to `GITHUB_API_BASE`.

**Secrets.** Writes: plaintext -> `Keyring::seal(aad = purpose:id)` -> `secrets` row. Reads only
server-side (`secrets::read`). Rotation: `scanctl reencrypt-secrets`. See ADR 0011.

**Jobs.** Producer `jobs::enqueue` (optional dedupe key) -> worker `jobs::dequeue`
(`FOR UPDATE SKIP LOCKED`, sets lease) -> handler with heartbeats -> `complete` or `fail`
(exponential backoff, `max_attempts`) -> `requeue_expired` reclaims crashed jobs.

**Realtime.** The same socket streams `event` frames: in-process `BroadcastEvent`s whose
`Audience` matches the user (implicit `user` topic) or a subscribed project topic, authorised again
for every event at delivery time. The session is re-checked by its id (so a cookie rotation does
not drop the socket) on every request, every 60 s and immediately on the user's own access events;
logout, revocation, expiry, idle timeout, a disabled account or a role change send
`session.ended` and close the socket with `4001`. Stage 2 will feed events from Postgres
`LISTEN/NOTIFY` so worker events reach all API replicas.

## Trust boundaries

1. **Browser -> proxy -> API.** The web UI is untrusted. All authorisation, validation and
   state transitions are enforced in the API, per REST request and per WebSocket message.
   Transport is TLS only (ADR 0025): the API refuses to start with an `http` origin and refuses
   requests the proxy did not receive over HTTPS, unless `ALLOW_UNSECURE_WEB=true` (development;
   permanent warning bar in the UI). Session cookie is `__Host-css_session`, `HttpOnly; Secure;
   SameSite=Strict`; REST writes need same-origin `Origin` and the custom header; the WebSocket
   upgrade needs the same-origin `Origin`. The proxy sets a strict CSP (`script-src 'self'`,
   `connect-src 'self'`, Trusted Types).
2. **API/worker -> PostgreSQL.** The database holds no plaintext secrets and no session tokens
   (hashes only). No service connects as a superuser (ADR 0017): `migrate` as the schema owner,
   API/CLI as `scanner_app` (DML only; `audit_log` is `INSERT, SELECT`, so it is append-only by
   privilege as well as by trigger), the worker as `scanner_worker` (the `jobs` table only).
3. **Master key.** Supplied by env/file at deploy time, never stored in the database; losing it
   loses all secrets.
4. **Worker -> scan container (stage 2).** Repository code is trusted to run but only inside a
   disposable, non-root, resource-limited container without credentials; Docker is reached via
   a restricted socket proxy. Repository content is data, never instructions (ADR 0006).
5. **Worker -> external services.** LLM providers, GitHub, MCP servers, SMTP/webhooks. Keys are
   decrypted only in the worker. Integrations are deterministic (ADR 0008).
6. **CLI.** Runs with database and master-key access inside the deployment; every write is
   audited with actor kind `cli`.

## Directory map

```
.
├── BRIEF.md                 agreed specification
├── ARCHITECTURE.md          this file
├── README.md / LICENSE / NOTICE / SECURITY.md
├── Cargo.toml / Cargo.lock  workspace, exact pins (ADR 0010)
├── rust-toolchain.toml      pinned toolchain
├── .env.example             every configuration variable
├── migrations/              SQL migrations (embedded via sqlx::migrate!)
├── docs/
│   ├── api/stage1.md        REST contract and DTOs of stage 1 (removed endpoints point to WS methods)
│   ├── api/ws-protocol.md   the css.v1 WebSocket protocol and method table
│   ├── deployment.md        Docker Compose deployment
│   ├── frontend.md          structure of the web UI
│   └── adr/                 architecture decision records
├── deploy/                  Dockerfiles, Caddyfiles (proxy, frontend), db-roles.sh, tests/test_deploy.py
├── crates/
│   ├── api-types/           DTOs, WebSocket envelopes, error codes
│   ├── core/                app-core: config, db, crypto, secrets, audit, jobs, repo/
│   │   └── tests/db.rs      integration tests (TEST_DATABASE_URL)
│   ├── auth/                password, totp, recovery, passkey, session, throttle, oidc, service
│   │   └── tests/           session store integration test
│   ├── api/                 lib, main, state, error, extract, middleware, rbac, validate, dto, github_check, ops/, ws/, routes/, tests/
│   ├── worker/              main loop + handlers
│   └── cli/                 scanctl
└── web/                     React web UI (ADR 0023): src/, tests/ (Vitest), mock/ (dev mock API), scripts/ (headless-Chrome e2e)
```

## Testing

- `cargo test --workspace` — unit tests; database tests skip without `TEST_DATABASE_URL`.
- `TEST_DATABASE_URL=postgres://… cargo test --workspace` — also runs migrations, secrets,
  audit append-only, job queue and session store tests against a real PostgreSQL.
- `cd web && pnpm typecheck && pnpm lint && pnpm test && pnpm build` — the web UI (Vitest covers
  the WS client, the password-manager markup of every credential form, that the UI's method
  list equals `ws-protocol.md` § 8, as a Rust unit test does for the API's method table, and the
  wire contract: `web/src/api/types.ts` against `web/tests/fixtures/wire-contract.json`, which
  `crates/api/tests/wire_contract.rs` writes from the real Rust DTOs and keeps current).
- `python3 -I deploy/tests/test_deploy.py` — compose invariants, proxy/TLS/CSP and image checks,
  database roles (needs Docker).
- `node web/scripts/e2e-stack.mjs` — headless Chrome against a fresh, throwaway deployment
  (setup, TOTP, sign-in, projects with members, settings and archiving, every admin screen,
  every account screen including passkeys through a virtual authenticator, re-auth prompts,
  non-member and non-admin refusals, session revocation, removed REST endpoints).
