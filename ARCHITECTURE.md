# Architecture

Self-hosted LLM code security scanner (see `BRIEF.md` for goals and the build order). This file
describes the structure as built; decisions and their reasons are in `docs/adr/`. Current state:
**stage 1 is implemented** and was verified end to end (HTTP flows and a browser run against the
Docker Compose deployment): accounts, sessions, TOTP, passkeys, roles, projects, GitHub credentials,
audit log, encrypted secrets, job queue, web UI. Scans, findings and LLM connectors (stage 2 and
later) do not exist yet; the worker only runs the job loop.

## Components

```
                 browser (single origin, e.g. https://scanner.example.com)
                                   │ HTTPS
                          ┌────────▼────────┐
                          │  reverse proxy  │  TLS, X-Forwarded-For, request size limits
                          └───┬─────────┬───┘
                   /api/*     │         │   everything else
                 ┌────────────▼──┐   ┌──▼──────────────┐
                 │  api (axum)   │   │ frontend (NSH   │  static WASM bundle;
                 │  REST + WS    │   │ Rust/WASM, or   │  untrusted client
                 └──────┬────────┘   │ React fallback) │
                        │            └─────────────────┘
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
| API | `api` (`crates/api`) | library (`lib.rs`: router, guards, handlers, state; also used by the integration tests in `crates/api/tests/`) plus a thin binary (`main.rs`: config, serve). `/api/v1` REST + `/api/v1/ws`; authentication guards, CSRF, RBAC, validation, audit; optional GitHub token live check (`github_check.rs`) |
| Worker | `worker` (`crates/worker`) | claims jobs from `jobs`, runs handlers with leases/heartbeats; stage 2: scans |
| CLI | `scanctl` (`crates/cli`) | migrations, bootstrap admin, setup token, MFA reset, unlock, session revocation, re-encryption |
| Shared DTOs | `crates/api-types` | wire types + error codes, serde only, compiles to wasm32 (used by the frontend) |
| Core | `crates/core` (`app-core`) | config, DB pool + migrations, keyring/AEAD, secrets, audit, error model, job queue, repositories |
| Auth | `crates/auth` | passwords, TOTP, recovery codes, passkeys, sessions, throttling, OIDC trait, `AuthService` |
| Frontend | `frontend/` | separate service (NSH 0.10.1, Rust/WASM; ADR 0002, ADR 0013). Own URL routing; a `wasm32`-only `web` module wraps browser APIs NSH lacks (WebSocket, WebAuthn) with `web-sys`/`wasm-bindgen`, pinned to `wasm-bindgen =0.2.129` because `nsh-gpu` requires it |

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

**Request through the API.** proxy -> `SetRequestId` -> trace -> timeout -> security headers ->
body limit -> `csrf_guard` (Origin + `x-requested-with` on writes) -> extractor guards
(`AnySession`/`FullSession`/`AdminSession`/…: cookie -> `sessions` lookup -> user re-read;
`RecentAuthSession`/`RecentAuthAdminSession` or `Authenticated::require_recent_auth` add the
10-minute step-up check for sensitive actions, ADR 0012) ->
handler -> validation (`validate.rs`) -> RBAC (`rbac::require_project`) -> repository + audit in
one transaction -> DTO (`dto.rs`) -> JSON. Errors become the envelope in `error.rs`.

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

**Realtime.** `/api/v1/ws` authenticates via the cookie and `Origin`, then forwards in-process
`BroadcastEvent`s whose `Audience` matches the user; re-checks the session (by its id, so a cookie rotation does not drop the socket) every 60 s (`ws_revalidate`) and closes the socket when it is gone, expired or the user is disabled.
Stage 2 will feed events from Postgres `LISTEN/NOTIFY` so worker events reach all API replicas.

## Trust boundaries

1. **Browser -> proxy -> API.** The frontend is untrusted. All authorisation, validation and
   state transitions are enforced in the API. Session cookie is `HttpOnly; Secure;
   SameSite=Strict`; writes need same-origin `Origin` and the custom header.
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
├── rust-toolchain.toml      pinned toolchain + wasm32 target
├── .env.example             every configuration variable
├── migrations/              SQL migrations (embedded via sqlx::migrate!)
├── docs/
│   ├── api/stage1.md        REST/WS contract for stage 1
│   ├── deployment.md        Docker Compose deployment
│   └── adr/                 architecture decision records
├── crates/
│   ├── api-types/           DTOs + error codes (wasm-compatible)
│   ├── core/                app-core: config, db, crypto, secrets, audit, jobs, repo/
│   │   └── tests/db.rs      integration tests (TEST_DATABASE_URL)
│   ├── auth/                password, totp, recovery, passkey, session, throttle, oidc, service
│   │   └── tests/           session store integration test
│   ├── api/                 lib, main, state, error, extract, middleware, rbac, validate, dto, github_check, routes/, tests/
│   ├── worker/              main loop + handlers
│   └── cli/                 scanctl
└── frontend/                separate frontend service (ADR 0002): src/, src/web/ (browser glue), mock-server/, scripts/
```

## Testing

- `cargo test --workspace` — unit tests; database tests skip without `TEST_DATABASE_URL`.
- `TEST_DATABASE_URL=postgres://… cargo test --workspace` — also runs migrations, secrets,
  audit append-only, job queue and session store tests against a real PostgreSQL.
- `cargo check -p api-types --target wasm32-unknown-unknown` — the shared types must stay
  wasm-compatible.
