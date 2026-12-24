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
TLS is enforced unless `ALLOW_UNSECURE_WEB=true` (ADR 0025). **Stage 2** (`docs/design/stage2.md`)
is built and integrated (work packages WP1-WP12, records in § 29.1; interfaces in
`docs/design/stage2-interfaces.md`): LLM connectors and agent groups, the scan pipeline in the
worker (clone, sandboxed install/index/analysers, Mapping and threat model, planner, hunters,
Critic, isolated tests, Reporter, partial results), the findings engine, every stage-2 WebSocket
method with its events, the scan, findings, administration and threat model screens, and the
benchmark runner and scorer. A dry run of the whole stack without an LLM provider passes; the
end-to-end run with real connectors on the benchmark (stage-2 exit criterion, ADR 0031) is next.
The **LLM setup wizard** (model listing and import with catalogue prices, aptitude probe, proposals
with an optional decision model as judge; ADR 0044, § 30) and the **project profile** with an
architecture map and the automatic first tools-only scan (ADR 0045, § 31) have their schema,
types, method guards and skeletons in place; their bodies are being built (§ 29.2).
**Continuing an unfinished scan** (ADR 0046, § 32): the backend is built (one eligibility function
in `app_core::continuation`, `scans.continue`, the worker takeover in `worker::scan::continuation`;
§ 32.14); the screens are C2's (§ 32.15).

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
                 │  PostgreSQL   │◄───────┤ worker           │  job queue consumer, scans
                 │  data + queue │  SQL,  │ (scanner_worker) │──► scan-broker ──► socket proxy ──► scan containers
                 │  NOTIFY events│  NOTIFY└──────────────────┘──► LLM providers, github.com:443
                        │ SQL
                 ┌──────┴────────┐
                 │ scanctl (CLI) │  bootstrap admin, setup token, key rotation, maintenance
                 └───────────────┘
```

| component | binary / crate | responsibility |
|---|---|---|
| API | `api` (`crates/api`) | library (`lib.rs`: router, state; also used by the integration tests in `crates/api/tests/`) plus a thin binary (`main.rs`: config, serve). `ops/`: one transport-neutral function per operation with its own guards (session state, role, step-up, `rbac::require_project`), validation and audit. `ws/`: the `css.v1` WebSocket (`connection.rs`: handshake, per-message authorisation, limits, subscriptions, session end; `methods.rs`: the method table that dispatches to `ops/`). `routes/`: the remaining REST (health, config, setup, login/re-auth flows, logout, `GET /me`, password change, TOTP enrolment). Middleware: TLS guard, CSRF, request id, timeouts, body limit. Optional GitHub token live check (`github_check.rs`) |
| Worker | `worker` (`crates/worker`) | claims jobs from `jobs` (queues `default`, `scan`, `agent`), runs handlers with leases/heartbeats; anonymous GitHub repository visibility check (`github.repo_visibility`, ADR 0039; its blocking HTTP transport `HttpTransport` is shared with the access check); repository access check with the project's token and credential checks (`repo_access.rs`: `github.repo_access`, `github.credential_check`, `github.repo_access_daily`; ADR 0052, § 35.1) and sandbox cleanup after a project is deleted for good (`project_cleanup.rs`: `project.cleanup_sandboxes`; ADR 0051, § 35.2); stage 2 (WP5): one job per scan phase (`scan/`: state machine, clone and per-replica source copies, sandbox calls through the broker, index import, analysers, masking set, Mapping, planner, dispatcher of `scan.task` jobs, SQL budget, verdicts, isolated tests, Reporter, finalise, cleanup; the quick scan of ADR 0040 in `scan/quick.rs`: analyser hits become Critic candidates, no Mapping, Planner or Hunters, and only findings its analysers cover may change; the tools-only scan of ADR 0042/0043 in `scan/tools_only.rs`: hits stored as unverified findings with the tool's severity estimate, no model call, never closes or downgrades; the targeted scan of ADR 0048 in `scan/targeted.rs`: the quick part with the quick scan's rules, plus the check packs that apply to the project's profile (the model-free profile layer is computed from the scan's own snapshot when none is stored for the commit; a preliminary threat model only orders the questions). All pack rules ship in the base semgrep rules and run in every scan; only a targeted scan keeps their hits, and only for checks that run. Each question check becomes one Hunters task per batch of up to 8 selected units (`pack:<check>:<batch>`, in budget order), its candidates carry the check id and go to the Critic; at finalise every check gets its state (`passed`, `finding`, `not_applicable`, `not_run`, with a reason and the incomplete flag) in `scan_checks`, and a continuation does not ask completed batches again), scheduler tick (full, quick, targeted or tools-only per schedule; a type whose models are not configured is skipped and audited), daily maintenance (trivy DB, osv-scanner DB, prune), connector test and price import jobs; the model health view and the database `HealthGate` of the scans (`llm_health.rs`: cached health rows read at most every 5 s, trial claims, signals, scan model events; § 34.5); LLM settings jobs `llm.list_models`, `llm.probe`, `llm.propose`, `llm.evaluate` (`llm_setup.rs`, `llm_setup/evaluate.rs`) and profile jobs `profile.build`, `profile.describe`, `project.auto_scan` (`profile/`; § 30, § 31); `profile.build` also stores the preliminary threat model draft (`profile/prelim.rs`, rules only) and `profile.describe` may refine it with one cheap model call of its run (§ 36.9.5). Never talks to Docker |
| CLI | `scanctl` (`crates/cli`) | migrations, bootstrap admin, setup token, MFA reset, unlock, session revocation, re-encryption; stage 2: `bench run|score|lint` (benchmark runner for full, quick or tools-only scans, scorer and lint, `bench/`), `doctor` (broker, images, trivy DB, osv-scanner DB, connectors) |
| LLM layer (stage 2) | `crates/llm` | `ChatModel`, `DecisionModel`, `Budget`, `CallRecorder` traits and `LlmClient` (reservation, retries, failover per call through the group's chain of primary, backup 1 and backup 2 with the place recorded per call, schema validation with one repair turn (the JSON is taken out of a sentence or fence around it, `validate.rs`), ensembles, cancellation; instance-wide model health behind the `HealthGate` trait, `health.rs`: models and connectors out of rotation are skipped, a due trial call is claimed, signals by error class per `docs/design/stage2.md` § 34.4 (a rate limit that outlasts a call's retries counts as one soft failure, ADR 0055), scan model events; typed error class, HTTP status and sanitised provider message per failed call, `provider_error.rs`; a provider's refusal of a large strict schema sends the call once more in plain mode on the same model and is remembered per connector, model and schema in a bounded process-wide memory, `strict_schema.rs`, ADR 0053); adapters for OpenAI-compatible, Anthropic, Ollama and System One endpoints; outbound HTTP under the SSRF policy at connect time (`http.rs`; it also routes loopback connector hosts to `host.docker.internal` when `LLM_LOCALHOST_IS_DOCKER_HOST` is on, ADR 0056); connector test and price import job bodies (WP2) |
| Agents (stage 2) | `crates/agents` | `Agents` trait and its implementation `LlmAgents` (WP6): embedded prompts and strict output schemas, per-block nonce fences around repository content, masking, read-only snapshot tools confined to the scan's source copy, the agent loop, one module per task kind (Mapping, planner, first pass and decision layer, hunters, Critic, test writer, Reporter), injection markers, selection and fenced rendering of the project profile's hints for the Hunters (`hints.rs`, chosen at plan time and stored in the task input), the profile model's threat list call (`profile_threats.rs`, no source code) |
| Sandbox broker (stage 2) | `scan-broker`, `css-egress` (`crates/broker`) | `scan-broker`: the only Docker API client (through `docker-socket-proxy`), fixed container templates with an invariant check (`templates.rs`), request validation, tar normalisation, per-scan volumes and internal networks, registry tokens for install steps only, output masking, sweeper, `/v1/doctor`. `css-egress`: CONNECT-only allow-list proxy on port 443 with per-step registrations and its control API. Worker side: `SandboxClient` and `HttpSandboxClient` (WP3) |
| Analysers (stage 2) | `crates/analysers`, `analysers/semgrep/` | parsers of semgrep, gitleaks, trivy, gosec and osv-scanner JSON (caps, path normalisation, fingerprints) and secret-masking helpers; the bundled semgrep rules (own rules, WP11) |
| Indexer (stage 2) | `css-indexer` (`crates/indexer`) | `index.v1` NDJSON record types and JSON Schema (`schema/index.v1.json`); tree-sitter extraction for TS/JS and Go (full tier) and Rust, Kotlin, Swift (basic tier), entry points, sinks, call graph and distances; runs in the sandbox (WP4). No database, network or `app-core` dependency |
| Shared DTOs | `crates/api-types` | wire types, WebSocket envelopes (`ws.rs`) + error codes, serde only; the web UI mirrors them in `web/src/api/types.ts` |
| Core | `crates/core` (`app-core`) | config, DB pool + migrations, keyring/AEAD, secrets, audit, error model, job queue, repositories; stage 2: `domain/` (wire enums, severity helpers, `jobs.rs`: queues, job kinds and payloads), `events.rs` (`pg_notify` event specs), `net_policy.rs` (SSRF policy), `findings/` (findings engine, WP7: `severity`, `cvss`, `cwe`, `fingerprint`, `lifecycle`, `overrides`, `verdict`, `canonical` JSON hashing), `tree.rs` (working-tree hash shared by the worker and `scanctl bench run`), `availability.rs` (which agent groups a scan type calls and whether usable models exist, and whether every model of a needed group is out of rotation for a hard refusal: the one source for `scans.start`, `scans.availability`, continuation and the scheduler, ADR 0043, § 34.8), `llm_health.rs` + `repo/llm_health.rs` (instance-wide model and connector health: state machine, backoff, trial claims, put back; § 34.3-§ 34.5), `llm_setup/` (model catalogue, agent roles, ranking rule `rank.v3`, evaluation states, `suitability.rs` with the cases and the score per agent of the thorough evaluation; § 30, § 34, § 38), `profile/` (technology detection, fingerprint, architecture map; `hierarchy.rs` groups the map by repository structure for `architecture_map.v2`; § 31, § 35.10), `repo/llm_spend.rs` (ledger of model runs outside scans), `repo_access.rs` (repository access check: outcome table, storing a result with audit, events and readiness, manual check limits, resetting the state when a project's repository, credential or token changes, the re-check of an old failure before a scan; § 35.1), `repo/project_archive.rs` (archived projects: list, restore, delete for good; § 35.2), `threat_prelim/` (the preliminary threat model built from a profile by fixed rules, and the merge of the profile model's additions; § 36.5, § 36.9.5, ADR 0050), `packs/` (check packs of the targeted scan, embedded from `packs/` by `build.rs`: parse and validate, which packs and checks apply to a profile, unit selection, budget order; § 36.9, ADR 0048), `NotImplemented` + `stub!` |
| Auth | `crates/auth` | passwords, TOTP, recovery codes, passkeys, sessions, throttling, OIDC trait, `AuthService` |
| Web UI | `web/` | Vite + React + TypeScript (strict) + Tailwind CSS, shadcn/ui components copied into `src/components/ui` (ADR 0023, `docs/frontend.md`). Built into static files by `deploy/frontend.Dockerfile` and served by its own Caddy container. One WebSocket client per tab (`src/api/ws/client.ts`: ids, timeouts, heartbeat, backoff, close codes, re-auth retry), a small REST client for the session flows, React Router, TanStack Query, own typed i18n (en, cs). The scan screens only mirror the backend: scan types the server says cannot be started (`scans.availability`) are shown inactive with its reason, and the finding counters come from `findings.counts`. The LLM settings are one page, `/admin/llm` (`web/src/features/admin/llm/settings/`: providers, models, assignment, decision model; § 34), and a scan shows its model switches and per-model usage by role |

**Shared LLM limits (ADR 0059, `docs/design/stage2.md` § 37).** `max_concurrency` and `max_models` of a
provider hold across all scans, evaluations and worker replicas: `LlmClient` asks a `CallLimiter`
(`crates/llm/src/limits.rs`) before each call, the worker's `DbLimiter` (`crates/worker/src/llm_limits.rs`)
answers from `llm_call_leases` and `llm_model_slots` (`crates/core/src/repo/llm_schedule.rs`). Scans that need
the same limited provider run one after another (`llm_connector_holds`, `scan_llm_waits`). The same
rows feed `llm_activity.get` and the indicator in the header of the web UI.

**Evaluation of models (ADR 0049, ADR 0060, `docs/design/stage2.md` § 34.12, § 38).** The quick evaluation runs
probe tasks (`agents::probe`). The thorough one (`crates/worker/src/llm_setup/deep.rs`) runs the scan's own
`LlmAgents` over an embedded sample project (`crates/worker/fixtures/deep`, never scanned as our code) and
grades the answers. Both share one queue and pause for scans.

Dependency direction: `api-types` <- `app-core` <- `auth` <- `api`, `cli`; `worker` -> `app-core`.
`api-types` depends on nothing internal. Stage 2: `llm` -> `app-core`; `agents` -> `llm`,
`analysers`, `app-core`; `broker` -> `app-core`; `worker` -> `llm`, `agents`, `broker`,
`analysers`, `indexer`; `analysers` and `indexer` depend on nothing internal.

Database roles: `scanner_owner` (migrations, owns the tables), `scanner_app` (api, scanctl),
`scanner_worker` (worker). Their privileges are granted table by table from one list kept
identical in `deploy/postgres/db-roles.sh` and the latest roles migration; the expected result is
`deploy/tests/expected_privileges.json` (ADR 0017, `docs/design/stage2.md` § 3.9).

## Domain model (stage 1)

| concept | table(s) | notes |
|---|---|---|
| User | `users` | global role `admin`/`user`; `locale`; `auth_source` `local`/`oidc` (stage 4); soft delete; lockout counters; one `is_bootstrap_admin` (always local admin, cannot be deleted/disabled/demoted); at least one active admin (enabled, TOTP) must remain |
| Credentials | `password_credentials`, `totp_credentials`, `recovery_codes`, `passkey_credentials` | argon2id PHC; TOTP seed in `secrets`; recovery code hashes; serialised WebAuthn passkeys |
| WebAuthn ceremony | `webauthn_challenges` | server-side state, 5 min, single use |
| Session | `sessions` | SHA-256 of the cookie token; state `pending_*`/`full`; methods used; `reauthenticated_at` for step-up (ADR 0012; added by migration `20261218000002_stage1_integrity.sql`) |
| Setup token | `setup_tokens` | one-time token for creating the first admin via the web |
| Login attempt | `login_attempts` | per-IP throttling and forensics |
| Project | `projects` | GitHub repo URL, default branch, stage URL, output language, optional GitHub credential, repository visibility from the anonymous check (a public repository needs no credential, ADR 0039); archived = soft delete |
| Membership | `project_members` | `reader` / `resolver`; only role `user` (admins have implicit access, promotion deletes memberships) |
| GitHub credential | `github_credentials` | named fine-grained PAT; token in `secrets`; expiry; check status |
| Secret | `secrets` | every encrypted value (XChaCha20-Poly1305, key id for rotation); deleted with its owning row, never orphaned |
| Audit entry | `audit_log` | append-only (triggers block UPDATE/DELETE/TRUNCATE) |

Integrity rules live in the database as well (migration `20261218000002_stage1_integrity.sql`): triggers delete the `secrets` row of a deleted or re-pointed TOTP/GitHub credential, protect the bootstrap admin (no delete, disable, demote), allow memberships only for non-deleted users with role `user`, and forbid promoting a user who still has memberships. Trigger errors use SQLSTATE 23514 with a named constraint and are mapped like CHECK violations.

| Job | `jobs` | queue with priority, run_at, attempts, lease, dedupe key |

Stage 2 adds LLM connectors and models, agent groups, scan settings, registries and schedules,
scans with phases, tasks, coverage, LLM calls and the code index, analyser runs and hits,
candidates and findings with events, evidence, controls, severity overrides and isolated tests,
threat model versions and change requests, the verdict cache and benchmark runs. Scan types:
full, quick, re-verification and tools-only; a finding's outcome `unverified` marks one only the
analysers reported (tools-only scan), with the tool's severity estimate, counted among the regular
findings only for leaked secrets and vulnerable dependencies (`findings.counted`). The domain
model, schema, sandbox and pipeline are in `docs/design/stage2.md` (ADRs 0026-0043). Added by
ADRs 0044 and 0045: provider model lists, probe runs and results, setup proposals and the wizard
state (admin only); project profiles (versions with technologies, statistics, an architecture map
and an optional model layer), profile runs and the automatic first-scan ledger (members read).
Added by ADR 0046: **scan chains**. A partial or failed full or quick scan can be continued by a
new scan of the same kind on the same pinned commit (`scans.continues_scan_id`, `chain_root_id`;
at most one continuation per scan, enforced by a unique index); the continuation takes over the
finished work of the link before it and does only the rest (`docs/design/stage2.md` § 32).
Eligibility is decided only on the server by `app_core::continuation` (typed reasons, also used
by `scans.get`, `scans.list` and `scans.availability`); the worker's takeover per phase lives in
`worker::scan::continuation` (Mapping skipped, plan and coverage taken over on the same index
snapshot, unverified candidates carried, the commit pinned by tree hash).
Added by ADR 0049 (`docs/design/stage2.md` § 34, migration `20261221000016`): **instance-wide
model and connector health** (`llm_model_health`, `llm_connector_health`; a missing row means
healthy) that takes a failing model or provider out of rotation for every scan; each agent group
has a **primary and up to two backups** (`agent_group_configs.primary_model_id`,
`backup1_model_id`, `backup2_model_id`, foreign keys, no backups for `decision`); what a scan
switched is recorded in `scan_model_events`; **automatic evaluation** of models (evaluation state
on `llm_models`, settings singleton `llm_settings`, replacing the wizard state) and assignment
proposals (`llm_setup_proposals`, now with `origin` and `better_groups`). The API's `put_back`
operations live in `crates/api/src/ops/llm_health.rs`; settings, evaluation, assignment and the
decision model in `crates/api/src/ops/llm_setup.rs`. The worker's `llm.evaluate` job
(`crates/worker/src/llm_setup/evaluate.rs`) evaluates the queued models one at a time and stores
a rule-only `rank.v2` proposal when the queue drains; the rules are pure functions in
`app_core::llm_setup` (`rank.rs` v2, `evaluation.rs`, `proposal.rs` with the "better" rule), the
decision task set is `agents::probe::decision`. Whether a model is a decision model is a
property of the model, not of its connector (correction of 2026-12-21, migration
`20261221000017`): `app_core::llm_setup::plan::decision_source` (connector kind, catalogue,
provider listing flag, admin mark) decides it, `llm::ConnectorHandle::resolve` routes a decision
model to its provider's decision endpoint (`llm::connector::decision_endpoint`), and
`llm_models::requeue_changed_decision_models` (worker start-up, after each listing) re-queues the
evaluation of a model whose decision status changed.
Added by ADR 0057 (`docs/design/stage2.md` § 34.29, migration `20261222000021`): a model that is
**out for good** (provider disabled or deleted, model deleted, a hard refusal) leaves every place
of the **global** assignment and the global decision model row; each removed place is recorded in
`llm_assignment_removals` until a person writes that group again. One procedure
(`app_core::repo::llm_removals::remove_models`) serves the API (disable, delete:
`ops::llm`, `repo::llm_connectors::delete`, `repo::llm_models::delete`) and the worker (a health
transition into `out_hard` inside `repo::llm_health::record`, and `llm_removals::reconcile` at
worker start-up); the worker may only take models out of global rows
(`agent_group_configs_worker_guard`). Every write of global places (that procedure, the global
`agent_configs.put`, `llm_assignment.apply`, `llm_decision_model.set`) takes one advisory lock
(`llm_removals::lock_assignment`) and the person's writes refuse models out for good
(`out_of_rotation`) and resolve the group's open removals. The methods `llm_assignment.removals`
and `llm_connectors.clear_failure` live in `crates/api/src/ops/llm_removals.rs`; the reset time is
`llm_connectors.failure_cleared_at`, read by `repo::llm_connectors::last_failures`.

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
`session.ended` and close the socket with `4001`.

**Stage-2 events (LISTEN bridge, ADR 0036).** API operations and the worker publish stage-2
events with `pg_notify('css_events', …)` inside their transaction (`app_core::events::publish`,
closed schema per event: audience, fields, at most 1024 bytes). Every API replica holds one
`LISTEN css_events` connection (`crates/api/src/events_listener.rs`) and validates every payload
with `app_core::events::parse`; malformed or unknown payloads are dropped and logged by error kind
only, so neither database role can push anything but a well-formed event of the closed list, and
the audience always comes from the event's spec, never from the payload. An API replica delivers
its own events to its sockets right after commit and drops their echo by `event_id`. After a lost
LISTEN connection it reconnects (backoff 1-30 s) and sends `events.lagged` to every socket so
clients refetch. Which topic carries which stage-2 event (`Topic::covers`, `project:<id>` and
`admin`) is in `crates/api/src/ws/connection.rs`; that part is owned by WP8.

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
   privilege as well as by trigger), the worker as `scanner_worker` (the tables of its role,
   `docs/design/stage2.md` § 3.9; row-level security keeps TOTP seeds out of its reach).
3. **Master key.** Supplied by env/file at deploy time, never stored in the database; losing it
   loses all secrets.
4. **Worker -> scan container (stage 2).** Repository code is trusted to run but only inside a
   disposable, non-root, resource-limited container without credentials; Docker is reached via
   a restricted socket proxy. Repository content is data, never instructions (ADR 0006).
5. **Worker -> external services.** LLM providers, GitHub, MCP servers, SMTP/webhooks. Keys are
   decrypted only in the worker. Integrations are deterministic (ADR 0008). The worker alone also
   knows `host.docker.internal` (the machine that runs Docker, compose `extra_hosts`); with
   `LLM_LOCALHOST_IS_DOCKER_HOST=true` a loopback LLM connector address is dialled there, under
   the same SSRF check of the address really dialled (ADR 0056).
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
│   ├── design/stage2.md     stage 2 design; design/stage2-interfaces.md: interface index
│   ├── api/ws-protocol.md   the css.v1 WebSocket protocol and method table
│   ├── deployment.md        Docker Compose deployment
│   ├── frontend.md          structure of the web UI
│   └── adr/                 architecture decision records
├── deploy/                  Dockerfiles, Caddyfiles (proxy, frontend), db-roles.sh, scan/ (sandbox images.toml, indexer image), tests/test_deploy.py
├── analysers/semgrep/       bundled semgrep rules and their tests (WP11)
├── bench/                   benchmark apps, answer keys (outside the apps), suite and lint config (WP12)
├── crates/
│   ├── api-types/           DTOs, WebSocket envelopes, error codes
│   ├── core/                app-core: config, db, crypto, secrets, audit, jobs, repo/, domain/, events, net_policy, findings/
│   │   └── tests/           integration tests (TEST_DATABASE_URL): db, repo, privileges, stage2_schema
│   ├── auth/                password, totp, recovery, passkey, session, throttle, oidc, service
│   │   └── tests/           session store integration test
│   ├── api/                 lib, main, state, error, extract, middleware, rbac, validate, dto, github_check, ops/, ws/, routes/, tests/
│   ├── worker/              main loop, handlers, scan/ (one module per phase), scheduler, maintenance
│   ├── cli/                 scanctl (bench.rs and bench/: benchmark runner, lint and scorer; doctor.rs)
│   ├── llm/                 stage 2: LLM client, adapters, SSRF-checked HTTP
│   ├── agents/              stage 2: agents, prompts/, schemas/
│   ├── broker/              stage 2: scan-broker, css-egress, SandboxClient
│   ├── analysers/           stage 2: analyser output parsers, masking helpers
│   └── indexer/             stage 2: css-indexer, schema/index.v1.json, rules/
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
  database roles and the privilege matrix after `db-roles.sh` (needs Docker).
- Stage 2: `crates/api/tests/stage2_authz.rs` (every stage-2 method for admin, resolver, reader,
  non-member and a stale step-up, served as `scanner_app`; a skeleton method, if any is pending,
  must answer exactly `not_implemented` after its guards) and `stage2_ops.rs` (behaviour, events,
  LISTEN bridge, caps incl. concurrency), `crates/worker/tests/scan_flow.rs` (whole scans with a
  fake sandbox and scripted agents on a real database as `scanner_worker`),
  `crates/agents/tests/agents.rs` (fencing, tool confinement, schemas, injection, masking),
  `crates/core/tests/{privileges,findings_engine,stage2_schema}.rs` (the last also checks the
  spend ledger of runs outside scans), `crates/llm/tests/`, the
  broker's real-engine sandbox tests in `deploy/tests/test_deploy.py`.
- `node web/scripts/e2e-stack.mjs` — headless Chrome against a fresh, throwaway deployment
  (setup, TOTP, sign-in, projects with members, settings and archiving, every admin screen,
  every account screen including passkeys through a virtual authenticator, re-auth prompts,
  non-member and non-admin refusals, session revocation, removed REST endpoints).
