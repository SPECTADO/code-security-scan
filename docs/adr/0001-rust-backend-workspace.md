# 0001 — Rust backend as a Cargo workspace; PostgreSQL also as job queue

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The tool runs LLM agents, sandboxes and live HTTP probes against company code; it must be
robust, memory-safe and easy to deploy on-premises. The frontend is also planned in Rust
(ADR 0002), so sharing types between both sides is valuable.

## Decision
- Backend, worker and CLI in Rust (edition 2024): `axum` (HTTP/WebSocket), `sqlx`
  (PostgreSQL, runtime-checked queries — no database needed to compile), `tokio`; later
  `bollard` (Docker) and `octocrab` (GitHub).
- One Cargo workspace at the repository root:
  - `crates/api-types` — shared DTOs and error codes, serde only, must compile to
    `wasm32-unknown-unknown` for the frontend;
  - `crates/core` (package `app-core`, `core` clashes with Rust's built-in crate) — config,
    DB pool, migrations, encryption, audit log, error model, job queue, repositories;
  - `crates/auth` — passwords, sessions, TOTP, passkeys, throttling, OIDC trait;
  - `crates/api` — the HTTP server binary (`api`);
  - `crates/worker` — the background worker binary (`worker`);
  - `crates/cli` — the admin CLI binary (`scanctl`).
- SQL migrations live in `/migrations` and are embedded into the binaries (`sqlx::migrate!`).
- PostgreSQL is the only stateful dependency, including the job queue (`jobs` table consumed
  with `SELECT … FOR UPDATE SKIP LOCKED`, leases and heartbeats).
- The API is versioned under `/api/v1`, JSON, with one error envelope.

## Consequences
- One toolchain, shared types, compile-time safety; slower compile times than Go/TS.
- No Redis/RabbitMQ to operate; queue throughput is bounded by Postgres, which is ample for scan
  jobs (minutes each). Revisit if job volume grows by orders of magnitude.
- Runtime-checked SQL needs integration tests against a real Postgres (`TEST_DATABASE_URL`).

## Alternatives considered
- Go or TypeScript backend: faster iteration, but no type sharing with a Rust frontend.
- Compile-time checked `sqlx::query!`: stronger checks, but every build needs a database or an
  offline cache to keep in sync; rejected for simpler CI and contributor setup.
- Dedicated queue (Redis, NATS): extra service with little benefit at expected volume.
