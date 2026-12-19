# Code Security Scan

> ## ⚠ EXPERIMENTAL - EARLY DEVELOPMENT - NOT PRODUCTION READY
>
> **This project is experimental and in early development.**
>
> - It is **not production ready** and has **not been security audited**.
> - APIs and the database schema **will change without migration paths**. Data may have to be
>   thrown away between versions.
> - **Do not expose it to the internet.** Run it only on a trusted, private network.
> - **Do not point it at systems you are not authorised to test.**
> - It is provided **as is, with no warranty** of any kind (see [`LICENSE`](LICENSE)).

## What it is

A self-hosted tool for finding potential security vulnerabilities in source code with LLM
agents. A company deploys it internally, connects its GitHub repositories, and the tool is meant
to scan them on a schedule or on demand, track the findings, and optionally verify them with real
requests against a stage environment.

**The tool cannot scan anything yet.** Only the foundation (stage 1) exists.

## Status

The plan has four stages (details in [`BRIEF.md`](BRIEF.md)).

| stage | scope | status |
|---|---|---|
| 1 | Foundation: local accounts with password, TOTP and passkeys; roles and per-project access; projects and GitHub credentials; audit log; encrypted secrets; job queue; Docker Compose deployment; web UI in English and Czech | implemented, verified end to end |
| 2 | Scanning: repository mapping, LLM agents, findings, LLM connectors, scan containers | NOT implemented |
| 3 | Pull request scans and live verification against a stage environment | NOT implemented |
| 4 | SSO (OIDC) and further integrations | NOT implemented |

There are no scans, no findings and no LLM connectors in the code today. The worker runs a job
loop that has nothing to do yet.

## Components

| service | what it is |
|---|---|
| `proxy` | Caddy: one public origin, TLS, security headers; `/api/*` -> `api`, the rest -> `frontend` |
| `frontend` | static bundle of the admin UI (Rust, Native Shell, WebAssembly) |
| `api` | REST + WebSocket backend (Rust, axum) |
| `worker` | job queue consumer (Rust); will run scans from stage 2 |
| `postgres` | PostgreSQL 16: data and job queue |
| `migrate` | one-shot job that applies database migrations |
| `scanctl` | admin CLI, shipped in the backend image |

## Architecture in brief

Rust backend (axum, sqlx, PostgreSQL also as the job queue), a frontend written in Rust with
Native Shell (NSH 0.10.1) compiled to WebAssembly, served by its own container, and one reverse
proxy that exposes a single origin. The frontend is an untrusted client: the API enforces every
permission. Structure and data flows: [`ARCHITECTURE.md`](ARCHITECTURE.md). Agreed specification:
[`BRIEF.md`](BRIEF.md). Decisions and their reasons: [`docs/adr/`](docs/adr/). REST contract of
stage 1: [`docs/api/stage1.md`](docs/api/stage1.md).

## Quick start

Requirements: Docker with Compose v2.20 or newer (BuildKit is the default builder), and for
public HTTPS a DNS name pointing at the host with ports 80 and 443 reachable.

```sh
# 1. Configuration
cp .env.example .env && chmod 0600 .env
#    edit .env: PUBLIC_ORIGIN, SITE_ADDRESS (same host), and four database passwords, each from
#    `openssl rand -hex 24`: POSTGRES_PASSWORD (superuser), DB_OWNER_PASSWORD, DB_APP_PASSWORD,
#    DB_WORKER_PASSWORD (the least-privilege roles, docs/deployment.md "Database roles")

# 2. Master key: encrypts every secret in the database. Back it up; if it is lost, the secrets
#    (GitHub tokens, TOTP seeds, ...) are lost. It is mounted as a Docker secret, never baked in,
#    and must never be readable by other users of the host.
install -d -m 0700 secrets
(umask 077 && openssl rand -base64 32 > secrets/master_key)
# Linux: give it to the container user (uid 10001), readable by nobody else.
# Docker Desktop (macOS/Windows) needs no chown: the private file is readable in the container.
sudo chown 10001:10001 secrets/master_key && sudo chmod 0400 secrets/master_key

# 3. Build and start (the first build compiles Rust and takes several minutes)
docker compose up -d --build
docker compose ps                    # everything "healthy"; "db-roles", "migrate" and "db-grants" exited 0

# 4. Create the main admin: either on the command line ...
printf '%s\n' 'a-long-unique-password' | docker compose exec -T api \
  scanctl bootstrap-admin --username admin --display-name "Admin"
#    ... or with a one-time setup token (valid 60 minutes) that you enter on the web setup page:
docker compose exec -T api scanctl setup-token
```

Open the `PUBLIC_ORIGIN` in a browser and sign in as `admin`. The main admin always needs a
second factor: at the first login the UI shows a QR code to enrol a TOTP authenticator app and
then shows one-time recovery codes. Store them safely. Afterwards you can create projects, users
and project access in the administration.

For a local trial without TLS use `SITE_ADDRESS=:80`, `PUBLIC_ORIGIN=http://localhost:8080`,
`COOKIE_SECURE=false`, `HTTP_PORT=8080` in `.env`.

More (configuration reference, TLS, backups, key rotation, upgrades): [`docs/deployment.md`](docs/deployment.md).

Notes: PostgreSQL is not published to the host; the bundled proxy does not support running behind
another proxy or load balancer yet (see the client-IP section in
[`docs/deployment.md`](docs/deployment.md)). The optional GitHub token live check
(`GITHUB_TOKEN_CHECK`, off by default) sends tokens to `GITHUB_API_BASE`; see `.env.example`.

## Development

- Backend: `cargo build --locked`, `cargo test --locked` (toolchain pinned in
  `rust-toolchain.toml`). Database tests are skipped unless `TEST_DATABASE_URL` points at a
  PostgreSQL 16 database: `TEST_DATABASE_URL=postgres://... cargo test --workspace --locked`.
- Frontend: `cd frontend && ./scripts/build-web.sh` builds the static bundle (needs `nsh-cli`
  0.10.1 and a matching `wasm-bindgen-cli` installed into `frontend/.tools`, see
  [`frontend/README.md`](frontend/README.md)). Frontend unit tests: `cargo test --locked --lib`
  in `frontend/`. A mock API server for UI work is in `frontend/mock-server/`.
- Dependency policy: [`docs/adr/0010-dependency-policy.md`](docs/adr/0010-dependency-policy.md)
  (versions at least 7 days old, exact pins, committed lockfiles; one documented exception for
  NSH 0.10.1).
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md). Reporting vulnerabilities:
  [`SECURITY.md`](SECURITY.md).

## Security notes

- The frontend is an untrusted client; every permission is enforced by the API.
- Secrets are encrypted at rest (XChaCha20-Poly1305) with the master key from a file or the
  environment. Losing the master key loses the secrets.
- None of this has been independently reviewed. See the warning at the top.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 SPECTADO. See
[`NOTICE`](NOTICE) for acknowledgements.
