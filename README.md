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

**Stage 2 (scanning) is built but not yet validated on the benchmark.** Treat results as
unverified until the benchmark run with real LLM connectors has passed (ADR 0031).

## Status

The plan has four stages (details in [`BRIEF.md`](BRIEF.md)).

| stage | scope | status |
|---|---|---|
| 1 | Foundation: local accounts with password, TOTP and passkeys; roles and per-project access; projects and GitHub credentials; audit log; encrypted secrets; job queue; Docker Compose deployment; web UI in English and Czech | backend implemented and verified end to end; the React web UI covers every stage 1 screen (setup, sign-in flows, project list, project detail with members and settings, account and security, and for administrators users, GitHub credentials and the audit log), checked end to end against a real deployment |
| 2 | Scanning: repository mapping, LLM agents, findings, LLM connectors, scan containers | implemented and integrated (worker pipeline, sandbox, agents, findings engine, API, web screens, benchmark runner and scorer); a dry run of the whole stack without an LLM provider passes; the exit criterion, the benchmark run with real connectors, is still open |
| 3 | Pull request scans and live verification against a stage environment | NOT implemented |
| 4 | SSO (OIDC) and further integrations | NOT implemented |

Three scan types can be started: a **full scan** (LLM agents map the application and hunt for
flaws, a Critic verifies each candidate), a **quick scan** (ADR 0040: the classic analysers
semgrep, gitleaks, trivy, gosec and osv-scanner find, the Critic verifies; it does not look for
access-control or business-logic flaws and never closes a finding its analysers do not cover) and a
**tools-only scan** (ADR 0042/0043: the same analysers without any model call; their reports are
stored as *unverified* findings with the tool's severity estimate, kept out of the main counts
except leaked secrets and vulnerable dependencies, and verified by a later quick or full scan). The
web UI offers every type in the start-scan dialog and in the schedule form with a one-line
explanation, shows a type that cannot be started inactive with the reason from the backend (for an
administrator with a link to LLM connectors or agent groups), marks quick and tools-only scans in
the list, and states on the scan detail what they did not look for and that a tools-only scan
verified nothing. Unverified findings have their own tab and counter in the findings list and are
kept out of the overview counts (which come from `findings.counts`), except leaked secrets and
vulnerable dependencies, which show a "not verified by a model" label. Full and quick scans need at least one LLM connector with
priced models assigned to the agent groups (an administrator sets this up under Administration >
LLM; a quick scan needs only the `critic` and `reporter` groups); a tools-only scan needs none, and
`scans.availability` tells the UI which types can be started and why not. Scan containers need the stage-2 services
of `docker-compose.yml` (`scan-broker`, `css-egress`, `docker-socket-proxy`); see
[`docs/deployment.md`](docs/deployment.md).

In progress (designed, not yet usable): an **LLM setup wizard** that lists a provider's models,
imports them with prices and context sizes, measures candidates on a few fixed tasks and proposes
which model to use for which agent group, nothing saved without the administrator's confirmation
(ADR 0044); and a **project profile** (technologies, statistics, an architecture map, optionally
described by a cheap model within a per-project budget of USD 2 by default) with an automatic
tools-only first scan when a project becomes ready (ADR 0045). The backend of both is built; the
web screens are sample screens awaiting review ([`docs/design/stage2.md`](docs/design/stage2.md)
§ 29.2-31).

## Components

| service | what it is |
|---|---|
| `proxy` | Caddy: one public origin, TLS (also for localhost), security headers; `/api/*` -> `api`, the rest -> `frontend` |
| `frontend` | static files of the web UI (React, TypeScript, Tailwind; built from `web/`) |
| `api` | backend (Rust, axum): WebSocket API for the UI, REST only for sign-in/session flows, health and config |
| `worker` | job queue consumer (Rust): scans (clone, sandboxed tools through the broker, LLM agents), schedules, maintenance |
| `scan-broker`, `css-egress`, `docker-socket-proxy` | stage-2 scan sandbox: the only Docker API client, the egress allow-list proxy, the filtered Docker socket |
| `postgres` | PostgreSQL 16: data and job queue |
| `migrate` | one-shot job that applies database migrations |
| `scanctl` | admin CLI, shipped in the backend image |

## Architecture in brief

Rust backend (axum, sqlx, PostgreSQL also as the job queue), a single-page web UI (Vite, React,
TypeScript, Tailwind CSS, shadcn/ui components) served as static files by its own container, and
one reverse proxy that exposes a single origin over TLS. The UI talks to the backend over one
WebSocket (`wss://`, protocol `css.v1`: request/response with correlation ids plus streamed
events); REST is kept only for sign-in and session flows, health and `GET /config`. The UI is an
untrusted client: the API authorises every WebSocket message and every request. Structure and data
flows: [`ARCHITECTURE.md`](ARCHITECTURE.md). Agreed specification: [`BRIEF.md`](BRIEF.md).
Decisions and their reasons: [`docs/adr/`](docs/adr/). Contracts:
[`docs/api/ws-protocol.md`](docs/api/ws-protocol.md) (WebSocket) and
[`docs/api/stage1.md`](docs/api/stage1.md) (REST and the DTOs).

## Quick start

Requirements: Docker with Compose v2.20 or newer (BuildKit is the default builder), and for
public HTTPS a DNS name pointing at the host with ports 80 and 443 reachable. TLS is required
everywhere, also locally (Caddy's internal CA for `localhost`); see below for the plain-HTTP
exception.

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

# 3. Build and start (the first build compiles Rust and the web UI and takes several minutes)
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
then shows one-time recovery codes. Store them safely. Afterwards you can create projects and
manage project members in the web UI. The administration screens for users, GitHub credentials
and the audit log are not built in the new UI yet; their operations exist in the WebSocket API
([`docs/api/ws-protocol.md`](docs/api/ws-protocol.md) § 8).

**Local trial with TLS** (recommended; passkeys and password managers behave as in production):
`SITE_ADDRESS=localhost:8443`, `PUBLIC_ORIGIN=https://localhost:8443`, `HTTPS_PORT=8443`,
`HTTP_PORT=8080` in `.env` (a port other than 443 must appear in both `SITE_ADDRESS` and
`HTTPS_PORT`). Caddy issues the certificate from its own internal CA; trust its root once on your
machine (`docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .` and add it to the
system keychain or browser), see [`docs/deployment.md`](docs/deployment.md).

**Local trial without TLS** (development only): `ALLOW_UNSECURE_WEB=true`, `SITE_ADDRESS=:80`,
`PUBLIC_ORIGIN=http://localhost:8080`, `COOKIE_SECURE=false`, `HTTP_PORT=8080`. The API then
accepts plain `http`/`ws`, logs a warning at startup, and the UI shows a permanent warning bar at
the top of every page. Without `ALLOW_UNSECURE_WEB=true` the API refuses to start with an `http`
origin.

**Ollama or another LLM server on the same machine**: inside the stack `localhost` is the
container, not your machine. Use `http://host.docker.internal:11434` as the connector address, or
set `LLM_LOCALHOST_IS_DOCKER_HOST=true` in `.env` so that `localhost`, `127.0.0.1` and `[::1]` in an
LLM connector address go to the machine that runs Docker. Either way turn on *Allow private
network* for the connector. Docker Desktop (macOS, Windows) works as is; on Linux Ollama must
listen beyond loopback (`OLLAMA_HOST=0.0.0.0`, then keep the port closed to other machines with the
firewall). Details: [`docs/deployment.md`](docs/deployment.md), "A local LLM provider on the Docker
host".

Which model for which agent, with our measurements: [`docs/models.md`](docs/models.md).

More (configuration reference, TLS, backups, key rotation, upgrades): [`docs/deployment.md`](docs/deployment.md).

Notes: PostgreSQL is not published to the host; the bundled proxy does not support running behind
another proxy or load balancer yet (see the client-IP section in
[`docs/deployment.md`](docs/deployment.md)). The optional GitHub token live check
(`GITHUB_TOKEN_CHECK`, off by default) sends tokens to `GITHUB_API_BASE`; see `.env.example`.

## Development

- Backend: `cargo build --locked`, `cargo test --locked` (toolchain pinned in
  `rust-toolchain.toml`). Database tests are skipped unless `TEST_DATABASE_URL` points at a
  PostgreSQL 16 database: `TEST_DATABASE_URL=postgres://... cargo test --workspace --locked`.
- Web UI (`web/`, pnpm, Node 22.22 or newer): `pnpm install --frozen-lockfile`, then
  `pnpm typecheck`, `pnpm lint`, `pnpm test`, `pnpm build`. `pnpm mock` + `pnpm dev` run the UI
  against a development mock of the API; `scripts/e2e-stack.mjs` checks a real deployment in
  headless Chrome. Details: [`web/README.md`](web/README.md) and
  [`docs/frontend.md`](docs/frontend.md).
- Deployment tests: `python3 -I deploy/tests/test_deploy.py` (needs Docker).
- Dependency policy: [`docs/adr/0010-dependency-policy.md`](docs/adr/0010-dependency-policy.md)
  (versions at least 7 days old, exact pins, committed lockfiles; for npm enforced by pnpm's
  `minimumReleaseAge` in `web/pnpm-workspace.yaml`).
- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md). Reporting vulnerabilities:
  [`SECURITY.md`](SECURITY.md).

## Security notes

- The web UI is an untrusted client; every permission is enforced by the API, on every WebSocket
  message (session validity, role, project membership, step-up re-authentication window). A
  session that ends (logout, revocation, expiry, disabled account, role change) closes its
  socket.
- TLS (https/wss) is enforced; `ALLOW_UNSECURE_WEB=true` is a visible, development-only exception.
- Secrets are encrypted at rest (XChaCha20-Poly1305) with the master key from a file or the
  environment. Losing the master key loses the secrets.
- None of this has been independently reviewed. See the warning at the top.

## Licence

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 SPECTADO. See
[`NOTICE`](NOTICE) for acknowledgements.
