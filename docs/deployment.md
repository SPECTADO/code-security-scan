# Deployment (stage 1, Docker Compose)

This project is experimental and not production ready (see the root `README.md`). Do not expose
it to the internet.

Files: `docker-compose.yml`, `deploy/backend.Dockerfile`, `deploy/frontend.Dockerfile`,
`deploy/proxy/Caddyfile`, `deploy/frontend/Caddyfile`, `deploy/postgres/db-roles.sh`,
`.env.example`, `.dockerignore`. Tests: `python3 -I deploy/tests/test_deploy.py` (compose
invariants, then the proxy in plain-HTTP and TLS mode, the frontend file server and image, the API
health check and the database roles in throwaway containers). A browser check of a whole fresh
deployment: `web/scripts/e2e-stack.mjs` (see its header).
Quick start is in the root `README.md`.

## Topology

```
internet -> proxy (Caddy, :80/:443, TLS) --/api/*--> api:8080  --> postgres:5432
                                          \--other--> frontend:8080 (static React app)
                       worker --> postgres        db-roles, migrate, db-grants (one-shot) --> postgres
```

| network | internal | members | purpose |
|---|---|---|---|
| `web` | yes | proxy, frontend | the frontend has no outbound access |
| `app` | yes | proxy, api | |
| `db` | yes | postgres, db-roles, migrate, db-grants, api, worker | PostgreSQL is reachable only here, and is never published |
| `public` | no | proxy | published ports and ACME |

The worker is on `db` only: stage-1 jobs need nothing else, and it gets no master key either.
Stage 2 (LLM providers, GitHub) adds a dedicated egress network for it, ideally behind an
allow-listing egress proxy, never the proxy's `public` network.

The API is on internal networks only. That is enough for stage 1; when OIDC login (stage 4)
needs the API to reach an identity provider, add `public` to the `api` service.

All containers run with `restart: unless-stopped` (the one-shot jobs: `no`), CPU/memory/pids
limits (`deploy.resources.limits`), a read-only root file system, `no-new-privileges` and no Linux
capabilities. Two exceptions: PostgreSQL keeps the five its entrypoint needs to fix the ownership
of its directories before it drops to the `postgres` user (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
`SETUID`, `SETGID`; its writable paths are the data volume, `/var/run/postgresql` and `/tmp`);
nothing else keeps any. The backend, frontend and proxy containers run as uid 10001; the proxy
binds 80/443 without a capability (`net.ipv4.ip_unprivileged_port_start=80` in its network
namespace). Adjust the limits in `docker-compose.yml` to your host.

Startup order: `postgres` (healthy) -> `db-roles` -> `migrate` -> `db-grants` (each completed
successfully) -> `api` (healthy) and `worker` -> `frontend` (healthy) -> `proxy`. The API runs with
`RUN_MIGRATIONS=false`; only the `migrate` service changes the schema. The API counts as healthy
only while `/api/v1/health` reports `"status":"ok"` (a `"degraded"` answer, database unreachable,
makes the container unhealthy whatever the status code).

## Database roles

The `postgres` image creates one superuser (`POSTGRES_ADMIN_USER`, default `postgres`). Only the
one-shot services `db-roles` (before `migrate`) and `db-grants` (after it) use it: on every `up`
both run `deploy/postgres/db-roles.sh`, which creates or updates three login roles (none of them a
superuser) and all their privileges, so tables a migration just created are covered before `api`
and `worker` start:

| role | used by | may |
|---|---|---|
| `scanner_owner` | `migrate` | owns the database, the schema and every object (DDL) |
| `scanner_app` | `api`, `scanctl` | `SELECT/INSERT/UPDATE/DELETE` on the domain tables; on `audit_log` only `SELECT/INSERT`; nothing on the migration history; no DDL |
| `scanner_worker` | `worker` | `SELECT/INSERT/UPDATE` on `jobs`, nothing else (stage 1) |

So the audit log is append-only by privilege as well as by trigger, and no application role can
switch triggers off (`session_replication_role`), disable them, or run programs through
`COPY ... PROGRAM`. Tables added by later migrations get `scanner_app` DML through default
privileges; a table that must be append-only, or that the worker needs, gets its grants in
`db-roles.sh`, and also in a migration (as `migrations/20261219120000_least_privilege_roles.sql`
does) for deployments that run migrations without these compose services.
Passwords: `DB_OWNER_PASSWORD`, `DB_APP_PASSWORD`, `DB_WORKER_PASSWORD` in `.env`; change one and
run `docker compose up -d` again. ADR 0017 records the decision.

**Upgrading an install from before the role split** (its superuser is `scanner` and owns every
table): add `POSTGRES_ADMIN_USER=scanner` and the three `DB_*_PASSWORD` values to `.env`, take a
backup, then `docker compose up -d`. `db-roles` moves every object to `scanner_owner` and applies
the privileges; nothing else changes.

## Reverse proxy behaviour

- `/api/*` goes to the API (the WebSocket at `/api/v1/ws` that the UI uses for everything, and
  the REST endpoints that remain: session flows, health, config; upgrades are proxied
  transparently and not time-limited). Everything else goes to the frontend, which answers
  every path **without a file extension** with `index.html` (deep links such as `/projects/42`)
  and serves files (`.js`, `.css`, `.woff2`, ...) as they are.
- **Scheme:** the proxy sets `X-Forwarded-Proto` to the scheme the browser used and, like
  `X-Forwarded-For`, discards a value sent by the client. Unless `ALLOW_UNSECURE_WEB=true`, the API
  answers `403 tls_required` to every request without `X-Forwarded-Proto: https` (the WebSocket
  upgrade included; `/api/v1/health` and `/api/v1/config` are exempt so health checks work), so
  a proxy accidentally run on plain HTTP fails closed (ADR 0025).
- **Client IP:** the API trusts the *last* `X-Forwarded-For` entry (`TRUST_PROXY_HEADERS=true`).
  Caddy has no `trusted_proxies` configured, so it discards any `X-Forwarded-For` a client sends
  and sets the real peer address. Login throttling therefore sees the true client IP and cannot
  be spoofed.
  **A load balancer or another proxy in front of Caddy is not supported yet.** Caddy would then
  see only the balancer's address, and every request would be recorded (audit log, sessions) and
  throttled as coming from that one IP. Because the throttle allows `LOGIN_IP_MAX_FAILURES`
  (default 30) failed logins per IP and window, 30 wrong passwords from anyone would then block
  login for all users, admins included. Setting `trusted_proxies` does not fix this: Caddy then
  keeps the client's `X-Forwarded-For` and appends the balancer's address, and the API reads the
  last entry, which is the balancer. (The one-line `CADDY_GLOBAL_OPTIONS=servers { ... }`
  example that earlier versions of this document gave is also invalid Caddy syntax.)
  Until the proxy configuration is changed to pass the real client address on (for example
  `header_up X-Forwarded-For {client_ip}` together with `trusted_proxies`), publish the bundled
  proxy directly, or put only a layer-4 (plain TCP) balancer in front of it that preserves the client's source
  address. A TLS-terminating balancer (`SITE_ADDRESS=:80`) is not supported for the same reason,
  and in addition the proxy would report `X-Forwarded-Proto: http`, which the API refuses.
- **Headers set on every response:** `Content-Security-Policy`:
  - `default-src 'none'`; `script-src 'self'` (no inline scripts, no `eval`; the theme is set
    before first paint by the external `theme-init.js`); `connect-src 'self'` (fetch and the
    WebSocket of the same origin only: `wss://`, or `ws://` with `ALLOW_UNSECURE_WEB`);
    `img-src`, `font-src`, `manifest-src` `'self'`; `base-uri 'none'`, `form-action 'self'`,
    `frame-ancestors 'none'`, `object-src 'none'`;
  - styles: `style-src 'self'` for the stylesheet, `style-src-attr 'unsafe-inline'` for style
    attributes React and Radix set (popover positions, avatar colours), and
    `style-src-elem 'self' 'unsafe-inline'` because Radix dialogs inject a small `<style>` element
    for the scroll lock whose content depends on the scrollbar width (a hash cannot match it).
    Styles cannot run code; scripts stay `'self'` only;
  - `require-trusted-types-for 'script'; trusted-types 'none'`: the app never assigns HTML
    strings to the DOM, so any such sink is blocked.

  Also `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy:
  require-corp`, `Permissions-Policy` (WebAuthn allowed for the same origin).
  `Strict-Transport-Security: max-age=31536000` is added only when the browser connection is
  HTTPS and the host is not `localhost`. The browser e2e (`web/scripts/e2e-stack.mjs`) fails on
  any CSP violation; if one appears after a frontend upgrade, relax only the specific directive in
  `deploy/proxy/Caddyfile` and record why here.
- Request bodies are limited to 2 MB at the proxy (the API enforces `REQUEST_BODY_LIMIT_BYTES`).
- **Request id:** the proxy replaces any `X-Request-Id` a client sends with its own UUID
  (`header_up X-Request-Id {http.request.uuid}`), so the `request_id` in logs and the audit log
  always identifies one request and cannot be chosen by a client.
- **Caching:** Vite writes every build output with a content hash into `/assets/`
  (`name-<hash>.js|css|woff2`); those are `immutable`. Everything else (`index.html` for every
  path it is served for, `theme-init.js`, `favicon.svg`) gets `Cache-Control: no-cache`, so a
  browser never starts an old entry document that points to assets an upgrade removed.

## Configuration reference

All variables live in `.env` (copied from `.env.example`, which has the full list with comments;
`crates/core/src/config.rs` is authoritative). Compose passes `.env` to `api` and `worker`.

Compose-level variables (not read by the Rust code):

| variable | default | meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | required | password of the PostgreSQL superuser; only `postgres` and `db-roles` see it |
| `POSTGRES_ADMIN_USER` | `postgres` | name of that superuser (`scanner` for installs from before the role split) |
| `DB_OWNER_PASSWORD`, `DB_APP_PASSWORD`, `DB_WORKER_PASSWORD` | required | passwords of `scanner_owner`, `scanner_app`, `scanner_worker` (see "Database roles"); compose builds each service's `DATABASE_URL` from them, so use only letters and digits (`openssl rand -hex 24`) |
| `SITE_ADDRESS` | `localhost:<HTTPS_PORT>` | what the proxy serves: a public host name (automatic HTTPS via Let's Encrypt), `localhost:<port>` (HTTPS from Caddy's internal CA), or `:80` (plain HTTP, only with `ALLOW_UNSECURE_WEB=true`). A port other than 443 must be part of the address and equal `HTTPS_PORT` |
| `HTTP_PORT`, `HTTPS_PORT` | 80, 443 | published host ports; HTTPS is published under the same number inside the container (Caddy listens on, and redirects HTTP to, the port of `SITE_ADDRESS`); automatic certificates need 80 and 443 |
| `CADDY_GLOBAL_OPTIONS` | empty | extra Caddy global options placed inside the global block. A block such as `servers { ... }` cannot be written on one line, so it is not usable as an environment variable; see "Client IP" above |

Application variables that matter for a deployment:

| variable | notes |
|---|---|
| `PUBLIC_ORIGIN` | exact browser origin, e.g. `https://scanner.example.com`; used for the CSRF/WebSocket Origin check, WebAuthn and links. Must match `SITE_ADDRESS` (and its port). Must be `https` unless `ALLOW_UNSECURE_WEB=true` |
| `ALLOW_UNSECURE_WEB` | default `false`: TLS is enforced (the API refuses to start with an `http` origin, `COOKIE_SECURE=false` or `TRUST_PROXY_HEADERS=false`, and refuses requests that did not arrive over HTTPS). `true` accepts plain HTTP/ws for local development only: the API logs a warning at startup, `GET /api/v1/config` reports `insecure_transport_allowed: true`, and the UI shows a permanent warning bar. Never in production (ADR 0025) |
| `COOKIE_SECURE` | must be `true` unless `ALLOW_UNSECURE_WEB=true`. The session cookie is then `__Host-css_session` and needs HTTPS |
| `WS_MAX_MESSAGE_BYTES`, `WS_MAX_SOCKETS_PER_USER`, `WS_MAX_IN_FLIGHT`, `WS_RATE_PER_SEC`, `WS_RATE_BURST`, `WS_MAX_SUBSCRIPTIONS` | WebSocket limits per socket and user (`docs/api/ws-protocol.md` § 6) |
| `WEBAUTHN_RP_ID` | defaults to the host of `PUBLIC_ORIGIN`. Changing the host invalidates registered passkeys |
| `MFA_REQUIRED_FOR_USERS` | admins always need TOTP; `true` requires it for everyone |
| `MASTER_KEY_FILE` / `MASTER_KEY` | compose mounts `secrets/master_key` into `api` only and sets `MASTER_KEY_FILE`. A non-empty `MASTER_KEY` takes precedence, so keep it empty in `.env` |
| `MASTER_KEY_ID`, `MASTER_KEYS_RETIRED[_FILE]` | key rotation, below |
| `GITHUB_TOKEN_CHECK`, `GITHUB_API_BASE`, `GITHUB_TOKEN_CHECK_TIMEOUT_SECS` | optional live check of a GitHub token when it is saved; off by default. When on, the token is sent to `GITHUB_API_BASE` (default `https://api.github.com`) and only there; it is never logged. Needs outbound access: the `api` service is on internal networks only, so without it the check cannot reach GitHub and the credential stays "unchecked"; adding the `public` network to `api` lets it through |
| `DATABASE_MAX_CONNECTIONS` | per service; PostgreSQL's default limit is 100 connections |
| `LOGIN_*`, `SESSION_*` | throttling, lockout and session lifetimes |
| `WORKER_*` | queues, concurrency, poll interval, lease |
| `LOG_FORMAT`, `RUST_LOG` | JSON logs to stdout (`docker compose logs`) |

The `.env` values are visible as environment variables inside `api` and `worker` (`env_file`),
except the database passwords: compose blanks them there, and each service finds only its own
role's password inside its `DATABASE_URL`. Restrict access to the Docker socket, and keep `.env`
private (`chmod 0600 .env`).

### Master key file permissions

The key in `secrets/master_key` decrypts every stored GitHub token and TOTP seed. Compose mounts
the file as it is on the host (a bind mount keeps owner and mode), and the API reads it as uid
10001. Create it private from the start:

```sh
install -d -m 0700 secrets
(umask 077 && openssl rand -base64 32 > secrets/master_key)
# Linux: hand it to the container user, readable by nobody else
sudo chown 10001:10001 secrets/master_key && sudo chmod 0400 secrets/master_key
```

On Docker Desktop (macOS, Windows) the file server presents host files to the container as owned
by the reading user, so the private `0600` file owned by you is enough and needs no `chown`.
Never make the key group- or world-readable (no `chmod 0644`). Back it up with `sudo cp` on
Linux.

## TLS

- **Automatic (default):** set `SITE_ADDRESS=scanner.example.com` and `PUBLIC_ORIGIN=https://scanner.example.com`.
  The host must resolve to the machine and be reachable on ports 80 and 443 from the internet
  (Let's Encrypt HTTP-01/TLS-ALPN-01). Certificates and the ACME account live in the
  `caddy_data` volume. HTTP redirects to HTTPS and HSTS is sent.
- **Internal CA / own certificate:** mount the files into the proxy
  (`- ./certs:/certs:ro`) and put `tls /certs/fullchain.pem /certs/privkey.pem` as the first line
  in the site block of `deploy/proxy/Caddyfile`. For an internal ACME CA use
  `tls { issuer acme { dir https://ca.internal/acme/directory } }`.
- **Local runs over HTTPS (the default):** `SITE_ADDRESS=localhost:8443`,
  `PUBLIC_ORIGIN=https://localhost:8443`, `HTTPS_PORT=8443`, `HTTP_PORT=8080` (or keep 443/80 and
  `SITE_ADDRESS=localhost`). Caddy issues a certificate for `localhost` from its own internal CA
  and redirects `http://localhost:8080` to HTTPS. The root certificate is in the `caddy_data`
  volume; trust it once so browsers, passkeys and password managers treat the site as secure:
  `docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt`, then on
  macOS `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain
  caddy-root.crt` (Linux: copy it to `/usr/local/share/ca-certificates/` and run
  `update-ca-certificates`; Firefox: import it under Settings > Certificates). The root stays the
  same as long as the volume exists. The proxy never tries to install it itself
  (`skip_install_trust`).
- **TLS terminated elsewhere:** not supported: the proxy would report `X-Forwarded-Proto: http`,
  which the API refuses, and the client-IP limitation above applies.
- **Local development over plain HTTP (exception):** `ALLOW_UNSECURE_WEB=true`,
  `SITE_ADDRESS=:80`, `PUBLIC_ORIGIN=http://localhost:8080`, `HTTP_PORT=8080`,
  `COOKIE_SECURE=false`. The API logs a warning at startup and the UI shows a permanent warning
  bar. Passkeys still work on `localhost`; do not use real credentials.

## First administrator

```sh
# password on stdin; TOTP is enrolled at the first login
printf '%s\n' "$PASSWORD" | docker compose exec -T api scanctl bootstrap-admin --username admin --display-name "Admin" [--email a@b.c] [--locale en|cs]
# or: one-time token for the web setup page
docker compose exec -T api scanctl setup-token --ttl-minutes 60
```

Other `scanctl` commands: `user reset-mfa <name>`, `user unlock <name>`, `sessions revoke-all
[--username <name>]`, `keys generate`, `reencrypt-secrets`, `migrate`. Every change is audited with
actor kind `cli`, labelled with `--operator <name>` (or `SCANCTL_OPERATOR`); `--reason <text>`
and the container's host name are recorded too. The break-glass commands (`user reset-mfa`,
`user unlock`, `sessions revoke-all`, `reencrypt-secrets`) refuse to run without an operator,
for example `docker compose exec api scanctl --operator alice --reason "lost phone" user reset-mfa bob`.

At startup the API (and `scanctl reencrypt-secrets`) checks the configured master keys against
the database: it refuses to start if a key id used by stored secrets is not configured, or if a
configured key does not match its stored check value.

## Backups

Back up three things, and keep the master key **separate from** the database dumps:

1. **PostgreSQL**:
   `docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc scanner' > backup-$(date +%F).dump`
   (schedule it with cron; test restores). Restore into an empty database:
   `docker compose up -d postgres && docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d scanner --clean --if-exists' < backup.dump`
   then `docker compose up -d` (`db-roles` re-applies the roles' privileges).
2. **`secrets/master_key`** (and any retired keys while rotating). Without it, every encrypted
   value in a restored database is unreadable.
3. **`.env`** and, for automatic TLS, the `caddy_data` volume (avoids re-issuing certificates).

The audit log is append-only by trigger and by privilege; backups preserve it.

## Master key rotation

1. Generate a new key: `openssl rand -base64 32` (or `docker compose run --rm api scanctl keys generate`).
2. Keep the old key as retired, preferably in a file: write `k1:<old base64>` to
   `secrets/master_keys_retired` with the same permissions as the key (above), add it as a
   second compose secret mounted into `api`, and set `MASTER_KEYS_RETIRED_FILE` to its path
   (`/run/secrets/master_keys_retired`). `MASTER_KEYS_RETIRED` in `.env` also works but puts the
   key into the environment of `api` and `worker`; if you use it, `.env` must be `0600`. Set
   `MASTER_KEY_ID=k2` and write the new key to `secrets/master_key`.
3. Restart: `docker compose up -d --force-recreate api`.
4. Re-encrypt: `docker compose exec api scanctl --operator <your name> reencrypt-secrets`.
5. Remove the retired key (file and secret, or the `.env` line) and restart `api`.

Take a database backup before step 4. Do not delete the old key before step 4 has finished.

## Upgrading

```sh
git pull                              # or check out the new release
docker compose build --pull           # rebuild images (base images are pinned; bump pins deliberately)
docker compose up -d                  # migrate runs first, then api and worker are recreated
docker compose logs migrate           # "migrations applied"
```

- Take a database backup first. Migrations are forward-only; to go back, restore the backup.
- `migrate` runs on every `up`; if it fails, `api` and `worker` do not start and the old
  containers keep running until recreated.
- Base images (`rust`, `debian`, `node`, `caddy`, `postgres`) are pinned by tag **and digest** in
  the Dockerfiles and `docker-compose.yml`. Update both tag and digest together, only to releases
  that are at least 7 days old (ADR 0010). A PostgreSQL major upgrade needs a dump and restore.
- The frontend image builds `web/` as the unprivileged `node` user: pnpm is the exact version in
  `web/package.json` `packageManager`, fetched as a tarball from the npm registry and checked
  against the sha512 recorded there before it is installed (no install scripts); then
  `pnpm install --frozen-lockfile` (which enforces the 7-day release age and the build-script
  allowlist of `web/pnpm-workspace.yaml`) and `pnpm run build` (type check + Vite). The build
  fails if the bundle contains the development mock or `index.html` contains an inline script.
  The runtime image is Caddy as uid 10001 serving `/srv`.

## Stage 2: scan containers

Scans need the worker to start disposable containers. The `docker-socket-proxy` service in
`docker-compose.yml` is prepared but commented out because stage 1 has no scans. It exposes only
the container, image and network Docker API calls the worker needs; the worker must never mount
`/var/run/docker.sock` itself (that equals root on the host). To enable it, uncomment the service,
the `docker_socket` network, the worker's `DOCKER_HOST` and `depends_on` lines, and add
`docker_socket` to the worker's networks. The proxy still needs the host socket, so run it on a
dedicated host or VM for scans and review ADR 0006 first.

## Troubleshooting

- `docker compose config` validates the file (needs `.env` and `secrets/master_key` present).
- Check `docker compose ps` and `docker compose logs api migrate proxy`.
- `api` exits with "no master key": `secrets/master_key` missing or unreadable by uid 10001
  (on Linux: `sudo chown 10001:10001 secrets/master_key`, see "Master key file permissions").
- `migrate` fails with "password authentication failed" or "permission denied": `db-roles` did
  not run or failed (`docker compose logs db-roles`); on an install from before the role split set
  `POSTGRES_ADMIN_USER=scanner` (see "Database roles").
- The proxy cannot store certificates after the switch to a non-root proxy (`permission denied`
  under `/data/caddy`): the `caddy_data` volume holds files root wrote earlier. Hand them to uid
  10001 once: `docker compose run --rm --no-deps --user 0 --cap-add CHOWN --entrypoint chown proxy -R 10001:10001 /data/caddy /config/caddy`.
- Login works but every write is `403 csrf_rejected`, or the WebSocket never connects:
  `PUBLIC_ORIGIN` differs from the URL in the browser (scheme, host and port).
- `api` exits with "PUBLIC_ORIGIN must be https unless ALLOW_UNSECURE_WEB=true" (or the
  `COOKIE_SECURE`/`TRUST_PROXY_HEADERS` variant): an `.env` from before ADR 0025. Switch to TLS
  (above) or, for local development only, set `ALLOW_UNSECURE_WEB=true`.
- Every API call answers `403 tls_required`: the proxy received the request over plain HTTP
  (`SITE_ADDRESS=:80`) while `ALLOW_UNSECURE_WEB` is false.
- The browser shows a certificate warning on `https://localhost`: trust Caddy's internal root
  (see "TLS"). `http://localhost:<HTTP_PORT>` redirects to HTTPS on the port of `SITE_ADDRESS`;
  if the redirect goes to the wrong port, `SITE_ADDRESS` and `HTTPS_PORT` differ.
- All users appear to come from one IP in the audit log: `TRUST_PROXY_HEADERS` is false, or another proxy sits in front of Caddy.
