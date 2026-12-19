# 0025 — TLS everywhere; `ALLOW_UNSECURE_WEB` as the only, visible exception

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision: TLS/wss only, no message-level encryption, TLS also for
  local runs, the `ALLOW_UNSECURE_WEB` exception with a permanent UI warning, backend tells the UI
  the mode); Claude (decision, open to revision: `GET /config`, startup validation plus
  `X-Forwarded-Proto` check, `tls_required` error code).

## Context
Stage 1 allowed plain HTTP for local development via `COOKIE_SECURE=false` and `SITE_ADDRESS=:80`,
and accepted an `http://localhost` origin even with secure cookies. With all UI traffic, including
passwords and GitHub tokens, moving to the WebSocket (ADR 0024), the transport must be TLS by
default and an insecure setup must be impossible to miss.

## Decision
- Transport encryption is TLS (HTTPS/wss) only; no additional message-level encryption.
- `ALLOW_UNSECURE_WEB` (default `false`). When `false`, the API refuses to start unless
  `PUBLIC_ORIGIN` is `https` (no localhost exception), `COOKIE_SECURE=true` and
  `TRUST_PROXY_HEADERS=true`; and it rejects every request except `GET /health` and `GET /config`
  (including the WS upgrade) without `X-Forwarded-Proto: https` from the trusted proxy
  (`403 tls_required`).
- Local runs use TLS too: Caddy with `SITE_ADDRESS=localhost` and its internal CA.
- When `true`: plain HTTP/ws is accepted, the API logs a startup warning, `GET /config` returns
  `insecure_transport_allowed: true`, and the UI shows a permanent, non-dismissible warning bar in
  the header of every page.
- `GET /api/v1/config` is public because the warning must be visible before sign-in and the socket
  needs a full session.

## Consequences
- Developers trust Caddy's local root CA once (also needed for passkeys and password managers).
- A proxy accidentally run on plain HTTP fails closed.
- `.env.example`, `docs/deployment.md` and the deploy tests must be updated; existing local `.env`
  files with `http://localhost` stop working until `ALLOW_UNSECURE_WEB=true` is set or TLS is used.

## Alternatives considered
- Startup validation only: a misconfigured proxy would serve the app over HTTP unnoticed.
- TLS inside the API: duplicates the proxy's certificate handling.
- Message-level encryption on top of TLS: no threat it would address that TLS does not (rejected
  by the user).

## Implementation notes (2026-12-19, Claude; open to revision)
- **Local TLS:** the compose default is `SITE_ADDRESS=localhost:<HTTPS_PORT>` (Caddy internal CA,
  `skip_install_trust`). HTTPS is published under the same port number inside and outside the
  proxy container, because Caddy listens on, and redirects HTTP to, the port of the site address
  (with a global `https_port` it drops a non-443 port from the redirect). No HSTS for `localhost`,
  so a later `ALLOW_UNSECURE_WEB` run on another localhost port is not blocked by the browser.
- **Proven end to end** against a throwaway compose stack in both modes
  (`web/scripts/e2e-stack.mjs`): TLS mode redirects plain HTTP to HTTPS, `ws://` on the HTTP port
  does not connect, the API refuses a request without `X-Forwarded-Proto: https` (`403`), and the
  UI shows no warning bar; `ALLOW_UNSECURE_WEB=true` mode shows the bar on every page.
