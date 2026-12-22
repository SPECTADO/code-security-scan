# 0056 - Loopback LLM connector addresses can go to the Docker host

- **Status:** Proposed
- **Date:** 2026-12-22
- **Deciders:** Claude (lead), awaiting the owner

## Context
The whole stack runs in Docker. An admin who runs Ollama on the same machine types
`http://localhost:11434` as the connector address. The worker dials that address inside its own
container, where nothing listens, so the connection test fails. The address that works is
`http://host.docker.internal:11434`. Docker Desktop provides that name, but a plain Docker Engine
on Linux does not unless the container is given it. Few admins know either fact.

The worker is the only service that calls LLM providers. The API only queues the connection test
and the model listing as jobs and has no outbound network. LLM traffic leaves the stack from the
worker over the `egress` network. `egress` is a normal bridge network, not an internal one, and no
proxy sits on that path (`css-egress` filters only the sandbox's install and build steps). So the
worker can already reach the host's bridge address, for example `172.17.0.1`. It does so when a
connector with `allow_private_network` names that address. The SSRF policy (§ 4.8,
`net_policy::check_address`) checks every address at connect time.

## Decision
- **Compose.** The `worker`, and no other service, gets
  `extra_hosts: ["host.docker.internal:host-gateway"]`. No network is added or changed. The name
  stands for a host the worker could already reach over `egress`. The scan sandbox, the broker,
  `css-egress` and the API do not get the name.
- **Instance setting `LLM_LOCALHOST_IS_DOCKER_HOST`** (environment, default `false`). The worker
  reads it to dial and refuses to start on an unreadable value. The API reads it only to tell the
  UI. It is not stored in the database and not editable in the UI.
- **One place.** `crates/llm/src/http.rs` (`dial_target`, `HttpTransport::target`) handles every
  request of every LLM connector: connection test, model listing, evaluation and scans. With the
  setting on and a connector host of exactly `localhost`, `127.0.0.1` or `[::1]`, the request goes
  to `host.docker.internal` with the same scheme, port and path. The `Host` header is the one the
  typed URL would send (`localhost:11434`), because a local server may accept only a loopback
  `Host` (Ollama checks the header while it listens on loopback).
  The stored URL, the URL shown in the UI and provider detection (OpenRouter, Ollama) are
  unchanged. Other hosts are never rewritten, `127.0.0.2` and `localhost.example.com` included.
  Stage URLs, git, registries and the GitHub checks do not use this transport, so they are not
  affected.
- **The policy stays in force.** A loopback host still needs `allow_private_network`, routed or
  not. Without it the request is refused before any lookup. The rewritten name goes through the
  same checked resolver as any other name. Every address it resolves to is checked with
  `check_address`, and the connection goes to exactly those addresses. A metadata address, an
  unspecified address or an address of the stack's own services is refused, even when
  `host.docker.internal` resolves to it.
- **UI.** `PublicConfig` (`GET /api/v1/config`) gets `llm_localhost_is_docker_host`. When it is
  `true` and the typed address is a loopback one, the connector form shows a note under the
  address: "routed to the machine that runs Docker" / "směruje na počítač, na kterém běží Docker".
  No new endpoint is added. This is the smallest change, because the UI already loads that
  configuration.

## Consequences
- With the setting on, Ollama on the same machine works with the address the admin knows, after
  they turn on *Allow private network*. Docker Desktop (macOS, Windows) works as is. On Linux the
  provider must listen beyond loopback (`OLLAMA_HOST=0.0.0.0` or the bridge address), and a host
  firewall that drops incoming traffic must let the Docker networks in. Listening on `0.0.0.0`
  also exposes the provider to the LAN unless the firewall blocks it. `docs/deployment.md` says so.
- An https connector on a loopback host is verified against the certificate of
  `host.docker.internal`, not of `localhost`, so such a connection fails. Local providers normally
  use plain http.
- With the setting on, a worker that does not run in Docker cannot resolve the name, so loopback
  connectors fail with a connection error. The setting is off by default for this reason.
- `GET /api/v1/config` is public, so an anonymous visitor can learn that this routing is on, and
  with it that the stack runs in Docker. It carries no address or secret. If the owner prefers to
  hide it, the flag can move to an admin-only shape. The owner should decide.
- The worker could already reach the Docker host by IP. The setting gives no new reach, only a
  convenient name for that reach, and the same opt-in and checks still apply.
