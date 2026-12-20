# 0033 — Scan sandbox: per-scan volume and phase containers, started only by a broker with fixed templates

- **Status:** Accepted (design; implemented in stage 2)
- **Date:** 2026-12-19
- **Deciders:** Claude (proposal for the stage-2 design), open to revision by Ladislav Soukup.
  Refines ADR 0006 and replaces the brief's assumption "the worker controls Docker through a
  restricted socket proxy".

## Context
ADR 0006 requires one disposable, non-root, limited container per scan in which trusted project code
may run, with no credentials. Three facts shape the implementation:
1. The install step needs controlled egress to package registries; indexing, analysers and tests
   need none. Docker cannot safely change a running container's network policy, and processes started
   during install could keep running.
2. The Tecnativa socket proxy filters URL paths and methods, not request bodies: anyone allowed to
   `POST /containers/create` through it can create a privileged container or mount the host root.
3. tree-sitter grammars and analysers are C/Python parsers fed with untrusted input; the worker holds
   LLM keys, GitHub tokens and the master key.

## Decision
- **One sandbox per scan:** a per-scan Docker volume plus short-lived containers, one per step
  (prepare per toolchain, index, semgrep, gitleaks, trivy, isolated test runs), all non-root
  (uid 10001), read-only root, all capabilities dropped, `no-new-privileges`, default seccomp, pid,
  memory and CPU limits, size-limited tmpfs, optional gVisor runtime.
- **Broker:** a new service `scan-broker` is the only Docker API client. The worker calls it on an
  internal network with a bearer token and names steps from an enum with typed parameters; the broker
  builds every container spec from fixed templates and an image allow-list pinned by digest, and
  never creates privileged containers, host mounts, devices or published ports. The socket proxy
  stays in front of Docker as a second filter and is reachable only by the broker.
- **Network policy:** prepare steps use an internal network created per scan by the broker, whose
  only other peer is `css-egress`, an own CONNECT-only proxy with a per-sandbox host allow-list
  (registries) that refuses private and metadata addresses; the broker registers each sandbox with
  css-egress over a separate internal control network. Every other step runs with network `none`.
- **Data movement:** the worker clones (token as an environment-provided header, hardened git
  configuration, no submodules), uploads a tar of the working tree (no `.git`, symlinks not followed)
  through the broker; results come back only as capped stdout, streamed to the worker. Agents read
  the worker's pristine clone (materialised at the pinned commit on each worker replica that needs
  it), never the sandbox.
- **Indexer in the sandbox:** `css-indexer` (our tree-sitter code) runs as a sandbox step; the worker
  only validates its JSON output.
- **Analysers in their official images** pinned by digest; Node and Go toolchain images for prepare
  and tests; no shared package caches between scans (only a read-only trivy DB volume).
- Cleanup after every scan, plus a sweeper for labelled leftovers.
- Details: `docs/design/stage2.md` § 7.

## Consequences
- The worker never gains root-equivalent Docker access; a compromised worker can only request
  template steps.
- The broker plus socket proxy remain root-equivalent on the scan host; they get no database, no
  internet and no secrets besides the broker token. A dedicated scan host or VM is recommended.
- More containers per scan (seconds of overhead per step), and an own small proxy to maintain.
- Disk use of the volume is checked between steps but not hard-limited by Docker on overlay2.

## Alternatives considered
- Worker talks to the socket proxy directly: create bodies unfiltered.
- One long-lived container per scan with network switched off after install: leftover processes,
  fragile.
- Docker authorization plugin validating bodies: more moving parts on the host.
- Rootless Docker or Podman only: good extra layer on the scan host, does not replace the template
  guarantee; recommended in the deployment guide.
- squid or tinyproxy for egress: another image to vet; no per-sandbox allow-lists without extra
  configuration.

## Review update (2026-12-19, Claude)
Corrected in review: a single shared egress network would let one project's install scripts reach
another project's concurrent prepare containers, so networks are per scan (socket proxy gains
`NETWORKS=1`); the broker-to-proxy control channel is specified; step output is streamed instead of
returned in one JSON body (index output can reach 256 MiB); admin semgrep rules come from a named
volume, not a host bind mount, so the "no host mounts" invariant holds; the socket proxy is pinned to
a digest of its supported `3.4` tag that is at least 7 days old (the tag is rebuilt weekly, version
tags are deprecated). See `docs/design/stage2.md` § 7.
