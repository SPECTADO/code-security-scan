# 0022 — A load balancer in front of the Caddy proxy is not supported

- **Status:** Accepted (known limitation)
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal). Recorded by Claude during the stage-1
  security review; open for the user to revise.

## Context
Login throttling, the audit log and sessions key on the client IP (ADR 0018). The bundled Caddy
sets the real peer address when it is the public endpoint.

## Decision
`docs/deployment.md` documents that a load balancer or another proxy in front of Caddy is **not
supported yet**. Caddy would see only the balancer's address; the API would record and throttle all
clients as one IP, so 30 wrong passwords (`LOGIN_IP_MAX_FAILURES`) from anyone would block login
for everyone. `trusted_proxies` does not fix it: Caddy keeps the client's `X-Forwarded-For`, appends
the balancer's address, and the API reads the last entry. Supported setups: publish the bundled
proxy directly, or put only a layer-4 (plain TCP) balancer that preserves the client's source
address in front of it. Passing the real address on (for example `header_up X-Forwarded-For
{client_ip}` with `trusted_proxies`) is future work.

## Consequences
- Operators with a TLS-terminating or layer-7 balancer get a login denial of service until the
  proxy configuration is changed.
- The code does not detect or warn about this deployment.
