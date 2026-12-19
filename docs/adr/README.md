# Architecture Decision Records

Significant, hard-to-reverse decisions. Format: Context, Decision, Consequences, Alternatives.
A superseded ADR stays in place with status "Superseded by NNNN".

| # | Decision |
|---|---|
| [0001](0001-rust-backend-workspace.md) | Rust backend as a Cargo workspace; PostgreSQL also as job queue |
| [0002](0002-nsh-frontend-separate-service.md) | Native Shell (Rust/WASM) frontend as a separate service; React fallback — *superseded by 0023* |
| [0003](0003-own-llm-connector-layer.md) | Own LLM connector layer; LiteLLM optional only |
| [0004](0004-authentication-model.md) | Authentication: local accounts, cookie sessions, TOTP, passkeys; OIDC later |
| [0005](0005-rbac-model.md) | RBAC: global admin/user, per-project reader/resolver, 404 for non-members |
| [0006](0006-scan-isolation-trusted-code.md) | Scan isolation in disposable containers; project code is trusted |
| [0007](0007-github-pat-first.md) | GitHub fine-grained PATs first; GitHub App later |
| [0008](0008-deterministic-mcp-integrations.md) | Deterministic MCP-based integrations |
| [0009](0009-artex-inspiration-only.md) | ARTEX as inspiration only (AGPL) |
| [0010](0010-dependency-policy.md) | Dependency policy: 7-day release age, exact pins, committed lockfile — *NSH exception superseded by 0023* |
| [0011](0011-secrets-at-rest.md) | Secrets at rest: XChaCha20-Poly1305 with a rotatable master keyring |
| [0012](0012-step-up-reauth-and-admin-totp.md) | Step-up re-authentication; admins pass TOTP at every login |
| [0013](0013-frontend-web-glue.md) | Frontend web glue: own URL routing, small web module for browser-only APIs — *superseded by 0023* |
| [0014](0014-passkey-discoverable-preferred.md) | Passkey registration prefers discoverable credentials (`residentKey: preferred`) |
| [0015](0015-apache-license-public-repository.md) | Apache License 2.0, public repository, text reuse only from permissive sources |
| [0016](0016-optional-decision-layer.md) | Optional Decision layer for the first pass |
| [0017](0017-least-privilege-database-roles.md) | Least-privilege database roles; no service connects as a superuser |
| [0018](0018-login-throttling-and-lockout.md) | Login throttling and lockout: two counters, shadow lockouts, keyed hashes, passkey-start cap |
| [0019](0019-bootstrap-admin-reset-only-via-cli.md) | The bootstrap admin is recovered only through the CLI, never over HTTP |
| [0020](0020-master-key-check-and-scanctl-operator-audit.md) | Master key check at startup; operator identity and audit for `scanctl` |
| [0021](0021-stage-and-repository-url-validation.md) | Stage/repository URL validation; stage host policy still open (Proposed) |
| [0022](0022-unsupported-load-balancer-before-proxy.md) | Known limitation: no load balancer in front of the Caddy proxy |
| [0023](0023-react-frontend-replaces-nsh.md) | React (Vite, TypeScript, Tailwind, shadcn/ui) frontend in `web/` replaces NSH |
| [0024](0024-websocket-first-transport.md) | WebSocket-first transport; REST only for session flows, health, config, files, machines |
| [0025](0025-tls-enforcement-and-allow-unsecure-web.md) | TLS everywhere; `ALLOW_UNSECURE_WEB` as the only, visible exception |
