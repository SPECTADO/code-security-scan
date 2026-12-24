# 0062 — Own rules for compose files, and nothing about health checks

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** Ladislav Soukup (compose checks without a new tool, HEALTHCHECK left out, more JS/TS
  rules, no Biome), Claude (the rules)

## Context
Trivy checks Dockerfiles in every scan, also for a container that runs as root, but it does not read
Docker Compose files. There a service can undo everything the image does right: run privileged, mount the
Docker socket, or publish a database. The JS/TS rules knew only the request object of Express, so the same
flaw in a Next.js, Fastify or Koa project gave no hit.

## Decision
- Nine own semgrep rules (`analysers/semgrep/compose.yaml`) read files whose name contains `compose`. No
  new tool and no new image.
- A service without `user` is not reported. Its image decides, and trivy checks the project's own images.
- Trivy's check for a missing HEALTHCHECK (`DS-0026`) is dropped when the report is read. It is about
  operation, not security, and a model would spend time to verify it.
- The JS/TS rules know the request objects of Fastify, Koa and the fetch API (Next.js). Five rules are
  new: a shell command from parts, a token decoded without verification, any CORS origin with credentials,
  prototype pollution, and a cookie without `secure`.
- A linter such as Biome is not part of a scan. Its rules are about style and correctness.

## Consequences
- On our benchmark repository the rules give 21 hits instead of 12. More hits mean more work for the
  Critic in a quick scan.
- Merged files (`extends`, `include`, several `-f`) are read one by one, not as Compose would join them.
- A literal password in a compose file is reported. Gitleaks masks only values it recognises as secrets,
  so a weak one can be in the text a model gets, like any other line of the code.

## Alternatives considered
- Another scanner for compose files: one more image to pin, update and trust for nine checks.
- The rules of the Semgrep registry: their licence does not allow it (ADR 0037).
