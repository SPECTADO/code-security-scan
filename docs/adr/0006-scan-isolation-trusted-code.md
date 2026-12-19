# 0006 — Scan isolation in disposable containers; project code is trusted

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Scans need dependency installation and builds (and later a local run of the application), which
executes repository code. The company scans its own repositories.

## Decision
- The project's code is considered trusted and may be executed — but only inside one disposable,
  non-root container per scan with CPU, memory, time and network limits; the container and the
  clone are deleted after the scan.
- LLM agents run in the worker, outside the container. LLM keys and the GitHub token never enter
  the container; the worker clones and copies sources in.
- Repository content is data, never instructions: prompts frame it as untrusted input and
  agents cannot change their own tools, scope or configuration based on it.
- Classic analysers (semgrep, gitleaks, trivy, …) run in the container; their output feeds the
  agents, which verify it.
- The worker talks to Docker through a restricted socket proxy, not the raw socket (assumption to
  confirm in stage 2).

## Consequences
- Malicious or buggy build scripts are contained to a short-lived sandbox without secrets.
- Stage 2 must design the container image, resource limits and network policy.
- "Trusted" does not relax prompt-injection defences: content still cannot steer agents.

## Alternatives considered
- Static analysis only (no build): misses dependency resolution, generated code and runtime checks.
- Running agents inside the container: would expose LLM keys to repository code.
