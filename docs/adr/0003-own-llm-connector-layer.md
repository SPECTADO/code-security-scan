# 0003 — Own LLM connector layer; LiteLLM optional only

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Scans call many models (OpenRouter, OpenAI, Gemini, Anthropic, Ollama, company proxies), with
per-group fallbacks, multi-model runs, and token/cost tracking with a per-scan ceiling. A Python
proxy (LiteLLM) would add a runtime and a hop that holds every API key.

## Decision
- A connector layer written in Rust inside the worker (stage 2) with three adapters:
  OpenAI-compatible (covers OpenRouter, OpenAI, Gemini's compatible endpoint, vLLM, a LiteLLM
  proxy, …), native Anthropic, and Ollama.
- LiteLLM is never required; it can be used as just another OpenAI-compatible endpoint.
- Admins configure connectors and assign models per agent group with an ordered fallback list;
  global settings with per-project overrides. Keys are stored via the secrets table (ADR 0011).
- Usage (tokens, cost) is recorded per scan and per group; the ceiling is enforced in the layer.

## Consequences
- Full control over retries, streaming, tool calls, cost accounting and logging; we maintain the
  adapters as provider APIs evolve.
- One less service in the deployment.

## Alternatives considered
- Mandatory LiteLLM proxy: fast start, but extra runtime, central key store outside our audit
  and encryption model, and less control over cost enforcement.
