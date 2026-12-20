# 0034 — LLM connector design: provider-neutral trait, local schema validation, budget reservation, outbound SSRF policy

- **Status:** Accepted (design; implemented in stage 2)
- **Date:** 2026-12-19
- **Deciders:** Claude (proposal for the stage-2 design), open to revision by Ladislav Soukup.
  Extends ADR 0003.

## Context
ADR 0003 fixes an own Rust connector layer with OpenAI-compatible, Anthropic and Ollama adapters,
fallback lists, optional ensembles and cost ceilings. Provider details differ in ways that matter:
Anthropic's newer models reject sampling parameters and have no seed; only some providers guarantee
schema-conformant output; Ollama's OpenAI-compatible layer cannot set the context size and truncates
silently; prices are not available through most provider APIs; connector base URLs are entered by
admins and fetched by the worker.

## Decision
- One provider-neutral `ChatModel` trait plus `DecisionModel` for the decision layer; adapters
  `openai_compat`, `anthropic` (pinned `anthropic-version`, `2023-06-01` or `2026-10-21`; no sampling
  parameters on current models, no seed, `tool_choice: auto` only), `ollama` (native `/api/chat`,
  always sends `num_ctx`), `systemone` (configurable path).
- Per-model capability flags (tools, JSON schema, sampling params, seed) decide what is sent;
  temperature 0 and a fixed seed only where allowed, and whether they were applied is recorded.
- Non-streaming calls with bounded output in stage 2 (no SSE parser; usage arrives reliably).
- Every structured output is validated locally against its JSON Schema (`jsonschema` without
  network/file resolution); one repair turn, then failure, which agents treat fail-safe.
- Retries with backoff for transient errors; ordered fallback on exhausted retries, misconfiguration,
  context overflow and refusals; no fallback on schema failures.
- Cost in integer micro-USD from admin-entered prices (OpenRouter prices importable; provider-reported
  cost used when present). Unpriced models cannot be used under a ceiling. Before **every** call the
  worst-case cost is reserved atomically against the scan's ceiling and settled afterwards; a denial
  while other reservations are open waits for their settlement instead of ending the scan.
- Keys stored as `llm_api_key` secrets, decrypted only in the worker per call, never in prompts, logs
  or the sandbox. Connector tests and price imports run in the worker (the API has no egress).
- Outbound SSRF policy (`net_policy`): addresses are checked at connection time against loopback,
  private, link-local/metadata, unique-local and multicast ranges, unless the admin explicitly allows
  private networks for that connector (the deployment's own services stay refused even then); no
  redirects; capped response size. Changing a connector's base URL or kind needs step-up
  re-authentication and clears its stored key unless a new one is supplied.
- Details: `docs/design/stage2.md` § 4.

## Consequences
- Provider drift is contained in adapters and capability flags; a connector test exercises each.
- Cost ceilings hold even with tool loops and ensembles, at the price of conservative reservations.
- The `net_policy` module implements the outbound part of ADR 0021's open host policy and is reused
  for stage URLs in stage 4.

## Alternatives considered
- Streaming everywhere: more code, no benefit for batch agents.
- Trusting provider-side structured output: not guaranteed by every provider.
- Checking only the URL at input time: bypassed by DNS changes.
