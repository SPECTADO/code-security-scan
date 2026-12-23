# 0058 — The schema goes into the prompt when nothing enforces it, and a failed verification keeps the earlier verdict

- **Status:** Accepted
- **Date:** 2026-12-23
- **Deciders:** Ladislav Soukup (approved the three changes), Claude (details)

## Context
A full scan with a local Ollama model ended with every Critic call and most Hunter calls
`schema_invalid`. Three defects added up:

- A model without the `supports_json_schema` flag (the import default for Ollama models) got only
  JSON mode. Nothing told it the fields of the answer: only plain mode (ADR 0053) states the
  schema, and plain mode started only after a provider's refusal. `openai_compat` had the same gap.
- The Ollama adapter sent `format` together with `tools`. Ollama constrains the whole answer to
  `format`, so the model wrote its tool call as JSON text (`{"name": "search_code", ...}`) instead
  of calling the tool. With the full schema as `format` it returned a valid but empty verdict.
- Each failed re-examination overwrote the finding: `exploitable` became `needs_review`, and the
  default facts replaced the assessed ones, which lowered severities. The task counted as done.

## Decision
- A call with an output schema to a model without `supports_json_schema` uses plain mode from the
  start, for every adapter.
- The Ollama adapter never sends `format` with `tools` (ADR 0059: the repair turn drops the tools
  and enforces the schema). The system prompt states the schema, and
  the answer is validated locally with one repair turn, as always. Without tools, `format` is sent
  as before.
- A technical failure (all models failed, invalid output twice, iteration limit) of the
  verification of an **open** finding is not a verdict. Outcome, level, facts, severity and the
  code context stay, and `last_verified_scan_id` does not move. This includes `unverified`.
- Exception: `protected` reads as safe, so it still becomes `needs_review`, now with its stored
  facts, path and evidence instead of the defaults.
- The re-examination task is `failed`, so the scan ends `partial` with `tasks_failed`.
- New candidates and `fixed` findings found again are unchanged: `needs_review`.

This amends the "task failed" row of design § 11.3.

## Consequences
- Prompts for models without schema support, and Ollama prompts with tools, grow by the schema
  (about 13 KB for the Critic).
- A small model can still answer badly. That now shows as failed tasks, not as changed findings.
- Findings that earlier scans moved to `needs_review` this way are not repaired; a scan with a
  working Critic model judges them again.
