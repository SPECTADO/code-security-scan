# 0053 — Plain mode when a provider refuses a large strict schema

- **Status:** Proposed
- **Date:** 2026-12-22
- **Deciders:** Claude

## Context
The adapters ask providers to enforce the output schema: `response_format` `json_schema` with
`strict: true` (`openai_compat`), `output_config.format` and `strict: true` tools (`anthropic`),
`format` with the schema (`ollama`). A provider that enforces a schema compiles it into a grammar,
and the grammar has a size limit. The Critic's schema `critic_verdict.v1` is about 13 KB. A Claude
model reached through an OpenAI-compatible gateway answered every Critic call with HTTP 400 "The
compiled grammar is too large, which would cause performance issues. Simplify your tool schemas
...". The call ended as `bad_request`, which stops the chain (§ 33.3). The backup model was
useless for the Critic, and nothing told the admin why. The evaluation did not catch it either: its
`schema` task uses a small schema.

The client validates every answer against the schema locally, with one repair turn (§ 4.3). So
provider-side strictness is an optimisation, not a safety property.

## Decision
- A 400 or 422 whose raw body says the grammar or schema is too large or too complex is its own
  error inside `crates/llm`: `LlmError::StrictSchemaRefused`. The phrase list is short and
  specific. Its wire class stays `bad_request`, with no new class and no database change. The
  recorded message starts with "strict schema refused".
- The client then sends the same call once more on the same model in plain mode. Plain mode
  enforces no schema on the provider side (`json_object` for `openai_compat`, no
  `output_config` for `anthropic`, `format: "json"` for `ollama`) and sends tools without
  `strict`. The schema is stated at the end of the system prompt instead. The answer is
  validated locally as always. If plain mode is refused too, the chain moves to the next model.
- Each refused `(connector, model, schema identity)` is remembered in process memory, shared by
  every task of the worker and bounded to 512 entries (when full, it starts over). Later calls
  go to plain mode straight away. One warning line is logged per entry, with identifiers only.
- The refusal counts as an answer for health (`bad_request`), so it never takes a model or
  connector out of rotation.
- The evaluation's `schema` task also runs the real schema of every large-schema group it
  probes (Critic `critic_verdict.v1`, Mapping `mapping_draft.v1`), through the same client
  path. It records the named checks `production_schema_valid` and
  `strict_schema_refused_plain_used`. An invalid answer costs the 40 schema points, in that
  group's result only.
- `critic_verdict.v1` stays as it is.

## Consequences
- A model whose provider cannot enforce a large schema serves the group in plain mode instead of
  failing every call. The first call after each worker start costs one refused request; the
  refused request is recorded in `llm_calls` with cost 0.
- Plain-mode answers fail local validation more often than strict ones. The existing repair
  turn and `schema_invalid` handle that, and the evaluation measures it.
- The memory is lost on a worker restart and is not shared between worker replicas; each one
  learns again with one refused request.
- The probe version stays 1. A model that passed before and can produce the real schema keeps
  its score. A model that cannot produce it now scores lower in a new evaluation. Old
  evaluations stay current. Since the fallback is in place, their result matches production
  behaviour better than before. A later bump would mark them outdated, but it would need a core
  and wire-fixture change.
- Simplifying `critic_verdict.v1` was considered and rejected. The schema is already the minimal
  form of the strict subset (§ 29.1): every property required, optional values as
  `anyOf [X, null]`, no `$ref`. Collapsing its six identical fact objects needs `$ref`, which the
  subset forbids and which providers inline anyway. Dropping optionality would change its
  meaning. A changed schema would also need a new id (`critic_verdict.v2`) because stored
  verdicts and prompt hashes refer to v1.
