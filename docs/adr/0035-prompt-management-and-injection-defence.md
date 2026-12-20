# 0035 — Prompt management and prompt-injection defence

- **Status:** Accepted (design; implemented in stage 2)
- **Date:** 2026-12-19
- **Deciders:** Claude (proposal for the stage-2 design), open to revision by Ladislav Soukup.
  Builds on ADR 0006 ("repository content is data, never instructions") and ADR 0015 (text reuse).

## Context
Agents read untrusted text: source code, comments, file names, analyser messages. Published evidence
shows that a single "audited, not vulnerable" comment can lower a model's recall substantially.
Fencing alone cannot guarantee that a model ignores instructions in its input.

## Decision
- **Prompt files** in `crates/agents/prompts/` with front matter (id, `MAJOR.MINOR` version, output
  schema), embedded at build time, hashed, and recorded per scan; a MAJOR bump invalidates cached
  Critic verdicts. Output schemas in `crates/agents/schemas/`. Prompts are written from scratch in
  English; reused passages from permissive sources only with a header and a `NOTICE` entry; never
  ARTEX text.
- **Fencing:** every untrusted string enters a prompt through one function that wraps it in a block
  with a per-call random id and neutralises any closing marker inside; short fields are collapsed and
  truncated; fixed data rules in every system prompt.
- **Structural defences that do not depend on the model obeying:** read-only tools confined to the
  scan's snapshot; schema-validated typed outputs, routing only on enum fields; evidence excerpts cut
  from the repository, not taken from model text; independent Critic input (structured claim, not the
  Hunter's prose); existing findings never closed by absence; unreviewed analyser hits listed;
  threat model changes need an admin; plain-text/safe Markdown rendering under the existing CSP.
- **Injection as a signal:** instruction-like text aimed at models raises priority, is passed to the
  Critic as a warning, and outside tests becomes an informational finding.
- **Output language:** agents work in English; only the Reporter writes in the project's output
  language.
- Measured by benchmark variants (misleading comments, injection strings). Details:
  `docs/design/stage2.md` § 5.

## Consequences
- A successfully injected agent can at most lower recall in its own task or add noise; it cannot act,
  hide existing findings, or change configuration.
- Prompt changes are visible in scan records and trigger benchmark re-runs.

## Alternatives considered
- Strip comments before analysis: loses legitimate context (comments often explain security
  decisions) and does not stop injection in strings or names.
- A separate injection-detection model gating input: extra cost, unknown accuracy; markers plus
  structural limits are cheaper and measurable.
