# 0061 — The output limit belongs to the agent, not to the settings

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** Ladislav Soukup (no setting, fixed in the code per kind of task), Claude (values, how the
  provider's own maximum is kept)

## Context
How much a model may write in one answer was a field of the model and an optional field of the agent group.
Nobody could know a good value. When the provider named no maximum, as Ollama does, the import guessed at
most 4,096 tokens. Thinking counts too, so local models ran out before they answered, were asked again,
and failed. The guess was also below the minimum of most agents, so proposals left local models out.

A limit is still needed. It stops a model that repeats itself without end, it is the basis of the cost
reserved before a call, and with a local model the answer shares the context window with the code.

## Decision
- The limit is a constant per agent type (`output_tokens` in `crates/agents/src/runner.rs`): 16,384 for
  mapping, hunters, critic and test writer; 8,192 for planner, first pass and reporter; 1,024 for
  decision, whose requests are bounded by their number of questions anyway.
- It is at most a third of the context, so that two thirds stay for the code. With half, a small window
  had no room left for the files an agent reads.
- It is never above what the provider or the catalogue says the model can write, because a provider
  refuses such a request. That number stays inside (`llm_models.max_output_tokens`, `NULL` = not known).
  It is not shown, not entered and not guessed.
- The field is gone from the model form, the agent group form and the API. The column of the agent groups
  is dropped, and values that were typed or guessed are cleared.

## Consequences
- A local model can write up to four times more than before, and a proposal no longer leaves it out for
  an unknown output maximum.
- A model that does not end runs up to twice as long as with 8,192 tokens before it is stopped.
- More cost is reserved before a call of a priced model. What is charged depends on the real answer.
- Another limit for one installation needs a change of the code.

## Alternatives considered
- No limit: one model repeated two words until the limit stopped it (`docs/models.md`).
- A better default in the form: still a number that nobody can judge.
