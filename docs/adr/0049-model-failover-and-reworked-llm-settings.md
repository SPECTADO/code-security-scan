# 0049 — Model failover with backups and reworked LLM settings

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Ladislav Soukup (decisions D26–D29), Claude (proposal and details)

## Context
A group of agents had one model; when its provider failed, the scan ended partial. The owner
asked that a repeatedly failing model be taken out of rotation for a time and another used, and
that a person can see what happened. The owner also found the six-step setup wizard (ADR 0044)
wrong in shape: the natural order is to add a provider, add models that price and evaluate
themselves, and only then get help assigning models to groups. The decision model is a different
kind of model and should not be mixed with the others.

## Decision
- **D26 Instance-wide model health with failover.** A hard refusal (no credit, invalid key, model
  not found) takes a model out of rotation at once; three soft failures in a row (timeout, server
  error, overload) do the same. The model is out for 10 minutes, then one trial call decides; the
  time doubles up to one hour. A hard refusal lasts until a trial call disproves it or the admin
  puts the model back. Calls meanwhile go to the group's first and then second backup. With no
  model available the scan ends partial with the reason and stays continuable (ADR 0046). The
  scan detail shows which model did what and why a switch happened; the LLM settings mark a model
  that is out, with reason and time.
- **D27 A model evaluates itself when added.** Its price is loaded and the evaluation starts
  automatically, with a ceiling of USD 0.50 per model, adjustable, and a switch for the
  automation (on by default). A model without a price waits until one is entered; self-hosted
  models cost nothing and are evaluated at once. A refusal by the provider gives "not evaluated"
  with the reason, never a score of zero. Re-evaluation happens only on request; a new version of
  the task set marks evaluations as outdated and offers it.
- **D28 Primary and two backups per group, on one screen.** The proposal ranks by evaluation,
  price, context size and speed. Backups prefer a different provider than the primary and must
  meet the group's hard requirements. With too few suitable models a group gets fewer backups and
  a warning. Every proposed model carries a short reason. Nothing is applied without the admin's
  confirmation, and adding a model never rewrites an assignment; it only offers a better proposal.
- **D29 The decision model has its own section.** Only real decision models are offered,
  recognised by the catalogue or marked by hand by the admin. It is optional; without it, or when
  it is out of rotation, the fixed rule decides and the detail says so. It has no backups. It
  gets its own short evaluation with decision tasks. It serves the decisions in scans and, when
  set, as the referee of the assignment proposal.

Details decided by Claude, told to the owner without objection:
- The six-step wizard is removed. LLM settings are one page with four sections: providers, models
  (with score and state), assignment to groups, decision model.
- Models that existed before this change are not evaluated on their own; a button evaluates the
  ones not yet evaluated, with the ceiling shown.
- Existing assignments are kept on upgrade: the first model of a group stays primary and a
  second and third model, where a group already holds them, become its backups. (Corrected on
  2026-12-21: the first wording said backups start empty, on the wrong belief that a group held
  one model. The admin already confirmed those models, so they are not dropped.)
- A cause that belongs to the provider (credit, key) takes all its models out together, and one
  trial call puts them back together.
- Rate limiting, a content-policy refusal and an over-long input do not count as model failures.
- A Critic verdict produced by a backup model is not stored in the verdict cache.

## Alternatives considered
- **Health tracked per scan only (ADR 0047).** Rejected: every new scan would run into a model
  already known to be failing.
- **Switch after any single failure.** Rejected: one timeout would move work to a weaker model.
- **General models allowed as the decision model.** Rejected by the owner: the section is for
  real decision models.

## Consequences
- Replaces the per-scan refusal circuit breaker of ADR 0047 with instance-wide model health; the
  rest of ADR 0047 (recorded reasons, "not run" in the evaluation, `llm_refused`) stays.
- Also removes the per-scan connection breaker of ADR 0041 (five connection failures in a row):
  two mechanisms would disagree, and instance-wide health covers the case.
- Replaces the wizard steps of ADR 0044; its catalogue, evaluation tasks and ranking rule stay.
- Adding a model spends money without a further click, bounded by the per-model ceiling.
- A scan may be done partly by a backup model; results can differ in quality, and the detail
  must show which model did the work.

## Correction (2026-12-21)
Decided by the project owner (bug report) and implemented the same day.

The first version decided whether a model is a decision model by its **connector** kind: only a
`systemone` connector served decision engines, and every other model was called on its chat
endpoint. That is wrong. Being a decision model is a property of the **model**: OpenRouter serves
chat models on `/chat/completions` and decision models (for example `typesafe/jev-1.16`) on
`/api/v1/decisions` through the same key and base URL, and refuses a decision model on the chat
endpoint with HTTP 400. Such a model was evaluated as a chat model, failed every task with
`bad_request`, and could not be chosen as the decision model.

Now:
- A model is a decision model by its `systemone` connector, the catalogue (tier `decision`, also
  matched by name at read time), the provider's model listing (OpenRouter's `decisions` output
  modality) or the admin's mark, on any connector kind except `anthropic`.
- Requests are routed per model: a decision model goes only to its provider's decision endpoint
  (OpenRouter `{base}/decisions`, another OpenAI-compatible server `{base}/systemone`, Ollama
  `/v1/systemone`, a `systemone` connector's configured path) and is never sent to a chat
  endpoint or placed in a chat group. A marked model is a decision model too; it no longer also
  serves chat groups.
- A decision model is evaluated with the decision task set only. When a model's decision status
  changes, its evaluation is reset and queued again; the worker does this at start-up, which
  also repairs models evaluated under the old rule.
- The provider's "decisions model" answer is its own reason (`decision_model`) and does not count
  against model or connector health.
- New `decision` rows always use the decision endpoint; `structured_llm` remains only for rows
  written before.

## Correction (2026-12-22)
Decided by the project owner (bug report) and implemented the same day.

The recognition sources above missed a decision model served by Ollama: `GET /api/tags` carries no
capabilities, so the provider listing never flagged it (the model `laya` ended `not_evaluated` /
`no_applicable_group`). The Ollama listing now also asks `POST /api/show` per model and treats the
capability `decision` as the provider's flag (the same `extra.decision` as OpenRouter's `decisions`
output modality); models whose capabilities are known and include neither `completion` nor
`decision` are not listed. The catalogue gains the `laya` family. A model imported earlier is
picked up by the next listing (connector refresh), which resets and queues its evaluation.

## Amended by ADR 0057 (2026-12-22)
Models that are out for good (provider disabled or deleted, model deleted, `insufficient_credit`,
`auth`, `model_not_found`) are now taken out of the global assignment and the decision model
setting, with a recorded note per place; a new proposal is needed. Models out for a time stay in
their places. The settings page has three tabs. See ADR 0057 and `docs/design/stage2.md` § 34.29.
