# 0060 — A thorough evaluation with a score per agent

- **Status:** Accepted
- **Date:** 2026-12-23
- **Deciders:** Ladislav Soukup (two levels, a score from 0 to 10 per agent, a missed flaw costs more,
  models below a minimum are measured too), Claude (cases, formula, pausing)

## Context
The evaluation of a new model takes seconds and gives nearly every model 100 points, because its tasks
only show that a model keeps a format and calls a tool. Hunters and Critic had the same tasks and so the
same score. Local models had no score for these agents at all: their output limit is below the minimum.
A separate measurement with real findings (`docs/models.md`) spread the same models from 3 to 7 of 8.

## Decision
- There are two depths. `quick` stays as it was and runs by itself after a model is added. `deep` is
  started by a person for one model.
- A thorough run has 25 cases on a small project of our own, embedded in the worker. The project is
  indexed by the real indexer and given to the real agents, with their prompts, tools and schemas.
- Each agent type gets its own score, stored as 0 to 100 and shown as 0 to 10. For Hunters and Critic it
  is `found^0.6 * clean^0.4`, where `found` is the mean over real flaws and `clean` the mean over safe
  code. For the others it is the mean of their cases.
- An unusable answer counts as 0. A case the provider did not answer does not count; with fewer than
  three quarters of the cases answered there is no score, and the reason is shown.
- Models below an agent's minimum of context or output are measured and marked. Proposals still leave
  them out. A model without tools gets no score for the agents that need them.
- Proposals (`rank.v3`) use the thorough score. Next to a model that has one, a quick score counts
  only to 60 %.
- An evaluation pauses between two cases when a scan needs its limited provider, and continues after
  the scan. This changes ADR 0059, where the scan waited for the evaluation to end.
- The default ceiling is USD 2.

## Consequences
- The score says how a model does in this scanner, not how good it is in general.
- A thorough run of a local model takes tens of minutes. One evaluation runs at a time, so a paused one
  holds back the others.
- The number of cases is small (8 for Hunters, 10 for Critic, 1 or 2 for the others). The same local
  model differed by up to 3 points between runs (`docs/models.md`), so smaller differences say little.
  The page shows how many flaws were missed.
- The project and its answers are public with this repository, so a future model may have seen them.
  When the cases change, `DEEP_PROBE_VERSION` goes up and old scores are marked as outdated.

## Alternatives considered
- Harder tasks in the quick evaluation: it would no longer be quick or cheap enough to run by itself.
- The public benchmark repository as the source of cases: a run would depend on the network and on a
  repository that changes.
- A plain share of right answers: a model that calls everything a flaw would get half of the points.
- Letting a model judge the answers: the result would depend on that model.
