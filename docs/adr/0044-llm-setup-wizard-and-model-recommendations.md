# 0044 — LLM setup wizard: model import, catalogue, aptitude probe and a decision model as judge

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Ladislav Soukup (decisions D16, D17), Claude (proposal and details)

## Context
Setting up connectors, models and agent groups by hand is hard: the admin must know which kind of
model suits which agent group, enter prices and context sizes, and assign every group. The user
asked for guidance, automatic proposals and a wizard, and for open model families (Gemma, Qwen,
DeepSeek and similar) to be considered, knowing the field changes all the time.

## Decision
- **D16 Recommendations come from three sources that build on each other.**
  - *Group roles in the product:* every agent group has a fixed description of what it needs
    (strongest reasoning and large context for hunters and critic, cheap and fast for first pass
    and reporter, a decision-type model for the decision layer). Shown in the settings.
  - *A versioned catalogue of known model families in the repository,* including open families,
    sorting them into tiers and carrying list prices with a date. It is updated with releases; it
    is never downloaded at run time.
  - *An estimate for unknown models* from the provider's own data (price, context, tool support),
    marked as an estimate.
- **D17 The proposal of models per group uses measurement and an optional judge.**
  - *Aptitude probe:* the wizard runs each candidate model on a few fixed tasks per group
    (structured output kept, a known flaw found in a short snippet, latency, cost). The result is
    stored with the model. It works for models nobody knows.
  - *Decision model as judge, optional:* when a decision model is configured it gets the group's
    job description and the facts about each model (catalogue tier, provider data, probe result)
    and answers per group and model whether it fits; the probabilities give the ranking. Without
    it a fixed rule ranks on the same facts. Any configured decision model may be used.
- **Wizard order:** connect a provider, optionally set the decision model, import models (prices,
  context size and other parameters loaded automatically), run the probe, confirm the proposed
  assignment.
- **A proposal is only a proposal.** Nothing is saved without the admin's confirmation, each
  proposal shows its reasons, and saving a key still needs re-authentication.
- **Prices and parameters (Claude):** taken from the provider where its API offers them; otherwise
  from the catalogue, marked "from catalogue, as of date". A model without a known price stays
  unusable until the admin enters one (unchanged rule).

## Consequences
- First setup takes minutes and needs no knowledge of model families.
- The catalogue ages; the probe and provider data keep proposals useful in between releases.
- The probe costs a few cents per model and is counted and shown like any other model use.
