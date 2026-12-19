# 0016 — Optional Decision layer for the first pass

- **Status:** Accepted (design only; implemented in stage 2 or later)
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

The decision was taken on 2026-12-18 and recorded in `BRIEF.md`, section "Decisions added after
confirmation". This ADR records it in the usual form.

## Context
Scanning a large repository with specialised Hunters is expensive. A cheap first pass can decide
which code the Hunters look at first. Small, fast models that answer typed questions with a
probability fit this step better than a general chat model.

## Decision
- A separate, optional agent group, **Decision**, answers typed questions (yes/no, score, choice)
  with a probability. It is modelled on the System One / Jev approach of TypeSafe. The hosted Jev
  API is not used.
- It runs on open models through the existing connector layer (ADR 0003): Ollama, OpenRouter or
  any OpenAI-compatible endpoint, chosen by the admin per instance and per project.
- Engines: primary is the System One style endpoint exposed by Ollama from version 0.35
  (`POST /v1/systemone`, question types choice, noul and score) with open decision models;
  second is an ordinary LLM answering the same typed questions through structured output.
- The engine is not tied to Ollama: it is a generic "System One compatible endpoint" connector
  type (base URL, key, model name) that the admin can point at Ollama, a self-hosted server or
  OpenRouter (refined 2026-12-19). The exact request shape per provider and the default model are
  verified and measured at the start of stage 2.
- Without a configured decision model the first pass uses deterministic signals only
  (reachability, analyser hits, risky operations).
- Safeguards: code is only moved towards the end of the queue and never dropped. Recall is
  measured on a planted-vulnerability fixture before the layer may reorder work.
- The Judge group may use the same layer.
- Known limits to design around: small context windows (about 8k tokens for `nimble`, about 2k for
  `tev1`) and text-only input.

## Consequences
- The scanner works without any decision model; the layer is an optimisation, not a dependency.
- A recall measurement fixture is needed before the layer is switched on.
- The Ollama System One endpoint is new; the second engine keeps the layer usable without it.

## Alternatives considered
- Hosted Jev API: sends source code to a third party; rejected.
- Always run all Hunters on all code: simplest, but cost grows with repository size.
- Fine-tune our own decision model: out of scope for now (details remain open in `BRIEF.md`).
