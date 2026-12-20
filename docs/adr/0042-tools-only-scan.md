# 0042 — Tools-only scan: classic analysers without any model call

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Ladislav Soukup (decision D15), Claude (proposal and details)

## Context
The quick scan (ADR 0040) still needs a model for the Critic. The user asked for one more scan type
that is truly quick and cheap: only the tools and the basic rules, no model at all, usable before
any LLM provider is configured. Until now an analyser hit was never a finding by itself, because
tools report many false alarms and only the Critic sorted them.

## Decision
- **D15 A fourth scan type, "tools-only scan", is added.** It runs source, sandbox, index and the
  analysers, merges hits into candidates exactly as the quick scan does, and stores them without
  calling any model.
- **Hits become findings marked "unverified".** One problem reported by several tools is one
  finding. This replaces "a hit is never a finding" only for this explicit marking.
- **Severity is taken from the tool** and shown as the tool's estimate, because the facts for the
  fixed severity rule (ADR 0029) come from the Critic.
- **Unverified findings are kept out of the main counts** on the project overview and have their
  own filter and counter.
- **Leaked secrets and vulnerable dependencies are the exception:** they are shown among the
  regular findings, labelled "not verified by a model".
- **A later quick or full scan verifies them** through the Critic and turns them into regular
  findings or rejects them. A tools-only scan never closes a finding (D6 holds).
- **Scan types that need a model are disabled until a provider and the required models are
  configured.** The backend refuses them with a typed reason (as today) and the UI shows the
  choices inactive with an explanation. The tools-only scan needs no connector.
- The existing quick scan is unchanged.

## Consequences
- The tool is useful from the first minute, at no model cost.
- Unverified findings are noisy by nature; the separation in counts and filters keeps verified
  results readable.
- A tools-only scan finds no logic or access-control flaws and its detail says so.
