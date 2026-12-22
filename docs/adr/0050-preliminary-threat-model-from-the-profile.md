# 0050 — Preliminary threat model from the project profile

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** Ladislav Soukup (decision D30), Claude (proposal and details)

## Context
A threat model is created only by Mapping in a full scan (ADR 0027), where a strong model reads
the code; that is the costly part. A new project therefore has no threat model until its first
full scan. The owner asked whether one can be prepared automatically during the first scan
without spending much. The first scan (tools only, ADR 0045) and the project profile already
collect entry points, technologies, data stores, sign-in mechanisms, outside services and an
architecture map without a model.

## Decision
- **D30 A preliminary threat model is built from the profile.**
  - Fixed rules build a skeleton without a model: what is protected, where the application is
    entered, where trust boundaries lie, and the threats typical of the detected stack.
  - The cheap model (the profile's model) fills it in from the skeleton and the profile summary
    only. It never reads source code for this. The cost falls under the profile's existing
    ceiling; there is no new budget. Without a model provider the skeleton alone is kept.
  - The result is a draft marked "preliminary, from the profile". The admin approves it as today.
  - A full scan's Mapping takes it as its starting point and produces a new version for
    approval. An approved version is never overwritten silently.

## Alternatives considered
- **Run Mapping in the first scan.** Rejected: it is the expensive step the owner wants to avoid.
- **Rules only, never a model.** Kept as the fallback without a provider; with a provider the
  cheap model adds what is valuable in this project and orders the threats, for cents.

## Consequences
- A project has a threat model from the start; the targeted scan (ADR 0048) can use it to order
  its checks.
- The preliminary model is coarse: it comes from structure and technologies, not from reading
  code, so it does not know business logic. The label must make that plain, and the full scan
  replaces it with a more exact version.
- The rule that an unapproved draft marks scans (ADR 0027) needs a look so a preliminary draft
  does not mark quick and tools-only scans.
