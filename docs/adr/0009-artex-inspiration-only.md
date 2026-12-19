# 0009 — ARTEX as inspiration only (AGPL)

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
ARTEX (github.com/BaaRai/ARTEX) structures LLM agents into roles similar to what we need. It is
licensed AGPL v3 and is a black-box pentest platform, not a code scanner.

## Decision
- We reuse ideas and the role structure only (Mapping, Planner, Hunters, Critic, Live
  verification, Judge, Reporter).
- No ARTEX code, prompt text or other copyrightable material is copied; all prompts are written
  from scratch. Contributors must not paste ARTEX content into this repository.

## Consequences
- The project stays free of AGPL obligations and can be deployed internally under any licence.
- Prompts and role definitions must be designed and tested by us.

## Alternatives considered
- Forking ARTEX: AGPL obligations and a different product focus (black-box testing).
