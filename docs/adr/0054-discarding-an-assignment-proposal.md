# 0054 - Discarding an assignment proposal for good

- **Status:** Proposed
- **Date:** 2026-12-22
- **Deciders:** Claude (lead), awaiting the owner

## Context
The proposal for the assignment of models to agent groups (§ 34.13) could only be hidden in the
browser. After a reload the same proposal came back, and the worker's automatic proposal showed
a "better proposal is available" banner again and again.

## Decision
- A new admin method `llm_assignment.discard {proposal_id}` moves a `ready` proposal to the status
  `cancelled`. The status already exists in the table check, so there is no migration. An audit
  row and the event `llm_assignment.updated` follow. Discarding twice is harmless; a proposal in
  another status is a `conflict`.
- A `cancelled` proposal is not offered by the page and is not a `better_proposal_id`.
- The worker does not insert an automatic proposal whose content equals a `cancelled` automatic
  one, as long as nothing was applied since. The content carries scores, candidates and the
  `better` flags against the current assignment, so any real change of inputs (new model, new
  score, changed assignment) gives a different proposal that is written as before.

## Consequences
- The discarded state lives in the database, shared by every admin and every browser.
- A discarded proposal cannot be brought back; the admin asks for a new one.
- Equality of the whole content is strict: a tiny score change brings a new proposal. This is
  intended ("until the inputs change") and cheap.
