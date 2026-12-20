# 0026 — Cost ceiling: scan in priority order, end as "partial", list what was not scanned

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision D1), Claude (proposal and the technical details below,
  which are open to revision)

## Context
Every scan has an admin-defined cost ceiling (ADR 0003). OpenAnt's published results show that cost
tracks the number of reachable code units rather than repository size, and that reachability from
entry points is the main cost lever. A hard filter on reachability would hide code permanently when
the call graph misses an edge; scanning everything regardless of cost is not affordable.

## Decision
- Scans proceed in priority order, starting with code reachable from entry points. Nothing is
  permanently excluded: vendored, generated, test and admin-deprioritised code is only ranked last.
- When the budget (or the token or time limit) runs out, the scan ends with status **partial**. Its
  detail lists exactly what was not scanned (per unit and Hunter class, with the reason), candidates
  the Critic could not verify, and analyser hits nobody reviewed.
- A later scan can take those parts first (setting `carry_over_first`, on by default).
- Technical details (Claude): priority tiers and scores, cluster tasks, a Critic reserve so the budget
  is not spent on Hunters alone, atomic cost reservation before every LLM call, per-tier estimate.
  See `docs/design/stage2.md` § 6.6 and § 9.

## Consequences
- Partial scans are normal and honest; reports never imply full coverage when it was not reached.
- Coverage must be stored per unit (`scan_unit_coverage`) and keyed by path and qualified name so the
  next scan can find the gaps in a new snapshot.
- Candidates not verified before the budget ran out are not findings (ADR 0030); they are listed and
  carried over.

## Alternatives considered
- Hard reachability filter: cheapest, but a missed call edge hides code forever.
- Always scan everything: unbounded cost.
- Stop at the ceiling without a coverage list: misleading clean reports.
