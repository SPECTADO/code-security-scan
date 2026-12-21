# 0046 — Continuing an unfinished scan as a new linked scan

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Ladislav Soukup (decisions D19–D21), Claude (proposal and details)

## Context
A scan can end partial (cost ceiling, time, unreachable model provider) or fail part-way. The
owner asked for a way to continue such a scan instead of paying for the whole scan again. After a
scan ends, its sandbox and working data are deleted; what remains is the list of what was not
scanned, the findings, the plan or candidates, and the Critic's cached verdicts.

## Decision
- **D19 A continuation is a new scan linked to the unfinished one.** It has the same kind and runs
  on the same commit. It prepares the source and the index again (no model cost), takes over the
  finished work (plan or candidates, findings, cached verdicts) and processes only what the
  earlier scan did not. The earlier scan stays unchanged in history with a link to its
  continuation. A scan is never reopened in place.
- **D20 A continuation counts as an ordinary scan for limits.** It counts toward the daily cap of
  its kind, gets its own fresh cost ceiling from the project settings, and may be started by
  whoever may start an ordinary scan of that kind. The detail shows the total cost of the chain.
- **D21 What can be continued.**
  - Full and quick scans only; a tools-only scan is simply run again.
  - A partial scan always; a failed scan only when it left usable work (at least a plan or
    candidates).
  - Only the last scan of a chain, and only once; if the continuation also ends unfinished, the
    next continuation starts from it.
  - At most 14 days after the earlier scan ended.
  - If the approved threat model changed meanwhile, the continuation still runs, but old verdicts
    are not taken over (the verdict cache key already enforces this).
  - *Correction, 2026-12-21 (Claude):* as first written, this point also named a change of the
    assigned models. The verdict cache key does not include the model, so a model change alone does
    not make verdicts be judged again; that is the same as in an ordinary scan (design § 32.5.2).
  - The action is disabled with a reason in the same cases as starting a scan (another scan
    active, cap reached, no usable model), plus the reasons specific to continuation.

## Consequences
- All checks are made on the server; the client only shows the reason.
- No sandbox or working data has to be kept after a scan ends.
- A continuation cannot be used to get around daily caps or cost ceilings.
- A scan that ended because the provider was unreachable still costs one daily scan to continue.
- Project totals must count a chain's findings once, not once per link.
