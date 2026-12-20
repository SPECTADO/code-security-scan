# 0030 — Non-determinism: pinned sampling, recorded versions, re-examination instead of absence, verdict cache

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision D6), Claude (proposal; the fingerprint definitions and the
  exact cache key are Claude's and open to revision)

## Context
LLM output varies between runs even at temperature 0, and some providers reject sampling parameters
(Anthropic's newer models) or offer no seed. Two scans of the same commit can disagree; findings must
not flap between open and closed because of that.

## Decision
- Temperature 0 and a fixed seed where the provider supports it; whether each was applied is recorded
  per call. Exact model and prompt versions are recorded per scan.
- A finding is never closed just because a later scan did not find it: the Critic re-examines it
  (still there: stays; fixed: closed; undecided: needs review).
- Verdicts are cached per finding and fingerprint of the affected code and reused while that code and
  its surroundings are unchanged.
- A new finding needs to be found once and pass the Critic; no mandatory second run; ensembles stay
  optional.
- Details (Claude): finding fingerprint = CWE equivalence class, file, enclosing unit, sink kind and
  sink callee, all resolved by the worker from the index rather than taken from model text; entry
  points are an attribute, not identity (no line numbers; move/rename matching by body hash); code
  context fingerprint = bodies on the exploit path, the sink's direct callers and callees, protecting
  controls and cited config, computed over a unit set frozen when the verdict is made; a
  re-examination may close a finding as fixed only if that code actually changed; cache
  key = project, finding fingerprint, code context fingerprint, threat model hash, Critic prompt MAJOR
  version (the model id is recorded, not keyed, so a fallback does not re-verify everything); admins
  can invalidate a project's cache. See `docs/design/stage2.md` § 14.

## Consequences
- Stable findings across scans and lower cost for unchanged code.
- A wrong cached verdict persists until the code, the threat model or the Critic prompt changes, or
  an admin invalidates the cache.
- Prompt changes need deliberate MAJOR/MINOR versioning.

## Alternatives considered
- Require two independent detections for a new finding: doubles Hunter cost, lowers recall.
- Close findings not seen again: flapping and silent false negatives.
- Cache keyed by model id too: every model change or fallback would re-verify all findings.

## Review update (2026-12-19, Claude)
The adversarial review of the stage-2 design changed two details: the entry point was removed from
the fingerprint (models name different entry points for the same shared sink between runs, which
would split one flaw into findings that never close), and the context fingerprint is computed over a
frozen unit set (the exploit path is model output; recomputing it from each new path would make
cache hits and override expiry depend on wording). "Fixed" requires a code change since the last
verification, so a cache miss caused by a threat model or prompt change cannot close a finding.
Current Anthropic models accept neither `temperature` nor `seed`, so on Anthropic connectors the
sampling part of D6 is recorded as not applied. See `docs/design/stage2.md` § 4.2, § 11.3, § 14.
