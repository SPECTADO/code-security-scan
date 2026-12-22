# 0048 — Targeted scan driven by check packs

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Ladislav Soukup (decisions D22–D25), Claude (proposal and details)

## Context
The quick scan only verifies what classic analysers report, and the full scan maps the whole
project and hunts everywhere, which is slow and costly. The owner asked for a scan in between
that looks only for the most likely mistakes of the technologies a project uses, for example
headers, rate limiting and parameter handling in Express. The project profile (ADR 0045) already
detects those technologies without a model.

## Decision
- **D22 Fixed check packs chosen from the profile.** A pack is a file in the repository for one
  technology or topic. Each check in it is either a fixed rule without a model, or a narrow
  question put to the model over only the files it concerns. The model does not choose its own
  targets. A detected technology without a pack is listed in the scan detail as not covered.
- **D23 The targeted scan contains the quick scan.** It runs the classic analysers and the Critic
  as the quick scan does and adds the packs. A pack finding and an analyser finding at the same
  place are merged. The kinds form a ladder: tools-only, quick, targeted, full.
- **D24 First packs.** General web API (used whenever the project has an HTTP server), Express,
  Next.js, Prisma and SQL in Node, sign-in and sessions, Go `net/http` with chi and gin.
- **D25 The rules of the quick scan apply.** Admin and resolver may start it within daily caps;
  own cost ceiling with a default between quick and full, adjustable by the admin; disabled
  without a model provider; continuable under ADR 0046; no threat model is generated and an
  unapproved draft does not mark the scan; pack findings are verified by the Critic and otherwise
  stay unverified.

Details decided by Claude, told to the owner without objection:
- Pack questions are asked by the Hunters group; no new agent group is added.
- A project without a profile gets the model-free profile layer computed at the start of the
  scan; a missing profile never fails the scan.

## Alternatives considered
- **The model picks its own targets from the profile.** Rejected: results are not repeatable, the
  cost is hard to predict, and the detail cannot state what was and was not checked.
- **Packs only, without the analysers.** Rejected: users would have to run two scans, and the
  analysers are cheap and their results help the checks.

## Consequences
- Coverage is exactly the packs that exist; each new technology needs a pack and benchmark
  projects that prove its checks find something.
- Pack content may draw on the MIT-licensed checklists of `SnailSploit/claude-red` (web, API and
  sign-in parts), rewritten as questions over code and with attribution. They are source material
  only; nothing from that repository is installed or run.
- A new scan kind touches the scan-kind enumeration, caps, availability, continuation and the
  scan detail.

## Update 2026-12-22 (default cost ceiling, decided by Claude as lead, open to revision)

- The default ceiling of a targeted scan is half of the full-scan ceiling (with the shipped
  default of USD 20, that is USD 10). It follows the full-scan ceiling of the project until an
  administrator sets its own value, globally or per project (`targeted_cost_ceiling_micros`,
  `docs/design/stage2.md` § 36.9). The owner accepted this default for the first build; it can
  be changed without a new decision.
- Packs are embedded into the binaries at build time (`crates/core/build.rs`), like the profile
  rules. Their semgrep rules ship as files next to the base rules for the sandbox; a scan keeps
  only the hits of the packs that apply to it (§ 36.9).
