# 0038 — Stage 2 product choices: private registries, who starts scans, protected severity, submodules, benchmark holdout

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decisions D9 to D13), Claude (proposals)

## Context
The stage-2 design (`docs/design/stage2.md`) and its review left seven product questions open.
The user answered them one by one on 2026-12-19.

## Decision
- **D9 Private package registries are supported in stage 2.** A per-project admin setting holds the
  registry address and a token. The token is stored encrypted, enters the sandbox only in the
  install step, and the registry host is added to that sandbox's egress allow-list. This is the one
  exception to "no secrets in the scan container"; the token should be read-only and dedicated to
  the scanner. Install scripts of dependencies can read it, as they can on a developer machine.
- **D10 Who starts scans.** Admins start and cancel anything without a daily cap. A resolver may
  start a full scan of a project they are a member of and cancel a running one, always with the
  admin's configuration and cost ceiling, and may request re-verification of a finding. Readers
  only read. Default caps for resolvers per project and day: 4 manual scans and 20
  re-verifications; the admin can change them per project, down to zero. Default cost ceiling:
  USD 20 per scan, changeable globally and per project.
- **D11 "Protected" lowers the displayed severity by two levels, never below low** (critical shows
  as medium, high as low). The original severity is kept, shown in the finding detail with the
  protecting control, and restored when the control is gone.
- **D12 Git submodules are a per-project admin setting, default "do not fetch, but list".** When
  not fetched, every scan lists the submodules among the parts not scanned (consistent with D1:
  nothing is silently excluded). When fetched, only submodules hosted on GitHub and reachable with
  the project's credential are fetched, never from a URL the repository itself names for another
  host; the rest are listed as not scanned. Findings show that they come from a submodule.
- **D13 Benchmark holdout.** Stage 2 is finished on the public benchmark. Right after it a smaller
  private set (about a third of the size, TypeScript and Go) is prepared in a private repository
  under the SPECTADO organisation and becomes the reference for comparing models and for enabling
  the decision layer. The private set must never enter the public repository and should not be run
  against providers that train on submitted data.

## Consequences
- The sandbox design gains a credential path for the install step and must keep that token out of
  logs, step output, findings and prompts.
- Resolvers can spend money within the caps: with the defaults at most USD 80 per project and day.
- `scanctl bench` must run a benchmark from any directory, so the private set needs no code of its
  own.
