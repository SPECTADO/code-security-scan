# 0015 — Apache License 2.0 and a public repository; text reuse only from permissive sources

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The repository is published as the public GitHub repository SPECTADO/code-security-scan. A licence
is needed, and earlier ADRs left open how to handle prompt and code reuse from other projects
(ADR 0009, `BRIEF.md`, `docs/research/openant.md`).

## Decision
- The project is licensed under the Apache License 2.0 (`LICENSE`, unmodified text; `NOTICE`
  holds the copyright line `Copyright 2026 SPECTADO` and the acknowledgements).
- The repository is public. It is marked as experimental, not security audited and not
  production ready in `README.md` and `SECURITY.md`. Vulnerabilities are reported through GitHub
  private vulnerability reporting.
- Code and text (including prompts) may be reused from other projects only when their licence is
  permissive (for example Apache-2.0, MIT, BSD) and compatible with Apache-2.0. Reused material
  keeps its notices and is listed in `NOTICE`. Material under copyleft licences (AGPL, GPL) is
  never copied; those projects remain inspiration only (ADR 0009).
- Dependencies must have licences compatible with Apache-2.0.

## Consequences
- Anyone may use, modify and redistribute the code, including commercially, under the licence
  terms, and gets no warranty.
- The "handling of copyleft sources" question in `BRIEF.md` is closed: no copying from them.
- The licence of each new dependency needs a check when it is added.

## Alternatives considered
- AGPL-3.0: protects against closed hosted forks, but conflicts with the goal of easy internal
  adoption and with reuse of permissive material.
- MIT: shorter, but has no explicit patent grant.
- Keeping the repository private: contradicts the decision to publish.
