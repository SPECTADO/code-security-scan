# 0037 — Classic analysers: semgrep engine with own rules, gitleaks, trivy; Semgrep registry rules never bundled

- **Status:** Accepted (design; implemented in stage 2)
- **Date:** 2026-12-19
- **Deciders:** Claude (proposal for the stage-2 design), open to revision by Ladislav Soukup.

## Context
The brief lists semgrep, gitleaks and trivy as classic analysers feeding the agents. The semgrep
engine is LGPL-2.1, but the community rules in the Semgrep registry are under the "Semgrep Rules
License v1.0", which permits internal business use only and forbids redistribution or offering them to
others as a service. This repository is public under Apache-2.0. trivy and osv-scanner overlap on
dependency vulnerabilities.

## Decision
- **semgrep** engine run unmodified from its official image (pinned by digest), offline
  (`--metrics off`, local rules only), with our **own Apache-2.0 rule set** in `analysers/semgrep/`
  for TypeScript/JavaScript and Go, plus an optional admin-supplied rule set in a named volume mounted
  read-only.
  The tool never bundles or downloads Semgrep registry rules; an organisation may place rules it is
  licensed to use in its own directory.
- **gitleaks** (MIT) on the working tree with redaction; only redacted values are stored, and the
  worker masks every detected secret span in all stored text (evidence excerpts, LLM-written finding
  text, test code).
- **trivy** (Apache-2.0) for dependency vulnerabilities and misconfiguration, with its database
  downloaded by a maintenance job into a read-only volume; **osv-scanner** is not used.
- Analyser output is untrusted input: parsed into typed, size-capped records, never a finding by
  itself; each hit ends with a disposition shown in the scan detail.
- Details: `docs/design/stage2.md` § 19.

## Consequences
- No licence conflict for the public repository or for operators offering the tool to others.
- Our rule set must be written and maintained; recall from semgrep alone is lower than with the
  registry rules, which the LLM Hunters compensate for.

## Alternatives considered
- Bundle or auto-fetch registry rules: licence conflict.
- Drop semgrep: loses a cheap, deterministic signal for prioritisation.
- osv-scanner instead of trivy: online by default, no misconfiguration checks.
