# 0029 — Severity computed by a fixed rule from Critic facts; CVSS 4.0 as a supplement

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Ladislav Soukup (decision D4), Claude (proposal; the fact list, rule v1, the CVSS
  library choice and the override expiry rule are Claude's and open to revision)

## Context
Model-assigned severities drift between runs and models and are hard to justify. CVSS is widely
understood but its qualitative ratings do not always match how a team ranks work, and it needs
inputs someone must decide.

## Decision
- Hunters only propose candidates; they assign no severity.
- The Critic fills in discrete **facts** with reasons: authentication/role needed, network
  reachability, victim interaction, attack complexity and requirements, impact on confidentiality,
  integrity and availability (and on other systems), sensitive data per the threat model.
- A **fixed rule in code** computes the five-level severity (critical, high, medium, low,
  informational). The rule is versioned; a change recomputes stored severities from stored facts.
- The facts map to a **CVSS 4.0** base vector and score, shown as a supplement and exported (SARIF,
  PDF).
- A resolver may propose a different severity with a mandatory reason; an admin approves. A manual
  override is remembered until the finding changes materially.
- Live verification (and the isolated test) changes the verification level, not severity.
- Details (Claude): rule v1 in `docs/design/stage2.md` § 12.2; protected findings two levels lower;
  CVSS scored with the `cvss` crate (3.0.0, Apache-2.0/MIT), checked against FIRST's reference
  calculator vectors (BSD-2-Clause), with an own implementation of the specification's lookup as the
  fallback; an override expires when the code context fingerprint (over the frozen unit set) changes,
  new facts change the computed severity, or the outcome changes between exploitable and protected.

## Consequences
- Severity is reproducible from stored facts and explainable fact by fact.
- The Critic's output schema carries the facts; the benchmark checks severity agreement.
- Our severity and the CVSS rating can differ; the UI shows both, labelled.

## Alternatives considered
- Model-assigned severity (OpenAnt): inconsistent, no audit trail.
- CVSS score as the only severity: requires all metrics, ratings do not match team priorities.
- No CVSS: harder to exchange with other tools.
