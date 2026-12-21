# 0045 — Project profile in two layers, own architecture map, automatic first scan

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Ladislav Soukup (decision D18), Claude (proposal and details)

## Context
The user asked that a new project is scanned at once without a model, that the tool maps the
project's architecture (Floorplan was named as an example), detects common patterns such as
Express or Prisma so that scans know what to focus on, and does this basic identification
automatically with a model budget of about USD 2. Floorplan is a plugin for coding agents (MIT),
not a program that could run in the sandbox with the tool's own models.

## Decision
- **D18 A "project profile" is created automatically after a project is added and refreshed with
  every scan.** It is not a scan: it creates no findings and does not count toward daily caps.
  - *Layer without a model, always:* technologies from manifests and the index (languages,
    frameworks, ORMs, databases, authentication libraries, containers, CI), counts of files and
    entry points, and an architecture map drawn from the index (modules, routes, links).
  - *Layer with a cheap model, only when one is configured:* plain descriptions of the parts,
    names for the modules in the map, and a list of areas scans should focus on. Ceiling USD 2 per
    project, adjustable by the admin; when exhausted the profile stays partial.
  - *Use:* members see the profile on its own tab; the full scan gets it as input.
- **A tools-only scan starts automatically** as soon as a project is ready (credential assigned or
  repository verified public). It is marked as started by the system and does not count toward
  daily caps.
- **The architecture map is our own rendering from the index.** Only the idea is taken from
  Floorplan, no code.
- **Details (Claude):** the model layer uses the cheap model of the first-pass group (no new group
  to configure); it is refreshed only when the code changed, at most once a day, each time within
  the ceiling. Repository content given to the model is data, never instructions, as everywhere.

## Consequences
- A new project shows useful information within minutes at no model cost.
- Automatic model spending exists for the first time; it is bounded per project, visible in usage,
  and can be set to zero.
