# 0051 — Restoring and permanently deleting archived projects

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** Ladislav Soukup (decision D31), Claude (proposal and details)

## Context
A project could only be archived. An archived project kept its name and repository link, so the
same project could not be added again from scratch, and there was no way back from the archive.

## Decision
- **Restore.** An admin can restore an archived project. Everything returns, including members
  and findings. Scheduled scans stay off until the admin turns them on again.
- **Delete for good.** Only an archived project can be deleted, only by an admin, after fresh
  re-authentication (step-up) and after typing the project's name.
  - Removed: the project, its scans, findings, profile versions, threat models, memberships,
    schedules and stored scan data.
  - Freed: the project's name and repository link.
  - Kept: audit log entries, including the project's name and who deleted it (the log is
    append-only); model spend in the instance totals, without a link to the project.
- Both actions are in the project list under an "Archived" view that only admins see, and both
  are checked on the backend.

## Alternatives considered
- **Delete directly, without archiving first.** Rejected: two steps make an accidental loss of a
  live project much less likely.
- **Remove the audit entries too.** Rejected: the log must show that a project existed and who
  removed it.

## Consequences
- Deletion cannot be undone; the confirmation must say so and list what will be removed.
- A scan of the project that is still running must be stopped or finished before deletion.
- The audit log holds names of projects that no longer exist.
