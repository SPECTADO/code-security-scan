# 0052 — Checking repository access with the assigned token

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** Ladislav Soukup (decision D32), Claude (proposal and details)

## Context
Only the public visibility of a repository was checked, by a request without a token (ADR 0039).
Whether the assigned token can read the repository was found out only when a scan failed at
fetching the source. The owner had a token waiting for approval by the organisation; nothing in
the dashboard showed that it did not work.

## Decision
- The worker asks GitHub about the project's repository with the assigned token. The token never
  enters a scan container, as before.
- Outcomes told apart: access works; the token is invalid or expired; the token is valid but
  does not see this repository; GitHub limited the requests; GitHub is unreachable. A token
  waiting for an organisation's approval looks to GitHub the same as a token without permission,
  so the message names both causes.
- The token's expiry date, where GitHub returns it, gives a warning before it runs out.
- The check runs when a token is saved, when a project's repository or token changes, once a
  day, and before a scan starts; a scan that cannot read its repository is not started and says
  why.
- The state is shown on the project overview (readiness, with the time of the last check), in
  the project list and on the GitHub credentials page (state of the token and the projects where
  it does not work).
- Admin and resolver of the project may start the check by hand, at most once a minute and ten
  times an hour per project. A reader sees the state and cannot start a check.
- Members see the state and a general reason. The token's name and details are shown to admins
  only, who alone manage tokens.

## Alternatives considered
- **Check only when a scan starts.** Rejected: the problem stays invisible until a scan is due.
- **Let every member start a check.** Rejected: it spends GitHub's request limit; readers have no
  action to take on the result.

## Consequences
- More requests to GitHub: one per project a day plus the manual ones, bounded by the limits.
- A project whose token stops working is marked not ready and its scheduled scans do not start;
  the reason is visible instead of a failed scan.
