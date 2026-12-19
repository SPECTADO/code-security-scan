# 0007 — GitHub fine-grained PATs first; GitHub App later

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
The tool reads repositories, and from stage 3 comments on pull requests and sets check statuses.
GitHub offers fine-grained personal access tokens and GitHub Apps.

## Decision
- Only GitHub is supported. Access uses fine-grained PATs defined by admins as named
  credentials (`github_credentials`) and assigned to projects.
- Tokens are write-only through the API, encrypted at rest (ADR 0011), shown as the last four
  characters only. Expiry is stored; warnings start 14 days before expiry. A permission check
  against GitHub runs on save from stage 2 (`check_status`).
- A credential in use by a project cannot be deleted.
- GitHub App authentication is a later, additional credential type (new `kind`), not a
  replacement.

## Consequences
- Fast to set up for a single company; tokens are tied to a person or bot account and expire, so
  expiry monitoring matters.
- The schema must later accommodate an App credential type without breaking projects.

## Alternatives considered
- GitHub App first: better long-term (installation tokens, fine-grained events), but more setup
  work (app registration, webhooks) before the first scan.
