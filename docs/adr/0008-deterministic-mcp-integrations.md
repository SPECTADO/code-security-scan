# 0008 — Deterministic MCP-based integrations

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Ladislav Soukup (decision), Claude (proposal)

## Context
Notifications go to e-mail, webhooks, Slack, Jira and (later) Teams. Writing a native client per
service is costly; letting an LLM decide where to send data is unsafe.

## Decision
- All channels are optional and active only when configured.
- Direct implementations: e-mail (SMTP) and a signed generic webhook.
- Everything else uses a generic MCP connector: the admin registers an MCP server, picks a tool
  and fills in a parameter template per event. The backend calls that tool **deterministically**
  with the rendered template.
- The LLM may only write text that is inserted into template fields (e.g. a summary); it never
  chooses the server, tool, target or recipients.
- Optional read-only MCP tools may be offered to Mapping agents as extra context.

## Consequences
- New integrations need configuration, not code; behaviour stays predictable and auditable.
- Templates must escape values per target format; MCP servers are a trust boundary.

## Alternatives considered
- Native clients per service: more code to maintain for each integration.
- Agentic tool use for notifications: non-deterministic, prompt-injection risk.
