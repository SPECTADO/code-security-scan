# 0036 — Worker database privileges, secret access by row-level security, events via LISTEN/NOTIFY

- **Status:** Accepted (design; implemented in stage 2)
- **Date:** 2026-12-19
- **Deciders:** Claude (proposal for the stage-2 design), open to revision by Ladislav Soukup.
  Extends ADR 0017.

## Context
In stage 1 the worker role (`scanner_worker`) may touch only `jobs`, and the worker has no master key.
Stage 2 scans need the worker to read project and LLM configuration, decrypt GitHub tokens and LLM
keys, and write scans, index data and findings. Worker progress must reach browsers connected to any
API replica; today events exist only on the API's in-process bus.

## Decision
- `scanner_worker` gets table-level grants per `docs/design/stage2.md` § 3.9: read on configuration,
  write on scan, index and finding tables, insert-only on append-only tables (`finding_events`,
  `llm_calls`, `audit_log`), nothing on users, sessions or credentials.
- `secrets` gets row-level security: `scanner_app` sees all rows; `scanner_worker` sees only
  `github_token` and `llm_api_key` rows. The worker receives the master key in stage 2 but cannot read
  TOTP seed ciphertexts.
- `finding_events` and `llm_calls` are append-only by privilege and by trigger, like `audit_log`.
- Grants live in `deploy/postgres/db-roles.sh` and in a migration, as ADR 0017 requires. The
  script's blanket "DML for `scanner_app` on every table" and its default privileges are replaced by
  an explicit list, otherwise each deployment would re-widen the narrower stage-2 grants.
- A trigger lets `scanner_worker` insert threat model versions only as `proposed` and move them only
  to `superseded` (D2 enforced in the database, not only in code).
- The worker publishes state changes with `pg_notify('css_events', …)` inside the same transaction
  (delivered on commit); the API keeps one `LISTEN` connection, converts notifications into audience-
  checked WebSocket events, and sends `events.lagged` after reconnecting. Payloads are invalidation
  hints only, parsed against a closed schema; the audience follows from the event name, never from
  the payload.

## Consequences
- A compromised worker can read the credentials scans need and write scan results, but cannot change
  accounts, access, the audit log, or read second-factor secrets.
- Multi-replica APIs receive worker events without a message broker.
- NOTIFY payloads must stay small (ids and field names), which the event model already requires.

## Alternatives considered
- `SECURITY DEFINER` functions for secret access: workable, but RLS keeps the existing `secrets::read`
  code path unchanged.
- An outbox table polled by the API: more latency and code for no gain at this scale.
- A separate message broker (Redis, NATS): another service to run and secure.
