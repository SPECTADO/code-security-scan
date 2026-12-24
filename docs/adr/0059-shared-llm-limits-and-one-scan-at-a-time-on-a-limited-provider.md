# 0059 — Shared LLM limits, and one scan at a time on a limited provider

- **Status:** Accepted, amended by [0060](0060-a-thorough-evaluation-with-a-score-per-agent.md) (a running
  evaluation pauses for a scan)
- **Date:** 2026-12-23
- **Deciders:** Ladislav Soukup (order of scans and evaluations, scans one after another, the look
  of the indicator), Claude (mechanism)

## Context
A local Ollama serves one model well. The scanner treated it like a hosted provider: `max_concurrency`
was a semaphore inside one client, so a scan, a second scan and an evaluation each had their own.
Models were loaded and unloaded in turns, calls ran into their timeout, and nobody could see from the
UI what the provider was doing.

## Decision
- A provider has `max_models`: how many different models may work at the same time. `ollama` starts
  with 1, the other kinds without a limit.
- `max_models` and `max_concurrency` count across all scans, evaluations and worker replicas. The
  state is in PostgreSQL (leases with an expiry), not in memory.
- A model keeps its place while it has work. Another model gets the place when the holder has been
  idle for 5 s, or after 600 s when others wait.
- Scans that need the same limited provider run one after another. A waiting scan stays `queued`,
  so its time limit starts with the real start.
- A scan goes before an evaluation. An evaluation that already runs is not interrupted; the scan
  waits for its end.
- Waiting returns the job to the queue without using up an attempt.
- `llm_activity.get` tells every signed-in user which model works on what. Scans of projects the
  caller cannot read appear without the scan and the project.
- The repair turn of an Ollama call enforces the schema and sends no tools (extends ADR 0058).

## Consequences
- A second scan on the same Ollama takes longer to start, but both finish sooner than when they
  compete. Scans whose providers have no `max_models` run in parallel as before.
- Only the models a scan calls first count for the order of scans. A backup model on a limited
  provider is still covered by the call limits.
- If the database does not answer, a call goes ahead without the shared limit: a limiter fault must
  not stop scans.
- Existing Ollama providers get `max_models = 1` with the migration.

## Alternatives considered
- Semaphores in the worker's memory: wrong as soon as there are two replicas, and lost on restart.
- Interrupting an evaluation for a scan: wastes the finished part (rejected by the owner).
- Letting Ollama queue the calls itself (`OLLAMA_MAX_LOADED_MODELS`): the waiting time counts towards
  our timeouts, and the UI could not tell waiting from working.
