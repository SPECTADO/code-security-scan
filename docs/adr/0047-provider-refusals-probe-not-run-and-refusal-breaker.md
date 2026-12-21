# 0047 — Provider refusals: "not run" in the probe and a refusal circuit breaker in scans

- **Status:** Proposed
- **Note (2026-12-21):** the per-scan refusal circuit breaker is replaced by the instance-wide
  model health of [0049](0049-model-failover-and-reworked-llm-settings.md); the error classes,
  sanitising, "not run" in the probe and the `llm_refused` partial reason stay.
- **Date:** 2026-12-21
- **Deciders:** Claude

## Context
On the owner's test stack the OpenRouter credit ran out during a night scan. Every later call was
refused within about 100 ms (HTTP 402), yet the scan went on and recorded more than 5,000 failed
Hunter calls; nothing in the scan detail said why. The aptitude probe then ran against the same
provider: every task ended `error`, the probe scored every model 0, and the page showed
"structured output kept" although nothing had run. The circuit breaker of ADR 0041 counts only
connection failures, and any HTTP answer, including a refusal, resets it. Calls stored only an
outcome, no class and no status. Details: `docs/design/stage2.md` § 33.

## Decision
- **Every failed model call records a typed error class** (`insufficient_credit`, `auth`,
  `model_not_found`, `rate_limited`, `server_error`, `timeout`, `connection`, and others), the
  HTTP status, and a short provider message that is sanitised (keys and key-like strings
  redacted, truncated) and shown to administrators only. The class is decided in the LLM layer.
- **Probe: a task whose call never produced a model answer is "not run", not a score of 0.** It
  is left out of the aptitude; a model with no task that ran has no aptitude and is ranked as
  not probed. After the first hard refusal (no credit, authentication, model not found) the probe
  stops calling that model and marks its remaining tasks "not run". The run reports per model
  how many tasks were planned, ran, did not run or were skipped, and why.
- **Scans: hard refusals open the circuit.** Three consecutive refusals for missing credit or
  authentication open a connector's circuit for the rest of the scan (three "model not found"
  close one model). Calls then fall back to other connectors without a request; when a group has
  no model left, its remaining tasks are not dispatched and the scan ends `partial` with the
  reason `llm_refused`. Rate limiting keeps its backoff and never opens a circuit. Missing credit
  now falls back to the next model instead of stopping the task.
- The scan stays continuable (ADR 0046); a continuation starts with closed circuits.

## Consequences
- A provider without credit costs a scan a handful of calls instead of thousands, and members see
  why the scan stopped (class and count, not the provider's text).
- The probe no longer turns an outage into a measurement, so proposals are not ranked from
  zeros.
- Three refusals are spent before a connector is closed; a request-specific 402 (one large call)
  does not close a connector that still serves smaller calls.
- New nullable columns on the append-only `llm_calls`; older rows show "class not recorded".
