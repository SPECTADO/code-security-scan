# 0055 - Budget answers and rate limits that never lift

- **Status:** Proposed
- **Date:** 2026-12-22
- **Deciders:** Claude (lead), awaiting the owner

## Context
A LiteLLM gateway (connector kind `openai_compat`) answered HTTP 429 with "Budget has been
exceeded! Key=<key alias> (sk-...<last four>) Current cost: 100.13, Max budget: 100.0". The
classifier (§ 33.2) knew no such phrase, so it made the answer `rate_limited`. That class is
retried, and ADR 0049 made it neutral for health. For four hours a full scan made about 2,200
failing calls per hour for each of two models of that connector. Nothing left rotation, and the
scan stayed `running` without doing any work. The stored provider message also kept the key
alias and the last characters of the key.

A true rate limit that never lifts would do the same, because neutral answers never take a
model out. A trial that met a 429 was released, so the next call claimed the trial again at
once. `Retry-After` was read only as seconds, and a wait longer than 60 s was cut to 60 s and
retried into the same limit.

## Decision
- **A used-up budget or quota is `insufficient_credit` whatever the status.** This covers the
  known `code`/`type` values (`insufficient_quota`, `billing_error`, `insufficient_credits`,
  LiteLLM's `budget_exceeded`, `ExceededBudget`, `BudgetExceededError`, `ExceededTokenBudget`)
  and fixed budget phrases on 400, 401, 403 and 429. The connector leaves rotation at once
  (hard, per connector; ADR 0049).
- **A rate limit that outlasts a call counts as one soft failure.** A single 429 stays neutral
  while the call retries. The attempt after which the call gives up on the model because of a
  429 reports `soft` with the reason `rate_limited`. A call gives up when its 3 attempts are used
  up, on the trial's one attempt, or when `Retry-After` is longer than the client waits. The
  existing rule then applies: 3 soft failures in a row take the model out for 10, 20, 40 or 60
  minutes, and any answer in between resets the count.
  - The threshold stays 3, the same as for server errors. In the worst case a model gets
    (3 + calls in flight) x 3 attempts before it leaves rotation, then one trial per out time.
  - A rate-limited trial fails (out again for longer). It is not released.
  - Connectors still have no soft state. A model out of rotation already stops the calls, and
    adding a connector soft state would need a larger schema change.
- **`Retry-After`** is read as `retry-after-ms`, as delay-seconds or as an HTTP date. A wait
  longer than the cap (60 s) ends the attempts on that model at once instead of retrying early.
- **Masking.** Before storage, the sanitiser also redacts the value after labels that name a key,
  its owner or a team (`Key=`, `api_key`, `key_alias`, `token`, `User=`, `team_id=`, ...). It also
  redacts masked key fragments (`sk-...ab12`) whole.
- Migration `20261222000020` allows `reason_class = 'rate_limited'` with `out_soft` on
  `llm_model_health`. There is no wire change.

## Consequences
- A scan against a used-up gateway key stops after one request per connector and ends `partial`
  with `llm_refused`. A scan against a rate limit that never lifts ends `partial` with
  `llm_unreachable` after a bounded number of requests. It is continuable as before.
- A heavy rate limit where calls still succeed now and then keeps the model in rotation, because
  answers reset the count. A limit that makes three calls in a row fail takes the model out for
  10 minutes even if it would have lifted sooner. This is the same trade-off as for server errors.
  When the provider sends no `Retry-After`, the 3 attempts of a call wait only the short backoff
  (up to 2 s, then up to 4 s), so a per-minute limit can make 3 calls give up within seconds. The
  owner should confirm this is acceptable for a group with a single model (gate note, 2026-12-22).
- The masking hides the word after `key:` / `token:` even when it is not a secret (for example
  "Missing required key: messages"). The provider's message loses that word; the class and the
  status stay.
- The task job still retries a failed task up to 3 times. Once the model is out, those retries
  make no request.
- An over-broad phrase could make a non-budget error take a connector out until a trial or an
  admin's put back. The phrase list is short and tested against true rate-limit messages.
- This changes the rule of ADR 0049 that `rate_limited` never counts (design § 34.4, § 34.28).
