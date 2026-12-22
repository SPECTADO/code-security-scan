-- A rate limit that never lifts takes a model out of rotation (docs/design/stage2.md § 34.4,
-- ADR 0055).
--
-- * llm_model_health.reason_class gains 'rate_limited', allowed with state 'out_soft' (and so
--   with 'trial' after it, whose out state follows from the class: soft). A single 429 still
--   counts for nothing; a call that gives up on a model because of rate limits (its retries used
--   up, the trial's one attempt, or a Retry-After longer than the client waits) is one soft
--   failure, and three in a row take the model out with the usual backoff.
-- * llm_connector_health is unchanged: a connector has no soft state.
--
-- No column and no grant changes.

ALTER TABLE llm_model_health DROP CONSTRAINT llm_model_health_reason_class_check;
ALTER TABLE llm_model_health
    ADD CONSTRAINT llm_model_health_reason_class_check CHECK (reason_class IN (
        'model_not_found', 'server_error', 'timeout', 'connection', 'malformed_response',
        'rate_limited'));

ALTER TABLE llm_model_health DROP CONSTRAINT llm_model_health_soft;
ALTER TABLE llm_model_health
    ADD CONSTRAINT llm_model_health_soft CHECK (
        state <> 'out_soft' OR reason_class IN (
            'server_error', 'timeout', 'connection', 'malformed_response', 'rate_limited'));
