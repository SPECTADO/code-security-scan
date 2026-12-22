-- Decision models are recognised and routed per model (docs/design/stage2.md § 18, § 34.14;
-- ADR 0049, correction of 2026-12-21).
--
-- * llm_models.evaluation_reason gains 'decision_model': the provider answered that the model is
--   a decision model, which its chat endpoint does not serve (OpenRouter: HTTP 400 "... is a
--   decisions model and cannot be used with the chat/completions endpoint"). The settings page
--   then asks the admin to mark the model as a decision model; no error class is stored with it
--   (llm_models_evaluation_error_class_reason is unchanged).
--
-- No column and no grant changes. Models evaluated under the old rule (a decision model run
-- through the chat task set) are put back into the evaluation queue by the worker at start-up
-- (app_core::llm_setup::reconcile), because the decision rule reads the compiled-in model
-- catalogue and the provider listing, which SQL cannot see.

ALTER TABLE llm_models DROP CONSTRAINT llm_models_evaluation_reason_check;
ALTER TABLE llm_models
    ADD CONSTRAINT llm_models_evaluation_reason_check CHECK (evaluation_reason IN (
        'provider_refused', 'provider_failed', 'budget_exhausted', 'cancelled',
        'no_applicable_group', 'internal_error', 'decision_model'));
