-- The output limit is set in the code per agent type and is no setting any more
-- (docs/design/stage2.md § 39, ADR 0061, decision D37).
--
-- llm_models.max_output_tokens is now only what the provider or the catalogue says the model can
-- write at most (a provider refuses a request above it). NULL = not known. Values typed by hand or
-- guessed by the import are no such fact and go away.

ALTER TABLE llm_models ALTER COLUMN max_output_tokens DROP NOT NULL;

UPDATE llm_models
   SET max_output_tokens = NULL
 WHERE COALESCE(param_sources ->> 'max_output_tokens', 'manual') NOT IN ('provider', 'catalogue');

UPDATE llm_models SET param_sources = param_sources - 'max_output_tokens'
 WHERE param_sources ? 'max_output_tokens';

ALTER TABLE agent_group_configs DROP COLUMN max_output_tokens;
