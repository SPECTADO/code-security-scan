-- Stage 2, wave 2 integration: two schema corrections found while building the work packages
-- (docs/design/stage2.md § 29.1, item 20).
--
-- * llm_connectors.systemone_path: OpenRouter serves System One at `/api/v1/systemone`, not at
--   `/api/v1/decisions` (§ 3.2, § 18; WP2 record). Stored rows with the old value are rewritten
--   while the CHECK is replaced.
-- * findings: § 11.5 (D3) lets a resolver confirm a needs-review finding while its level stays
--   `code_only` (a human confirmed it, the Critic did not verify it). The old CHECK forbade
--   `code_only` with any outcome but `needs_review`, so the confirmation could not be stored. A
--   `code_only` finding still cannot be `protected` (that outcome needs the Critic to name the
--   protecting control). That the scanner never writes `exploitable` at `code_only` is enforced
--   by `findings::verdict::effect` and its exhaustive test, not by the schema, because a
--   human-confirmed finding must stay free to move through the whole lifecycle (§ 15).

ALTER TABLE llm_connectors DROP CONSTRAINT llm_connectors_systemone_path_check;
UPDATE llm_connectors SET systemone_path = '/api/v1/systemone'
    WHERE systemone_path = '/api/v1/decisions';
ALTER TABLE llm_connectors ADD CONSTRAINT llm_connectors_systemone_path_check
    CHECK (systemone_path IN ('/v1/systemone', '/api/v1/systemone'));

ALTER TABLE findings DROP CONSTRAINT findings_code_only_needs_review;
ALTER TABLE findings ADD CONSTRAINT findings_code_only_not_protected
    CHECK (outcome <> 'protected' OR level <> 'code_only');
