-- Stage 2: LLM connectors, models and agent group configuration (docs/design/stage2.md § 3.1,
-- § 3.2; ADR 0034).
--
-- * secrets.purpose gains 'llm_api_key'; a connector's key lives in `secrets` like a GitHub token
--   and is deleted with (or when re-pointed away from) its connector.
-- * Model prices are bigint micro-USD per million tokens (1 USD = 1,000,000); NULL = unpriced.
-- * agent_group_configs keeps the ordered fallback list as a uuid[] in one row (atomic order);
--   arrays cannot carry foreign keys, so the API validates the ids and refuses to delete a model
--   that a configuration references.

-- ---------------------------------------------------------------------------------------------
-- secrets: new purpose
-- ---------------------------------------------------------------------------------------------

ALTER TABLE secrets DROP CONSTRAINT secrets_purpose_check;
ALTER TABLE secrets ADD CONSTRAINT secrets_purpose_check
    CHECK (purpose IN ('totp_seed', 'github_token', 'llm_api_key'));

-- ---------------------------------------------------------------------------------------------
-- llm_connectors
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_connectors (
    id                     uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    kind                   text        NOT NULL
                           CHECK (kind IN ('openai_compat', 'anthropic', 'ollama', 'systemone')),
    -- Canonical serialisation stored by the API (ADR 0021 rules, § 4.8): https, or http only
    -- with allow_private_network; no credentials, fragment, whitespace or control characters.
    base_url               text        NOT NULL CHECK (
                               char_length(base_url) BETWEEN 8 AND 2048
                               AND base_url ~ '^https?://'
                               AND base_url !~ '[[:cntrl:][:space:]\\]'
                           ),
    key_secret_id          uuid        NULL UNIQUE REFERENCES secrets (id) ON DELETE RESTRICT,
    key_hint               text        NULL CHECK (char_length(key_hint) <= 8),
    allow_private_network  boolean     NOT NULL DEFAULT false,
    -- kind = systemone: the decision endpoint path (§ 18).
    systemone_path         text        NULL CHECK (systemone_path IN ('/v1/systemone', '/api/v1/decisions')),
    -- kind = anthropic: the pinned `anthropic-version` header value.
    anthropic_version      text        NULL CHECK (anthropic_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'),
    timeout_secs           integer     NOT NULL DEFAULT 600 CHECK (timeout_secs BETWEEN 10 AND 3600),
    max_concurrency        integer     NOT NULL DEFAULT 4 CHECK (max_concurrency BETWEEN 1 AND 64),
    last_test_status       text        NOT NULL DEFAULT 'untested'
                           CHECK (last_test_status IN ('untested', 'ok', 'failed')),
    last_test_details      jsonb       NULL,
    last_tested_at         timestamptz NULL,
    enabled                boolean     NOT NULL DEFAULT true,
    created_by             uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT llm_connectors_key_hint_with_key CHECK ((key_secret_id IS NULL) = (key_hint IS NULL)),
    CONSTRAINT llm_connectors_http_needs_private CHECK (base_url LIKE 'https://%' OR allow_private_network),
    CONSTRAINT llm_connectors_systemone_path CHECK ((kind = 'systemone') = (systemone_path IS NOT NULL)),
    CONSTRAINT llm_connectors_anthropic_version CHECK ((kind = 'anthropic') = (anthropic_version IS NOT NULL))
);
CREATE UNIQUE INDEX llm_connectors_name_uq ON llm_connectors (lower(name));
CREATE TRIGGER llm_connectors_updated_at BEFORE UPDATE ON llm_connectors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- No orphaned secrets (same rule as 20261218000002 § 3): deleting a connector, re-pointing it to
-- another key or clearing its key deletes the old secret in the same transaction.
CREATE FUNCTION llm_connectors_delete_secret() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.key_secret_id IS NOT NULL THEN
            DELETE FROM secrets WHERE id = OLD.key_secret_id;
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.key_secret_id IS NOT NULL AND NEW.key_secret_id IS DISTINCT FROM OLD.key_secret_id THEN
        DELETE FROM secrets WHERE id = OLD.key_secret_id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER llm_connectors_secret_cleanup
    AFTER DELETE OR UPDATE OF key_secret_id ON llm_connectors
    FOR EACH ROW EXECUTE FUNCTION llm_connectors_delete_secret();

-- ---------------------------------------------------------------------------------------------
-- llm_models
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_models (
    id                        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    connector_id              uuid        NOT NULL REFERENCES llm_connectors (id) ON DELETE CASCADE,
    model_name                text        NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 200),
    display_name              text        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 200),
    context_tokens            integer     NOT NULL CHECK (context_tokens > 0),
    max_output_tokens         integer     NOT NULL CHECK (max_output_tokens > 0),
    supports_tools            boolean     NOT NULL,
    supports_json_schema      boolean     NOT NULL,
    supports_sampling_params  boolean     NOT NULL,
    supports_seed             boolean     NOT NULL,
    -- micro-USD per million tokens; NULL = unpriced (unusable under a cost ceiling, § 4.6).
    price_input               bigint      NULL CHECK (price_input >= 0),
    price_output              bigint      NULL CHECK (price_output >= 0),
    price_cache_read          bigint      NULL CHECK (price_cache_read >= 0),
    price_cache_write         bigint      NULL CHECK (price_cache_write >= 0),
    price_source              text        NOT NULL DEFAULT 'manual' CHECK (price_source IN ('manual', 'openrouter')),
    price_updated_at          timestamptz NULL,
    enabled                   boolean     NOT NULL DEFAULT true,
    -- Decision models only: pinned weights digest (licence and benchmark traceability, § 18).
    weights_digest            text        NULL CHECK (char_length(weights_digest) BETWEEN 1 AND 200),
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    UNIQUE (connector_id, model_name)
);
CREATE TRIGGER llm_models_updated_at BEFORE UPDATE ON llm_models
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- agent_group_configs: global (project_id NULL) and per-project overrides
-- ---------------------------------------------------------------------------------------------

CREATE TABLE agent_group_configs (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id         uuid        NULL REFERENCES projects (id) ON DELETE CASCADE,
    agent_group        text        NOT NULL CHECK (agent_group IN
                           ('mapping', 'planner', 'first_pass', 'hunters', 'critic', 'reporter',
                            'test_writer', 'decision')),
    -- Ordered: the first usable model runs, the rest are fallbacks (§ 4.4).
    fallback_models    uuid[]      NOT NULL CHECK (cardinality(fallback_models) <= 16
                                                   AND array_position(fallback_models, NULL) IS NULL),
    ensemble_models    uuid[]      NOT NULL DEFAULT '{}' CHECK (cardinality(ensemble_models) <= 8
                                                   AND array_position(ensemble_models, NULL) IS NULL),
    max_iterations     integer     NOT NULL DEFAULT 20 CHECK (max_iterations BETWEEN 1 AND 60),
    max_output_tokens  integer     NULL CHECK (max_output_tokens > 0),
    decision_engine    text        NULL CHECK (decision_engine IN ('systemone', 'structured_llm')),
    updated_by         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_group_configs_ensemble_groups
        CHECK (cardinality(ensemble_models) = 0 OR agent_group IN ('hunters', 'critic')),
    CONSTRAINT agent_group_configs_decision_engine
        CHECK (decision_engine IS NULL OR agent_group = 'decision'),
    UNIQUE NULLS NOT DISTINCT (project_id, agent_group)
);
CREATE TRIGGER agent_group_configs_updated_at BEFORE UPDATE ON agent_group_configs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
