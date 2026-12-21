-- LLM setup wizard and model recommendations (ADR 0044, decisions D16, D17) and the project
-- profile with the automatic first scan (ADR 0045, decision D18); docs/design/stage2.md § 30,
-- § 31, § 29.1 item 32.
--
-- * llm_models: where every parameter came from (param_sources), catalogue facts (entry, family,
--   tier, catalogue version) and the as-of date of catalogue prices; price_source gains
--   'catalogue' and 'self_hosted'.
-- * llm_connectors: status of the last provider model listing; llm_provider_models keeps what
--   the provider's list said (untrusted data, capped), the input of the import.
-- * llm_probe_runs / llm_probe_results: the aptitude probe (one active run at a time, own cost
--   ceiling with reservation, enum-only results, never model text).
-- * llm_setup_proposals / llm_setup_state: the proposed assignment of models to agent groups
--   and the resumable wizard state (singleton). Nothing here changes agent_group_configs; only
--   llm_setup.apply does, after the admin confirmed.
-- * llm_calls: purpose ('scan', 'probe', 'judge', 'profile') with the run it belongs to and, for
--   the profile, the project; every model call outside a scan is recorded too.
-- * scans.trigger gains 'auto' (the automatic tools-only scan when a project becomes ready),
--   projects.readiness_seq counts readiness transitions and project_auto_scans records the one
--   automatic scan per transition.
-- * index_snapshots.manifests: manifest facts collected by the worker during the index phase
--   (input of the model-free profile layer; stored with the snapshot so a reused snapshot keeps
--   them).
-- * project_profiles / project_profile_runs: profile versions and the runs of its model layer.
-- * scan_settings.profile_ceiling_micros (default USD 2, 0 = model layer off),
--   scan_settings.auto_first_scan, project_scan_configs.profile_ceiling_micros (NULL = inherit).
-- * grants: the complete list again (identical in deploy/postgres/db-roles.sh) with the new
--   tables and the worker's extended column grants.

-- ---------------------------------------------------------------------------------------------
-- llm_models: parameter sources and catalogue facts (§ 30.4, § 30.5)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_models DROP CONSTRAINT llm_models_price_source_check;
ALTER TABLE llm_models ADD CONSTRAINT llm_models_price_source_check
    CHECK (price_source IN ('manual', 'openrouter', 'catalogue', 'self_hosted'));

ALTER TABLE llm_models
    ADD COLUMN price_as_of date NULL,
    ADD COLUMN param_sources jsonb NOT NULL DEFAULT '{}'
        CONSTRAINT llm_models_param_sources_check CHECK (jsonb_typeof(param_sources) = 'object'),
    ADD COLUMN catalogue_entry text NULL
        CONSTRAINT llm_models_catalogue_entry_check CHECK (catalogue_entry ~ '^[a-z0-9][a-z0-9.-]{0,63}$'),
    ADD COLUMN catalogue_version text NULL
        CONSTRAINT llm_models_catalogue_version_check
        CHECK (catalogue_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[0-9]{1,3})?$'),
    ADD COLUMN family text NULL
        CONSTRAINT llm_models_family_check CHECK (family ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN tier text NULL
        CONSTRAINT llm_models_tier_check
        CHECK (tier IN ('frontier', 'strong', 'efficient', 'small', 'decision')),
    ADD COLUMN tier_source text NULL
        CONSTRAINT llm_models_tier_source_check CHECK (tier_source IN ('catalogue', 'estimate', 'manual')),
    ADD CONSTRAINT llm_models_price_as_of_catalogue CHECK (price_as_of IS NULL OR price_source = 'catalogue'),
    ADD CONSTRAINT llm_models_tier_with_source CHECK ((tier IS NULL) = (tier_source IS NULL)),
    ADD CONSTRAINT llm_models_catalogue_with_version CHECK ((catalogue_entry IS NULL) = (catalogue_version IS NULL));

-- ---------------------------------------------------------------------------------------------
-- Provider model lists (§ 30.3): written by the worker job llm.list_models, read by the API.
-- Everything in a row is what the provider said: untrusted data, rendered as text only.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_connectors
    ADD COLUMN models_list_status text NOT NULL DEFAULT 'never'
        CONSTRAINT llm_connectors_models_list_status_check CHECK (models_list_status IN ('never', 'ok', 'failed')),
    ADD COLUMN models_list_error text NULL
        CONSTRAINT llm_connectors_models_list_error_check
        CHECK (models_list_error IN ('blocked_by_network_policy', 'timeout', 'unavailable', 'rate_limited',
                                     'unauthorised', 'not_found', 'rejected', 'malformed', 'error')),
    ADD COLUMN models_listed_at timestamptz NULL,
    ADD CONSTRAINT llm_connectors_models_list_error_failed
        CHECK ((models_list_status = 'failed') = (models_list_error IS NOT NULL));

CREATE TABLE llm_provider_models (
    connector_id             uuid        NOT NULL REFERENCES llm_connectors (id) ON DELETE CASCADE,
    model_name               text        NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 200),
    display_name             text        NULL CHECK (char_length(display_name) <= 200),
    context_tokens           integer     NULL CHECK (context_tokens > 0),
    max_output_tokens        integer     NULL CHECK (max_output_tokens > 0),
    supports_tools           boolean     NULL,
    supports_json_schema     boolean     NULL,
    supports_sampling_params boolean     NULL,
    supports_seed            boolean     NULL,
    -- micro-USD per million tokens, as the provider reported them; NULL = not reported
    price_input              bigint      NULL CHECK (price_input >= 0),
    price_output             bigint      NULL CHECK (price_output >= 0),
    price_cache_read         bigint      NULL CHECK (price_cache_read >= 0),
    price_cache_write        bigint      NULL CHECK (price_cache_write >= 0),
    weights_digest           text        NULL CHECK (weights_digest ~ '^(sha256:)?[0-9a-f]{12,64}$'),
    -- further provider facts by fixed key (e.g. Ollama parameter size and quantisation), capped
    extra                    jsonb       NOT NULL DEFAULT '{}'
                             CHECK (jsonb_typeof(extra) = 'object' AND octet_length(extra::text) <= 4096),
    fetched_at               timestamptz NOT NULL,
    PRIMARY KEY (connector_id, model_name)
);

-- ---------------------------------------------------------------------------------------------
-- Aptitude probe (§ 30.7)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_probe_runs (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    status               text        NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    model_ids            uuid[]      NOT NULL CHECK (cardinality(model_ids) BETWEEN 1 AND 20),
    groups               text[]      NOT NULL CHECK (cardinality(groups) BETWEEN 1 AND 8
                         AND groups <@ ARRAY['mapping', 'planner', 'first_pass', 'hunters', 'critic',
                                             'reporter', 'test_writer', 'decision']::text[]),
    probe_version        smallint    NOT NULL CHECK (probe_version > 0),
    cost_ceiling_micros  bigint      NOT NULL CHECK (cost_ceiling_micros BETWEEN 0 AND 5000000),
    cost_spent_micros    bigint      NOT NULL DEFAULT 0,
    cost_reserved_micros bigint      NOT NULL DEFAULT 0,
    tokens_in            bigint      NOT NULL DEFAULT 0,
    tokens_out           bigint      NOT NULL DEFAULT 0,
    cost_incomplete      boolean     NOT NULL DEFAULT false,
    partial_reasons      text[]      NOT NULL DEFAULT '{}'
                         CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'tasks_failed', 'llm_unreachable']::text[]),
    error                text        NULL CHECK (char_length(error) <= 500),
    cancel_requested_at  timestamptz NULL,
    cancel_requested_by  uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    requested_by         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    started_at           timestamptz NULL,
    finished_at          timestamptz NULL,
    CONSTRAINT llm_probe_runs_cost_non_negative CHECK (cost_spent_micros >= 0 AND cost_reserved_micros >= 0)
);
CREATE UNIQUE INDEX llm_probe_runs_one_active_uq ON llm_probe_runs ((true)) WHERE status IN ('queued', 'running');
CREATE INDEX llm_probe_runs_created_idx ON llm_probe_runs (created_at DESC);

CREATE TABLE llm_probe_results (
    run_id        uuid        NOT NULL REFERENCES llm_probe_runs (id) ON DELETE CASCADE,
    model_id      uuid        NOT NULL REFERENCES llm_models (id) ON DELETE CASCADE,
    agent_group   text        NOT NULL CHECK (agent_group IN ('mapping', 'planner', 'first_pass', 'hunters',
                                                              'critic', 'reporter', 'test_writer', 'decision')),
    task_id       text        NOT NULL CHECK (task_id ~ '^[a-z0-9_.-]{1,64}$'),
    outcome       text        NOT NULL CHECK (outcome IN ('passed', 'failed', 'schema_invalid', 'refused', 'error',
                                                          'skipped_budget', 'skipped_capability', 'cancelled')),
    score         smallint    NOT NULL CHECK (score BETWEEN 0 AND 100),
    latency_ms    integer     NULL CHECK (latency_ms >= 0),
    input_tokens  bigint      NULL,
    output_tokens bigint      NULL,
    cost_micros   bigint      NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    -- named checks with booleans only (§ 30.7); never model output text
    checks        jsonb       NOT NULL DEFAULT '{}'
                  CHECK (jsonb_typeof(checks) = 'object' AND octet_length(checks::text) <= 2048),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, model_id, agent_group, task_id)
);
CREATE INDEX llm_probe_results_model_idx ON llm_probe_results (model_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Proposals and the wizard state (§ 30.10, § 30.11)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_setup_proposals (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    status               text        NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'ready', 'failed', 'applied', 'superseded', 'cancelled')),
    method               text        NOT NULL CHECK (method IN ('rule', 'judge')),
    method_applied       text        NULL CHECK (method_applied IN ('rule', 'judge')),
    judge_model_id       uuid        NULL REFERENCES llm_models (id) ON DELETE SET NULL,
    probe_run_id         uuid        NULL REFERENCES llm_probe_runs (id) ON DELETE SET NULL,
    groups               text[]      NOT NULL CHECK (cardinality(groups) BETWEEN 1 AND 8
                         AND groups <@ ARRAY['mapping', 'planner', 'first_pass', 'hunters', 'critic',
                                             'reporter', 'test_writer', 'decision']::text[]),
    rank_rule_version    smallint    NOT NULL CHECK (rank_rule_version > 0),
    catalogue_version    text        NOT NULL CHECK (catalogue_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[0-9]{1,3})?$'),
    -- llm_setup_proposal.v1 (§ 30.10): enum codes, numbers and model ids only
    content              jsonb       NULL CHECK (content IS NULL OR jsonb_typeof(content) = 'object'),
    cost_ceiling_micros  bigint      NOT NULL DEFAULT 0 CHECK (cost_ceiling_micros BETWEEN 0 AND 2000000),
    cost_spent_micros    bigint      NOT NULL DEFAULT 0,
    cost_reserved_micros bigint      NOT NULL DEFAULT 0,
    tokens_in            bigint      NOT NULL DEFAULT 0,
    tokens_out           bigint      NOT NULL DEFAULT 0,
    cost_incomplete      boolean     NOT NULL DEFAULT false,
    error                text        NULL CHECK (char_length(error) <= 500),
    requested_by         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    applied_by           uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    applied_at           timestamptz NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    finished_at          timestamptz NULL,
    CONSTRAINT llm_setup_proposals_cost_non_negative CHECK (cost_spent_micros >= 0 AND cost_reserved_micros >= 0),
    CONSTRAINT llm_setup_proposals_applied CHECK ((status = 'applied') = (applied_at IS NOT NULL))
);
CREATE UNIQUE INDEX llm_setup_proposals_one_active_uq ON llm_setup_proposals ((true))
    WHERE status IN ('queued', 'running');
CREATE INDEX llm_setup_proposals_created_idx ON llm_setup_proposals (created_at DESC);

CREATE TABLE llm_setup_state (
    id             smallint    PRIMARY KEY CHECK (id = 1),
    step           text        NOT NULL DEFAULT 'connect'
                   CHECK (step IN ('connect', 'decision_model', 'import', 'probe', 'assign', 'done')),
    connector_ids  uuid[]      NOT NULL DEFAULT '{}' CHECK (cardinality(connector_ids) <= 16),
    judge_model_id uuid        NULL REFERENCES llm_models (id) ON DELETE SET NULL,
    probe_run_id   uuid        NULL REFERENCES llm_probe_runs (id) ON DELETE SET NULL,
    proposal_id    uuid        NULL REFERENCES llm_setup_proposals (id) ON DELETE SET NULL,
    updated_by     uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER llm_setup_state_updated_at BEFORE UPDATE ON llm_setup_state
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
INSERT INTO llm_setup_state (id) VALUES (1);

-- ---------------------------------------------------------------------------------------------
-- llm_calls: calls outside scans (probe, judge, profile). Adding columns does not touch the
-- append-only trigger; existing rows are scan calls.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_calls
    ADD COLUMN purpose text NOT NULL DEFAULT 'scan'
        CONSTRAINT llm_calls_purpose_check CHECK (purpose IN ('scan', 'probe', 'judge', 'profile')),
    ADD COLUMN project_id uuid NULL REFERENCES projects (id) ON DELETE CASCADE,
    ADD COLUMN run_id uuid NULL,
    ADD CONSTRAINT llm_calls_purpose_subject CHECK (
        (purpose = 'scan' AND run_id IS NULL)
        OR (purpose <> 'scan' AND run_id IS NOT NULL AND scan_id IS NULL)),
    ADD CONSTRAINT llm_calls_profile_project CHECK ((purpose = 'profile') = (project_id IS NOT NULL));
CREATE INDEX llm_calls_run_idx ON llm_calls (run_id, id) WHERE run_id IS NOT NULL;
CREATE INDEX llm_calls_project_idx ON llm_calls (project_id, created_at DESC) WHERE project_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- Automatic tools-only scan when a project becomes ready (§ 31.10)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE scans DROP CONSTRAINT scans_trigger_check;
ALTER TABLE scans ADD CONSTRAINT scans_trigger_check
    CHECK (trigger IN ('manual', 'schedule', 'bench', 'reverify', 'auto'));
ALTER TABLE scans ADD CONSTRAINT scans_auto_tools_only
    CHECK (trigger <> 'auto' OR (kind = 'tools_only' AND requested_by IS NULL));

-- Incremented in the transaction that moves a project from "not ready" to "ready" (credential
-- assigned, repository verified public); existing projects start at 0 and get no automatic scan
-- (no storm on upgrade).
ALTER TABLE projects ADD COLUMN readiness_seq integer NOT NULL DEFAULT 0
    CONSTRAINT projects_readiness_seq_check CHECK (readiness_seq >= 0);

CREATE TABLE project_auto_scans (
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    readiness_seq integer     NOT NULL CHECK (readiness_seq > 0),
    outcome       text        NOT NULL CHECK (outcome IN ('started', 'skipped_active', 'skipped_not_ready',
                                                          'skipped_disabled')),
    scan_id       uuid        NULL REFERENCES scans (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, readiness_seq)
);

-- ---------------------------------------------------------------------------------------------
-- Project profile (§ 31.2)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE index_snapshots ADD COLUMN manifests jsonb NULL
    CONSTRAINT index_snapshots_manifests_check
    CHECK (manifests IS NULL OR (jsonb_typeof(manifests) = 'object' AND octet_length(manifests::text) <= 1048576));

CREATE TABLE project_profiles (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id               uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    version_no               integer     NOT NULL CHECK (version_no > 0),
    source_scan_id           uuid        NULL REFERENCES scans (id) ON DELETE SET NULL,
    index_snapshot_id        uuid        NULL REFERENCES index_snapshots (id) ON DELETE SET NULL,
    commit_sha               text        NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    code_fingerprint         text        NOT NULL CHECK (code_fingerprint ~ '^[0-9a-f]{64}$'),
    detector_version         smallint    NOT NULL CHECK (detector_version > 0),
    technologies             jsonb       NOT NULL CHECK (jsonb_typeof(technologies) = 'array'),
    stats                    jsonb       NOT NULL CHECK (jsonb_typeof(stats) = 'object'),
    architecture_map         jsonb       NOT NULL
                             CHECK (jsonb_typeof(architecture_map) = 'object'
                                    AND octet_length(architecture_map::text) <= 262144),
    model_status             text        NOT NULL DEFAULT 'none'
                             CHECK (model_status IN ('none', 'queued', 'running', 'complete', 'partial', 'failed',
                                                     'skipped_no_model', 'skipped_zero_budget',
                                                     'deferred_daily_limit', 'cancelled')),
    -- profile_model.v1 (§ 31.8): model output, validated, rendered as text only
    model_layer              jsonb       NULL
                             CHECK (model_layer IS NULL OR (jsonb_typeof(model_layer) = 'object'
                                    AND octet_length(model_layer::text) <= 65536)),
    -- the version whose model layer this one carries unchanged (stale), NULL = its own
    model_layer_from_version integer     NULL CHECK (model_layer_from_version > 0),
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, version_no)
);
CREATE INDEX project_profiles_latest_idx ON project_profiles (project_id, version_no DESC);
CREATE TRIGGER project_profiles_updated_at BEFORE UPDATE ON project_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE project_profile_runs (
    id                   uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id           uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    profile_id           uuid        NOT NULL REFERENCES project_profiles (id) ON DELETE CASCADE,
    trigger              text        NOT NULL CHECK (trigger IN ('auto', 'manual')),
    requested_by         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    status               text        NOT NULL DEFAULT 'queued'
                         CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    model_id             uuid        NULL REFERENCES llm_models (id) ON DELETE SET NULL,
    model_name           text        NULL CHECK (char_length(model_name) <= 200),
    cost_ceiling_micros  bigint      NOT NULL CHECK (cost_ceiling_micros BETWEEN 1 AND 100000000),
    cost_spent_micros    bigint      NOT NULL DEFAULT 0,
    cost_reserved_micros bigint      NOT NULL DEFAULT 0,
    tokens_in            bigint      NOT NULL DEFAULT 0,
    tokens_out           bigint      NOT NULL DEFAULT 0,
    cost_incomplete      boolean     NOT NULL DEFAULT false,
    partial_reasons      text[]      NOT NULL DEFAULT '{}'
                         CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'tasks_failed', 'llm_unreachable',
                                                         'context_too_large']::text[]),
    error                text        NULL CHECK (char_length(error) <= 500),
    cancel_requested_at  timestamptz NULL,
    cancel_requested_by  uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    started_at           timestamptz NULL,
    finished_at          timestamptz NULL,
    CONSTRAINT project_profile_runs_cost_non_negative CHECK (cost_spent_micros >= 0 AND cost_reserved_micros >= 0),
    CONSTRAINT project_profile_runs_manual_requester CHECK (trigger = 'manual' OR requested_by IS NULL)
);
CREATE UNIQUE INDEX project_profile_runs_one_active_uq ON project_profile_runs (project_id)
    WHERE status IN ('queued', 'running');
CREATE INDEX project_profile_runs_project_idx ON project_profile_runs (project_id, created_at DESC);

ALTER TABLE scan_settings
    ADD COLUMN profile_ceiling_micros bigint NOT NULL DEFAULT 2000000
        CONSTRAINT scan_settings_profile_ceiling_check CHECK (profile_ceiling_micros BETWEEN 0 AND 100000000),
    ADD COLUMN auto_first_scan boolean NOT NULL DEFAULT true;
ALTER TABLE project_scan_configs
    ADD COLUMN profile_ceiling_micros bigint NULL
        CONSTRAINT project_scan_configs_profile_ceiling_check CHECK (profile_ceiling_micros BETWEEN 0 AND 100000000);

-- ---------------------------------------------------------------------------------------------
-- Grants: the complete list again (docs/design/stage2.md § 3.9, § 30.2, § 31.2). Runs only when
-- the service roles exist (deploy/postgres/db-roles.sh creates them).
-- ---------------------------------------------------------------------------------------------

DO $$
DECLARE
    stmt text;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_app')
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'scanner_worker') THEN
        RETURN;
    END IF;

    -- Start from nothing.
    FOR stmt IN
        SELECT format('REVOKE ALL ON %s FROM PUBLIC, scanner_app, scanner_worker', c.oid::regclass)
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    LOOP
        EXECUTE stmt;
    END LOOP;

    -- BEGIN GRANTS (identical in deploy/postgres/db-roles.sh)
    FOR stmt IN
        SELECT format('GRANT %s ON %I TO %I', g.privileges, g.tbl, g.role)
          FROM (VALUES
            -- scanner_app: api and scanctl --------------------------------------------------
            ('users',                        'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('password_credentials',         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('totp_credentials',             'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('recovery_codes',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('passkey_credentials',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('webauthn_challenges',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('sessions',                     'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('setup_tokens',                 'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('login_attempts',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('login_shadow_lockouts',        'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('master_key_checks',            'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('secrets',                      'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('github_credentials',           'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('projects',                     'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_members',              'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('jobs',                         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('audit_log',                    'scanner_app', 'SELECT, INSERT'),
            ('llm_connectors',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_models',                   'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('agent_group_configs',          'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_settings',                'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_scan_configs',         'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('project_registries',           'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_schedules',               'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scans',                        'scanner_app', 'SELECT, INSERT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('scan_phases',                  'scanner_app', 'SELECT'),
            ('scan_tasks',                   'scanner_app', 'SELECT'),
            ('scan_submodules',              'scanner_app', 'SELECT'),
            ('llm_calls',                    'scanner_app', 'SELECT, INSERT'),
            ('llm_call_payloads',            'scanner_app', 'SELECT'),
            ('index_snapshots',              'scanner_app', 'SELECT'),
            ('code_files',                   'scanner_app', 'SELECT'),
            ('code_units',                   'scanner_app', 'SELECT'),
            ('code_edges',                   'scanner_app', 'SELECT'),
            ('entry_points',                 'scanner_app', 'SELECT'),
            ('code_sinks',                   'scanner_app', 'SELECT'),
            ('code_markers',                 'scanner_app', 'SELECT'),
            ('analyser_runs',                'scanner_app', 'SELECT'),
            ('analyser_hits',                'scanner_app', 'SELECT'),
            ('scan_unit_coverage',           'scanner_app', 'SELECT'),
            ('candidates',                   'scanner_app', 'SELECT'),
            ('findings',                     'scanner_app', 'SELECT, UPDATE'),
            ('finding_events',               'scanner_app', 'SELECT, INSERT'),
            ('finding_comments',             'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_evidence',             'scanner_app', 'SELECT'),
            ('protecting_controls',          'scanner_app', 'SELECT'),
            ('verdict_cache',                'scanner_app', 'SELECT, DELETE'),
            ('severity_override_requests',   'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_tests',                'scanner_app', 'SELECT'),
            ('finding_test_runs',            'scanner_app', 'SELECT'),
            ('threat_model_versions',        'scanner_app', 'SELECT, INSERT, UPDATE'),
            ('threat_model_change_requests', 'scanner_app', 'SELECT, INSERT, UPDATE, DELETE'),
            ('bench_runs',                   'scanner_app', 'SELECT, INSERT'),
            ('llm_provider_models',          'scanner_app', 'SELECT'),
            ('llm_probe_runs',               'scanner_app', 'SELECT, INSERT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('llm_probe_results',            'scanner_app', 'SELECT'),
            ('llm_setup_proposals',          'scanner_app', 'SELECT, INSERT, UPDATE (status, applied_by, applied_at)'),
            ('llm_setup_state',              'scanner_app', 'SELECT, UPDATE'),
            ('project_auto_scans',           'scanner_app', 'SELECT'),
            ('project_profiles',             'scanner_app', 'SELECT'),
            ('project_profile_runs',         'scanner_app', 'SELECT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            -- scanner_worker: the worker ----------------------------------------------------
            ('jobs',                         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('audit_log',                    'scanner_worker', 'INSERT, SELECT (id)'),
            ('master_key_checks',            'scanner_worker', 'SELECT'),
            ('secrets',                      'scanner_worker', 'SELECT'),
            ('projects',                     'scanner_worker', 'SELECT, UPDATE (repo_visibility, repo_visibility_checked_at, readiness_seq)'),
            ('github_credentials',           'scanner_worker', 'SELECT'),
            ('llm_connectors',               'scanner_worker', 'SELECT, UPDATE (last_test_status, last_test_details, last_tested_at, models_list_status, models_list_error, models_listed_at)'),
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at, price_as_of, param_sources)'),
            ('agent_group_configs',          'scanner_worker', 'SELECT'),
            ('scan_settings',                'scanner_worker', 'SELECT'),
            ('project_scan_configs',         'scanner_worker', 'SELECT'),
            ('project_registries',           'scanner_worker', 'SELECT'),
            ('scan_schedules',               'scanner_worker', 'SELECT, UPDATE (next_run_at, last_run_at, last_scan_id)'),
            ('scans',                        'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('scan_phases',                  'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_tasks',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_submodules',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_calls',                    'scanner_worker', 'SELECT, INSERT'),
            ('llm_call_payloads',            'scanner_worker', 'INSERT, DELETE, SELECT (call_id, expires_at)'),
            ('index_snapshots',              'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_files',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_units',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_edges',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('entry_points',                 'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_sinks',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('code_markers',                 'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('analyser_runs',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('analyser_hits',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('scan_unit_coverage',           'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('candidates',                   'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('findings',                     'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('finding_events',               'scanner_worker', 'SELECT, INSERT'),
            ('finding_comments',             'scanner_worker', 'SELECT'),
            ('finding_evidence',             'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('protecting_controls',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('verdict_cache',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('severity_override_requests',   'scanner_worker', 'SELECT, UPDATE (status)'),
            ('finding_tests',                'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('finding_test_runs',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('threat_model_versions',        'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('threat_model_change_requests', 'scanner_worker', 'SELECT, UPDATE (status)'),
            ('llm_provider_models',          'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_probe_runs',               'scanner_worker', 'SELECT, UPDATE'),
            ('llm_probe_results',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_setup_proposals',          'scanner_worker', 'SELECT, UPDATE'),
            ('llm_setup_state',              'scanner_worker', 'SELECT'),
            ('project_auto_scans',           'scanner_worker', 'SELECT, INSERT'),
            ('project_profiles',             'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('project_profile_runs',         'scanner_worker', 'SELECT, INSERT, UPDATE')
          ) AS g (tbl, role, privileges)
         WHERE to_regclass(format('public.%I', g.tbl)) IS NOT NULL
    LOOP
        EXECUTE stmt;
    END LOOP;
    -- END GRANTS

    -- Row-level security on secrets: the worker reads the tokens it uses for a scan (GitHub
    -- clone, LLM calls, private registries in the install step), never TOTP seeds.
    DROP POLICY IF EXISTS secrets_app ON secrets;
    DROP POLICY IF EXISTS secrets_worker ON secrets;
    CREATE POLICY secrets_app ON secrets FOR ALL TO scanner_app USING (true) WITH CHECK (true);
    CREATE POLICY secrets_worker ON secrets FOR SELECT TO scanner_worker
        USING (purpose IN ('github_token', 'llm_api_key', 'registry_token'));
END
$$;
