-- Model failover and reworked LLM settings (docs/design/stage2.md § 34, ADR 0049, D26-D29).
--
-- * llm_model_health / llm_connector_health: instance-wide health per model and per connector
--   (§ 34.3). A missing row means healthy; rows are created on the first counted failure. While
--   a row is 'trial' its out state before the trial follows from reason_class (model_not_found,
--   insufficient_credit and auth are hard, the rest soft). reason_message is the sanitised
--   provider text (§ 33.2), shown to administrators only.
-- * scan_model_events: what a scan switched, restored, found exhausted or decided by the fixed
--   rule (§ 34.17), at most one row per scan, group, kind, models and out episode; model names
--   are snapshots (no foreign key).
-- * llm_settings: the singleton of automatic evaluation (§ 34.12); replaces llm_setup_state,
--   which is dropped with the wizard (§ 34.15).
-- * agent_group_configs: fallback_models (uuid[]) becomes primary_model_id, backup1_model_id and
--   backup2_model_id with foreign keys (§ 34.10). Existing assignments are kept: of the list
--   without deleted models (first occurrence of each id, order kept), the first stays primary,
--   the second and third become backups (none for 'decision'), later entries are dropped; a row
--   that referenced only deleted models is deleted. A NOTICE gives both counts.
-- * llm_models: evaluation state and the admin's decision-model mark (§ 34.12, § 34.14). A model
--   measured by a completed or partial probe run starts 'evaluated' with that run; every other
--   model starts 'none' (pre-existing unpriced models too: ADR 0049).
-- * llm_probe_runs: origin ('manual', 'auto') and the decision task-set version.
-- * llm_setup_proposals: origin ('admin', 'auto'), better_groups, and the judge becomes the
--   referee (column renamed to referee_model_id, method 'judge' -> 'referee'); every 'ready'
--   proposal is superseded (its content is the retired llm_setup_proposal.v1).
-- * llm_calls: chain_position (0 primary, 1, 2; scan and profile calls only) and trial.
-- * Grants: the complete list again (§ 3.9, § 34.19), identical in deploy/postgres/db-roles.sh.

-- ---------------------------------------------------------------------------------------------
-- Model and connector health (§ 34.3)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_model_health (
    model_id            uuid        PRIMARY KEY REFERENCES llm_models (id) ON DELETE CASCADE,
    state               text        NOT NULL DEFAULT 'healthy'
                        CHECK (state IN ('healthy', 'out_soft', 'out_hard', 'trial')),
    soft_failures       smallint    NOT NULL DEFAULT 0 CHECK (soft_failures BETWEEN 0 AND 3),
    out_count           smallint    NOT NULL DEFAULT 0 CHECK (out_count BETWEEN 0 AND 1000),
    -- LlmErrorClass of the failure that took the model out
    reason_class        text        NULL CHECK (reason_class IN (
                            'model_not_found', 'server_error', 'timeout', 'connection',
                            'malformed_response')),
    reason_http_status  smallint    NULL CHECK (reason_http_status BETWEEN 100 AND 599),
    reason_message      text        NULL CHECK (char_length(reason_message) BETWEEN 1 AND 400),
    out_since           timestamptz NULL,
    out_until           timestamptz NULL,
    trial_token         uuid        NULL,
    trial_lease_until   timestamptz NULL,
    back_via            text        NULL CHECK (back_via IN ('trial', 'admin')),
    back_at             timestamptz NULL,
    back_by             uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT llm_model_health_out_since CHECK ((state = 'healthy') = (out_since IS NULL)),
    CONSTRAINT llm_model_health_out_until CHECK ((state = 'healthy') = (out_until IS NULL)),
    CONSTRAINT llm_model_health_reason CHECK ((state = 'healthy') = (reason_class IS NULL)),
    CONSTRAINT llm_model_health_reason_details CHECK (
        reason_class IS NOT NULL OR (reason_http_status IS NULL AND reason_message IS NULL)),
    CONSTRAINT llm_model_health_trial CHECK (
        (state = 'trial') = (trial_token IS NOT NULL AND trial_lease_until IS NOT NULL)),
    CONSTRAINT llm_model_health_trial_fields CHECK (
        (trial_token IS NULL) = (trial_lease_until IS NULL)),
    CONSTRAINT llm_model_health_hard CHECK (state <> 'out_hard' OR reason_class = 'model_not_found'),
    CONSTRAINT llm_model_health_soft CHECK (
        state <> 'out_soft' OR reason_class IN ('server_error', 'timeout', 'connection', 'malformed_response')),
    CONSTRAINT llm_model_health_back CHECK ((back_via IS NULL) = (back_at IS NULL)),
    CONSTRAINT llm_model_health_back_by CHECK (back_by IS NULL OR back_via = 'admin')
);
CREATE TRIGGER llm_model_health_updated_at BEFORE UPDATE ON llm_model_health
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE llm_connector_health (
    connector_id        uuid        PRIMARY KEY REFERENCES llm_connectors (id) ON DELETE CASCADE,
    state               text        NOT NULL DEFAULT 'healthy'
                        CHECK (state IN ('healthy', 'out_hard', 'trial')),
    out_count           smallint    NOT NULL DEFAULT 0 CHECK (out_count BETWEEN 0 AND 1000),
    reason_class        text        NULL CHECK (reason_class IN ('insufficient_credit', 'auth')),
    reason_http_status  smallint    NULL CHECK (reason_http_status BETWEEN 100 AND 599),
    reason_message      text        NULL CHECK (char_length(reason_message) BETWEEN 1 AND 400),
    out_since           timestamptz NULL,
    out_until           timestamptz NULL,
    trial_token         uuid        NULL,
    trial_lease_until   timestamptz NULL,
    back_via            text        NULL CHECK (back_via IN ('trial', 'admin')),
    back_at             timestamptz NULL,
    back_by             uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT llm_connector_health_out_since CHECK ((state = 'healthy') = (out_since IS NULL)),
    CONSTRAINT llm_connector_health_out_until CHECK ((state = 'healthy') = (out_until IS NULL)),
    CONSTRAINT llm_connector_health_reason CHECK ((state = 'healthy') = (reason_class IS NULL)),
    CONSTRAINT llm_connector_health_reason_details CHECK (
        reason_class IS NOT NULL OR (reason_http_status IS NULL AND reason_message IS NULL)),
    CONSTRAINT llm_connector_health_trial CHECK (
        (state = 'trial') = (trial_token IS NOT NULL AND trial_lease_until IS NOT NULL)),
    CONSTRAINT llm_connector_health_trial_fields CHECK (
        (trial_token IS NULL) = (trial_lease_until IS NULL)),
    CONSTRAINT llm_connector_health_back CHECK ((back_via IS NULL) = (back_at IS NULL)),
    CONSTRAINT llm_connector_health_back_by CHECK (back_by IS NULL OR back_via = 'admin')
);
CREATE TRIGGER llm_connector_health_updated_at BEFORE UPDATE ON llm_connector_health
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- What a scan switched (§ 34.17)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_model_events (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id         uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    at              timestamptz NOT NULL DEFAULT now(),
    agent_group     text        NOT NULL CHECK (agent_group IN
                        ('mapping', 'planner', 'first_pass', 'hunters', 'critic', 'reporter',
                         'test_writer', 'decision')),
    kind            text        NOT NULL
                    CHECK (kind IN ('switched', 'restored', 'group_exhausted', 'decision_fixed_rule')),
    from_model_id   uuid        NULL,
    from_model_name text        NULL CHECK (char_length(from_model_name) BETWEEN 1 AND 200),
    from_role       text        NULL CHECK (from_role IN ('primary', 'backup_1', 'backup_2')),
    to_model_id     uuid        NULL,
    to_model_name   text        NULL CHECK (char_length(to_model_name) BETWEEN 1 AND 200),
    to_role         text        NULL CHECK (to_role IN ('primary', 'backup_1', 'backup_2')),
    error_class     text        NULL CHECK (error_class IN (
                        'insufficient_credit', 'auth', 'model_not_found', 'bad_request', 'rate_limited',
                        'context_overflow', 'timeout', 'connection', 'server_error', 'malformed_response',
                        'content_policy', 'blocked_by_network_policy', 'other')),
    http_status     smallint    NULL CHECK (http_status BETWEEN 100 AND 599),
    cause           text        NULL CHECK (cause IN ('model', 'connector')),
    out_until       timestamptz NULL,
    -- out_since of the health row that caused the event (deduplication per out episode)
    episode         timestamptz NOT NULL,
    CONSTRAINT scan_model_events_switch_models CHECK (
        kind NOT IN ('switched', 'restored') OR (from_model_id IS NOT NULL AND to_model_id IS NOT NULL)),
    UNIQUE NULLS NOT DISTINCT (scan_id, agent_group, kind, from_model_id, to_model_id, episode)
);
CREATE INDEX scan_model_events_scan_idx ON scan_model_events (scan_id, id);

-- ---------------------------------------------------------------------------------------------
-- LLM settings (§ 34.12); the wizard state goes (§ 34.15)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_settings (
    id                        smallint    PRIMARY KEY CHECK (id = 1),
    auto_evaluate             boolean     NOT NULL DEFAULT true,
    evaluation_ceiling_micros bigint      NOT NULL DEFAULT 500000
                              CHECK (evaluation_ceiling_micros BETWEEN 50000 AND 5000000),
    updated_by                uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at                timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER llm_settings_updated_at BEFORE UPDATE ON llm_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
INSERT INTO llm_settings (id) VALUES (1);

DROP TABLE llm_setup_state;

-- ---------------------------------------------------------------------------------------------
-- Primary and two backups per group (§ 34.10)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE agent_group_configs
    ADD COLUMN primary_model_id uuid NULL REFERENCES llm_models (id) ON DELETE RESTRICT,
    ADD COLUMN backup1_model_id uuid NULL REFERENCES llm_models (id) ON DELETE RESTRICT,
    ADD COLUMN backup2_model_id uuid NULL REFERENCES llm_models (id) ON DELETE RESTRICT;

DO $$
DECLARE
    cut     bigint;
    removed bigint;
BEGIN
    -- The list without deleted models and without repeated ids, order kept.
    CREATE TEMP TABLE agc_chain ON COMMIT DROP AS
    SELECT c.id, c.agent_group,
           ARRAY(SELECT s.u
                   FROM (SELECT DISTINCT ON (t.u) t.u, t.i
                           FROM unnest(c.fallback_models) WITH ORDINALITY AS t (u, i)
                          WHERE EXISTS (SELECT FROM llm_models m WHERE m.id = t.u)
                          ORDER BY t.u, t.i) s
                  ORDER BY s.i) AS l
      FROM agent_group_configs c;

    SELECT count(*) INTO cut FROM agc_chain
     WHERE cardinality(l) > CASE WHEN agent_group = 'decision' THEN 1 ELSE 3 END;

    UPDATE agent_group_configs a
       SET primary_model_id = ch.l[1],
           backup1_model_id = CASE WHEN a.agent_group <> 'decision' THEN ch.l[2] END,
           backup2_model_id = CASE WHEN a.agent_group <> 'decision' THEN ch.l[3] END
      FROM agc_chain ch
     WHERE ch.id = a.id AND cardinality(ch.l) > 0;

    DELETE FROM agent_group_configs a
     USING agc_chain ch
     WHERE ch.id = a.id AND cardinality(ch.l) = 0;
    GET DIAGNOSTICS removed = ROW_COUNT;

    RAISE NOTICE 'agent_group_configs: % rows cut to primary and backups, % rows deleted (only deleted models)',
        cut, removed;
END
$$;

ALTER TABLE agent_group_configs
    ALTER COLUMN primary_model_id SET NOT NULL,
    DROP COLUMN fallback_models,
    ADD CONSTRAINT agent_group_configs_backup_order
        CHECK (backup2_model_id IS NULL OR backup1_model_id IS NOT NULL),
    ADD CONSTRAINT agent_group_configs_distinct CHECK (
        primary_model_id IS DISTINCT FROM backup1_model_id
        AND primary_model_id IS DISTINCT FROM backup2_model_id
        AND (backup1_model_id IS NULL OR backup1_model_id IS DISTINCT FROM backup2_model_id)),
    ADD CONSTRAINT agent_group_configs_decision_no_backups CHECK (
        agent_group <> 'decision' OR (backup1_model_id IS NULL AND backup2_model_id IS NULL));
CREATE INDEX agent_group_configs_primary_idx ON agent_group_configs (primary_model_id);
CREATE INDEX agent_group_configs_backup1_idx ON agent_group_configs (backup1_model_id)
    WHERE backup1_model_id IS NOT NULL;
CREATE INDEX agent_group_configs_backup2_idx ON agent_group_configs (backup2_model_id)
    WHERE backup2_model_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- Evaluation state of a model (§ 34.12) and the decision-model mark (§ 34.14)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_models
    ADD COLUMN evaluation_status text NOT NULL DEFAULT 'none'
        CONSTRAINT llm_models_evaluation_status_check CHECK (evaluation_status IN (
            'none', 'waiting_for_price', 'queued', 'running', 'evaluated', 'not_evaluated')),
    ADD COLUMN evaluation_reason text NULL
        CONSTRAINT llm_models_evaluation_reason_check CHECK (evaluation_reason IN (
            'provider_refused', 'provider_failed', 'budget_exhausted', 'cancelled',
            'no_applicable_group', 'internal_error')),
    ADD COLUMN evaluation_error_class text NULL
        CONSTRAINT llm_models_evaluation_error_class_check CHECK (evaluation_error_class IN (
            'insufficient_credit', 'auth', 'model_not_found', 'bad_request', 'rate_limited',
            'context_overflow', 'timeout', 'connection', 'server_error', 'malformed_response',
            'content_policy', 'blocked_by_network_policy', 'other')),
    ADD COLUMN evaluation_requested_at timestamptz NULL,
    ADD COLUMN evaluation_ceiling_micros bigint NULL
        CONSTRAINT llm_models_evaluation_ceiling_check
        CHECK (evaluation_ceiling_micros BETWEEN 50000 AND 5000000),
    ADD COLUMN evaluation_run_id uuid NULL REFERENCES llm_probe_runs (id) ON DELETE SET NULL,
    ADD COLUMN evaluation_version smallint NULL
        CONSTRAINT llm_models_evaluation_version_check CHECK (evaluation_version > 0),
    ADD COLUMN evaluation_decision_version smallint NULL
        CONSTRAINT llm_models_evaluation_decision_version_check CHECK (evaluation_decision_version > 0),
    ADD COLUMN evaluated_at timestamptz NULL,
    ADD COLUMN marked_decision boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT llm_models_evaluation_reason_status CHECK (
        (evaluation_status = 'not_evaluated') = (evaluation_reason IS NOT NULL)),
    ADD CONSTRAINT llm_models_evaluation_error_class_reason CHECK (
        (evaluation_error_class IS NOT NULL)
        = COALESCE(evaluation_reason IN ('provider_refused', 'provider_failed'), false)),
    ADD CONSTRAINT llm_models_evaluation_queued CHECK (
        evaluation_status NOT IN ('queued', 'running')
        OR (evaluation_requested_at IS NOT NULL AND evaluation_ceiling_micros IS NOT NULL)),
    ADD CONSTRAINT llm_models_evaluation_evaluated CHECK (
        evaluation_status <> 'evaluated'
        OR (evaluated_at IS NOT NULL
            AND (evaluation_version IS NOT NULL OR evaluation_decision_version IS NOT NULL)));
CREATE INDEX llm_models_evaluation_queue_idx ON llm_models (evaluation_requested_at)
    WHERE evaluation_status = 'queued';

-- A model measured by a completed or partial run (at least one task with a model answer) is
-- evaluated by its latest such run.
UPDATE llm_models m
   SET evaluation_status = 'evaluated',
       evaluation_version = x.probe_version,
       evaluation_run_id = x.run_id,
       evaluated_at = x.finished_at
  FROM (SELECT DISTINCT ON (r.model_id)
               r.model_id, pr.id AS run_id, pr.probe_version,
               COALESCE(pr.finished_at, pr.created_at) AS finished_at
          FROM llm_probe_results r
          JOIN llm_probe_runs pr ON pr.id = r.run_id
         WHERE pr.status IN ('completed', 'partial')
           AND r.outcome IN ('passed', 'failed', 'schema_invalid', 'refused')
         ORDER BY r.model_id, COALESCE(pr.finished_at, pr.created_at) DESC, pr.id) x
 WHERE m.id = x.model_id;

-- ---------------------------------------------------------------------------------------------
-- Probe runs: origin and decision task set
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_probe_runs
    ADD COLUMN origin text NOT NULL DEFAULT 'manual'
        CONSTRAINT llm_probe_runs_origin_check CHECK (origin IN ('manual', 'auto')),
    ADD COLUMN decision_version smallint NULL
        CONSTRAINT llm_probe_runs_decision_version_check CHECK (decision_version > 0);

-- ---------------------------------------------------------------------------------------------
-- Proposals: origin, better groups, the referee (§ 34.13)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_setup_proposals DROP CONSTRAINT llm_setup_proposals_method_check;
ALTER TABLE llm_setup_proposals DROP CONSTRAINT llm_setup_proposals_method_applied_check;
UPDATE llm_setup_proposals SET method = 'referee' WHERE method = 'judge';
UPDATE llm_setup_proposals SET method_applied = 'referee' WHERE method_applied = 'judge';
UPDATE llm_setup_proposals SET status = 'superseded' WHERE status = 'ready';
ALTER TABLE llm_setup_proposals RENAME COLUMN judge_model_id TO referee_model_id;
ALTER TABLE llm_setup_proposals
    ADD CONSTRAINT llm_setup_proposals_method_check CHECK (method IN ('rule', 'referee')),
    ADD CONSTRAINT llm_setup_proposals_method_applied_check CHECK (method_applied IN ('rule', 'referee')),
    ADD COLUMN origin text NOT NULL DEFAULT 'admin'
        CONSTRAINT llm_setup_proposals_origin_check CHECK (origin IN ('admin', 'auto')),
    ADD COLUMN better_groups text[] NOT NULL DEFAULT '{}'
        CONSTRAINT llm_setup_proposals_better_groups_check CHECK (
            better_groups <@ ARRAY['mapping', 'planner', 'first_pass', 'hunters', 'critic',
                                   'reporter', 'test_writer']::text[]);

-- ---------------------------------------------------------------------------------------------
-- llm_calls: place in the chain and trial calls (§ 34.7)
-- ---------------------------------------------------------------------------------------------

ALTER TABLE llm_calls
    ADD COLUMN chain_position smallint NULL
        CONSTRAINT llm_calls_chain_position_check CHECK (chain_position BETWEEN 0 AND 2),
    ADD COLUMN trial boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT llm_calls_chain_position_purpose CHECK (
        chain_position IS NULL OR purpose IN ('scan', 'profile'));

-- ---------------------------------------------------------------------------------------------
-- Grants: the complete list again (docs/design/stage2.md § 3.9, § 30.2, § 31.2, § 33.9, § 34.19).
-- Runs only when the service roles exist (deploy/postgres/db-roles.sh creates them).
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
            ('llm_probe_runs',               'scanner_app', 'SELECT, UPDATE (cancel_requested_at, cancel_requested_by)'),
            ('llm_probe_results',            'scanner_app', 'SELECT'),
            ('llm_setup_proposals',          'scanner_app', 'SELECT, INSERT, UPDATE (status, applied_by, applied_at)'),
            ('llm_settings',                 'scanner_app', 'SELECT, UPDATE'),
            ('llm_model_health',             'scanner_app', 'SELECT, UPDATE (state, soft_failures, out_count, reason_class, reason_http_status, reason_message, out_since, out_until, trial_token, trial_lease_until, back_via, back_at, back_by)'),
            ('llm_connector_health',         'scanner_app', 'SELECT, UPDATE (state, out_count, reason_class, reason_http_status, reason_message, out_since, out_until, trial_token, trial_lease_until, back_via, back_at, back_by)'),
            ('scan_model_events',            'scanner_app', 'SELECT'),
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
            ('llm_models',                   'scanner_worker', 'SELECT, UPDATE (price_input, price_output, price_cache_read, price_cache_write, price_source, price_updated_at, price_as_of, param_sources, evaluation_status, evaluation_reason, evaluation_error_class, evaluation_requested_at, evaluation_ceiling_micros, evaluation_run_id, evaluation_version, evaluation_decision_version, evaluated_at)'),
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
            ('llm_probe_runs',               'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_probe_results',            'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
            ('llm_setup_proposals',          'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_settings',                 'scanner_worker', 'SELECT'),
            ('llm_model_health',             'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('llm_connector_health',         'scanner_worker', 'SELECT, INSERT, UPDATE'),
            ('scan_model_events',            'scanner_worker', 'SELECT, INSERT'),
            ('project_auto_scans',           'scanner_worker', 'SELECT, INSERT'),
            ('project_profiles',             'scanner_worker', 'SELECT, INSERT, UPDATE, DELETE'),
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
