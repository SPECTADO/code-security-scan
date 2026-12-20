-- Stage 2: scans, phases, tasks and LLM call metadata (docs/design/stage2.md § 3.4, § 6).
--
-- * Exactly-once phase transitions come from scan_phases (§ 6.1), not from the job queue.
-- * Budget: cost_reserved_micros holds open worst-case reservations, cost_spent_micros settled
--   cost; the reservation statement of § 4.7 refuses anything above cost_ceiling_micros.
-- * llm_calls is append-only (privileges + trigger, like audit_log) and stores metadata only,
--   never prompt or response text; the optional debug payloads live in llm_call_payloads.

-- ---------------------------------------------------------------------------------------------
-- append-only helper for stage-2 history tables
-- ---------------------------------------------------------------------------------------------

-- Rejects UPDATE always and DELETE when issued directly. A DELETE that cascades from the parent
-- row (a deleted project or scan; the foreign-key action runs as a nested trigger, so
-- pg_trigger_depth() > 1) is allowed, otherwise the parent could never be deleted. The
-- application roles have no UPDATE/DELETE privilege on these tables in the first place.
CREATE FUNCTION stage2_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION '% is append-only (% rejected)', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- scans
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scans (
    id                       uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id               uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind                     text        NOT NULL DEFAULT 'full' CHECK (kind IN ('full', 'reverify')),
    -- kind = reverify: the one finding (§ 11.5). FK added with findings (20261220000005).
    target_finding_id        uuid        NULL,
    trigger                  text        NOT NULL CHECK (trigger IN ('manual', 'schedule', 'bench', 'reverify')),
    requested_by             uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    schedule_id              uuid        NULL REFERENCES scan_schedules (id) ON DELETE SET NULL,
    branch                   text        NOT NULL CHECK (char_length(branch) BETWEEN 1 AND 255),
    commit_sha               text        NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    status                   text        NOT NULL DEFAULT 'queued'
                             CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    phase                    text        NOT NULL DEFAULT 'queued'
                             CHECK (phase IN ('queued', 'source', 'sandbox', 'prepare', 'index', 'analysers',
                                              'mapping', 'plan', 'hunt', 'isotest', 'report', 'finalise',
                                              'cleanup', 'done')),
    partial_reasons          text[]      NOT NULL DEFAULT '{}'
                             CHECK (partial_reasons <@ ARRAY['budget_exhausted', 'token_limit', 'time_limit', 'tasks_failed']::text[]),
    -- Failed scans: short, no secrets.
    error                    text        NULL CHECK (char_length(error) <= 2000),
    cancel_requested_at      timestamptz NULL,
    cancel_requested_by      uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    -- Copied from the settings at scan start; a later settings change does not affect the scan.
    cost_ceiling_micros      bigint      NOT NULL CHECK (cost_ceiling_micros >= 0),
    token_ceiling            bigint      NULL CHECK (token_ceiling > 0),
    cost_spent_micros        bigint      NOT NULL DEFAULT 0,
    cost_reserved_micros     bigint      NOT NULL DEFAULT 0,
    tokens_in                bigint      NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
    tokens_out               bigint      NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
    -- A call returned no usage; it was settled at its reservation (the upper bound, § 4.6).
    cost_incomplete          boolean     NOT NULL DEFAULT false,
    -- FK added with threat_model_versions (20261220000006).
    threat_model_version_id  uuid        NULL,
    threat_model_unapproved  boolean     NOT NULL DEFAULT false,
    -- FK added with index_snapshots (20261220000004).
    index_snapshot_id        uuid        NULL,
    -- Resolved models per group, prompt ids + versions + hashes, settings, indexer version, image
    -- digests, severity rule version (D6: recorded per scan).
    config_snapshot          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    -- Unit counts per tier and estimated cost (§ 9.5).
    estimate                 jsonb       NULL,
    -- Counts by severity/outcome, coverage totals.
    summary                  jsonb       NULL,
    created_at               timestamptz NOT NULL DEFAULT now(),
    started_at               timestamptz NULL,
    finished_at              timestamptz NULL,
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT scans_cost_non_negative CHECK (cost_spent_micros >= 0 AND cost_reserved_micros >= 0),
    CONSTRAINT scans_reverify_target CHECK ((kind = 'reverify') = (target_finding_id IS NOT NULL)),
    CONSTRAINT scans_reverify_trigger CHECK ((kind = 'reverify') = (trigger = 'reverify'))
);
CREATE INDEX scans_project_idx ON scans (project_id, created_at DESC);
CREATE INDEX scans_active_idx ON scans (status) WHERE status IN ('queued', 'running');
CREATE UNIQUE INDEX scans_one_active_uq ON scans (project_id, branch)
    WHERE status IN ('queued', 'running') AND kind = 'full';
CREATE UNIQUE INDEX scans_one_reverify_uq ON scans (target_finding_id)
    WHERE status IN ('queued', 'running') AND kind = 'reverify';
-- Daily caps (§ 24) count manual and reverify scans per project and day.
CREATE INDEX scans_project_trigger_idx ON scans (project_id, trigger, created_at DESC);
CREATE TRIGGER scans_updated_at BEFORE UPDATE ON scans
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE scan_schedules
    ADD CONSTRAINT scan_schedules_last_scan_fk
    FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE SET NULL;

-- ---------------------------------------------------------------------------------------------
-- scan_phases: one row per phase of the state machine (§ 6.1)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_phases (
    scan_id      uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    phase        text        NOT NULL
                 CHECK (phase IN ('source', 'sandbox', 'prepare', 'index', 'analysers', 'mapping', 'plan',
                                  'hunt', 'isotest', 'report', 'finalise', 'cleanup')),
    status       text        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'running', 'done', 'failed', 'skipped')),
    started_at   timestamptz NULL,
    finished_at  timestamptz NULL,
    detail       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (scan_id, phase)
);

-- ---------------------------------------------------------------------------------------------
-- scan_tasks: units of LLM work (§ 6.2, § 6.3)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_tasks (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id          uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('mapping', 'planner', 'first_pass', 'hunt', 'critic',
                                                          'reexamine', 'control_recheck', 'test_write',
                                                          'test_run', 'report')),
    -- Deterministic, for idempotency and resume (e.g. hunt:injection:ep42).
    task_key         text        NOT NULL CHECK (char_length(task_key) BETWEEN 1 AND 300),
    agent_class      text        NULL CHECK (agent_class IN ('injection', 'authz', 'secrets_crypto',
                                                             'dependencies', 'configuration', 'business_logic')),
    priority         integer     NOT NULL,
    tier             smallint    NOT NULL CHECK (tier BETWEEN 0 AND 5),
    status           text        NOT NULL DEFAULT 'queued'
                     CHECK (status IN ('queued', 'running', 'done', 'failed', 'skipped_budget',
                                       'skipped_time', 'cancelled')),
    input            jsonb       NOT NULL,
    result           jsonb       NULL,
    error            text        NULL CHECK (char_length(error) <= 2000),
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    cost_micros      bigint      NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    model_ids        uuid[]      NOT NULL DEFAULT '{}',
    -- Open reservation of the running attempt (§ 4.7, § 6.3).
    reserved_micros  bigint      NOT NULL DEFAULT 0 CHECK (reserved_micros >= 0),
    -- The scan.task job currently executing it (§ 6.2 reconciliation).
    job_id           uuid        NULL,
    started_at       timestamptz NULL,
    finished_at      timestamptz NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_id, task_key),
    CONSTRAINT scan_tasks_hunt_class CHECK (kind <> 'hunt' OR agent_class IS NOT NULL)
);
CREATE INDEX scan_tasks_dispatch_idx ON scan_tasks (scan_id, status, priority DESC);
CREATE INDEX scan_tasks_job_idx ON scan_tasks (job_id) WHERE job_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- llm_calls: append-only call metadata (no prompt or response text)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE llm_calls (
    id                  bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id             uuid        NULL REFERENCES scans (id) ON DELETE CASCADE,
    task_id             uuid        NULL,
    agent_group         text        NOT NULL CHECK (agent_group IN
                            ('mapping', 'planner', 'first_pass', 'hunters', 'critic', 'reporter',
                             'test_writer', 'decision')),
    connector_id        uuid        NULL,
    model_id            uuid        NULL,
    model_name          text        NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 200),
    prompt_id           text        NOT NULL CHECK (char_length(prompt_id) BETWEEN 1 AND 200),
    prompt_version      text        NOT NULL CHECK (prompt_version ~ '^[0-9]+\.[0-9]+$'),
    prompt_hash         text        NOT NULL CHECK (prompt_hash ~ '^[0-9a-f]{64}$'),
    attempt             smallint    NOT NULL CHECK (attempt >= 1),
    outcome             text        NOT NULL CHECK (outcome IN ('ok', 'retryable_error', 'error', 'schema_invalid',
                                                                'refused', 'context_overflow', 'budget_denied',
                                                                'cancelled')),
    input_tokens        bigint      NULL CHECK (input_tokens >= 0),
    output_tokens       bigint      NULL CHECK (output_tokens >= 0),
    cache_read_tokens   bigint      NULL CHECK (cache_read_tokens >= 0),
    cache_write_tokens  bigint      NULL CHECK (cache_write_tokens >= 0),
    cost_micros         bigint      NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    cost_source         text        NOT NULL CHECK (cost_source IN ('computed', 'provider', 'unpriced')),
    temperature_applied boolean     NOT NULL,
    seed_applied        boolean     NOT NULL,
    latency_ms          integer     NOT NULL CHECK (latency_ms >= 0),
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX llm_calls_scan_idx ON llm_calls (scan_id, agent_group);
CREATE INDEX llm_calls_scan_id_idx ON llm_calls (scan_id, id DESC);
CREATE TRIGGER llm_calls_no_update BEFORE UPDATE OR DELETE ON llm_calls
    FOR EACH ROW EXECUTE FUNCTION stage2_append_only();
CREATE TRIGGER llm_calls_no_truncate BEFORE TRUNCATE ON llm_calls
    FOR EACH STATEMENT EXECUTE FUNCTION stage2_append_only();

-- Optional debug log (§ 23), off by default; purged daily after expires_at.
CREATE TABLE llm_call_payloads (
    call_id     bigint      PRIMARY KEY REFERENCES llm_calls (id) ON DELETE CASCADE,
    request     jsonb       NULL,
    response    jsonb       NULL,
    expires_at  timestamptz NOT NULL
);
CREATE INDEX llm_call_payloads_expires_idx ON llm_call_payloads (expires_at);
