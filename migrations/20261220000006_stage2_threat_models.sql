-- Stage 2: threat model versions and change requests (D2, ADR 0027; docs/design/stage2.md § 3.7,
-- § 16) and benchmark runs (D7, ADR 0031; § 3.7a, § 20).
--
-- There is always at most one `approved` and one `proposed` version per project; a superseded
-- version keeps `status = 'superseded'`. D2 is enforced in the database as well: the worker
-- (`scanner_worker`) may only insert Mapping proposals and move a proposal to `superseded`; only
-- the API (`scanner_app`, after an admin decision) creates or sets `approved`.

-- ---------------------------------------------------------------------------------------------
-- threat_model_versions
-- ---------------------------------------------------------------------------------------------

CREATE TABLE threat_model_versions (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id            uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    version_no            integer     NOT NULL CHECK (version_no >= 1),
    status                text        NOT NULL CHECK (status IN ('draft', 'proposed', 'approved', 'rejected', 'superseded')),
    origin                text        NOT NULL CHECK (origin IN ('mapping', 'admin_edit', 'change_request')),
    -- Validated against the threat_model.v1 schema (§ 16.1) before it is written.
    content               jsonb       NOT NULL CHECK (jsonb_typeof(content) = 'object'),
    content_hash          text        NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    base_version_id       uuid        NULL REFERENCES threat_model_versions (id) ON DELETE SET NULL,
    diff                  jsonb       NULL,
    generated_by_scan_id  uuid        NULL REFERENCES scans (id) ON DELETE SET NULL,
    decided_by            uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    decided_at            timestamptz NULL,
    decision_note         text        NULL CHECK (char_length(decision_note) <= 4000),
    created_at            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, version_no)
);
CREATE UNIQUE INDEX tm_one_approved_uq ON threat_model_versions (project_id) WHERE status = 'approved';
CREATE UNIQUE INDEX tm_one_proposed_uq ON threat_model_versions (project_id) WHERE status = 'proposed';

ALTER TABLE scans
    ADD CONSTRAINT scans_threat_model_version_fk
    FOREIGN KEY (threat_model_version_id) REFERENCES threat_model_versions (id) ON DELETE SET NULL;

-- D2 in the database. Errors use SQLSTATE 42501 (insufficient_privilege) with a named constraint.
CREATE FUNCTION threat_model_versions_worker_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    unchanged threat_model_versions;
BEGIN
    IF current_user <> 'scanner_worker' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'proposed' OR NEW.origin <> 'mapping'
           OR NEW.decided_by IS NOT NULL OR NEW.decided_at IS NOT NULL THEN
            RAISE EXCEPTION 'the worker may only insert proposed threat model versions from Mapping'
                USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'threat_model_versions_worker_guard';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: only proposed -> superseded, nothing else changes.
    unchanged := NEW;
    unchanged.status := OLD.status;
    IF OLD.status <> 'proposed' OR NEW.status <> 'superseded' OR unchanged IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'the worker may only move a proposed threat model version to superseded'
            USING ERRCODE = 'insufficient_privilege', CONSTRAINT = 'threat_model_versions_worker_guard';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER threat_model_versions_worker_guard
    BEFORE INSERT OR UPDATE ON threat_model_versions
    FOR EACH ROW EXECUTE FUNCTION threat_model_versions_worker_guard();

-- ---------------------------------------------------------------------------------------------
-- threat_model_change_requests (§ 16.3)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE threat_model_change_requests (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id         uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    finding_id         uuid        NULL REFERENCES findings (id) ON DELETE SET NULL,
    base_version_id    uuid        NOT NULL REFERENCES threat_model_versions (id) ON DELETE CASCADE,
    -- Typed operations: add|update|remove on not_a_vulnerability, security_controls, assets,
    -- attacker_profiles, assumptions.
    patch              jsonb       NOT NULL CHECK (jsonb_typeof(patch) = 'array'),
    reason             text        NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 4000),
    requested_by       uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    status             text        NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'approved', 'rejected', 'stale')),
    decided_by         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    decided_at         timestamptz NULL,
    decision_note      text        NULL CHECK (char_length(decision_note) <= 4000),
    result_version_id  uuid        NULL REFERENCES threat_model_versions (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX threat_model_change_requests_project_idx
    ON threat_model_change_requests (project_id, status, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- bench_runs: written by `scanctl bench score` (§ 20.4); read by the decision-layer gate (§ 18)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE bench_runs (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    suite            text        NOT NULL CHECK (char_length(suite) BETWEEN 1 AND 200),
    profile          text        NOT NULL CHECK (char_length(profile) BETWEEN 1 AND 200),
    git_commit       text        NULL CHECK (git_commit ~ '^[0-9a-f]{7,40}$'),
    -- per group: model name, connector kind, weights_digest
    models           jsonb       NOT NULL,
    prompt_versions  jsonb       NOT NULL,
    -- metrics per tier/app, incl. first-pass retention
    summary          jsonb       NOT NULL,
    -- false if any bench scan ended partial or failed
    complete         boolean     NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX bench_runs_created_idx ON bench_runs (created_at DESC);
