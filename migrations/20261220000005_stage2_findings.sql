-- Stage 2: candidates, findings and everything attached to a finding
-- (docs/design/stage2.md § 3.6, § 11-15; ADR 0028, 0029, 0030).
--
-- Three independent dimensions describe a finding (D3): lifecycle `state`, verification
-- `outcome` and verification `level`. `severity` is the effective value (computed from the
-- Critic's facts by the rule in crates/core/src/findings/severity.rs, lowered for protected
-- findings, replaced by an approved override); `computed_severity` is the rule output.
-- finding_events is append-only by privilege and trigger, like audit_log.

-- ---------------------------------------------------------------------------------------------
-- candidates: a Hunter's proposal in one scan; a finding only after the Critic (D6)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE candidates (
    id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id            uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    task_id            uuid        NULL,
    fingerprint        text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{32}$'),
    agent_class        text        NOT NULL CHECK (agent_class IN ('injection', 'authz', 'secrets_crypto',
                                                                   'dependencies', 'configuration', 'business_logic')),
    cwe                text        NOT NULL CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    cwe_class          text        NOT NULL CHECK (cwe_class ~ '^[a-z0-9_]{1,64}$'),
    title              text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 300),
    file_path          text        NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    symbol             text        NULL CHECK (octet_length(symbol) <= 1500),
    start_line         integer     NULL,
    end_line           integer     NULL,
    -- source -> sink steps (file, line, note)
    path               jsonb       NOT NULL,
    claim              text        NOT NULL CHECK (char_length(claim) BETWEEN 1 AND 8000),
    hunter_confidence  smallint    NULL CHECK (hunter_confidence BETWEEN 0 AND 100),
    analyser_hit_ids   bigint[]    NOT NULL DEFAULT '{}',
    status             text        NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'merged', 'verified', 'rejected', 'unverified_budget',
                                         'unverified_time')),
    merged_into        uuid        NULL REFERENCES candidates (id) ON DELETE SET NULL,
    -- FK added below, after findings.
    finding_id         uuid        NULL,
    critic_task_id     uuid        NULL,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX candidates_scan_idx ON candidates (scan_id, status);
CREATE INDEX candidates_fp_idx ON candidates (scan_id, fingerprint);

-- ---------------------------------------------------------------------------------------------
-- findings
-- ---------------------------------------------------------------------------------------------

CREATE TABLE findings (
    id                        uuid         PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id                uuid         NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- Per-project display number (#42).
    number                    integer      NOT NULL CHECK (number >= 1),
    fingerprint               text         NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{32}$'),
    agent_class               text         NOT NULL CHECK (agent_class IN ('injection', 'authz', 'secrets_crypto',
                                                                           'dependencies', 'configuration',
                                                                           'business_logic')),
    cwe                       text         NOT NULL CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    cwe_class                 text         NOT NULL CHECK (cwe_class ~ '^[a-z0-9_]{1,64}$'),
    file_path                 text         NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    symbol                    text         NULL CHECK (octet_length(symbol) <= 1500),
    start_line                integer      NULL,
    end_line                  integer      NULL,
    -- Entry point keys seen for this flaw: an attribute, not identity (§ 14.1).
    entry_points              text[]       NOT NULL DEFAULT '{}',
    -- Frozen unit set of the context fingerprint (§ 14.2).
    context_unit_refs         text[]       NOT NULL,
    state                     text         NOT NULL DEFAULT 'new'
                              CHECK (state IN ('new', 'confirmed', 'fixed', 'false_positive', 'accepted_risk')),
    is_regression             boolean      NOT NULL DEFAULT false,
    outcome                   text         NOT NULL CHECK (outcome IN ('exploitable', 'protected', 'needs_review')),
    needs_review_reason       text         NULL CHECK (needs_review_reason IN ('critic_undecided', 'iteration_limit',
                                                                               'conflicting_ensemble',
                                                                               'verification_failed',
                                                                               'context_too_large')),
    needs_review_note         text         NULL CHECK (char_length(needs_review_note) <= 4000),
    level                     text         NOT NULL CHECK (level IN ('code_only', 'critic', 'isolated_test', 'live')),
    -- Effective severity (§ 12.3).
    severity                  text         NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    -- Rule output from facts, before protected/override (shown as "original severity").
    computed_severity         text         NOT NULL CHECK (computed_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    severity_rule_version     smallint     NOT NULL CHECK (severity_rule_version >= 1),
    -- FK added below, after severity_override_requests.
    active_override_id        uuid         NULL,
    facts                     jsonb        NOT NULL DEFAULT '{}'::jsonb,
    cvss_vector               text         NULL CHECK (cvss_vector ~ '^CVSS:4\.0/'),
    cvss_score                numeric(3,1) NULL CHECK (cvss_score BETWEEN 0 AND 10),
    exploit_path              jsonb        NULL,
    code_context_fingerprint  text         NOT NULL CHECK (code_context_fingerprint ~ '^[0-9a-f]{64}$'),
    title                     text         NOT NULL CHECK (char_length(title) BETWEEN 1 AND 300),
    description               text         NULL CHECK (char_length(description) <= 20000),
    impact                    text         NULL CHECK (char_length(impact) <= 20000),
    fix_proposal              text         NULL CHECK (char_length(fix_proposal) <= 20000),
    -- Language the Reporter wrote in.
    report_language           text         NULL CHECK (report_language ~ '^[a-z]{2}(-[A-Z]{2})?$'),
    accepted_risk_reason      text         NULL CHECK (char_length(accepted_risk_reason) BETWEEN 1 AND 4000),
    review_date               date         NULL,
    false_positive_reason     text         NULL CHECK (char_length(false_positive_reason) BETWEEN 1 AND 4000),
    assignee_id               uuid         NULL REFERENCES users (id) ON DELETE SET NULL,
    first_seen_scan_id        uuid         NOT NULL,
    last_seen_scan_id         uuid         NOT NULL,
    last_verified_scan_id     uuid         NULL,
    -- A false-positive or accepted-risk decision whose code changed later (§ 14.4).
    changed_since_decision    boolean      NOT NULL DEFAULT false,
    state_changed_by          uuid         NULL REFERENCES users (id) ON DELETE SET NULL,
    state_changed_at          timestamptz  NOT NULL DEFAULT now(),
    created_at                timestamptz  NOT NULL DEFAULT now(),
    updated_at                timestamptz  NOT NULL DEFAULT now(),
    UNIQUE (project_id, fingerprint),
    UNIQUE (project_id, number),
    CONSTRAINT findings_accepted_risk_reason CHECK (state <> 'accepted_risk' OR accepted_risk_reason IS NOT NULL),
    CONSTRAINT findings_false_positive_reason CHECK (state <> 'false_positive' OR false_positive_reason IS NOT NULL),
    CONSTRAINT findings_needs_review_reason CHECK ((outcome = 'needs_review') = (needs_review_reason IS NOT NULL)),
    CONSTRAINT findings_code_only_needs_review CHECK (outcome = 'needs_review' OR level <> 'code_only')
);
CREATE INDEX findings_list_idx ON findings (project_id, state, severity);
CREATE INDEX findings_outcome_idx ON findings (project_id, outcome);
CREATE INDEX findings_assignee_idx ON findings (assignee_id) WHERE assignee_id IS NOT NULL;
CREATE INDEX findings_review_due_idx ON findings (project_id, review_date)
    WHERE state = 'accepted_risk' AND review_date IS NOT NULL;
CREATE TRIGGER findings_updated_at BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE candidates
    ADD CONSTRAINT candidates_finding_fk
    FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE SET NULL;
-- A reverify scan dies with its finding (the CHECK scans_reverify_target forbids SET NULL).
ALTER TABLE scans
    ADD CONSTRAINT scans_target_finding_fk
    FOREIGN KEY (target_finding_id) REFERENCES findings (id) ON DELETE CASCADE;

-- ---------------------------------------------------------------------------------------------
-- finding_events: append-only history
-- ---------------------------------------------------------------------------------------------

CREATE TABLE finding_events (
    id             bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id     uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    scan_id        uuid        NULL,
    kind           text        NOT NULL CHECK (kind IN (
                       'created', 'seen', 'state_changed', 'outcome_changed', 'level_changed',
                       'severity_changed', 'override_proposed', 'override_approved', 'override_rejected',
                       'override_expired', 'override_withdrawn', 'reopened', 'regression', 'moved',
                       'control_gone', 'comment', 'assigned', 'reverify_requested', 'test_attached',
                       'fix_contradicted')),
    actor_kind     text        NOT NULL CHECK (actor_kind IN ('user', 'system')),
    actor_user_id  uuid        NULL,
    data           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT finding_events_actor CHECK ((actor_kind = 'user') = (actor_user_id IS NOT NULL))
);
CREATE INDEX finding_events_idx ON finding_events (finding_id, id DESC);
CREATE TRIGGER finding_events_no_update BEFORE UPDATE OR DELETE ON finding_events
    FOR EACH ROW EXECUTE FUNCTION stage2_append_only();
CREATE TRIGGER finding_events_no_truncate BEFORE TRUNCATE ON finding_events
    FOR EACH STATEMENT EXECUTE FUNCTION stage2_append_only();

-- ---------------------------------------------------------------------------------------------
-- comments, evidence, protecting controls
-- ---------------------------------------------------------------------------------------------

CREATE TABLE finding_comments (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id  uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    author_id   uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    body        text        NOT NULL CHECK (char_length(body) BETWEEN 1 AND 8000),
    created_at  timestamptz NOT NULL DEFAULT now(),
    edited_at   timestamptz NULL
);
CREATE INDEX finding_comments_finding_idx ON finding_comments (finding_id, created_at);

-- Excerpts are cut by the worker from the snapshot (never the model's quoted code, § 5.4 item 3);
-- they are what a finding keeps of the code after the clone is deleted.
CREATE TABLE finding_evidence (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id  uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    scan_id     uuid        NOT NULL,
    role        text        NOT NULL CHECK (role IN ('source', 'step', 'sink', 'control', 'config', 'test')),
    file_path   text        NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    start_line  integer     NULL,
    end_line    integer     NULL,
    commit_sha  text        NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    excerpt     text        NOT NULL CHECK (char_length(excerpt) <= 20000),
    note        text        NULL CHECK (char_length(note) <= 2000),
    position    smallint    NOT NULL DEFAULT 0 CHECK (position >= 0)
);
CREATE INDEX finding_evidence_finding_idx ON finding_evidence (finding_id, position);

CREATE TABLE protecting_controls (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id            uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    kind                  text        NOT NULL CHECK (kind IN ('input_validation', 'authorization', 'authentication',
                                                               'framework_protection', 'configuration', 'network',
                                                               'other')),
    file_path             text        NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    symbol                text        NULL CHECK (octet_length(symbol) <= 1500),
    description           text        NOT NULL CHECK (char_length(description) BETWEEN 1 AND 4000),
    -- Where the control is bound to the exploit path (§ 11.4).
    applied_at            jsonb       NOT NULL,
    control_fingerprint   text        NOT NULL CHECK (control_fingerprint ~ '^[0-9a-f]{64}$'),
    status                text        NOT NULL CHECK (status IN ('present', 'gone')),
    last_checked_scan_id  uuid        NOT NULL
);
CREATE INDEX protecting_controls_finding_idx ON protecting_controls (finding_id);

-- ---------------------------------------------------------------------------------------------
-- verdict cache (§ 14.3)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE verdict_cache (
    project_id                uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    finding_fingerprint       text        NOT NULL CHECK (finding_fingerprint ~ '^[0-9a-f]{32}$'),
    code_context_fingerprint  text        NOT NULL CHECK (code_context_fingerprint ~ '^[0-9a-f]{64}$'),
    threat_model_hash         text        NOT NULL CHECK (threat_model_hash ~ '^[0-9a-f]{64}$'),
    critic_prompt_major       smallint    NOT NULL CHECK (critic_prompt_major >= 0),
    -- outcome, facts, exploit path, controls
    verdict                   jsonb       NOT NULL,
    model_name                text        NOT NULL CHECK (char_length(model_name) BETWEEN 1 AND 200),
    created_scan_id           uuid        NOT NULL,
    created_at                timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, finding_fingerprint, code_context_fingerprint, threat_model_hash, critic_prompt_major)
);

-- ---------------------------------------------------------------------------------------------
-- severity override requests (§ 12.5)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE severity_override_requests (
    id                         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id                 uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    proposed_severity          text        NOT NULL CHECK (proposed_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    reason                     text        NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 4000),
    requested_by               uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    status                     text        NOT NULL DEFAULT 'pending'
                               CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'withdrawn')),
    decided_by                 uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    decided_at                 timestamptz NULL,
    decision_note              text        NULL CHECK (char_length(decision_note) <= 4000),
    -- The basis the override was proposed on; a material change expires it.
    basis_context_fingerprint  text        NOT NULL CHECK (basis_context_fingerprint ~ '^[0-9a-f]{64}$'),
    basis_facts_hash           text        NOT NULL CHECK (basis_facts_hash ~ '^[0-9a-f]{64}$'),
    created_at                 timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX severity_override_one_pending_uq ON severity_override_requests (finding_id)
    WHERE status = 'pending';
CREATE INDEX severity_override_requests_finding_idx ON severity_override_requests (finding_id, created_at DESC);

ALTER TABLE findings
    ADD CONSTRAINT findings_active_override_fk
    FOREIGN KEY (active_override_id) REFERENCES severity_override_requests (id) ON DELETE SET NULL;

-- ---------------------------------------------------------------------------------------------
-- isolated tests (§ 13, D5)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE finding_tests (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id       uuid        NOT NULL UNIQUE REFERENCES findings (id) ON DELETE CASCADE,
    framework        text        NOT NULL CHECK (framework IN ('vitest', 'jest', 'mocha', 'node_test', 'go_test')),
    file_path        text        NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    code             text        NOT NULL CHECK (char_length(code) <= 60000),
    target_package   text        NULL CHECK (octet_length(target_package) <= 1024),
    created_scan_id  uuid        NOT NULL,
    -- Static review result (code checks, then the Critic model).
    review           jsonb       NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE finding_test_runs (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    test_id      uuid        NOT NULL REFERENCES finding_tests (id) ON DELETE CASCADE,
    scan_id      uuid        NOT NULL,
    purpose      text        NOT NULL CHECK (purpose IN ('confirm', 'fix_check')),
    result       text        NOT NULL CHECK (result IN ('demonstrated', 'not_demonstrated', 'error', 'timeout',
                                                        'build_failed')),
    exit_code    integer     NULL,
    output_tail  text        NULL CHECK (char_length(output_tail) <= 20000),
    duration_ms  integer     NULL CHECK (duration_ms >= 0),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_test_runs_test_idx ON finding_test_runs (test_id, created_at DESC);
