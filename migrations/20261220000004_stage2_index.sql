-- Stage 2: code index snapshots, classic analyser results and coverage
-- (docs/design/stage2.md § 3.5, § 3.8, § 8, § 19).
--
-- Index rows are written with COPY in one transaction per snapshot by the worker, which has
-- validated every record of the indexer's NDJSON output (schema `index.v1`, ids referenced exist,
-- paths inside the snapshot). Snapshot-local ids are bigint and never leave the snapshot: findings
-- refer to code by path and qualified name. Paths are at most 1024 bytes and qualified names 1500
-- bytes (B-tree index rows must stay below ~2.7 kB); the importer reports longer ones as not
-- indexed instead of failing the snapshot. Rows reference their snapshot (cascade on retention)
-- but not each other, to keep the bulk import cheap; the importer checks those references.

-- ---------------------------------------------------------------------------------------------
-- index snapshots
-- ---------------------------------------------------------------------------------------------

CREATE TABLE index_snapshots (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id       uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    commit_sha       text        NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    indexer_version  text        NOT NULL CHECK (char_length(indexer_version) BETWEEN 1 AND 64),
    stats            jsonb       NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, commit_sha, indexer_version)
);
CREATE INDEX index_snapshots_project_idx ON index_snapshots (project_id, created_at DESC);

ALTER TABLE scans
    ADD CONSTRAINT scans_index_snapshot_fk
    FOREIGN KEY (index_snapshot_id) REFERENCES index_snapshots (id) ON DELETE SET NULL;

CREATE TABLE code_files (
    snapshot_id   uuid    NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    id            bigint  NOT NULL,
    path          text    NOT NULL CHECK (octet_length(path) BETWEEN 1 AND 1024),
    language      text    NOT NULL CHECK (char_length(language) BETWEEN 1 AND 64),
    tier          text    NOT NULL CHECK (tier IN ('full', 'basic', 'text')),
    sha256        text    NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    bytes         integer NULL CHECK (bytes >= 0),
    lines         integer NULL CHECK (lines >= 0),
    -- test, vendored, generated, config, minified
    flags         text[]  NOT NULL DEFAULT '{}'
                  CHECK (flags <@ ARRAY['test', 'vendored', 'generated', 'config', 'minified']::text[]),
    parse_status  text    NOT NULL CHECK (parse_status IN ('ok', 'partial', 'failed', 'skipped')),
    PRIMARY KEY (snapshot_id, id),
    UNIQUE (snapshot_id, path)
);

CREATE TABLE code_units (
    snapshot_id     uuid    NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    id              bigint  NOT NULL,
    file_id         bigint  NOT NULL,
    kind            text    NOT NULL CHECK (kind IN ('function', 'method', 'class', 'module', 'file')),
    name            text    NOT NULL CHECK (char_length(name) <= 1000),
    qualified_name  text    NOT NULL CHECK (octet_length(qualified_name) <= 1500),
    start_line      integer NULL,
    end_line        integer NULL,
    start_byte      integer NULL,
    end_byte        integer NULL,
    -- Whitespace-normalised body (comments kept, § 14.2).
    body_hash       text    NOT NULL CHECK (body_hash ~ '^[0-9a-f]{64}$'),
    exported        boolean NOT NULL,
    -- BFS hops from the nearest entry point; NULL = unreachable.
    entry_distance  integer NULL CHECK (entry_distance >= 0),
    -- Body + 1-hop callers/callees (§ 14.2).
    context_hash    text    NOT NULL CHECK (context_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (snapshot_id, id)
);
CREATE INDEX code_units_name_idx ON code_units (snapshot_id, qualified_name);
CREATE INDEX code_units_file_idx ON code_units (snapshot_id, file_id);

CREATE TABLE code_edges (
    snapshot_id  uuid   NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    caller_id    bigint NOT NULL,
    callee_id    bigint NOT NULL,
    kind         text   NOT NULL CHECK (kind IN ('call', 'dispatch', 'import', 'name_only')),
    PRIMARY KEY (snapshot_id, caller_id, callee_id, kind)
);
CREATE INDEX code_edges_callee_idx ON code_edges (snapshot_id, callee_id);

CREATE TABLE entry_points (
    snapshot_id  uuid   NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    id           bigint NOT NULL,
    unit_id      bigint NOT NULL,
    kind         text   NOT NULL CHECK (kind IN ('http_route', 'rpc', 'cli', 'message_handler', 'scheduled',
                                                 'main', 'serverless', 'exported_api', 'server_action')),
    framework    text   NULL CHECK (char_length(framework) <= 64),
    http_method  text   NULL CHECK (char_length(http_method) <= 16),
    route        text   NULL CHECK (char_length(route) <= 2000),
    rule_id      text   NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 200),
    -- llm_promoted: added by the Mapping agent, never removes any (§ 8.2).
    source       text   NOT NULL DEFAULT 'index' CHECK (source IN ('index', 'llm_promoted')),
    PRIMARY KEY (snapshot_id, id)
);
CREATE INDEX entry_points_unit_idx ON entry_points (snapshot_id, unit_id);

-- Sink records on the cited lines feed the finding fingerprint (§ 14.1): sink kind and callee
-- (the dangerous API, e.g. `db.query`, `exec.Command`).
CREATE TABLE code_sinks (
    snapshot_id  uuid    NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    unit_id      bigint  NOT NULL,
    line         integer NOT NULL CHECK (line >= 1),
    sink_kind    text    NOT NULL CHECK (char_length(sink_kind) BETWEEN 1 AND 64),
    callee       text    NULL CHECK (char_length(callee) <= 500),
    rule_id      text    NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 200)
);
CREATE INDEX code_sinks_unit_idx ON code_sinks (snapshot_id, unit_id, line);

-- Marker records (§ 5.4 item 6, § 8.3): instruction-like text aimed at models (`injection`) and
-- middleware registrations such as auth, CSRF or rate limiting (`control`).
CREATE TABLE code_markers (
    snapshot_id  uuid    NOT NULL REFERENCES index_snapshots (id) ON DELETE CASCADE,
    file_id      bigint  NOT NULL,
    unit_id      bigint  NULL,
    line         integer NOT NULL CHECK (line >= 1),
    kind         text    NOT NULL CHECK (kind IN ('injection', 'control')),
    rule_id      text    NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 200),
    detail       text    NULL CHECK (char_length(detail) <= 500)
);
CREATE INDEX code_markers_file_idx ON code_markers (snapshot_id, file_id, line);
CREATE INDEX code_markers_unit_idx ON code_markers (snapshot_id, unit_id) WHERE unit_id IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- classic analysers (§ 19): inputs for agents, never findings by themselves
-- ---------------------------------------------------------------------------------------------

CREATE TABLE analyser_runs (
    scan_id       uuid    NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    tool          text    NOT NULL CHECK (tool IN ('semgrep', 'gitleaks', 'trivy')),
    tool_version  text    NULL CHECK (char_length(tool_version) <= 64),
    image_digest  text    NULL CHECK (char_length(image_digest) <= 200),
    rules_source  text    NULL CHECK (char_length(rules_source) <= 200),
    status        text    NOT NULL CHECK (status IN ('running', 'done', 'failed', 'timeout', 'skipped')),
    exit_code     integer NULL,
    stats         jsonb   NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (scan_id, tool)
);

CREATE TABLE analyser_hits (
    id               bigint  GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id          uuid    NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    tool             text    NOT NULL CHECK (tool IN ('semgrep', 'gitleaks', 'trivy')),
    rule_id          text    NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 300),
    file_path        text    NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    start_line       integer NULL,
    end_line         integer NULL,
    tool_severity    text    NULL CHECK (char_length(tool_severity) <= 32),
    message          text    NOT NULL CHECK (char_length(message) <= 2000),
    cwe              text[]  NOT NULL DEFAULT '{}' CHECK (cardinality(cwe) <= 20),
    package          text    NULL CHECK (char_length(package) <= 300),
    package_version  text    NULL CHECK (char_length(package_version) <= 100),
    advisory_id      text    NULL CHECK (char_length(advisory_id) <= 100),
    secret_redacted  boolean NOT NULL DEFAULT false,
    hit_fingerprint  text    NOT NULL CHECK (char_length(hit_fingerprint) BETWEEN 1 AND 128),
    disposition      text    NOT NULL DEFAULT 'pending'
                     CHECK (disposition IN ('pending', 'used_in_candidate', 'dismissed_by_hunter', 'not_reviewed'))
);
CREATE INDEX analyser_hits_scan_idx ON analyser_hits (scan_id, tool);
CREATE INDEX analyser_hits_file_idx ON analyser_hits (scan_id, file_path);

-- ---------------------------------------------------------------------------------------------
-- coverage (§ 3.8, D1): one row per planned unit
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_unit_coverage (
    scan_id          uuid     NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    -- "path#qualified_name": stable across snapshots, so the next scan finds what was skipped.
    unit_ref         text     NOT NULL CHECK (octet_length(unit_ref) BETWEEN 1 AND 2600),
    file_path        text     NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    tier             smallint NOT NULL CHECK (tier BETWEEN 0 AND 5),
    priority         integer  NOT NULL,
    -- Bitmask of hunter classes (bit 0 injection ... bit 5 business_logic).
    classes_planned  smallint NOT NULL CHECK (classes_planned BETWEEN 0 AND 63),
    classes_done     smallint NOT NULL DEFAULT 0 CHECK (classes_done BETWEEN 0 AND 63),
    reason           text     NULL CHECK (reason IN ('budget', 'time_limit', 'task_failed', 'cancelled', 'too_large')),
    PRIMARY KEY (scan_id, unit_ref)
);
CREATE INDEX scan_unit_coverage_gap_idx ON scan_unit_coverage (scan_id, file_path)
    WHERE classes_done <> classes_planned;
CREATE INDEX scan_unit_coverage_path_idx ON scan_unit_coverage (scan_id, file_path text_pattern_ops);
