-- Stage 2: scan settings, per-project scan configuration, benchmark source kind, schedules
-- (docs/design/stage2.md § 3.3, § 17, § 20.3).
--
-- Money is bigint micro-USD (1 USD = 1,000,000). A NULL column of project_scan_configs means
-- "inherit the global value from scan_settings".

-- ---------------------------------------------------------------------------------------------
-- scan_settings: exactly one row (id = 1)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_settings (
    id                       smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- Default ceiling 20 USD per scan (open question 2 of the design; admin-configurable).
    cost_ceiling_micros      bigint      NOT NULL DEFAULT 20000000 CHECK (cost_ceiling_micros >= 0),
    token_ceiling            bigint      NULL CHECK (token_ceiling > 0),
    wall_clock_limit_secs    integer     NOT NULL DEFAULT 21600 CHECK (wall_clock_limit_secs BETWEEN 300 AND 172800),
    critic_reserve_pct       smallint    NOT NULL DEFAULT 25 CHECK (critic_reserve_pct BETWEEN 0 AND 90),
    reverify_ceiling_micros  bigint      NOT NULL DEFAULT 2000000 CHECK (reverify_ceiling_micros >= 0),
    isolated_tests_default   boolean     NOT NULL DEFAULT false,
    -- Hosts reachable through css-egress during install/build (CONNECT host:443 only, § 7.5).
    egress_hosts             text[]      NOT NULL DEFAULT '{registry.npmjs.org,registry.yarnpkg.com,repo.yarnpkg.com,proxy.golang.org,sum.golang.org}'
                             CHECK (cardinality(egress_hosts) <= 200 AND array_position(egress_hosts, NULL) IS NULL),
    -- LLM request/response debug log retention in days; 0 = off (§ 23).
    llm_debug_log_days       smallint    NOT NULL DEFAULT 0 CHECK (llm_debug_log_days BETWEEN 0 AND 90),
    -- D1: the next scan starts with what the previous one left out.
    carry_over_first         boolean     NOT NULL DEFAULT true,
    decision_mode_default    text        NOT NULL DEFAULT 'off' CHECK (decision_mode_default IN ('off', 'shadow', 'active')),
    -- Resolver-started scans and re-verification requests per project and day (§ 24; open
    -- question 4: defaults 4 and 20, admin-configurable; admins are not limited).
    manual_scans_per_day     smallint    NOT NULL DEFAULT 4 CHECK (manual_scans_per_day BETWEEN 0 AND 1000),
    reverify_per_day         smallint    NOT NULL DEFAULT 20 CHECK (reverify_per_day BETWEEN 0 AND 1000),
    updated_by               uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at               timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER scan_settings_updated_at BEFORE UPDATE ON scan_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
INSERT INTO scan_settings (id) VALUES (1);

-- ---------------------------------------------------------------------------------------------
-- project_scan_configs: one row per project, NULL = inherit
-- ---------------------------------------------------------------------------------------------

CREATE TABLE project_scan_configs (
    project_id              uuid        PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    branch                  text        NULL CHECK (char_length(branch) BETWEEN 1 AND 255),
    cost_ceiling_micros     bigint      NULL CHECK (cost_ceiling_micros >= 0),
    token_ceiling           bigint      NULL CHECK (token_ceiling > 0),
    wall_clock_limit_secs   integer     NULL CHECK (wall_clock_limit_secs BETWEEN 300 AND 172800),
    isolated_tests          boolean     NULL,
    decision_mode           text        NOT NULL DEFAULT 'inherit'
                            CHECK (decision_mode IN ('inherit', 'off', 'shadow', 'active')),
    install_mode            text        NOT NULL DEFAULT 'auto' CHECK (install_mode IN ('auto', 'skip', 'custom')),
    install_command         text        NULL CHECK (char_length(install_command) BETWEEN 1 AND 4000),
    build_mode              text        NOT NULL DEFAULT 'auto' CHECK (build_mode IN ('auto', 'skip', 'custom')),
    build_command           text        NULL CHECK (char_length(build_command) BETWEEN 1 AND 4000),
    ignore_install_scripts  boolean     NOT NULL DEFAULT false,
    extra_egress_hosts      text[]      NOT NULL DEFAULT '{}'
                            CHECK (cardinality(extra_egress_hosts) <= 100 AND array_position(extra_egress_hosts, NULL) IS NULL),
    -- Globs ranked last, never excluded (D1).
    deprioritised_paths     text[]      NOT NULL DEFAULT '{}'
                            CHECK (cardinality(deprioritised_paths) <= 200 AND array_position(deprioritised_paths, NULL) IS NULL),
    manual_scans_per_day    smallint    NULL CHECK (manual_scans_per_day BETWEEN 0 AND 1000),
    reverify_per_day        smallint    NULL CHECK (reverify_per_day BETWEEN 0 AND 1000),
    updated_by              uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT project_scan_configs_install_command CHECK ((install_mode = 'custom') = (install_command IS NOT NULL)),
    CONSTRAINT project_scan_configs_build_command CHECK ((build_mode = 'custom') = (build_command IS NOT NULL))
);
CREATE TRIGGER project_scan_configs_updated_at BEFORE UPDATE ON project_scan_configs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- projects: benchmark source kind (§ 20.3). bench_local projects are created only by scanctl;
-- the API refuses to change source_kind, bench_app or repo_url of such a project.
-- ---------------------------------------------------------------------------------------------

ALTER TABLE projects
    ADD COLUMN source_kind text NOT NULL DEFAULT 'github' CHECK (source_kind IN ('github', 'bench_local')),
    ADD COLUMN bench_app   text NULL CHECK (bench_app ~ '^[a-z0-9-]{1,64}$'),
    ADD CONSTRAINT projects_bench_app_kind CHECK ((source_kind = 'bench_local') = (bench_app IS NOT NULL));

-- ---------------------------------------------------------------------------------------------
-- scan_schedules: 5-field cron + IANA time zone (validated by the API with croner, § 17)
-- ---------------------------------------------------------------------------------------------

CREATE TABLE scan_schedules (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    cron          text        NOT NULL CHECK (char_length(cron) <= 100 AND cron ~ '^\S+(\s+\S+){4}$'),
    time_zone     text        NOT NULL DEFAULT 'UTC' CHECK (char_length(time_zone) BETWEEN 1 AND 64),
    branch        text        NULL CHECK (char_length(branch) BETWEEN 1 AND 255),
    enabled       boolean     NOT NULL DEFAULT true,
    next_run_at   timestamptz NULL,
    last_run_at   timestamptz NULL,
    -- FK added with the scans table (20261220000003).
    last_scan_id  uuid        NULL,
    created_by    uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_schedules_due_idx ON scan_schedules (next_run_at) WHERE enabled;
CREATE INDEX scan_schedules_project_idx ON scan_schedules (project_id, created_at);
CREATE TRIGGER scan_schedules_updated_at BEFORE UPDATE ON scan_schedules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
