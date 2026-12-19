-- Stage 1 hardening after the security review (docs/api/stage1.md, ADR 0004, ADR 0011).
--
-- 1. Two lockout counters per account. `failed_login_count` / `locked_until` now count only
--    first-factor password failures at `POST /auth/login` (anyone who knows a username can
--    trigger them, so they block only that endpoint). The new `factor_failed_count` /
--    `factor_locked_until` count failures that need a proven first factor or a session (second
--    factor, step-up re-authentication, password change, passwordless assertion) and block those
--    steps and a correct password at `POST /auth/login`.
-- 2. Shadow lockout counters for login names that do not resolve to an eligible local account,
--    so an unknown name locks (423) exactly like a real one. Keyed by an HMAC of the name, never
--    the name itself.
-- 3. login_attempts.step gains 'passwordless_start' (per-IP cap on passwordless challenges).
-- 4. master_key_checks: one sealed check value per master key id, verified at startup so a wrong
--    key under a known id is refused instead of silently mixing keys.
-- 5. jobs.max_attempts is bounded (retry backoff stays finite).
-- 6. Stricter project URLs: stage_url without control characters, whitespace or backslashes and
--    at most 2048 characters; repo_url owner/repo segments follow GitHub's naming (no '.'/'..').
--    Added NOT VALID: enforced for every new write, existing rows are not re-checked.
-- 7. audit_log.request_id at most 64 characters (the API accepts only short client request ids).
--    NOT VALID for the same reason (the audit log is append-only and cannot be rewritten).

-- ---------------------------------------------------------------------------------------------
-- 1. factor lockout counter
-- ---------------------------------------------------------------------------------------------

ALTER TABLE users
    ADD COLUMN factor_failed_count integer NOT NULL DEFAULT 0 CHECK (factor_failed_count >= 0),
    ADD COLUMN factor_locked_until timestamptz NULL;

-- ---------------------------------------------------------------------------------------------
-- 2. shadow lockout counters for unknown login names
-- ---------------------------------------------------------------------------------------------

CREATE TABLE login_shadow_lockouts (
    -- `unknown:<hex>`: keyed HMAC-SHA256 of the lower-cased login name (never the name).
    name_key            text        PRIMARY KEY CHECK (length(name_key) <= 80),
    failed_login_count  integer     NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    last_failed_login_at timestamptz NULL,
    locked_until        timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------------------------
-- 3. passwordless challenge starts are counted per IP
-- ---------------------------------------------------------------------------------------------

ALTER TABLE login_attempts DROP CONSTRAINT login_attempts_step_check;
ALTER TABLE login_attempts ADD CONSTRAINT login_attempts_step_check
    CHECK (step IN ('password', 'totp', 'recovery_code', 'passkey', 'passwordless',
                    'passwordless_start', 'setup'));
CREATE INDEX login_attempts_ip_step_idx ON login_attempts (ip, step, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- 4. master key check values
-- ---------------------------------------------------------------------------------------------

CREATE TABLE master_key_checks (
    key_id      text        PRIMARY KEY CHECK (key_id ~ '^[A-Za-z0-9_.-]{1,32}$'),
    -- A constant sealed with the key; AAD `master-key-check:<key_id>`.
    check_value bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------------------------
-- 5. bounded job attempts
-- ---------------------------------------------------------------------------------------------

UPDATE jobs SET max_attempts = 25 WHERE max_attempts > 25;
ALTER TABLE jobs ADD CONSTRAINT jobs_max_attempts_range CHECK (max_attempts BETWEEN 1 AND 25);

-- ---------------------------------------------------------------------------------------------
-- 6. stricter project URLs
-- ---------------------------------------------------------------------------------------------

ALTER TABLE projects ADD CONSTRAINT projects_stage_url_strict CHECK (
    stage_url IS NULL
    OR (length(stage_url) <= 2048 AND stage_url !~ '[[:cntrl:][:space:]\\]')
) NOT VALID;

ALTER TABLE projects ADD CONSTRAINT projects_repo_url_segments CHECK (
    repo_url ~ '^https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$'
    AND repo_url !~ '/\.+$'
) NOT VALID;

-- ---------------------------------------------------------------------------------------------
-- 7. short request ids in the audit log
-- ---------------------------------------------------------------------------------------------

ALTER TABLE audit_log ADD CONSTRAINT audit_log_request_id_length
    CHECK (request_id IS NULL OR length(request_id) <= 64) NOT VALID;
