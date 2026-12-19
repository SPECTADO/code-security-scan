-- Stage 1 foundation schema.
-- Conventions:
--   * UUID primary keys (gen_random_uuid(), built into PostgreSQL >= 13).
--   * Enumerations are TEXT + CHECK (easy to extend in later migrations, simple with sqlx).
--   * All timestamps are timestamptz.
--   * Encrypted values live only in `secrets` (one place to re-encrypt on key rotation).
--   * Usernames/emails are unique case-insensitively among non-deleted users.

-- ---------------------------------------------------------------------------------------------
-- helpers
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- secrets: AEAD-encrypted values (XChaCha20-Poly1305). See ADR 0011 / crates/core/src/crypto.rs.
-- ciphertext = 24-byte nonce || ciphertext || 16-byte tag.
-- AAD = "<purpose>:<id>" so a ciphertext cannot be moved to another row or purpose.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE secrets (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    purpose     text        NOT NULL CHECK (purpose IN ('totp_seed', 'github_token')),
    key_id      text        NOT NULL CHECK (key_id ~ '^[A-Za-z0-9_.-]{1,32}$'),
    ciphertext  bytea       NOT NULL CHECK (octet_length(ciphertext) >= 40),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX secrets_key_id_idx ON secrets (key_id);
CREATE TRIGGER secrets_updated_at BEFORE UPDATE ON secrets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------------------------

CREATE TABLE users (
    id                        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    username                  text        NOT NULL CHECK (username ~ '^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$'),
    display_name              text        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 128),
    email                     text        NULL CHECK (email IS NULL OR (char_length(email) <= 254 AND email LIKE '%_@_%')),
    role                      text        NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    locale                    text        NOT NULL DEFAULT 'en' CHECK (locale ~ '^[a-z]{2}$'),
    auth_source               text        NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'oidc')),
    -- Reserved for stage 4: subject of the external identity.
    external_subject          text        NULL,
    is_bootstrap_admin        boolean     NOT NULL DEFAULT false,
    password_change_required  boolean     NOT NULL DEFAULT false,
    failed_login_count        integer     NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    last_failed_login_at      timestamptz NULL,
    locked_until              timestamptz NULL,
    last_login_at             timestamptz NULL,
    disabled_at               timestamptz NULL,
    deleted_at                timestamptz NULL,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    -- The main admin is always a local admin account.
    CONSTRAINT users_bootstrap_admin_local CHECK (
        NOT is_bootstrap_admin OR (role = 'admin' AND auth_source = 'local')
    ),
    CONSTRAINT users_external_subject_oidc CHECK (
        (auth_source = 'oidc') = (external_subject IS NOT NULL)
    )
);
CREATE UNIQUE INDEX users_username_uq ON users (lower(username)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX users_email_uq ON users (lower(email)) WHERE email IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX users_single_bootstrap_admin_uq ON users (is_bootstrap_admin) WHERE is_bootstrap_admin;
CREATE UNIQUE INDEX users_external_subject_uq ON users (external_subject) WHERE external_subject IS NOT NULL;
CREATE INDEX users_role_idx ON users (role) WHERE deleted_at IS NULL;
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- credentials
-- ---------------------------------------------------------------------------------------------

-- argon2id PHC string, e.g. $argon2id$v=19$m=19456,t=2,p=1$...
CREATE TABLE password_credentials (
    user_id        uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    password_hash  text        NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    changed_at     timestamptz NOT NULL DEFAULT now(),
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- One TOTP authenticator per user. confirmed_at IS NULL = enrolment started but not verified.
CREATE TABLE totp_credentials (
    user_id         uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_id       uuid        NOT NULL UNIQUE REFERENCES secrets (id) ON DELETE RESTRICT,
    algorithm       text        NOT NULL DEFAULT 'SHA1' CHECK (algorithm IN ('SHA1', 'SHA256', 'SHA512')),
    digits          smallint    NOT NULL DEFAULT 6 CHECK (digits IN (6, 8)),
    period_seconds  smallint    NOT NULL DEFAULT 30 CHECK (period_seconds BETWEEN 15 AND 120),
    -- Last accepted time step; codes for steps <= this value are rejected (replay protection).
    last_used_step  bigint      NULL,
    confirmed_at    timestamptz NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- Single-use recovery codes. code_hash = hex(SHA-256(normalised code)); codes carry >= 80 bits.
CREATE TABLE recovery_codes (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   text        NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    used_at     timestamptz NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, code_hash)
);
CREATE INDEX recovery_codes_unused_idx ON recovery_codes (user_id) WHERE used_at IS NULL;

-- WebAuthn passkeys. `passkey` is the serialised webauthn_rs::prelude::Passkey (public key,
-- counter, flags); it contains no secret material.
CREATE TABLE passkey_credentials (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name           text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    credential_id  bytea       NOT NULL UNIQUE,
    passkey        jsonb       NOT NULL,
    backed_up      boolean     NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz NULL
);
CREATE INDEX passkey_credentials_user_idx ON passkey_credentials (user_id);

-- In-flight WebAuthn ceremonies (server-side state, never sent to the client). Short-lived.
CREATE TABLE webauthn_challenges (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    purpose     text        NOT NULL CHECK (purpose IN ('register', 'second_factor', 'passwordless')),
    user_id     uuid        NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id  uuid        NULL,
    -- For 'register': the requested passkey name.
    label       text        NULL,
    state       jsonb       NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (purpose = 'passwordless' OR user_id IS NOT NULL)
);
CREATE INDEX webauthn_challenges_expires_idx ON webauthn_challenges (expires_at);

-- ---------------------------------------------------------------------------------------------
-- sessions: opaque random token in an HttpOnly cookie; only SHA-256(token) is stored.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE sessions (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash    bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    user_id       uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    state         text        NOT NULL CHECK (state IN ('pending_second_factor', 'pending_totp_enrolment', 'pending_password_change', 'full')),
    auth_methods  text[]      NOT NULL DEFAULT '{}',
    ip            inet        NULL,
    user_agent    text        NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX sessions_user_active_idx ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

ALTER TABLE webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_session_fk
    FOREIGN KEY (session_id) REFERENCES sessions (id) ON DELETE CASCADE;

-- One-time setup tokens for creating the first admin through the web UI (issued by scanctl).
CREATE TABLE setup_tokens (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Login attempts for throttling (per IP and per username) and forensics. Pruned periodically.
CREATE TABLE login_attempts (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username_lower  text        NULL,
    user_id         uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    ip              inet        NULL,
    step            text        NOT NULL CHECK (step IN ('password', 'totp', 'recovery_code', 'passkey', 'passwordless', 'setup')),
    succeeded       boolean     NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_attempts_ip_idx ON login_attempts (ip, created_at DESC);
CREATE INDEX login_attempts_username_idx ON login_attempts (username_lower, created_at DESC);
CREATE INDEX login_attempts_created_idx ON login_attempts (created_at);

-- ---------------------------------------------------------------------------------------------
-- GitHub credentials (fine-grained PATs). Token lives encrypted in `secrets`.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE github_credentials (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    description      text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
    token_secret_id  uuid        NOT NULL UNIQUE REFERENCES secrets (id) ON DELETE RESTRICT,
    token_hint       text        NOT NULL CHECK (char_length(token_hint) <= 8),
    expires_at       timestamptz NULL,
    check_status     text        NOT NULL DEFAULT 'unchecked'
                     CHECK (check_status IN ('unchecked', 'ok', 'insufficient_permissions', 'invalid', 'expired')),
    check_details    jsonb       NULL,
    last_checked_at  timestamptz NULL,
    created_by       uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX github_credentials_name_uq ON github_credentials (lower(name));
CREATE INDEX github_credentials_expires_idx ON github_credentials (expires_at) WHERE expires_at IS NOT NULL;
CREATE TRIGGER github_credentials_updated_at BEFORE UPDATE ON github_credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- projects and access
-- ---------------------------------------------------------------------------------------------

CREATE TABLE projects (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                  text        NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name                  text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    description           text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 4000),
    repo_url              text        NOT NULL CHECK (repo_url ~ '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    default_branch        text        NOT NULL DEFAULT 'main' CHECK (char_length(default_branch) BETWEEN 1 AND 255),
    stage_url             text        NULL CHECK (stage_url IS NULL OR stage_url ~ '^https?://'),
    output_language       text        NOT NULL DEFAULT 'en' CHECK (output_language ~ '^[a-z]{2}(-[A-Z]{2})?$'),
    github_credential_id  uuid        NULL REFERENCES github_credentials (id) ON DELETE RESTRICT,
    created_by            uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    archived_at           timestamptz NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX projects_slug_uq ON projects (slug);
CREATE INDEX projects_active_name_idx ON projects (lower(name)) WHERE archived_at IS NULL;
CREATE INDEX projects_github_credential_idx ON projects (github_credential_id) WHERE github_credential_id IS NOT NULL;
CREATE TRIGGER projects_updated_at BEFORE UPDATE ON projects
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE project_members (
    project_id  uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id     uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    level       text        NOT NULL CHECK (level IN ('reader', 'resolver')),
    added_by    uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_members_user_idx ON project_members (user_id);
CREATE TRIGGER project_members_updated_at BEFORE UPDATE ON project_members
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------------------------
-- audit_log: append-only. UPDATE/DELETE/TRUNCATE are rejected by triggers; production should
-- additionally grant the application role only INSERT and SELECT on this table.
-- No foreign keys: entries must survive (and never be rewritten by) changes to referenced rows.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE audit_log (
    id             bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor_kind     text        NOT NULL CHECK (actor_kind IN ('user', 'system', 'cli', 'anonymous')),
    actor_user_id  uuid        NULL,
    actor_label    text        NULL,
    action         text        NOT NULL CHECK (action ~ '^[a-z_]+(\.[a-z_]+)+$'),
    target_type    text        NULL,
    target_id      text        NULL,
    outcome        text        NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'failure', 'denied')),
    summary        jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ip             inet        NULL,
    user_agent     text        NULL,
    request_id     text        NULL
);
CREATE INDEX audit_log_occurred_idx ON audit_log (occurred_at DESC);
CREATE INDEX audit_log_actor_idx ON audit_log (actor_user_id, id DESC) WHERE actor_user_id IS NOT NULL;
CREATE INDEX audit_log_target_idx ON audit_log (target_type, target_id, id DESC);
CREATE INDEX audit_log_action_idx ON audit_log (action text_pattern_ops, id DESC);

CREATE FUNCTION audit_log_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change();

-- ---------------------------------------------------------------------------------------------
-- jobs: Postgres-backed queue, consumed with SELECT ... FOR UPDATE SKIP LOCKED.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE jobs (
    id                uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    queue             text        NOT NULL DEFAULT 'default' CHECK (queue ~ '^[a-z0-9_-]{1,32}$'),
    kind              text        NOT NULL CHECK (kind ~ '^[a-z0-9_.]{1,64}$'),
    payload           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    status            text        NOT NULL DEFAULT 'queued'
                      CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    priority          smallint    NOT NULL DEFAULT 0,
    attempts          integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts      integer     NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    run_at            timestamptz NOT NULL DEFAULT now(),
    -- Prevents duplicate active jobs for the same logical work (e.g. "scan:<project>:<sha>").
    dedupe_key        text        NULL,
    locked_by         text        NULL,
    locked_at         timestamptz NULL,
    lease_expires_at  timestamptz NULL,
    last_error        text        NULL,
    result            jsonb       NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz NULL,
    CHECK ((status = 'running') = (locked_by IS NOT NULL AND lease_expires_at IS NOT NULL))
);
CREATE INDEX jobs_dequeue_idx ON jobs (queue, priority DESC, run_at, created_at) WHERE status = 'queued';
CREATE INDEX jobs_running_lease_idx ON jobs (lease_expires_at) WHERE status = 'running';
CREATE UNIQUE INDEX jobs_dedupe_active_uq ON jobs (dedupe_key)
    WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running');
CREATE TRIGGER jobs_updated_at BEFORE UPDATE ON jobs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
