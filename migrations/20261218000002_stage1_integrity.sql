-- Stage 1 contract amendment (ADR 0012) and database-level integrity rules
-- (docs/api/stage1.md § Data integrity rules, ADR 0005, ADR 0011).
--
-- 1. sessions.reauthenticated_at: time of the last step-up proof on the session.
-- 2. webauthn_challenges.purpose gains 'reauth' (passkey step-up ceremonies).
-- 3. No orphaned secrets: deleting (or re-pointing) a row that owns a `secrets` row deletes that
--    secret in the same transaction, whatever code path (or ON DELETE CASCADE) removed the owner.
-- 4. The bootstrap admin cannot be deleted, disabled, demoted, made non-local or lose the flag.
-- 5. Project memberships only reference non-deleted users with role 'user'; a user cannot be
--    promoted to admin while memberships remain (the repository removes them first).
-- 6. A soft-deleted OIDC user no longer blocks a new account with the same external subject.
--
-- Errors raised by the triggers use SQLSTATE 23514 (check_violation) with a named constraint, so
-- the application maps them like ordinary CHECK constraints (see crates/core/src/error.rs).

-- ---------------------------------------------------------------------------------------------
-- 1. step-up re-authentication
-- ---------------------------------------------------------------------------------------------

ALTER TABLE sessions ADD COLUMN reauthenticated_at timestamptz NULL;

-- ---------------------------------------------------------------------------------------------
-- 2. passkey step-up ceremonies
-- ---------------------------------------------------------------------------------------------

ALTER TABLE webauthn_challenges DROP CONSTRAINT webauthn_challenges_purpose_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_purpose_check
    CHECK (purpose IN ('register', 'second_factor', 'passwordless', 'reauth'));

-- ---------------------------------------------------------------------------------------------
-- 3. no orphaned secrets
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION totp_credentials_delete_secret() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM secrets WHERE id = OLD.secret_id;
        RETURN OLD;
    END IF;
    IF NEW.secret_id IS DISTINCT FROM OLD.secret_id THEN
        DELETE FROM secrets WHERE id = OLD.secret_id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER totp_credentials_secret_cleanup
    AFTER DELETE OR UPDATE OF secret_id ON totp_credentials
    FOR EACH ROW EXECUTE FUNCTION totp_credentials_delete_secret();

CREATE FUNCTION github_credentials_delete_secret() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        DELETE FROM secrets WHERE id = OLD.token_secret_id;
        RETURN OLD;
    END IF;
    IF NEW.token_secret_id IS DISTINCT FROM OLD.token_secret_id THEN
        DELETE FROM secrets WHERE id = OLD.token_secret_id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER github_credentials_secret_cleanup
    AFTER DELETE OR UPDATE OF token_secret_id ON github_credentials
    FOR EACH ROW EXECUTE FUNCTION github_credentials_delete_secret();

-- ---------------------------------------------------------------------------------------------
-- 4. bootstrap admin protection
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION users_protect_bootstrap_admin() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_bootstrap_admin THEN
            RAISE EXCEPTION 'the bootstrap admin cannot be deleted'
                USING ERRCODE = 'check_violation', CONSTRAINT = 'users_bootstrap_admin_protected';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.is_bootstrap_admin AND (
        NOT NEW.is_bootstrap_admin
        OR NEW.role <> 'admin'
        OR NEW.auth_source <> 'local'
        OR NEW.disabled_at IS NOT NULL
        OR NEW.deleted_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'the bootstrap admin cannot be deleted, disabled or demoted'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'users_bootstrap_admin_protected';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_bootstrap_admin_protected
    BEFORE UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION users_protect_bootstrap_admin();

-- ---------------------------------------------------------------------------------------------
-- 5. memberships only for role 'user'
-- ---------------------------------------------------------------------------------------------

CREATE FUNCTION project_members_check_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM users
        WHERE id = NEW.user_id AND role = 'user' AND deleted_at IS NULL
    ) THEN
        RAISE EXCEPTION 'project members must be non-deleted users with role user'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'project_members_user_role';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER project_members_user_role
    BEFORE INSERT OR UPDATE OF user_id ON project_members
    FOR EACH ROW EXECUTE FUNCTION project_members_check_user();

CREATE FUNCTION users_admin_without_memberships() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.role = 'admin' AND OLD.role <> 'admin'
       AND EXISTS (SELECT 1 FROM project_members WHERE user_id = NEW.id) THEN
        RAISE EXCEPTION 'remove the project memberships before promoting a user to admin'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'users_admin_no_memberships';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER users_admin_no_memberships
    BEFORE UPDATE OF role ON users
    FOR EACH ROW EXECUTE FUNCTION users_admin_without_memberships();

-- ---------------------------------------------------------------------------------------------
-- 6. external subject unique among non-deleted users only
-- ---------------------------------------------------------------------------------------------

DROP INDEX users_external_subject_uq;
CREATE UNIQUE INDEX users_external_subject_uq ON users (external_subject)
    WHERE external_subject IS NOT NULL AND deleted_at IS NULL;
