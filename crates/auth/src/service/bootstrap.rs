//! Maintenance operations for `scanctl` (no HTTP configuration needed), plus the setup helpers
//! shared with [`super::AuthService::complete_setup`]. Every write records an audit entry with
//! actor kind `cli` in the same transaction.

use std::time::Duration;

use api_types::ErrorCode;
use api_types::audit::actions;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::repo::credentials;
use app_core::repo::users::{self, NewUser, UserRow};
use app_core::token::{self, NewToken};
use app_core::{AppError, AppResult, RequestContext};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::session;

use super::{NewAdmin, hash_password};

/// Advisory lock key that serialises the creation of the first admin (web and CLI).
const SETUP_LOCK_KEY: i64 = 0x7365_7475_705f_6164; // "setup_ad"

pub(crate) fn setup_completed() -> AppError {
    AppError::client(ErrorCode::SetupAlreadyCompleted, "setup already completed")
}

/// Takes the transaction-scoped setup lock.
pub(crate) async fn lock_setup(conn: &mut PgConnection) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SETUP_LOCK_KEY)
        .execute(conn)
        .await?;
    Ok(())
}

/// Marks a setup token used; `false` when it is unknown, used or expired.
pub(crate) async fn consume_setup_token(conn: &mut PgConnection, value: &str) -> AppResult<bool> {
    let hash = token::hash(value.trim());
    let res = sqlx::query(
        "UPDATE setup_tokens SET used_at = now()
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(&hash[..])
    .execute(conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

fn valid_username(u: &str) -> bool {
    let mut chars = u.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && u.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
}

/// Checks the fields of a new admin the database would otherwise reject with a generic error,
/// and the password policy.
pub(crate) fn validate_new_admin(admin: &NewAdmin) -> AppResult<()> {
    let mut fields = Vec::new();
    if !valid_username(&admin.username) {
        fields.push(("username", "invalid_format"));
    }
    let display = admin.display_name.trim();
    if display.is_empty() || display.chars().count() > 128 {
        fields.push(("display_name", "invalid_format"));
    }
    if let Some(email) = &admin.email
        && (email.len() > 254 || !email.contains('@'))
    {
        fields.push(("email", "invalid_format"));
    }
    if !fields.is_empty() {
        return Err(AppError::validation(
            fields
                .into_iter()
                .map(|(f, r)| api_types::FieldError {
                    field: f.into(),
                    reason: r.into(),
                })
                .collect(),
        ));
    }
    crate::password::validate_policy(&admin.password, &admin.username)
}

/// Inserts the bootstrap admin (local, role admin, `is_bootstrap_admin`) with its password hash.
pub(crate) async fn insert_admin(
    conn: &mut PgConnection,
    admin: &NewAdmin,
    phc: &str,
) -> AppResult<UserRow> {
    let user = users::insert(
        conn,
        &NewUser {
            username: admin.username.clone(),
            display_name: admin.display_name.trim().to_owned(),
            email: admin.email.clone(),
            role: api_types::GlobalRole::Admin,
            locale: admin.locale,
            is_bootstrap_admin: true,
            password_change_required: false,
        },
    )
    .await?;
    crate::store::upsert_password(conn, user.id, phc).await?;
    Ok(user)
}

async fn find_user_id(conn: &mut PgConnection, username: &str) -> AppResult<(Uuid, String)> {
    let row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, username FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(username.trim())
    .fetch_optional(conn)
    .await?;
    row.ok_or_else(AppError::not_found)
}

/// Who runs a `scanctl` command: recorded as the audit actor label (`--operator`) and, with the
/// reason and host, in the entry's context. `$USER` is not used (unset in the container and
/// caller-controlled).
#[derive(Debug, Clone, Default)]
pub struct CliOperator {
    pub name: Option<String>,
    pub reason: Option<String>,
}

impl CliOperator {
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            reason: None,
        }
    }

    fn actor(&self) -> Actor {
        Actor::cli(self.name.as_deref())
    }

    /// Break-glass commands (reset-mfa, unlock, revoke-all, reencrypt-secrets) must name the
    /// operator: `400 bad_request` otherwise.
    pub fn require_name(&self) -> AppResult<()> {
        if self.name.as_deref().is_some_and(|n| !n.trim().is_empty()) {
            Ok(())
        } else {
            Err(AppError::bad_request(
                "this command needs --operator <name> (or SCANCTL_OPERATOR) for the audit log",
            ))
        }
    }

    /// Request context of a CLI audit entry: no IP or request id; the user-agent field records
    /// the tool, the host (container id) and the reason.
    pub fn context(&self) -> RequestContext {
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown-host".into());
        let mut agent = format!("scanctl/{} host={host}", env!("CARGO_PKG_VERSION"));
        if let Some(reason) = self.reason.as_deref().filter(|r| !r.trim().is_empty()) {
            agent.push_str(" reason=");
            agent.push_str(reason.trim());
        }
        RequestContext {
            ip: None,
            user_agent: Some(agent.chars().take(512).collect()),
            request_id: None,
        }
    }
}

/// Creates a one-time setup token (`POST /setup`). Fails with `setup_already_completed` when an
/// admin exists. Audit `setup.token.issued`.
pub async fn issue_setup_token(
    pool: &PgPool,
    ttl: Duration,
    op: &CliOperator,
) -> AppResult<NewToken> {
    if ttl.is_zero() {
        return Err(AppError::bad_request("the token lifetime must be positive"));
    }
    let mut tx = pool.begin().await?;
    lock_setup(&mut tx).await?;
    if users::any_admin_exists(&mut *tx).await? {
        return Err(setup_completed());
    }
    let tok = token::generate()?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO setup_tokens (token_hash, expires_at)
         VALUES ($1, now() + make_interval(secs => $2)) RETURNING id",
    )
    .bind(&tok.hash[..])
    .bind(ttl.as_secs_f64())
    .fetch_one(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        &op.context(),
        &AuditEvent::new(op.actor(), actions::SETUP_TOKEN_ISSUED)
            .target("setup_token", id)
            .summary(serde_json::json!({ "ttl_seconds": ttl.as_secs() })),
    )
    .await?;
    tx.commit().await?;
    Ok(tok)
}

/// Creates the bootstrap admin directly (local account, `is_bootstrap_admin = true`). The admin
/// must enrol TOTP at first login (row 8). Fails with `setup_already_completed` if an admin
/// exists. Audit `setup.completed` (`{"via":"cli"}`).
pub async fn create_bootstrap_admin(
    pool: &PgPool,
    admin: NewAdmin,
    op: &CliOperator,
) -> AppResult<Uuid> {
    validate_new_admin(&admin)?;
    let phc = hash_password(&admin.password).await?;
    let mut tx = pool.begin().await?;
    lock_setup(&mut tx).await?;
    if users::any_admin_exists(&mut *tx).await? {
        return Err(setup_completed());
    }
    let user = insert_admin(&mut tx, &admin, &phc).await?;
    audit::record(
        &mut *tx,
        &op.context(),
        &AuditEvent::new(op.actor(), actions::SETUP_COMPLETED)
            .target("user", user.id)
            .summary(serde_json::json!({ "via": "cli", "username": user.username })),
    )
    .await?;
    tx.commit().await?;
    Ok(user.id)
}

/// Emergency: removes a user's TOTP (with its secret), recovery codes, passkeys and pending
/// challenges and revokes all sessions (lost authenticator). Unlike the web `reset-mfa`, this is
/// allowed for the last active admin: it is the documented way back in. Audit `user.mfa.reset`.
pub async fn reset_mfa(pool: &PgPool, username: &str, op: &CliOperator) -> AppResult<()> {
    op.require_name()?;
    let mut tx = pool.begin().await?;
    let (user_id, name) = find_user_id(&mut tx, username).await?;
    let removed = credentials::delete_mfa(&mut tx, user_id).await?;
    let revoked = session::revoke_all_for_user(&mut tx, user_id, None).await?;
    audit::record(
        &mut *tx,
        &op.context(),
        &AuditEvent::new(op.actor(), actions::USER_MFA_RESET)
            .target("user", user_id)
            .summary(serde_json::json!({
                "username": name,
                "totp": removed.totp,
                "recovery_codes": removed.recovery_codes,
                "passkeys": removed.passkeys,
                "sessions_revoked": revoked,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Clears the lockout of an account. Audit `user.unlocked`.
pub async fn unlock(pool: &PgPool, username: &str, op: &CliOperator) -> AppResult<()> {
    op.require_name()?;
    let mut tx = pool.begin().await?;
    let (user_id, name) = find_user_id(&mut tx, username).await?;
    sqlx::query(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL,
                          factor_failed_count = 0, factor_locked_until = NULL
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        &op.context(),
        &AuditEvent::new(op.actor(), actions::USER_UNLOCKED)
            .target("user", user_id)
            .summary(serde_json::json!({ "username": name })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Revokes all live sessions (optionally only of one user). Returns the number revoked. Audit
/// `auth.session.revoked` with the count.
pub async fn revoke_sessions(
    pool: &PgPool,
    username: Option<&str>,
    op: &CliOperator,
) -> AppResult<u64> {
    op.require_name()?;
    let mut tx = pool.begin().await?;
    let (revoked, target) = match username {
        Some(name) => {
            let (user_id, name) = find_user_id(&mut tx, name).await?;
            (
                session::revoke_all_for_user(&mut tx, user_id, None).await?,
                Some((user_id, name)),
            )
        }
        None => (
            sqlx::query("UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL")
                .execute(&mut *tx)
                .await?
                .rows_affected(),
            None,
        ),
    };
    let mut ev = AuditEvent::new(op.actor(), actions::AUTH_SESSION_REVOKED);
    ev = match &target {
        Some((id, name)) => ev
            .target("user", id)
            .summary(serde_json::json!({ "username": name, "count": revoked })),
        None => ev.summary(serde_json::json!({ "scope": "all", "count": revoked })),
    };
    audit::record(&mut *tx, &op.context(), &ev).await?;
    tx.commit().await?;
    Ok(revoked)
}
