//! Data access for the tables the `auth` crate owns (credentials, WebAuthn challenges) and the
//! account-level lockout counters on `users`. Internal to the crate; [`crate::service`] composes
//! these inside its transactions.

use api_types::audit::{AuditOutcome, actions};
use api_types::passkeys::Passkey as PasskeyDto;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::config::LoginPolicy;
use app_core::crypto::Keyring;
use app_core::repo::users::{USER_COLUMNS, UserRow};
use app_core::secrets::{self, SecretPurpose};
use app_core::{AppError, AppResult, RequestContext};
use sqlx::{FromRow, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{AuthenticationResult, Passkey};

use crate::flow::AccountFacts;
use crate::passkey::CHALLENGE_TTL;
use crate::recovery;
use crate::throttle::{self, Counter, FailureOutcome};

/// A user with everything the login flows need.
#[derive(Debug, Clone)]
pub(crate) struct AuthUser {
    pub user: UserRow,
    pub totp_confirmed: bool,
    pub passkey_count: u32,
    pub recovery_codes_remaining: u32,
    pub password_hash: Option<String>,
}

impl AuthUser {
    pub fn facts(&self, mfa_required_for_users: bool) -> AccountFacts {
        AccountFacts {
            is_admin: self.user.is_admin(),
            totp_confirmed: self.totp_confirmed,
            passkey_count: self.passkey_count,
            recovery_codes_remaining: self.recovery_codes_remaining,
            password_change_required: self.user.password_change_required,
            mfa_required_for_users,
        }
    }

    /// Enabled, non-deleted (deleted users are never loaded).
    pub fn is_enabled(&self) -> bool {
        self.user.disabled_at.is_none() && self.user.deleted_at.is_none()
    }

    pub fn is_local(&self) -> bool {
        self.user.auth_source == "local"
    }

    pub fn actor(&self) -> Actor {
        Actor::user(self.user.id, self.user.username.clone())
    }
}

#[derive(FromRow)]
struct AuthUserRow {
    #[sqlx(flatten)]
    user: UserRow,
    totp_confirmed: bool,
    passkey_count: i64,
    recovery_codes_remaining: i64,
    password_hash: Option<String>,
}

fn auth_user_sql(condition: &str, lock: bool) -> String {
    format!(
        "SELECT {USER_COLUMNS},
            EXISTS (SELECT 1 FROM totp_credentials t
                    WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS totp_confirmed,
            (SELECT count(*) FROM passkey_credentials pk WHERE pk.user_id = u.id) AS passkey_count,
            (SELECT count(*) FROM recovery_codes rc
                WHERE rc.user_id = u.id AND rc.used_at IS NULL) AS recovery_codes_remaining,
            (SELECT pc.password_hash FROM password_credentials pc
                WHERE pc.user_id = u.id) AS password_hash
         FROM users u WHERE {condition} AND u.deleted_at IS NULL{}",
        if lock { " FOR UPDATE OF u" } else { "" }
    )
}

impl From<AuthUserRow> for AuthUser {
    fn from(r: AuthUserRow) -> Self {
        Self {
            user: r.user,
            totp_confirmed: r.totp_confirmed,
            passkey_count: u32::try_from(r.passkey_count).unwrap_or(u32::MAX),
            recovery_codes_remaining: u32::try_from(r.recovery_codes_remaining).unwrap_or(u32::MAX),
            password_hash: r.password_hash,
        }
    }
}

/// Loads a non-deleted user by id; `lock` takes a row lock (`FOR UPDATE`) for the transaction.
pub(crate) async fn load_user(
    conn: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> AppResult<Option<AuthUser>> {
    let row: Option<AuthUserRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(auth_user_sql("u.id = $1", lock)))
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(row.map(AuthUser::from))
}

/// Case-insensitive lookup of a non-deleted user by username.
pub(crate) async fn load_user_by_username(
    conn: &mut PgConnection,
    username: &str,
    lock: bool,
) -> AppResult<Option<AuthUser>> {
    let row: Option<AuthUserRow> = sqlx::query_as(sqlx::AssertSqlSafe(auth_user_sql(
        "lower(u.username) = lower($1)",
        lock,
    )))
    .bind(username)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(AuthUser::from))
}

// --- lockout counters --------------------------------------------------------------------------

/// Counts a failed credential check against one of the (locked) user row's counters and locks
/// it when the policy says so (audited as `auth.lockout`, summary names the counter). Returns
/// the lock end when a lock was set.
pub(crate) async fn register_failure(
    conn: &mut PgConnection,
    policy: &LoginPolicy,
    user: &UserRow,
    counter: Counter,
    ctx: &RequestContext,
    now: OffsetDateTime,
) -> AppResult<Option<OffsetDateTime>> {
    let current = match counter {
        Counter::Password => user.failed_login_count,
        Counter::Factor => user.factor_failed_count,
    };
    let (count, until) = match throttle::on_failure(policy, current, now) {
        FailureOutcome::Count { new_count } => (new_count, None),
        FailureOutcome::Lock { new_count, until } => (new_count, Some(until)),
    };
    let sql = match counter {
        Counter::Password => {
            "UPDATE users SET failed_login_count = $2, last_failed_login_at = now(),
                              locked_until = COALESCE($3, locked_until)
             WHERE id = $1"
        }
        Counter::Factor => {
            "UPDATE users SET factor_failed_count = $2, last_failed_login_at = now(),
                              factor_locked_until = COALESCE($3, factor_locked_until)
             WHERE id = $1"
        }
    };
    sqlx::query(sql)
        .bind(user.id)
        .bind(count)
        .bind(until)
        .execute(&mut *conn)
        .await?;
    if let Some(until) = until {
        audit::record(
            &mut *conn,
            ctx,
            &AuditEvent::new(Actor::system(), actions::AUTH_LOCKOUT)
                .target("user", user.id)
                .summary(serde_json::json!({
                    "username": user.username,
                    "counter": counter.as_str(),
                    "failed_login_count": count,
                    "locked_until": until
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                })),
        )
        .await?;
    }
    Ok(until)
}

/// Clears both failure counters after the account completed its factors (or an unlock).
pub(crate) async fn reset_failures(conn: &mut PgConnection, user_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL,
                          factor_failed_count = 0, factor_locked_until = NULL
         WHERE id = $1
           AND (failed_login_count <> 0 OR locked_until IS NOT NULL
                OR factor_failed_count <> 0 OR factor_locked_until IS NOT NULL)",
    )
    .bind(user_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Shadow password-lock state of a login name that does not resolve to an eligible account
/// (`name_key` is the keyed hash, see `AuthService::unknown_name_key`). Creates and locks the
/// row, so concurrent attempts for the same name are serialised like a real account's.
pub(crate) async fn shadow_lock_state(
    conn: &mut PgConnection,
    name_key: &str,
) -> AppResult<(i32, Option<OffsetDateTime>)> {
    sqlx::query(
        "INSERT INTO login_shadow_lockouts (name_key) VALUES ($1) ON CONFLICT (name_key) DO NOTHING",
    )
    .bind(name_key)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_as(
        "SELECT failed_login_count, locked_until FROM login_shadow_lockouts
         WHERE name_key = $1 FOR UPDATE",
    )
    .bind(name_key)
    .fetch_one(conn)
    .await?)
}

/// [`register_failure`] for a shadow counter (same policy, same backoff).
pub(crate) async fn shadow_register_failure(
    conn: &mut PgConnection,
    policy: &LoginPolicy,
    name_key: &str,
    current_count: i32,
    now: OffsetDateTime,
) -> AppResult<()> {
    let (count, until) = match throttle::on_failure(policy, current_count, now) {
        FailureOutcome::Count { new_count } => (new_count, None),
        FailureOutcome::Lock { new_count, until } => (new_count, Some(until)),
    };
    sqlx::query(
        "UPDATE login_shadow_lockouts
         SET failed_login_count = $2, last_failed_login_at = now(),
             locked_until = COALESCE($3, locked_until)
         WHERE name_key = $1",
    )
    .bind(name_key)
    .bind(count)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(())
}

/// Bookkeeping when a session reaches `full`.
pub(crate) async fn record_login(conn: &mut PgConnection, user_id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

// --- passwords ---------------------------------------------------------------------------------

/// Inserts or replaces the password hash (`changed_at = now()`).
pub(crate) async fn upsert_password(
    conn: &mut PgConnection,
    user_id: Uuid,
    phc: &str,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO password_credentials (user_id, password_hash) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash,
                                             changed_at = now()",
    )
    .bind(user_id)
    .bind(phc)
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores a re-hash with current parameters without touching `changed_at`.
pub(crate) async fn rehash_password(
    conn: &mut PgConnection,
    user_id: Uuid,
    phc: &str,
) -> AppResult<()> {
    sqlx::query("UPDATE password_credentials SET password_hash = $2 WHERE user_id = $1")
        .bind(user_id)
        .bind(phc)
        .execute(conn)
        .await?;
    Ok(())
}

// --- TOTP --------------------------------------------------------------------------------------

#[derive(Debug, Clone, FromRow)]
pub(crate) struct TotpRow {
    pub secret_id: Uuid,
    pub last_used_step: Option<i64>,
    pub confirmed_at: Option<OffsetDateTime>,
}

pub(crate) async fn totp_row(conn: &mut PgConnection, user_id: Uuid) -> AppResult<Option<TotpRow>> {
    Ok(sqlx::query_as(
        "SELECT secret_id, last_used_step, confirmed_at FROM totp_credentials
         WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await?)
}

/// Decrypts the TOTP seed of a credential row.
pub(crate) async fn totp_seed(
    conn: &mut PgConnection,
    keyring: &Keyring,
    row: &TotpRow,
) -> AppResult<Vec<u8>> {
    secrets::read(conn, keyring, SecretPurpose::TotpSeed, row.secret_id).await
}

/// Creates an unconfirmed TOTP credential with an encrypted seed.
pub(crate) async fn insert_totp(
    conn: &mut PgConnection,
    keyring: &Keyring,
    user_id: Uuid,
    seed: &[u8],
) -> AppResult<()> {
    let secret_id = secrets::create(conn, keyring, SecretPurpose::TotpSeed, seed).await?;
    sqlx::query("INSERT INTO totp_credentials (user_id, secret_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(secret_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Stores the accepted time step (replay protection). Returns `false` if a concurrent request
/// already used this or a later step.
pub(crate) async fn use_totp_step(
    conn: &mut PgConnection,
    user_id: Uuid,
    step: u64,
    confirm: bool,
) -> AppResult<bool> {
    let step = i64::try_from(step).map_err(|_| AppError::Internal("TOTP step overflow".into()))?;
    let res = sqlx::query(
        "UPDATE totp_credentials
         SET last_used_step = $2,
             confirmed_at = CASE WHEN $3 THEN COALESCE(confirmed_at, now()) ELSE confirmed_at END
         WHERE user_id = $1 AND (last_used_step IS NULL OR last_used_step < $2)",
    )
    .bind(user_id)
    .bind(step)
    .bind(confirm)
    .execute(conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

// --- recovery codes ----------------------------------------------------------------------------

/// Replaces the user's recovery codes with a new set; returns the display forms (shown once).
pub(crate) async fn replace_recovery_codes(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<Vec<String>> {
    let set = recovery::generate_set()?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    let hashes: Vec<&str> = set.iter().map(|c| c.hash.as_str()).collect();
    sqlx::query(
        "INSERT INTO recovery_codes (user_id, code_hash) SELECT $1, h FROM unnest($2::text[]) AS h",
    )
    .bind(user_id)
    .bind(&hashes)
    .execute(&mut *conn)
    .await?;
    Ok(set.into_iter().map(|c| c.display).collect())
}

/// Marks an unused code as used. `false` when the code is unknown or already used.
pub(crate) async fn consume_recovery_code(
    conn: &mut PgConnection,
    user_id: Uuid,
    code: &str,
) -> AppResult<bool> {
    let res = sqlx::query(
        "UPDATE recovery_codes SET used_at = now()
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(recovery::hash(code))
    .execute(conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

// --- WebAuthn challenges -----------------------------------------------------------------------

/// `webauthn_challenges.purpose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengePurpose {
    Register,
    SecondFactor,
    Passwordless,
    Reauth,
}

impl ChallengePurpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::SecondFactor => "second_factor",
            Self::Passwordless => "passwordless",
            Self::Reauth => "reauth",
        }
    }
}

/// Stores ceremony state server-side; returns the challenge id. Expired challenges are purged
/// on the way.
pub(crate) async fn insert_challenge(
    conn: &mut PgConnection,
    purpose: ChallengePurpose,
    user_id: Option<Uuid>,
    session_id: Option<Uuid>,
    label: Option<&str>,
    state: &serde_json::Value,
) -> AppResult<Uuid> {
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at < now()")
        .execute(&mut *conn)
        .await?;
    Ok(sqlx::query_scalar(
        "INSERT INTO webauthn_challenges (purpose, user_id, session_id, label, state, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
         RETURNING id",
    )
    .bind(purpose.as_str())
    .bind(user_id)
    .bind(session_id)
    .bind(label)
    .bind(state)
    .bind(CHALLENGE_TTL.as_secs_f64())
    .fetch_one(conn)
    .await?)
}

#[derive(Debug, FromRow)]
pub(crate) struct ChallengeRow {
    pub user_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub label: Option<String>,
    pub state: serde_json::Value,
    pub expired: bool,
}

/// Deletes and returns a challenge (single use). With `session_id`, only a challenge bound to
/// that session is taken, so another session cannot consume (or use) it. The caller checks
/// `expired` and the binding to the user.
pub(crate) async fn take_challenge(
    conn: &mut PgConnection,
    id: Uuid,
    purpose: ChallengePurpose,
    session_id: Option<Uuid>,
) -> AppResult<Option<ChallengeRow>> {
    Ok(sqlx::query_as(
        "DELETE FROM webauthn_challenges
         WHERE id = $1 AND purpose = $2 AND ($3::uuid IS NULL OR session_id = $3)
         RETURNING user_id, session_id, label, state, expires_at <= now() AS expired",
    )
    .bind(id)
    .bind(purpose.as_str())
    .bind(session_id)
    .fetch_optional(conn)
    .await?)
}

// --- passkeys ----------------------------------------------------------------------------------

#[derive(Debug, FromRow)]
struct PasskeyRow {
    id: Uuid,
    name: String,
    backed_up: bool,
    created_at: OffsetDateTime,
    last_used_at: Option<OffsetDateTime>,
}

impl From<PasskeyRow> for PasskeyDto {
    fn from(r: PasskeyRow) -> Self {
        PasskeyDto {
            id: r.id,
            name: r.name,
            backed_up: r.backed_up,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        }
    }
}

fn decode_passkey(value: serde_json::Value) -> AppResult<Passkey> {
    serde_json::from_value(value)
        .map_err(|e| AppError::Internal(format!("stored passkey cannot be decoded: {e}")))
}

/// The user's stored passkeys (for allow/exclude lists).
pub(crate) async fn user_passkeys(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<Vec<Passkey>> {
    let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
        "SELECT passkey FROM passkey_credentials WHERE user_id = $1 ORDER BY created_at",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(|(v,)| decode_passkey(v)).collect()
}

/// The passkey with `credential_id`, only if it belongs to `user_id`.
pub(crate) async fn passkey_by_credential(
    conn: &mut PgConnection,
    user_id: Uuid,
    credential_id: &[u8],
) -> AppResult<Option<Passkey>> {
    let row: Option<(serde_json::Value,)> = sqlx::query_as(
        "SELECT passkey FROM passkey_credentials WHERE user_id = $1 AND credential_id = $2
         FOR UPDATE",
    )
    .bind(user_id)
    .bind(credential_id)
    .fetch_optional(conn)
    .await?;
    row.map(|(v,)| decode_passkey(v)).transpose()
}

/// Applies a successful assertion to the stored credential (counter, backup state) and sets
/// `last_used_at`.
pub(crate) async fn passkey_used(
    conn: &mut PgConnection,
    user_id: Uuid,
    result: &AuthenticationResult,
) -> AppResult<()> {
    let cred_id: &[u8] = result.cred_id().as_ref();
    let Some(mut passkey) = passkey_by_credential(conn, user_id, cred_id).await? else {
        return Err(AppError::Internal("asserted passkey vanished".into()));
    };
    passkey.update_credential(result);
    let value = serde_json::to_value(&passkey)
        .map_err(|e| AppError::Internal(format!("passkey cannot be encoded: {e}")))?;
    sqlx::query(
        "UPDATE passkey_credentials SET passkey = $3, backed_up = $4, last_used_at = now()
         WHERE user_id = $1 AND credential_id = $2",
    )
    .bind(user_id)
    .bind(cred_id)
    .bind(value)
    .bind(result.backup_state())
    .execute(conn)
    .await?;
    Ok(())
}

/// Inserts a newly registered passkey. `409 conflict` when the credential is already registered.
pub(crate) async fn insert_passkey(
    conn: &mut PgConnection,
    user_id: Uuid,
    name: &str,
    passkey: &Passkey,
) -> AppResult<PasskeyDto> {
    let value = serde_json::to_value(passkey)
        .map_err(|e| AppError::Internal(format!("passkey cannot be encoded: {e}")))?;
    // `Passkey` does not expose the backup flag without `danger-credential-internals`; read it
    // from the serialised credential instead.
    let backed_up = value
        .pointer("/cred/backup_state")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let cred_id: &[u8] = passkey.cred_id().as_ref();
    let row: PasskeyRow = sqlx::query_as(
        "INSERT INTO passkey_credentials (user_id, name, credential_id, passkey, backed_up)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, name, backed_up, created_at, last_used_at",
    )
    .bind(user_id)
    .bind(name)
    .bind(cred_id)
    .bind(value)
    .bind(backed_up)
    .fetch_one(conn)
    .await
    .map_err(|e| {
        if app_core::error::is_unique_violation(&e, Some("passkey_credentials_credential_id_key")) {
            AppError::conflict("this passkey is already registered")
        } else {
            AppError::Database(e)
        }
    })?;
    Ok(row.into())
}

pub(crate) async fn list_passkeys<'e, E: sqlx::PgExecutor<'e>>(
    exec: E,
    user_id: Uuid,
) -> AppResult<Vec<PasskeyDto>> {
    let rows: Vec<PasskeyRow> = sqlx::query_as(
        "SELECT id, name, backed_up, created_at, last_used_at FROM passkey_credentials
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(exec)
    .await?;
    Ok(rows.into_iter().map(PasskeyDto::from).collect())
}

/// Renames a passkey of `user_id`; returns the old name and the updated row.
pub(crate) async fn rename_passkey(
    conn: &mut PgConnection,
    user_id: Uuid,
    id: Uuid,
    name: &str,
) -> AppResult<Option<(String, PasskeyDto)>> {
    let row: Option<(
        String,
        Uuid,
        String,
        bool,
        OffsetDateTime,
        Option<OffsetDateTime>,
    )> = sqlx::query_as(
        "UPDATE passkey_credentials p SET name = $3
             FROM (SELECT id, name AS old_name FROM passkey_credentials
                   WHERE id = $1 AND user_id = $2 FOR UPDATE) old
             WHERE p.id = old.id
             RETURNING old.old_name, p.id, p.name, p.backed_up, p.created_at, p.last_used_at",
    )
    .bind(id)
    .bind(user_id)
    .bind(name)
    .fetch_optional(conn)
    .await?;
    Ok(
        row.map(|(old, id, name, backed_up, created_at, last_used_at)| {
            (
                old,
                PasskeyDto {
                    id,
                    name,
                    backed_up,
                    created_at,
                    last_used_at,
                },
            )
        }),
    )
}

/// Deletes a passkey of `user_id`; returns its name when it existed.
pub(crate) async fn delete_passkey(
    conn: &mut PgConnection,
    user_id: Uuid,
    id: Uuid,
) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "DELETE FROM passkey_credentials WHERE id = $1 AND user_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(conn)
    .await?)
}

// --- audit -------------------------------------------------------------------------------------

/// Shorthand for an audit event about a user's own authentication.
pub(crate) fn auth_event(
    actor: Actor,
    action: &'static str,
    user_id: Uuid,
    outcome: AuditOutcome,
    summary: serde_json::Value,
) -> AuditEvent {
    AuditEvent::new(actor, action)
        .target("user", user_id)
        .outcome(outcome)
        .summary(summary)
}
