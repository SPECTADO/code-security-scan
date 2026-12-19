//! Sessions: an opaque 256-bit token in an HttpOnly cookie; only SHA-256(token) is stored.
//!
//! Lifetimes (from `SessionPolicy`): pending sessions live `pending_ttl` measured from the first
//! factor (moving between pending states does not extend it); full sessions end after
//! `idle_timeout` without requests or at `absolute_timeout` after reaching `full`. Every state
//! change rotates the token to prevent session fixation.
//!
//! Step-up re-authentication (ADR 0012): `sessions.reauthenticated_at` is set to `now()` when a
//! session reaches `full` (from a pending state or at creation) and by [`mark_reauthenticated`];
//! [`is_reauth_recent`] checks it against [`api_types::auth::REAUTH_WINDOW_SECS`].

use std::time::Duration;

pub use api_types::auth::{AuthMethod, SessionState};
use app_core::config::SessionPolicy;
use app_core::{AppError, AppResult, RequestContext, token};
use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

pub fn state_to_db(s: SessionState) -> &'static str {
    match s {
        SessionState::PendingSecondFactor => "pending_second_factor",
        SessionState::PendingTotpEnrolment => "pending_totp_enrolment",
        SessionState::PendingPasswordChange => "pending_password_change",
        SessionState::Full => "full",
    }
}

pub fn state_from_db(s: &str) -> AppResult<SessionState> {
    Ok(match s {
        "pending_second_factor" => SessionState::PendingSecondFactor,
        "pending_totp_enrolment" => SessionState::PendingTotpEnrolment,
        "pending_password_change" => SessionState::PendingPasswordChange,
        "full" => SessionState::Full,
        other => {
            return Err(AppError::Internal(format!(
                "unknown session state {other:?}"
            )));
        }
    })
}

pub fn method_to_db(m: AuthMethod) -> &'static str {
    match m {
        AuthMethod::Password => "password",
        AuthMethod::Totp => "totp",
        AuthMethod::RecoveryCode => "recovery_code",
        AuthMethod::Passkey => "passkey",
        AuthMethod::SetupToken => "setup_token",
        AuthMethod::Oidc => "oidc",
    }
}

pub fn method_from_db(s: &str) -> Option<AuthMethod> {
    Some(match s {
        "password" => AuthMethod::Password,
        "totp" => AuthMethod::Totp,
        "recovery_code" => AuthMethod::RecoveryCode,
        "passkey" => AuthMethod::Passkey,
        "setup_token" => AuthMethod::SetupToken,
        "oidc" => AuthMethod::Oidc,
        _ => return None,
    })
}

/// A valid session resolved from a cookie.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub state: SessionState,
    pub auth_methods: Vec<AuthMethod>,
    pub created_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// Last step-up proof (or the moment the session reached `full`); `None` for pending
    /// sessions. A snapshot: use [`is_reauth_recent`] for decisions.
    pub reauthenticated_at: Option<OffsetDateTime>,
}

/// A newly created or rotated session; `token` must be set as the cookie value.
#[derive(Debug)]
pub struct IssuedSession {
    pub session: Session,
    pub token: token::NewToken,
}

#[derive(FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    state: String,
    auth_methods: Vec<String>,
    created_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    reauthenticated_at: Option<OffsetDateTime>,
}

impl TryFrom<SessionRow> for Session {
    type Error = AppError;
    fn try_from(r: SessionRow) -> AppResult<Self> {
        Ok(Session {
            id: r.id,
            user_id: r.user_id,
            state: state_from_db(&r.state)?,
            auth_methods: r
                .auth_methods
                .iter()
                .filter_map(|m| method_from_db(m))
                .collect(),
            created_at: r.created_at,
            last_seen_at: r.last_seen_at,
            expires_at: r.expires_at,
            reauthenticated_at: r.reauthenticated_at,
        })
    }
}

fn ttl_for(state: SessionState, policy: &SessionPolicy) -> Duration {
    if state == SessionState::Full {
        policy.absolute_timeout
    } else {
        policy.pending_ttl
    }
}

const SESSION_COLUMNS: &str =
    "id, user_id, state, auth_methods, created_at, last_seen_at, expires_at, reauthenticated_at";

/// [`SESSION_COLUMNS`] qualified with the alias `s`.
const SESSION_COLUMNS_S: &str = "s.id, s.user_id, s.state, s.auth_methods, s.created_at, \
    s.last_seen_at, s.expires_at, s.reauthenticated_at";

/// Creates a session for `user_id` in `state`. A session created directly as `full` counts as
/// freshly re-authenticated.
pub async fn create(
    conn: &mut PgConnection,
    policy: &SessionPolicy,
    user_id: Uuid,
    state: SessionState,
    methods: &[AuthMethod],
    ctx: &RequestContext,
) -> AppResult<IssuedSession> {
    let tok = token::generate()?;
    let ttl = ttl_for(state, policy).as_secs_f64();
    let methods: Vec<&str> = methods.iter().map(|m| method_to_db(*m)).collect();
    let row: SessionRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO sessions (token_hash, user_id, state, auth_methods, ip, user_agent, expires_at,
                               reauthenticated_at)
         VALUES ($1, $2, $3, $4, $5::inet, $6, now() + make_interval(secs => $7),
                 CASE WHEN $3 = 'full' THEN now() END)
         RETURNING {SESSION_COLUMNS}"
    )))
    .bind(&tok.hash[..])
    .bind(user_id)
    .bind(state_to_db(state))
    .bind(&methods)
    .bind(ctx.ip.map(|ip| ip.to_string()))
    .bind(ctx.user_agent.as_deref())
    .bind(ttl)
    .fetch_one(conn)
    .await?;
    Ok(IssuedSession {
        session: row.try_into()?,
        token: tok,
    })
}

/// Resolves a cookie token to a live session and refreshes `last_seen_at`.
///
/// Returns `None` for unknown, revoked, expired or idle-timed-out sessions and for sessions of
/// disabled or deleted users. (A lockout does not end existing sessions, so an attacker cannot
/// log a user out by failing on purpose; pending sessions of a locked account are refused by
/// every login step instead.)
pub async fn find_valid(
    pool: &PgPool,
    policy: &SessionPolicy,
    cookie_token: &str,
) -> AppResult<Option<Session>> {
    let hash = token::hash(cookie_token);
    let row: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions s SET last_seen_at = now()
         FROM users u
         WHERE s.token_hash = $1
           AND u.id = s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
           AND s.revoked_at IS NULL
           AND s.expires_at > now()
           AND (s.state <> 'full' OR s.last_seen_at > now() - make_interval(secs => $2))
         RETURNING {SESSION_COLUMNS_S}"
    )))
    .bind(&hash[..])
    .bind(policy.idle_timeout.as_secs_f64())
    .fetch_optional(pool)
    .await?;
    row.map(Session::try_from).transpose()
}

/// Resolves a socket's session by id (WebSocket transport, `docs/api/ws-protocol.md` § 4).
///
/// Same rules as [`find_valid`] plus: the session must belong to `user_id` and be `full` (a
/// socket is only opened for full sessions). With `touch` the same statement refreshes
/// `last_seen_at` (a request counts as activity, exactly like a REST request); without it the
/// session is only checked (heartbeats, subscription management, the periodic re-validation),
/// so an open but unused tab still reaches the idle timeout.
pub async fn find_valid_by_id(
    pool: &PgPool,
    policy: &SessionPolicy,
    session_id: Uuid,
    user_id: Uuid,
    touch: bool,
) -> AppResult<Option<Session>> {
    let sql = if touch {
        format!(
            "UPDATE sessions s SET last_seen_at = now()
             FROM users u
             WHERE s.id = $1 AND s.user_id = $2 AND s.state = 'full'
               AND u.id = s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
               AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND s.last_seen_at > now() - make_interval(secs => $3)
             RETURNING {SESSION_COLUMNS_S}"
        )
    } else {
        format!(
            "SELECT {SESSION_COLUMNS_S} FROM sessions s
             JOIN users u ON u.id = s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
             WHERE s.id = $1 AND s.user_id = $2 AND s.state = 'full'
               AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND s.last_seen_at > now() - make_interval(secs => $3)"
        )
    };
    let row: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(session_id)
        .bind(user_id)
        .bind(policy.idle_timeout.as_secs_f64())
        .fetch_optional(pool)
        .await?;
    row.map(Session::try_from).transpose()
}

/// Why a session is no longer usable (informational, for the WebSocket `session.ended` event):
/// `account_disabled`, `revoked`, `expired` or `idle`; `None` while it is still live.
pub async fn end_reason(
    pool: &PgPool,
    policy: &SessionPolicy,
    session_id: Uuid,
) -> AppResult<Option<&'static str>> {
    let row: Option<(bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT (u.id IS NULL OR u.deleted_at IS NOT NULL OR u.disabled_at IS NOT NULL),
                s.revoked_at IS NOT NULL,
                s.expires_at <= now(),
                s.last_seen_at <= now() - make_interval(secs => $2)
         FROM sessions s LEFT JOIN users u ON u.id = s.user_id
         WHERE s.id = $1",
    )
    .bind(session_id)
    .bind(policy.idle_timeout.as_secs_f64())
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        None => Some("revoked"),
        Some((true, _, _, _)) => Some("account_disabled"),
        Some((_, true, _, _)) => Some("revoked"),
        Some((_, _, true, _)) => Some("expired"),
        Some((_, _, _, true)) => Some("idle"),
        Some(_) => None,
    })
}

/// Moves a session to a new state and **rotates its token** (anti-fixation). Appends
/// `add_method` to `auth_methods`.
///
/// Reaching `full` from a pending state resets the expiry to the absolute timeout and sets
/// `reauthenticated_at`. Moving between pending states keeps the expiry (the pending lifetime is
/// measured from the first factor); `full -> full` (password change, voluntary TOTP enrolment)
/// only rotates the token.
pub async fn transition(
    conn: &mut PgConnection,
    policy: &SessionPolicy,
    session_id: Uuid,
    new_state: SessionState,
    add_method: Option<AuthMethod>,
) -> AppResult<IssuedSession> {
    let tok = token::generate()?;
    let row: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions SET token_hash = $2, state = $3,
             auth_methods = CASE WHEN $4::text IS NULL THEN auth_methods ELSE array_append(auth_methods, $4::text) END,
             expires_at = CASE WHEN state <> 'full' AND $3 = 'full'
                               THEN now() + make_interval(secs => $5) ELSE expires_at END,
             reauthenticated_at = CASE WHEN state <> 'full' AND $3 = 'full'
                                       THEN now() ELSE reauthenticated_at END,
             last_seen_at = now()
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()
         RETURNING {SESSION_COLUMNS}"
    )))
    .bind(session_id)
    .bind(&tok.hash[..])
    .bind(state_to_db(new_state))
    .bind(add_method.map(method_to_db))
    .bind(policy.absolute_timeout.as_secs_f64())
    .fetch_optional(conn)
    .await?;
    let row = row.ok_or_else(AppError::unauthenticated)?;
    Ok(IssuedSession {
        session: row.try_into()?,
        token: tok,
    })
}

/// Records a successful step-up proof on a `full` session: sets `reauthenticated_at = now()` and
/// rotates the token. Fails with `unauthenticated` if the session is not live and `full`.
pub async fn mark_reauthenticated(
    conn: &mut PgConnection,
    session_id: Uuid,
) -> AppResult<IssuedSession> {
    let tok = token::generate()?;
    let row: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE sessions SET token_hash = $2, reauthenticated_at = now(), last_seen_at = now()
         WHERE id = $1 AND state = 'full' AND revoked_at IS NULL AND expires_at > now()
         RETURNING {SESSION_COLUMNS}"
    )))
    .bind(session_id)
    .bind(&tok.hash[..])
    .fetch_optional(conn)
    .await?;
    let row = row.ok_or_else(AppError::unauthenticated)?;
    Ok(IssuedSession {
        session: row.try_into()?,
        token: tok,
    })
}

/// `true` when the session is live, `full`, and was re-authenticated within
/// [`api_types::auth::REAUTH_WINDOW_SECS`] (a timestamp in the future is not accepted). Read from
/// the database, so a parallel re-authentication is seen at once.
pub async fn is_reauth_recent(conn: &mut PgConnection, session_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM sessions
            WHERE id = $1 AND state = 'full' AND revoked_at IS NULL AND expires_at > now()
              AND reauthenticated_at <= now()
              AND reauthenticated_at > now() - make_interval(secs => $2))",
    )
    .bind(session_id)
    .bind(api_types::auth::REAUTH_WINDOW_SECS as f64)
    .fetch_one(conn)
    .await?)
}

/// Locks a live session (`FOR UPDATE`) of an enabled, non-deleted user inside the caller's
/// transaction, so concurrent login steps on one session serialise. Returns `None` for revoked
/// or expired sessions.
pub async fn lock_live(conn: &mut PgConnection, session_id: Uuid) -> AppResult<Option<Session>> {
    let row: Option<SessionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {SESSION_COLUMNS_S} FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
         WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
         FOR UPDATE OF s"
    )))
    .bind(session_id)
    .fetch_optional(conn)
    .await?;
    row.map(Session::try_from).transpose()
}

pub async fn revoke(conn: &mut PgConnection, session_id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(session_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Revokes all sessions of a user except `keep` (used on password change, disable, MFA reset).
pub async fn revoke_all_for_user(
    conn: &mut PgConnection,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> AppResult<u64> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)",
    )
    .bind(user_id)
    .bind(keep)
    .execute(conn)
    .await?;
    Ok(res.rows_affected())
}

#[derive(FromRow)]
struct SummaryRow {
    id: Uuid,
    state: String,
    auth_methods: Vec<String>,
    created_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    ip: Option<String>,
    user_agent: Option<String>,
}

/// Lists the user's live sessions (`GET /me/sessions`), newest first: not revoked, not expired,
/// and (for `full` sessions) not idle for longer than `policy.idle_timeout`. `current` is set for
/// `current_session`.
pub async fn list_live_for_user(
    pool: &PgPool,
    policy: &SessionPolicy,
    user_id: Uuid,
    current_session: Option<Uuid>,
) -> AppResult<Vec<api_types::me::SessionSummary>> {
    let rows: Vec<SummaryRow> = sqlx::query_as(
        "SELECT id, state, auth_methods, created_at, last_seen_at, expires_at, host(ip) AS ip,
                user_agent
         FROM sessions
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
           AND (state <> 'full' OR last_seen_at > now() - make_interval(secs => $2))
         ORDER BY created_at DESC, id",
    )
    .bind(user_id)
    .bind(policy.idle_timeout.as_secs_f64())
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(api_types::me::SessionSummary {
                id: r.id,
                current: Some(r.id) == current_session,
                state: state_from_db(&r.state)?,
                auth_methods: r
                    .auth_methods
                    .iter()
                    .filter_map(|m| method_from_db(m))
                    .collect(),
                created_at: r.created_at,
                last_seen_at: r.last_seen_at,
                expires_at: r.expires_at,
                ip: r.ip,
                user_agent: r.user_agent,
            })
        })
        .collect()
}

/// Lists the user's non-revoked, non-expired sessions (`GET /me/sessions`) with `current` unset.
///
/// This variant has no session policy, so it cannot drop `full` sessions that are past the idle
/// timeout; prefer [`list_live_for_user`] (or `AuthService::list_sessions`), which does.
pub async fn list_for_user(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Vec<api_types::me::SessionSummary>> {
    let no_idle_limit = SessionPolicy {
        idle_timeout: Duration::from_secs(100 * 365 * 24 * 60 * 60),
        absolute_timeout: Duration::ZERO,
        pending_ttl: Duration::ZERO,
    };
    list_live_for_user(pool, &no_idle_limit, user_id, None).await
}

/// Deletes expired/revoked sessions older than `keep_for` (periodic maintenance).
pub async fn purge_expired(pool: &PgPool, keep_for: Duration) -> AppResult<u64> {
    let res = sqlx::query(
        "DELETE FROM sessions
         WHERE (revoked_at IS NOT NULL OR expires_at < now())
           AND COALESCE(revoked_at, expires_at) < now() - make_interval(secs => $1)",
    )
    .bind(keep_for.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}
