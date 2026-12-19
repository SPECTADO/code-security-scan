//! [`AuthService`]: authentication flows used by the HTTP handlers, plus [`bootstrap`] functions
//! used by `scanctl` (which has no HTTP configuration).
//!
//! Contract for every flow (implemented below):
//! - per-IP throttling first ([`crate::throttle::check_ip`], `429`), then the account lockout
//!   (`423`, two counters: see [`crate::throttle`]), then credentials — except the passwordless
//!   passkey, whose assertion is verified before the lock is consulted;
//! - the DB change, the `login_attempts` row and the audit entry are written in one
//!   transaction; a failed credential check commits its failure record and audit entry, then
//!   returns the error;
//! - argon2 runs in `tokio::task::spawn_blocking`;
//! - every state change goes through [`session::transition`] (rotates the token) and returns the
//!   new [`IssuedSession`] so the API can reset the cookie;
//! - a username's existence is never revealed: unknown, disabled, deleted and non-local accounts
//!   answer `invalid_credentials` after a dummy argon2 verification of the same cost, and lock
//!   (`423`, also after an argon2 verification) on a shadow counter exactly like a real account
//!   (see [`crate::throttle`]); the raw login name is never stored, only a keyed hash.
//!
//! Login state machine (normative table in `docs/api/stage1.md` § Login, ADR 0012; pure logic in
//! [`crate::flow`]): first factor (password or passwordless passkey) -> second factor ->
//! password change -> TOTP enrolment -> `full`, each step skipped when not required. Admins pass
//! TOTP (or a recovery code) at every login and never use a passkey as second factor; reaching
//! `full` sets the session's re-authentication time.
//!
//! Defence in depth: the sensitive own-account and admin operations check the session state,
//! the actor's role and the step-up window themselves, in addition to the API's guards.

pub mod bootstrap;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use api_types::ErrorCode;
use api_types::audit::{AuditOutcome, actions};
use api_types::auth::{
    PasskeyChallengeResponse, REAUTH_WINDOW_SECS, ReauthRequest, SecondFactorMethod,
};
use api_types::me::{RecoveryCodesStatus, SessionSummary, TotpEnrolStartResponse};
use api_types::passkeys::Passkey as PasskeyDto;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::config::ApiConfig;
use app_core::crypto::Keyring;
use app_core::repo::credentials;
use app_core::repo::users::UserRow;
use app_core::{AppError, AppResult, RequestContext};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential,
};

use crate::flow::{self, FirstFactor, Step};
use crate::passkey::PasskeyService;
use crate::session::{self, AuthMethod, IssuedSession, Session, SessionState};
use crate::store::{self, AuthUser, ChallengePurpose};
use crate::throttle::{self, AttemptStep, Counter};
use crate::{password, totp};

type Tx = Transaction<'static, Postgres>;

/// Result of a login step.
#[derive(Debug)]
pub struct LoginOutcome {
    /// The (new or rotated) session; set its token as the cookie.
    pub issued: IssuedSession,
    /// Filled when `issued.session.state == PendingSecondFactor`.
    pub second_factor_methods: Vec<SecondFactorMethod>,
}

/// Result of a step-up re-authentication: the rotated session (set its token as the cookie) and
/// the end of the window (`ReauthResponse.reauthenticated_until`).
#[derive(Debug)]
pub struct ReauthOutcome {
    pub issued: IssuedSession,
    pub reauthenticated_until: OffsetDateTime,
}

/// Input of `POST /setup` and `scanctl bootstrap-admin`.
#[derive(Debug, Clone)]
pub struct NewAdmin {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password: String,
    pub locale: api_types::Locale,
}

#[derive(Clone)]
pub struct AuthService {
    pub pool: PgPool,
    pub keyring: Arc<Keyring>,
    pub config: Arc<ApiConfig>,
    pub passkeys: Arc<PasskeyService>,
}

// --- small helpers ---------------------------------------------------------------------------

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Runs CPU-heavy work (argon2) off the async runtime.
pub(crate) async fn blocking<T, F>(f: F) -> AppResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Internal(format!("blocking task failed: {e}")))
}

pub(crate) async fn hash_password(password: &str) -> AppResult<String> {
    let password = password.to_owned();
    blocking(move || password::hash(&password)).await?
}

async fn verify_password(password: &str, phc: &str) -> AppResult<bool> {
    let (password, phc) = (password.to_owned(), phc.to_owned());
    blocking(move || password::verify(&password, &phc)).await
}

async fn verify_dummy(password: &str) -> AppResult<()> {
    let password = password.to_owned();
    blocking(move || password::verify_dummy(&password)).await
}

/// Lower-case hex of the first 16 bytes (128 bits) of a digest.
fn hex_prefix(digest: &[u8]) -> String {
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn invalid_credentials() -> AppError {
    AppError::client(
        ErrorCode::InvalidCredentials,
        "invalid username or password",
    )
}

fn invalid_totp() -> AppError {
    AppError::client(ErrorCode::InvalidTotp, "invalid TOTP code")
}

fn invalid_recovery_code() -> AppError {
    AppError::client(ErrorCode::InvalidRecoveryCode, "invalid recovery code")
}

fn passkey_failed() -> AppError {
    AppError::client(ErrorCode::PasskeyFailed, "passkey verification failed")
}

fn reauth_required() -> AppError {
    AppError::client(
        ErrorCode::ReauthenticationRequired,
        "re-authentication required for this action",
    )
}

fn method_not_available() -> AppError {
    AppError::invalid_field("method", "not_available")
}

/// The `403` a session in `state` gets for an endpoint that does not accept that state.
fn wrong_state(state: SessionState) -> AppError {
    match state {
        SessionState::PendingSecondFactor => {
            AppError::client(ErrorCode::SecondFactorRequired, "second factor required")
        }
        SessionState::PendingTotpEnrolment => {
            AppError::client(ErrorCode::TotpEnrolmentRequired, "TOTP enrolment required")
        }
        SessionState::PendingPasswordChange => AppError::client(
            ErrorCode::PasswordChangeRequired,
            "password change required",
        ),
        SessionState::Full => AppError::forbidden(),
    }
}

fn require_state(s: &Session, allowed: &[SessionState]) -> AppResult<()> {
    if allowed.contains(&s.state) {
        Ok(())
    } else {
        Err(wrong_state(s.state))
    }
}

fn first_factor(s: &Session) -> FirstFactor {
    match s.auth_methods.first() {
        Some(AuthMethod::Passkey) => FirstFactor::Passkey,
        _ => FirstFactor::Password,
    }
}

fn state_name(s: SessionState) -> &'static str {
    session::state_to_db(s)
}

fn code_name(e: &AppError) -> serde_json::Value {
    serde_json::to_value(e.code()).unwrap_or(serde_json::Value::Null)
}

/// Summary of a failed or denied step. `auth.reauth` entries also carry `method` (contract:
/// summary `{"method"}` on success and failure); the re-auth step names equal the method names.
fn failure_summary(
    action: &'static str,
    reason: serde_json::Value,
    step: AttemptStep,
) -> serde_json::Value {
    if action == actions::AUTH_REAUTH {
        serde_json::json!({ "reason": reason, "step": step.as_str(), "method": step.as_str() })
    } else {
        serde_json::json!({ "reason": reason, "step": step.as_str() })
    }
}

fn reauth_until(s: &Session) -> OffsetDateTime {
    s.reauthenticated_at.unwrap_or_else(now) + time::Duration::seconds(REAUTH_WINDOW_SECS as i64)
}

fn json_value<T: serde::Serialize>(v: &T) -> AppResult<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| AppError::Internal(format!("cannot encode JSON: {e}")))
}

fn parse_state<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> AppResult<T> {
    serde_json::from_value(v)
        .map_err(|e| AppError::Internal(format!("stored WebAuthn state cannot be decoded: {e}")))
}

/// Validates a passkey label (1..=64 characters after trimming).
fn passkey_name(name: &str) -> AppResult<String> {
    let name = name.trim();
    let len = name.chars().count();
    if len == 0 || len > 64 || name.chars().any(char::is_control) {
        return Err(AppError::invalid_field("name", "invalid_format"));
    }
    Ok(name.to_owned())
}

impl AuthService {
    pub fn new(pool: PgPool, keyring: Arc<Keyring>, config: Arc<ApiConfig>) -> AppResult<Self> {
        let passkeys = PasskeyService::new(
            &config.webauthn_rp_id,
            &config.webauthn_rp_name,
            &config.public_origin,
        )?;
        Ok(Self {
            pool,
            keyring,
            config,
            passkeys: Arc::new(passkeys),
        })
    }

    fn facts(&self, u: &AuthUser) -> flow::AccountFacts {
        u.facts(self.config.mfa_required_for_users)
    }

    async fn begin(&self) -> AppResult<Tx> {
        Ok(self.pool.begin().await?)
    }

    /// Keyed-hash label (`unknown:<hex>`) of a login name that does not resolve to an eligible
    /// account. Stored instead of the raw input (audit actor label, `login_attempts`, shadow
    /// lockout key): users regularly type their password into the username field. The same name
    /// always gives the same label (until the active master key is rotated), so attempts can
    /// still be correlated.
    fn unknown_name_key(&self, name: &str) -> AppResult<String> {
        let normalised = name.trim().to_lowercase();
        let digest = self
            .keyring
            .keyed_hash("login-name", normalised.as_bytes())?;
        Ok(format!("unknown:{}", hex_prefix(&digest)))
    }

    /// Records a failed credential check (attempt row, optional account counter, audit entry),
    /// commits, and hands back `err` for the caller to return. `unknown_label` is the
    /// [`Self::unknown_name_key`] of the attempted name when no account was resolved.
    #[allow(clippy::too_many_arguments)]
    async fn fail(
        &self,
        mut tx: Tx,
        user: Option<&UserRow>,
        unknown_label: Option<&str>,
        step: AttemptStep,
        action: &'static str,
        err: AppError,
        counter: Option<Counter>,
        ctx: &RequestContext,
    ) -> AppResult<AppError> {
        throttle::record_attempt(
            &mut tx,
            user.map(|u| u.username.as_str()).or(unknown_label),
            user.map(|u| u.id),
            ctx.ip,
            step,
            false,
        )
        .await?;
        if let (Some(counter), Some(u)) = (counter, user) {
            store::register_failure(&mut tx, &self.config.login, u, counter, ctx, now()).await?;
        }
        let actor = match user {
            Some(u) => Actor::user(u.id, u.username.clone()),
            None => Actor::anonymous(unknown_label.map(str::to_owned)),
        };
        let mut ev = AuditEvent::new(actor, action)
            .outcome(AuditOutcome::Failure)
            .summary(failure_summary(action, code_name(&err), step));
        if let Some(u) = user {
            ev = ev.target("user", u.id);
        }
        audit::record(&mut *tx, ctx, &ev).await?;
        tx.commit().await?;
        Ok(err)
    }

    /// Refuses a step while `counter` is locked (`423`), recording the attempt for the IP
    /// throttle.
    async fn check_locked(
        &self,
        tx: &mut Tx,
        u: &AuthUser,
        counter: Counter,
        step: AttemptStep,
        action: &'static str,
        ctx: &RequestContext,
    ) -> AppResult<Result<(), AppError>> {
        let locked_until = match counter {
            Counter::Password => u.user.locked_until,
            Counter::Factor => u.user.factor_locked_until,
        };
        match throttle::ensure_not_locked(locked_until, now()) {
            Ok(()) => Ok(Ok(())),
            Err(e) => {
                throttle::record_attempt(
                    &mut *tx,
                    Some(&u.user.username),
                    Some(u.user.id),
                    ctx.ip,
                    step,
                    false,
                )
                .await?;
                audit::record(
                    &mut **tx,
                    ctx,
                    &store::auth_event(
                        u.actor(),
                        action,
                        u.user.id,
                        AuditOutcome::Denied,
                        failure_summary(action, code_name(&e), step),
                    ),
                )
                .await?;
                Ok(Err(e))
            }
        }
    }

    /// Moves a session to `next` after a successful step; resets the lockout counter once the
    /// account has completed its factors and records the login when `full` is reached.
    async fn advance(
        &self,
        conn: &mut PgConnection,
        from: &Session,
        next: SessionState,
        method: Option<AuthMethod>,
        factors_complete: bool,
    ) -> AppResult<IssuedSession> {
        let issued =
            session::transition(conn, &self.config.sessions, from.id, next, method).await?;
        if factors_complete {
            store::reset_failures(conn, from.user_id).await?;
        }
        if next == SessionState::Full && from.state != SessionState::Full {
            store::record_login(conn, from.user_id).await?;
        }
        Ok(issued)
    }

    /// Opens the transaction of a login step on a pending session: IP throttle, live session
    /// (locked) in `expected` state, enabled user (locked).
    async fn begin_step(
        &self,
        session: &Session,
        expected: SessionState,
        ctx: &RequestContext,
    ) -> AppResult<(Tx, Session, AuthUser)> {
        require_state(session, &[expected])?;
        let mut tx = self.begin().await?;
        throttle::check_ip(&mut tx, &self.config.login, ctx.ip).await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &[expected])?;
        let u = store::load_user(&mut tx, s.user_id, true)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        Ok((tx, s, u))
    }

    /// Opens the transaction of a sensitive own-account action: `full` session re-authenticated
    /// within the step-up window, enabled user (locked).
    async fn begin_sensitive(&self, session: &Session) -> AppResult<(Tx, Session, AuthUser)> {
        let (mut tx, s, u) = self.begin_full(session).await?;
        if !session::is_reauth_recent(&mut tx, s.id).await? {
            return Err(reauth_required());
        }
        Ok((tx, s, u))
    }

    /// Opens a transaction for an action of a `full` session (enabled user, locked).
    async fn begin_full(&self, session: &Session) -> AppResult<(Tx, Session, AuthUser)> {
        require_state(session, &[SessionState::Full])?;
        let mut tx = self.begin().await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &[SessionState::Full])?;
        let u = store::load_user(&mut tx, s.user_id, true)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        Ok((tx, s, u))
    }

    /// Opens the transaction of an admin action on another account: `full` session of an
    /// enabled admin (re-authenticated when `needs_reauth`), and a target that is not the actor
    /// (`403 forbidden`) and exists (`404`, locked).
    async fn begin_admin(
        &self,
        actor: &Session,
        target: Uuid,
        needs_reauth: bool,
    ) -> AppResult<(Tx, AuthUser, AuthUser)> {
        require_state(actor, &[SessionState::Full])?;
        let mut tx = self.begin().await?;
        let s = session::lock_live(&mut tx, actor.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &[SessionState::Full])?;
        let admin = store::load_user(&mut tx, s.user_id, false)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        if !admin.user.is_admin() {
            return Err(AppError::forbidden());
        }
        if needs_reauth && !session::is_reauth_recent(&mut tx, s.id).await? {
            return Err(reauth_required());
        }
        if target == admin.user.id {
            return Err(AppError::forbidden());
        }
        let target = store::load_user(&mut tx, target, true)
            .await?
            .ok_or_else(AppError::not_found)?;
        Ok((tx, admin, target))
    }

    // --- sessions -------------------------------------------------------------------------

    /// Resolves the cookie token to a live session (any state).
    pub async fn resolve_session(&self, cookie_token: &str) -> AppResult<Option<Session>> {
        session::find_valid(&self.pool, &self.config.sessions, cookie_token).await
    }

    /// Resolves a WebSocket's session by id and owner: live, `full`, not idle, user enabled
    /// and not deleted (the checks of [`Self::resolve_session`]). Refreshes `last_seen_at`
    /// (a request is activity). `None` when the session ended.
    pub async fn resolve_session_by_id(
        &self,
        session_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Option<Session>> {
        session::find_valid_by_id(&self.pool, &self.config.sessions, session_id, user_id, true)
            .await
    }

    /// Like [`Self::resolve_session_by_id`] but without refreshing `last_seen_at` (heartbeats,
    /// subscription management, periodic re-validation are not activity).
    pub async fn check_session_by_id(
        &self,
        session_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Option<Session>> {
        session::find_valid_by_id(
            &self.pool,
            &self.config.sessions,
            session_id,
            user_id,
            false,
        )
        .await
    }

    /// Informational reason why a session ended ([`session::end_reason`]).
    pub async fn session_end_reason(&self, session_id: Uuid) -> AppResult<Option<&'static str>> {
        session::end_reason(&self.pool, &self.config.sessions, session_id).await
    }

    /// `true` when `session` was re-authenticated within the step-up window (read fresh).
    pub async fn is_reauth_recent(&self, session: &Session) -> AppResult<bool> {
        let mut conn = self.pool.acquire().await?;
        session::is_reauth_recent(&mut conn, session.id).await
    }

    /// `403 reauthentication_required` unless [`Self::is_reauth_recent`].
    pub async fn require_recent_reauth(&self, session: &Session) -> AppResult<()> {
        if self.is_reauth_recent(session).await? {
            Ok(())
        } else {
            Err(reauth_required())
        }
    }

    /// `POST /auth/logout`: revokes the session (any state). Audit `auth.logout`.
    pub async fn logout(&self, session: &Session, ctx: &RequestContext) -> AppResult<()> {
        let mut tx = self.begin().await?;
        session::revoke(&mut tx, session.id).await?;
        sqlx::query("DELETE FROM webauthn_challenges WHERE session_id = $1")
            .bind(session.id)
            .execute(&mut *tx)
            .await?;
        let label = store::load_user(&mut tx, session.user_id, false)
            .await?
            .map(|u| u.user.username);
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(
                Actor {
                    kind: api_types::audit::ActorKind::User,
                    user_id: Some(session.user_id),
                    label,
                },
                actions::AUTH_LOGOUT,
            )
            .target("session", session.id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// `GET /me/sessions`: the user's live sessions with `current` set.
    pub async fn list_sessions(&self, current: &Session) -> AppResult<Vec<SessionSummary>> {
        session::list_live_for_user(
            &self.pool,
            &self.config.sessions,
            current.user_id,
            Some(current.id),
        )
        .await
    }

    /// `DELETE /me/sessions/{id}`: revokes one of the caller's own sessions (`404` otherwise).
    pub async fn revoke_own_session(
        &self,
        current: &Session,
        session_id: Uuid,
        ctx: &RequestContext,
    ) -> AppResult<()> {
        let (mut tx, s, u) = self.begin_full(current).await?;
        let revoked = sqlx::query(
            "UPDATE sessions SET revoked_at = now()
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(session_id)
        .bind(s.user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if revoked == 0 {
            return Err(AppError::not_found());
        }
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(u.actor(), actions::AUTH_SESSION_REVOKED)
                .target("session", session_id)
                .summary(serde_json::json!({ "current": session_id == s.id })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // --- setup ----------------------------------------------------------------------------

    /// `true` once an admin exists.
    pub async fn is_initialized(&self) -> AppResult<bool> {
        app_core::repo::users::any_admin_exists(&self.pool).await
    }

    /// `POST /setup`: consumes a setup token and creates the bootstrap admin; returns a
    /// `pending_totp_enrolment` session (row 11). Serialised by an advisory lock; re-checks "no
    /// admin exists" inside the transaction. Audit `setup.completed`.
    pub async fn complete_setup(
        &self,
        setup_token: &str,
        admin: NewAdmin,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        bootstrap::validate_new_admin(&admin)?;
        {
            let mut conn = self.pool.acquire().await?;
            throttle::check_ip(&mut conn, &self.config.login, ctx.ip).await?;
        }
        let phc = hash_password(&admin.password).await?;
        let mut tx = self.begin().await?;
        bootstrap::lock_setup(&mut tx).await?;
        if app_core::repo::users::any_admin_exists(&mut *tx).await? {
            return Err(bootstrap::setup_completed());
        }
        if !bootstrap::consume_setup_token(&mut tx, setup_token).await? {
            let err = AppError::client(ErrorCode::InvalidSetupToken, "invalid setup token");
            let label = self.unknown_name_key(&admin.username)?;
            return Err(self
                .fail(
                    tx,
                    None,
                    Some(&label),
                    AttemptStep::Setup,
                    actions::SETUP_COMPLETED,
                    err,
                    None,
                    ctx,
                )
                .await?);
        }
        let user = bootstrap::insert_admin(&mut tx, &admin, &phc).await?;
        let issued = session::create(
            &mut tx,
            &self.config.sessions,
            user.id,
            SessionState::PendingTotpEnrolment,
            &[AuthMethod::SetupToken, AuthMethod::Password],
            ctx,
        )
        .await?;
        throttle::record_attempt(
            &mut tx,
            Some(&user.username),
            Some(user.id),
            ctx.ip,
            AttemptStep::Setup,
            true,
        )
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(
                Actor::user(user.id, &user.username),
                actions::SETUP_COMPLETED,
            )
            .target("user", user.id)
            .summary(serde_json::json!({ "via": "web", "username": user.username })),
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome {
            issued,
            second_factor_methods: Vec::new(),
        })
    }

    // --- login ----------------------------------------------------------------------------

    /// `POST /auth/login`: password step (rows 1–4, 6, 8, 10). Audit `auth.login.password`.
    pub async fn login_password(
        &self,
        username: &str,
        password: &str,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_LOGIN_PASSWORD;
        let username = username.trim();
        let mut tx = self.begin().await?;
        throttle::check_ip(&mut tx, &self.config.login, ctx.ip).await?;
        let user = if username.is_empty() || username.len() > 256 || username.contains('\0') {
            None
        } else {
            store::load_user_by_username(&mut tx, username, true).await?
        };
        let eligible = user.filter(|u| u.is_enabled() && u.is_local() && u.password_hash.is_some());
        let Some(u) = eligible else {
            // Unknown, disabled, deleted or non-local: a shadow password counter under a keyed
            // hash of the name, so the name locks and answers exactly like a real account.
            let label = self.unknown_name_key(username)?;
            let (count, locked_until) = store::shadow_lock_state(&mut tx, &label).await?;
            verify_dummy(password).await?;
            if let Err(e) = throttle::ensure_not_locked(locked_until, now()) {
                throttle::record_attempt(
                    &mut tx,
                    Some(&label),
                    None,
                    ctx.ip,
                    AttemptStep::Password,
                    false,
                )
                .await?;
                audit::record(
                    &mut *tx,
                    ctx,
                    &AuditEvent::new(Actor::anonymous(Some(label.clone())), action)
                        .outcome(AuditOutcome::Denied)
                        .summary(failure_summary(
                            action,
                            code_name(&e),
                            AttemptStep::Password,
                        )),
                )
                .await?;
                tx.commit().await?;
                return Err(e);
            }
            store::shadow_register_failure(&mut tx, &self.config.login, &label, count, now())
                .await?;
            return Err(self
                .fail(
                    tx,
                    None,
                    Some(&label),
                    AttemptStep::Password,
                    action,
                    invalid_credentials(),
                    None,
                    ctx,
                )
                .await?);
        };
        if u.user.locked_until.is_some_and(|t| t > now()) {
            // Same cost as every other answer of this endpoint; the real hash is not checked
            // while the password counter is locked.
            verify_dummy(password).await?;
            if let Err(e) = self
                .check_locked(
                    &mut tx,
                    &u,
                    Counter::Password,
                    AttemptStep::Password,
                    action,
                    ctx,
                )
                .await?
            {
                tx.commit().await?;
                return Err(e);
            }
        }
        let phc = u.password_hash.clone().unwrap_or_default();
        if !verify_password(password, &phc).await? {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    AttemptStep::Password,
                    action,
                    invalid_credentials(),
                    Some(Counter::Password),
                    ctx,
                )
                .await?);
        }
        // A factor lock (second-factor / re-auth failures) is reported only after a correct
        // password, so it reveals nothing to someone who does not know the password.
        if let Err(e) = self
            .check_locked(
                &mut tx,
                &u,
                Counter::Factor,
                AttemptStep::Password,
                action,
                ctx,
            )
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        if password::needs_rehash(&phc) {
            let new_phc = hash_password(password).await?;
            store::rehash_password(&mut tx, u.user.id, &new_phc).await?;
        }
        let (next, methods) = flow::next_state(&self.facts(&u), Step::Password);
        let issued = session::create(
            &mut tx,
            &self.config.sessions,
            u.user.id,
            next,
            &[AuthMethod::Password],
            ctx,
        )
        .await?;
        if methods.is_empty() {
            store::reset_failures(&mut tx, u.user.id).await?;
        }
        if next == SessionState::Full {
            store::record_login(&mut tx, u.user.id).await?;
        }
        throttle::record_attempt(
            &mut tx,
            Some(&u.user.username),
            Some(u.user.id),
            ctx.ip,
            AttemptStep::Password,
            true,
        )
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                action,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "next_state": state_name(next), "session_id": issued.session.id }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome {
            issued,
            second_factor_methods: methods,
        })
    }

    /// Verifies a TOTP code for `user_id` with replay protection; stores the used step.
    async fn check_totp(
        &self,
        tx: &mut Tx,
        user_id: Uuid,
        code: &str,
        confirm: bool,
    ) -> AppResult<bool> {
        let Some(row) = store::totp_row(tx, user_id).await? else {
            return Ok(false);
        };
        if !confirm && row.confirmed_at.is_none() {
            return Ok(false);
        }
        let seed = store::totp_seed(tx, &self.keyring, &row).await?;
        let last = row.last_used_step.and_then(|s| u64::try_from(s).ok());
        match totp::verify(&seed, code, unix_now(), last)? {
            Some(step) => store::use_totp_step(tx, user_id, step, confirm).await,
            None => Ok(false),
        }
    }

    /// Completes the second factor and moves the session on (PC, TE or `full`).
    async fn finish_second_factor(
        &self,
        mut tx: Tx,
        s: &Session,
        u: &AuthUser,
        method: AuthMethod,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let (step, action) = match method {
            AuthMethod::Totp => (AttemptStep::Totp, actions::AUTH_LOGIN_TOTP),
            AuthMethod::RecoveryCode => {
                (AttemptStep::RecoveryCode, actions::AUTH_LOGIN_RECOVERY_CODE)
            }
            _ => (AttemptStep::Passkey, actions::AUTH_LOGIN_PASSKEY),
        };
        let (next, _) = flow::next_state(&self.facts(u), Step::SecondFactor);
        let issued = self.advance(&mut tx, s, next, Some(method), true).await?;
        throttle::record_attempt(
            &mut tx,
            Some(&u.user.username),
            Some(u.user.id),
            ctx.ip,
            step,
            true,
        )
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                action,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "next_state": state_name(next), "session_id": s.id }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome {
            issued,
            second_factor_methods: Vec::new(),
        })
    }

    /// `POST /auth/login/totp`: requires `pending_second_factor` and an offered `totp` method.
    /// Audit `auth.login.totp`.
    pub async fn login_totp(
        &self,
        session: &Session,
        code: &str,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_LOGIN_TOTP;
        let step = AttemptStep::Totp;
        let (mut tx, s, u) = self
            .begin_step(session, SessionState::PendingSecondFactor, ctx)
            .await?;
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        let offered = flow::second_factor_methods(&self.facts(&u), first_factor(&s))
            .contains(&SecondFactorMethod::Totp);
        if !offered || !self.check_totp(&mut tx, u.user.id, code, false).await? {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    invalid_totp(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        }
        self.finish_second_factor(tx, &s, &u, AuthMethod::Totp, ctx)
            .await
    }

    /// `POST /auth/login/recovery-code`: requires `pending_second_factor` and an offered
    /// `recovery_code` method; consumes the code. Audit `auth.login.recovery_code`.
    pub async fn login_recovery_code(
        &self,
        session: &Session,
        code: &str,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_LOGIN_RECOVERY_CODE;
        let step = AttemptStep::RecoveryCode;
        let (mut tx, s, u) = self
            .begin_step(session, SessionState::PendingSecondFactor, ctx)
            .await?;
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        let offered = flow::second_factor_methods(&self.facts(&u), first_factor(&s))
            .contains(&SecondFactorMethod::RecoveryCode);
        if !offered || !store::consume_recovery_code(&mut tx, u.user.id, code).await? {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    invalid_recovery_code(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        }
        self.finish_second_factor(tx, &s, &u, AuthMethod::RecoveryCode, ctx)
            .await
    }

    /// `POST /auth/login/passkey/start`: second-factor challenge for a pending session, limited
    /// to the user's passkeys. `403 forbidden` for admins, `401 passkey_failed` without passkeys.
    pub async fn passkey_second_factor_start(
        &self,
        session: &Session,
    ) -> AppResult<PasskeyChallengeResponse> {
        require_state(session, &[SessionState::PendingSecondFactor])?;
        let mut tx = self.begin().await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &[SessionState::PendingSecondFactor])?;
        let u = store::load_user(&mut tx, s.user_id, false)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        if u.user.is_admin() {
            return Err(AppError::forbidden());
        }
        if !flow::second_factor_methods(&self.facts(&u), first_factor(&s))
            .contains(&SecondFactorMethod::Passkey)
        {
            return Err(passkey_failed());
        }
        let passkeys = store::user_passkeys(&mut tx, u.user.id).await?;
        let (options, state) = self.passkeys.start_authentication(&passkeys)?;
        let challenge_id = store::insert_challenge(
            &mut tx,
            ChallengePurpose::SecondFactor,
            Some(u.user.id),
            Some(s.id),
            None,
            &json_value(&state)?,
        )
        .await?;
        tx.commit().await?;
        Ok(PasskeyChallengeResponse {
            challenge_id,
            options: json_value(&options)?,
        })
    }

    /// `POST /auth/login/passkey/finish`. The challenge must have been issued to this session.
    /// `403 forbidden` for admins. Audit `auth.login.passkey`.
    pub async fn passkey_second_factor_finish(
        &self,
        session: &Session,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_LOGIN_PASSKEY;
        let step = AttemptStep::Passkey;
        let (mut tx, s, u) = self
            .begin_step(session, SessionState::PendingSecondFactor, ctx)
            .await?;
        if u.user.is_admin() {
            audit::record(
                &mut *tx,
                ctx,
                &store::auth_event(
                    u.actor(),
                    action,
                    u.user.id,
                    AuditOutcome::Denied,
                    serde_json::json!({ "reason": "forbidden", "step": step.as_str() }),
                ),
            )
            .await?;
            tx.commit().await?;
            return Err(AppError::forbidden());
        }
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        let challenge = store::take_challenge(
            &mut tx,
            challenge_id,
            ChallengePurpose::SecondFactor,
            Some(s.id),
        )
        .await?
        .filter(|c| !c.expired && c.session_id == Some(s.id) && c.user_id == Some(u.user.id));
        let offered = flow::second_factor_methods(&self.facts(&u), first_factor(&s))
            .contains(&SecondFactorMethod::Passkey);
        let verified = match (challenge, offered) {
            (Some(c), true) => {
                let state: PasskeyAuthentication = parse_state(c.state)?;
                serde_json::from_value::<PublicKeyCredential>(credential)
                    .ok()
                    .and_then(|cred| self.passkeys.finish_authentication(&cred, &state).ok())
            }
            _ => None,
        };
        let Some(result) = verified.filter(|r| r.user_verified()) else {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    passkey_failed(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        };
        store::passkey_used(&mut tx, u.user.id, &result).await?;
        self.finish_second_factor(tx, &s, &u, AuthMethod::Passkey, ctx)
            .await
    }

    /// `POST /auth/passkey/start`: passwordless (discoverable) challenge; no session needed.
    /// Every start is recorded per IP and capped (`LOGIN_IP_MAX_PASSKEY_STARTS` per
    /// `LOGIN_IP_WINDOW_SECS`, `429`), since an anonymous client could otherwise create
    /// challenge rows without limit.
    pub async fn passwordless_start(
        &self,
        ctx: &RequestContext,
    ) -> AppResult<PasskeyChallengeResponse> {
        let mut tx = self.begin().await?;
        throttle::check_ip(&mut tx, &self.config.login, ctx.ip).await?;
        throttle::check_passkey_starts(&mut tx, &self.config.login, ctx.ip).await?;
        throttle::record_attempt(
            &mut tx,
            None,
            None,
            ctx.ip,
            AttemptStep::PasswordlessStart,
            true,
        )
        .await?;
        let (options, state) = self.passkeys.start_discoverable()?;
        let challenge_id = store::insert_challenge(
            &mut tx,
            ChallengePurpose::Passwordless,
            None,
            None,
            None,
            &json_value(&state)?,
        )
        .await?;
        tx.commit().await?;
        Ok(PasskeyChallengeResponse {
            challenge_id,
            options: json_value(&options)?,
        })
    }

    /// `POST /auth/passkey/finish`: verifies the assertion and creates a session. Users get
    /// `full` (rows 5, 10); admins only replace their password and continue with TOTP or TOTP
    /// enrolment (rows 7, 9, 10). Audit `auth.login.passwordless`.
    pub async fn passwordless_finish(
        &self,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_LOGIN_PASSWORDLESS;
        let step = AttemptStep::Passwordless;
        let mut tx = self.begin().await?;
        throttle::check_ip(&mut tx, &self.config.login, ctx.ip).await?;
        let challenge =
            store::take_challenge(&mut tx, challenge_id, ChallengePurpose::Passwordless, None)
                .await?
                .filter(|c| !c.expired);
        let credential = serde_json::from_value::<PublicKeyCredential>(credential).ok();
        let identified = credential
            .as_ref()
            .and_then(|c| self.passkeys.identify_discoverable(c).ok());
        let user = match identified {
            Some((user_id, _)) => store::load_user(&mut tx, user_id, true)
                .await?
                .filter(AuthUser::is_enabled),
            None => None,
        };
        let stored = match (&user, &identified) {
            (Some(u), Some((_, cred_id))) => {
                store::passkey_by_credential(&mut tx, u.user.id, cred_id).await?
            }
            _ => None,
        };
        let (Some(challenge), Some(credential), Some(u), Some(stored)) =
            (challenge, credential, user, stored)
        else {
            return Err(self
                .fail(tx, None, None, step, action, passkey_failed(), None, ctx)
                .await?);
        };
        // The assertion is verified before any lock is consulted, so the lock state of a known
        // user handle is not revealed to someone without the credential. The password counter
        // (driven by anyone who knows the username) never blocks this strong proof.
        let state: DiscoverableAuthentication = parse_state(challenge.state)?;
        let result = self
            .passkeys
            .finish_discoverable(&credential, state, &stored)
            .ok()
            .filter(|r| r.user_verified());
        let Some(result) = result else {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    passkey_failed(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        };
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        store::passkey_used(&mut tx, u.user.id, &result).await?;
        let (next, methods) = flow::next_state(&self.facts(&u), Step::Passkey);
        let issued = session::create(
            &mut tx,
            &self.config.sessions,
            u.user.id,
            next,
            &[AuthMethod::Passkey],
            ctx,
        )
        .await?;
        if methods.is_empty() {
            store::reset_failures(&mut tx, u.user.id).await?;
        }
        if next == SessionState::Full {
            store::record_login(&mut tx, u.user.id).await?;
        }
        throttle::record_attempt(
            &mut tx,
            Some(&u.user.username),
            Some(u.user.id),
            ctx.ip,
            step,
            true,
        )
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                action,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "next_state": state_name(next), "session_id": issued.session.id }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome {
            issued,
            second_factor_methods: methods,
        })
    }

    // --- step-up re-authentication ---------------------------------------------------------

    async fn reauth_succeeded(
        &self,
        mut tx: Tx,
        s: &Session,
        u: &AuthUser,
        method: &'static str,
        step: AttemptStep,
        ctx: &RequestContext,
    ) -> AppResult<ReauthOutcome> {
        let issued = session::mark_reauthenticated(&mut tx, s.id).await?;
        store::reset_failures(&mut tx, u.user.id).await?;
        throttle::record_attempt(
            &mut tx,
            Some(&u.user.username),
            Some(u.user.id),
            ctx.ip,
            step,
            true,
        )
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                actions::AUTH_REAUTH,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "method": method, "session_id": s.id }),
            ),
        )
        .await?;
        tx.commit().await?;
        let reauthenticated_until = reauth_until(&issued.session);
        Ok(ReauthOutcome {
            issued,
            reauthenticated_until,
        })
    }

    /// `POST /auth/reauth` with the password or a TOTP code (replay-protected). Failures count
    /// toward the lockout; the session is not revoked by a failure. Audit `auth.reauth`.
    pub async fn reauth(
        &self,
        session: &Session,
        request: &ReauthRequest,
        ctx: &RequestContext,
    ) -> AppResult<ReauthOutcome> {
        let action = actions::AUTH_REAUTH;
        let (mut tx, s, u) = self.begin_step(session, SessionState::Full, ctx).await?;
        let (method, step) = match request {
            ReauthRequest::Password { .. } => ("password", AttemptStep::Password),
            ReauthRequest::Totp { .. } => ("totp", AttemptStep::Totp),
        };
        let available = match request {
            ReauthRequest::Password { .. } => u.is_local() && u.password_hash.is_some(),
            ReauthRequest::Totp { .. } => u.totp_confirmed,
        };
        if !available {
            return Err(method_not_available());
        }
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        let (ok, err) = match request {
            ReauthRequest::Password { password } => {
                let phc = u.password_hash.clone().unwrap_or_default();
                (
                    verify_password(password, &phc).await?,
                    invalid_credentials(),
                )
            }
            ReauthRequest::Totp { code } => (
                self.check_totp(&mut tx, u.user.id, code, false).await?,
                invalid_totp(),
            ),
        };
        if !ok {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    err,
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        }
        self.reauth_succeeded(tx, &s, &u, method, step, ctx).await
    }

    /// `POST /auth/reauth/passkey/start`: challenge bound to this `full` session, limited to the
    /// user's passkeys. `400 validation_failed` (`method` `not_available`) without passkeys.
    pub async fn reauth_passkey_start(
        &self,
        session: &Session,
        ctx: &RequestContext,
    ) -> AppResult<PasskeyChallengeResponse> {
        let (mut tx, s, u) = self.begin_step(session, SessionState::Full, ctx).await?;
        let passkeys = store::user_passkeys(&mut tx, u.user.id).await?;
        if passkeys.is_empty() {
            return Err(method_not_available());
        }
        let (options, state) = self.passkeys.start_authentication(&passkeys)?;
        let challenge_id = store::insert_challenge(
            &mut tx,
            ChallengePurpose::Reauth,
            Some(u.user.id),
            Some(s.id),
            None,
            &json_value(&state)?,
        )
        .await?;
        tx.commit().await?;
        Ok(PasskeyChallengeResponse {
            challenge_id,
            options: json_value(&options)?,
        })
    }

    /// `POST /auth/reauth/passkey/finish`: the challenge must belong to this session and the
    /// credential to its user. Audit `auth.reauth` (`{"method":"passkey"}`).
    pub async fn reauth_passkey_finish(
        &self,
        session: &Session,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> AppResult<ReauthOutcome> {
        let action = actions::AUTH_REAUTH;
        let step = AttemptStep::Passkey;
        let (mut tx, s, u) = self.begin_step(session, SessionState::Full, ctx).await?;
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        let challenge =
            store::take_challenge(&mut tx, challenge_id, ChallengePurpose::Reauth, Some(s.id))
                .await?
                .filter(|c| {
                    !c.expired && c.session_id == Some(s.id) && c.user_id == Some(u.user.id)
                });
        let verified = match challenge {
            Some(c) => {
                let state: PasskeyAuthentication = parse_state(c.state)?;
                serde_json::from_value::<PublicKeyCredential>(credential)
                    .ok()
                    .and_then(|cred| self.passkeys.finish_authentication(&cred, &state).ok())
            }
            None => None,
        };
        let Some(result) = verified.filter(|r| r.user_verified()) else {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    passkey_failed(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        };
        store::passkey_used(&mut tx, u.user.id, &result).await?;
        self.reauth_succeeded(tx, &s, &u, "passkey", step, ctx)
            .await
    }

    // --- own account ----------------------------------------------------------------------

    /// `POST /me/password`, allowed in `pending_password_change` and `full`. The current
    /// password is the proof (no step-up window needed). Revokes all other sessions, rotates the
    /// cookie, sets the re-authentication time, and moves a `pending_password_change` session to
    /// TE or `full`. Audit `auth.password.changed`.
    pub async fn change_password(
        &self,
        session: &Session,
        current_password: &str,
        new_password: &str,
        ctx: &RequestContext,
    ) -> AppResult<LoginOutcome> {
        let action = actions::AUTH_PASSWORD_CHANGED;
        let step = AttemptStep::Password;
        let allowed = [SessionState::PendingPasswordChange, SessionState::Full];
        require_state(session, &allowed)?;
        let mut tx = self.begin().await?;
        throttle::check_ip(&mut tx, &self.config.login, ctx.ip).await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &allowed)?;
        let u = store::load_user(&mut tx, s.user_id, true)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        let Some(phc) = u.password_hash.clone().filter(|_| u.is_local()) else {
            return Err(AppError::forbidden());
        };
        if let Err(e) = self
            .check_locked(&mut tx, &u, Counter::Factor, step, action, ctx)
            .await?
        {
            tx.commit().await?;
            return Err(e);
        }
        if !verify_password(current_password, &phc).await? {
            return Err(self
                .fail(
                    tx,
                    Some(&u.user),
                    None,
                    step,
                    action,
                    invalid_credentials(),
                    Some(Counter::Factor),
                    ctx,
                )
                .await?);
        }
        password::validate_policy(new_password, &u.user.username)?;
        let new_phc = hash_password(new_password).await?;
        store::upsert_password(&mut tx, u.user.id, &new_phc).await?;
        sqlx::query("UPDATE users SET password_change_required = false WHERE id = $1")
            .bind(u.user.id)
            .execute(&mut *tx)
            .await?;
        let revoked = session::revoke_all_for_user(&mut tx, u.user.id, Some(s.id)).await?;
        // Reaching `full` from the pending state, or re-marking a `full` session, sets the
        // re-authentication time: the current password was just proven.
        let issued = if s.state == SessionState::PendingPasswordChange {
            let (next, _) = flow::next_state(&self.facts(&u), Step::PasswordChange);
            self.advance(&mut tx, &s, next, None, false).await?
        } else {
            session::mark_reauthenticated(&mut tx, s.id).await?
        };
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                action,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({
                    "other_sessions_revoked": revoked,
                    "next_state": state_name(issued.session.state),
                }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(LoginOutcome {
            issued,
            second_factor_methods: Vec::new(),
        })
    }

    /// Voluntary TOTP enrolment (a `full` session) needs the step-up window: otherwise a stale
    /// or stolen session of a user without TOTP could enrol an attacker's authenticator, take
    /// the recovery codes and then pass `/auth/reauth` with it. The mandatory enrolment step
    /// (`pending_totp_enrolment`) follows a fresh login and is exempt.
    async fn require_reauth_if_full(&self, tx: &mut Tx, s: &Session) -> AppResult<()> {
        if s.state == SessionState::Full && !session::is_reauth_recent(tx, s.id).await? {
            return Err(reauth_required());
        }
        Ok(())
    }

    /// `POST /me/totp/enrol`, allowed in `pending_totp_enrolment` and (re-authenticated) `full`.
    /// Starts or restarts an unconfirmed enrolment (a restart deletes the previous unconfirmed
    /// credential and its secret). `403 reauthentication_required` for a `full` session outside
    /// the step-up window, `409 conflict` when TOTP is already confirmed.
    pub async fn totp_enrol_start(&self, session: &Session) -> AppResult<TotpEnrolStartResponse> {
        let allowed = [SessionState::PendingTotpEnrolment, SessionState::Full];
        require_state(session, &allowed)?;
        let mut tx = self.begin().await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &allowed)?;
        self.require_reauth_if_full(&mut tx, &s).await?;
        let u = store::load_user(&mut tx, s.user_id, true)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        if u.totp_confirmed {
            return Err(AppError::conflict("TOTP is already enabled"));
        }
        credentials::delete_totp(&mut tx, u.user.id).await?;
        let seed = totp::generate_seed()?;
        store::insert_totp(&mut tx, &self.keyring, u.user.id, &seed).await?;
        let issuer = self.config.totp_issuer.clone();
        let account_name = u.user.username.clone();
        let response = TotpEnrolStartResponse {
            secret_base32: totp::seed_base32(&seed),
            otpauth_uri: totp::otpauth_uri(&seed, &issuer, &account_name)?,
            issuer,
            account_name,
            digits: totp::DIGITS,
            period_seconds: totp::PERIOD_SECONDS as u32,
            algorithm: "SHA1".into(),
        };
        tx.commit().await?;
        Ok(response)
    }

    /// `POST /me/totp/verify`: confirms the pending TOTP, generates recovery codes, and upgrades
    /// a `pending_totp_enrolment` session to `full` (a `full` session only gets a new token; a
    /// voluntary enrolment does not count as a step-up proof, and needs the step-up window like
    /// the start). `409 conflict` without a pending enrolment. Audit `auth.totp.enrolled`.
    pub async fn totp_enrol_verify(
        &self,
        session: &Session,
        code: &str,
        ctx: &RequestContext,
    ) -> AppResult<(Vec<String>, LoginOutcome)> {
        let allowed = [SessionState::PendingTotpEnrolment, SessionState::Full];
        require_state(session, &allowed)?;
        let mut tx = self.begin().await?;
        let s = session::lock_live(&mut tx, session.id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        require_state(&s, &allowed)?;
        self.require_reauth_if_full(&mut tx, &s).await?;
        let u = store::load_user(&mut tx, s.user_id, true)
            .await?
            .filter(AuthUser::is_enabled)
            .ok_or_else(AppError::unauthenticated)?;
        let pending = store::totp_row(&mut tx, u.user.id)
            .await?
            .filter(|r| r.confirmed_at.is_none());
        if pending.is_none() {
            return Err(AppError::conflict("no pending TOTP enrolment"));
        }
        if !self.check_totp(&mut tx, u.user.id, code, true).await? {
            // Audited, but not counted toward the lockout: the client already holds this seed,
            // so guessing its codes gains nothing.
            let err = invalid_totp();
            audit::record(
                &mut *tx,
                ctx,
                &store::auth_event(
                    u.actor(),
                    actions::AUTH_TOTP_ENROLLED,
                    u.user.id,
                    AuditOutcome::Failure,
                    serde_json::json!({ "reason": code_name(&err) }),
                ),
            )
            .await?;
            tx.commit().await?;
            return Err(err);
        }
        let codes = store::replace_recovery_codes(&mut tx, u.user.id).await?;
        let issued = if s.state == SessionState::PendingTotpEnrolment {
            self.advance(
                &mut tx,
                &s,
                SessionState::Full,
                Some(AuthMethod::Totp),
                true,
            )
            .await?
        } else {
            session::transition(
                &mut tx,
                &self.config.sessions,
                s.id,
                SessionState::Full,
                None,
            )
            .await?
        };
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                actions::AUTH_TOTP_ENROLLED,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "recovery_codes": codes.len() }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok((
            codes,
            LoginOutcome {
                issued,
                second_factor_methods: Vec::new(),
            },
        ))
    }

    /// `POST /me/totp/disable` (user+reauth): deletes the TOTP credential, its secret and all
    /// recovery codes. `403 forbidden` for admins and when MFA is required for users,
    /// `409 conflict` when TOTP is not enabled. Audit `auth.totp.disabled`.
    pub async fn totp_disable(&self, session: &Session, ctx: &RequestContext) -> AppResult<()> {
        let (mut tx, _s, u) = self.begin_sensitive(session).await?;
        if u.user.is_admin() || self.config.mfa_required_for_users {
            return Err(AppError::forbidden());
        }
        if !u.totp_confirmed {
            return Err(AppError::conflict("TOTP is not enabled"));
        }
        credentials::delete_totp_and_recovery_codes(&mut tx, u.user.id).await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                actions::AUTH_TOTP_DISABLED,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({}),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// `GET /me/recovery-codes`.
    pub async fn recovery_codes_status(&self, user_id: Uuid) -> AppResult<RecoveryCodesStatus> {
        let (remaining, generated_at): (i64, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE used_at IS NULL), max(created_at)
             FROM recovery_codes WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(RecoveryCodesStatus {
            remaining: u32::try_from(remaining).unwrap_or(u32::MAX),
            generated_at,
        })
    }

    /// `POST /me/recovery-codes/regenerate` (user+reauth): replaces the set. `409 conflict` when
    /// TOTP is not enabled. Audit `auth.recovery_codes.regenerated`.
    pub async fn regenerate_recovery_codes(
        &self,
        session: &Session,
        ctx: &RequestContext,
    ) -> AppResult<Vec<String>> {
        let (mut tx, _s, u) = self.begin_sensitive(session).await?;
        if !u.totp_confirmed {
            return Err(AppError::conflict("TOTP is not enabled"));
        }
        let codes = store::replace_recovery_codes(&mut tx, u.user.id).await?;
        audit::record(
            &mut *tx,
            ctx,
            &store::auth_event(
                u.actor(),
                actions::AUTH_RECOVERY_CODES_REGENERATED,
                u.user.id,
                AuditOutcome::Success,
                serde_json::json!({ "count": codes.len() }),
            ),
        )
        .await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// `POST /me/passkeys/register/start` (user+reauth): creation challenge bound to this
    /// session, existing credentials excluded, user verification required.
    pub async fn passkey_register_start(
        &self,
        session: &Session,
        name: &str,
    ) -> AppResult<PasskeyChallengeResponse> {
        let name = passkey_name(name)?;
        let (mut tx, s, u) = self.begin_sensitive(session).await?;
        let exclude = store::user_passkeys(&mut tx, u.user.id)
            .await?
            .iter()
            .map(|p| p.cred_id().clone())
            .collect();
        let (options, state) = self.passkeys.start_registration(
            u.user.id,
            &u.user.username,
            &u.user.display_name,
            exclude,
        )?;
        let challenge_id = store::insert_challenge(
            &mut tx,
            ChallengePurpose::Register,
            Some(u.user.id),
            Some(s.id),
            Some(&name),
            &json_value(&state)?,
        )
        .await?;
        tx.commit().await?;
        Ok(PasskeyChallengeResponse {
            challenge_id,
            options: json_value(&options)?,
        })
    }

    /// `POST /me/passkeys/register/finish`: only accepts a challenge issued to this session
    /// (the step-up check happened at `start`). The challenge is consumed even when verification
    /// fails. `401 passkey_failed`, `409 conflict` (already registered). Audit
    /// `auth.passkey.registered`.
    pub async fn passkey_register_finish(
        &self,
        session: &Session,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> AppResult<PasskeyDto> {
        let (mut tx, s, u) = self.begin_full(session).await?;
        let challenge = store::take_challenge(
            &mut tx,
            challenge_id,
            ChallengePurpose::Register,
            Some(s.id),
        )
        .await?
        .filter(|c| !c.expired && c.session_id == Some(s.id) && c.user_id == Some(u.user.id));
        let registered = match challenge {
            Some(c) => {
                let state: PasskeyRegistration = parse_state(c.state)?;
                serde_json::from_value::<RegisterPublicKeyCredential>(credential)
                    .ok()
                    .and_then(|cred| self.passkeys.finish_registration(&cred, &state).ok())
                    .map(|pk| (pk, c.label.unwrap_or_else(|| "Passkey".into())))
            }
            None => None,
        };
        let Some((passkey, name)) = registered else {
            // Commit the consumed challenge: it is single use.
            tx.commit().await?;
            return Err(passkey_failed());
        };
        let dto = store::insert_passkey(&mut tx, u.user.id, &name, &passkey).await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(u.actor(), actions::AUTH_PASSKEY_REGISTERED)
                .target("passkey", dto.id)
                .summary(serde_json::json!({ "name": dto.name, "backed_up": dto.backed_up })),
        )
        .await?;
        tx.commit().await?;
        Ok(dto)
    }

    /// `GET /me/passkeys`.
    pub async fn list_passkeys(&self, user_id: Uuid) -> AppResult<Vec<PasskeyDto>> {
        store::list_passkeys(&self.pool, user_id).await
    }

    /// `PATCH /me/passkeys/{id}` (user+reauth). `404` for another user's passkey. Audit
    /// `auth.passkey.renamed`.
    pub async fn rename_passkey(
        &self,
        session: &Session,
        id: Uuid,
        name: &str,
        ctx: &RequestContext,
    ) -> AppResult<PasskeyDto> {
        let name = passkey_name(name)?;
        let (mut tx, _s, u) = self.begin_sensitive(session).await?;
        let (old, dto) = store::rename_passkey(&mut tx, u.user.id, id, &name)
            .await?
            .ok_or_else(AppError::not_found)?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(u.actor(), actions::AUTH_PASSKEY_RENAMED)
                .target("passkey", id)
                .summary(
                    serde_json::json!({ "before": { "name": old }, "after": { "name": dto.name } }),
                ),
        )
        .await?;
        tx.commit().await?;
        Ok(dto)
    }

    /// `DELETE /me/passkeys/{id}` (user+reauth). `404` for another user's passkey. Audit
    /// `auth.passkey.deleted`.
    pub async fn delete_passkey(
        &self,
        session: &Session,
        id: Uuid,
        ctx: &RequestContext,
    ) -> AppResult<()> {
        let (mut tx, _s, u) = self.begin_sensitive(session).await?;
        let name = store::delete_passkey(&mut tx, u.user.id, id)
            .await?
            .ok_or_else(AppError::not_found)?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(u.actor(), actions::AUTH_PASSKEY_DELETED)
                .target("passkey", id)
                .summary(serde_json::json!({ "name": name })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // --- admin actions on other accounts ---------------------------------------------------

    /// `POST /users/{id}/reset-password` (admin+reauth, not for oneself, not for the bootstrap
    /// admin — `409 bootstrap_admin_protected`; that account is recovered with `scanctl`): sets a
    /// new password, `password_change_required = true`, revokes the user's sessions. Audit
    /// `user.password.reset`.
    pub async fn admin_reset_password(
        &self,
        actor: &Session,
        user_id: Uuid,
        new_password: &str,
        ctx: &RequestContext,
    ) -> AppResult<()> {
        let (mut tx, admin, target) = self.begin_admin(actor, user_id, true).await?;
        if target.user.is_bootstrap_admin {
            return Err(AppError::bootstrap_admin_protected());
        }
        if !target.is_local() {
            return Err(AppError::conflict("the account has no local password"));
        }
        password::validate_policy(new_password, &target.user.username)?;
        let phc = hash_password(new_password).await?;
        store::upsert_password(&mut tx, target.user.id, &phc).await?;
        sqlx::query("UPDATE users SET password_change_required = true WHERE id = $1")
            .bind(target.user.id)
            .execute(&mut *tx)
            .await?;
        let revoked = session::revoke_all_for_user(&mut tx, target.user.id, None).await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(admin.actor(), actions::USER_PASSWORD_RESET)
                .target("user", target.user.id)
                .summary(serde_json::json!({
                    "username": target.user.username,
                    "sessions_revoked": revoked,
                })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// `POST /users/{id}/reset-mfa` (admin+reauth, not for oneself, not for the bootstrap admin —
    /// `409 bootstrap_admin_protected`, use `scanctl user reset-mfa`): removes TOTP (with its
    /// secret), recovery codes, passkeys and pending challenges; revokes sessions. `409
    /// last_admin` when the target is the only active admin. Audit `user.mfa.reset`.
    pub async fn admin_reset_mfa(
        &self,
        actor: &Session,
        user_id: Uuid,
        ctx: &RequestContext,
    ) -> AppResult<()> {
        let (mut tx, admin, target) = self.begin_admin(actor, user_id, true).await?;
        if target.user.is_bootstrap_admin {
            return Err(AppError::bootstrap_admin_protected());
        }
        app_core::repo::users::ensure_not_last_active_admin(&mut tx, target.user.id).await?;
        let removed = credentials::delete_mfa(&mut tx, target.user.id).await?;
        let revoked = session::revoke_all_for_user(&mut tx, target.user.id, None).await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(admin.actor(), actions::USER_MFA_RESET)
                .target("user", target.user.id)
                .summary(serde_json::json!({
                    "username": target.user.username,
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

    /// `POST /users/{id}/unlock` (admin): clears both lockout counters. Audit `user.unlocked`.
    pub async fn admin_unlock(
        &self,
        actor: &Session,
        user_id: Uuid,
        ctx: &RequestContext,
    ) -> AppResult<()> {
        let (mut tx, admin, target) = self.begin_admin(actor, user_id, false).await?;
        sqlx::query(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL,
                              factor_failed_count = 0, factor_locked_until = NULL
             WHERE id = $1",
        )
        .bind(target.user.id)
        .execute(&mut *tx)
        .await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(admin.actor(), actions::USER_UNLOCKED)
                .target("user", target.user.id)
                .summary(serde_json::json!({
                    "username": target.user.username,
                    "failed_login_count": target.user.failed_login_count,
                    "factor_failed_count": target.user.factor_failed_count,
                })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Hashes and stores the initial password of a user created by an admin (call it in the
    /// same transaction as the user insert). Checks the password policy.
    pub async fn set_initial_password(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        password: &str,
    ) -> AppResult<()> {
        let username: Option<String> =
            sqlx::query_scalar("SELECT username FROM users WHERE id = $1 AND deleted_at IS NULL")
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await?;
        let username = username.ok_or_else(AppError::not_found)?;
        password::validate_policy(password, &username)?;
        let phc = hash_password(password).await?;
        store::upsert_password(conn, user_id, &phc).await
    }
}
