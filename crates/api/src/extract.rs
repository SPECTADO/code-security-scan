//! Request extractors: JSON/query/path with envelope errors, client context, and the session
//! guards that implement authentication. Authorisation on projects lives in [`crate::rbac`].
//!
//! Guard summary (use exactly one per handler):
//! | extractor              | accepts session states                          |
//! |------------------------|-------------------------------------------------|
//! | [`AnySession`]         | any (pending or full)                           |
//! | [`SecondFactorSession`]| `pending_second_factor`                         |
//! | [`PasswordChangeSession`] | `pending_password_change`, `full`            |
//! | [`EnrolmentSession`]   | `pending_totp_enrolment`, `full` (+ step-up for `full`, checked in the auth service) |
//! | [`FullSession`]        | `full`                                          |
//! | [`AdminSession`]       | `full` + global role admin                      |
//! | [`RecentAuthSession`]  | `full` + re-authenticated within 10 min         |
//! | [`RecentAuthAdminSession`] | `full` + admin + re-authenticated within 10 min |
//!
//! Step-up re-authentication (ADR 0012): sensitive actions require that the session was
//! re-authenticated (or reached `full`) within [`api_types::auth::REAUTH_WINDOW_SECS`]. Endpoints
//! that are always sensitive use [`RecentAuthSession`] / [`RecentAuthAdminSession`]; endpoints that
//! are sensitive only for some inputs (e.g. `PATCH /users/{id}` with a role change) take
//! [`FullSession`] / [`AdminSession`] and call [`Authenticated::require_recent_auth`] before any
//! write. Otherwise the answer is `403 reauthentication_required`.

use std::net::{IpAddr, SocketAddr};

use api_types::auth::SessionState;
use api_types::{ErrorCode, GlobalRole};
use app_core::repo::users::UserRow;
use app_core::{AppError, RequestContext};
use auth::Session;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts};
use axum::http::request::Parts;
use axum_extra::extract::cookie::CookieJar;

use crate::error::ApiError;
use crate::state::AppState;

/// `Json<T>` whose rejection is the error envelope. Strings containing U+0000 are refused with
/// `400 bad_request` before deserialisation: PostgreSQL cannot store NUL in `text`, so it would
/// otherwise surface as a `500` (e.g. a NUL in the public login's username).
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let axum::Json(value) = axum::Json::<serde_json::Value>::from_request(req, state).await?;
        if json_has_nul(&value) {
            return Err(nul_rejected());
        }
        serde_json::from_value(value)
            .map(ApiJson)
            .map_err(|e| ApiError::code(ErrorCode::BadRequest, format!("invalid JSON body: {e}")))
    }
}

fn nul_rejected() -> ApiError {
    ApiError::code(
        ErrorCode::BadRequest,
        "NUL characters are not allowed in text fields",
    )
}

/// `true` when any string (or object key) in `v` contains U+0000.
fn json_has_nul(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(a) => a.iter().any(json_has_nul),
        serde_json::Value::Object(o) => o.iter().any(|(k, v)| k.contains('\0') || json_has_nul(v)),
        _ => false,
    }
}

impl<T: serde::Serialize> axum::response::IntoResponse for ApiJson<T> {
    fn into_response(self) -> axum::response::Response {
        axum::Json(self.0).into_response()
    }
}

/// `Query<T>` whose rejection is the error envelope. A NUL (`%00`) anywhere in the decoded
/// query is refused with `400 bad_request` (see [`ApiJson`]).
pub struct ApiQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let query = parts.uri.query().unwrap_or_default();
        if url::form_urlencoded::parse(query.as_bytes())
            .any(|(k, v)| k.contains('\0') || v.contains('\0'))
        {
            return Err(nul_rejected());
        }
        let axum::extract::Query(v) =
            axum::extract::Query::<T>::from_request_parts(parts, state).await?;
        Ok(Self(v))
    }
}

/// `Path<T>` whose rejection is `404 not_found`.
#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ApiError))]
pub struct ApiPath<T>(pub T);

/// Client metadata for audit and throttling.
pub struct ClientContext(pub RequestContext);

impl FromRequestParts<AppState> for ClientContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let forwarded = if state.config.trust_proxy_headers {
            // The bundled reverse proxy appends the real client address as the last entry.
            parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
        } else {
            None
        };
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        Ok(Self(RequestContext {
            ip: forwarded.or(peer),
            user_agent: header("user-agent").map(|ua| ua.chars().take(512).collect()),
            // Already sanitised by `middleware::sanitise_request_id`; bounded here as well.
            request_id: header("x-request-id")
                .map(|id| id.chars().take(crate::middleware::REQUEST_ID_MAX).collect()),
        }))
    }
}

/// An authenticated request: the session and its (non-deleted, enabled) user.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub session: Session,
    pub user: UserRow,
    /// Parsed `user.role`, re-read from the database on every request.
    pub role: GlobalRole,
}

impl Authenticated {
    pub fn is_admin(&self) -> bool {
        self.role == GlobalRole::Admin
    }

    /// Fails with `403 reauthentication_required` unless the session is `full` and was
    /// re-authenticated within [`api_types::auth::REAUTH_WINDOW_SECS`].
    ///
    /// Source of truth is the nullable column `sessions.reauthenticated_at`, which the auth service
    /// sets to `now()` when a session reaches `full` and on every successful
    /// `POST /auth/reauth` / `POST /auth/reauth/passkey/finish`. It is read fresh from the
    /// database (not from the cached [`Session`]) so a re-authentication in a parallel request is
    /// seen immediately.
    pub async fn require_recent_auth(&self, state: &AppState) -> Result<(), ApiError> {
        if self.session.state != SessionState::Full {
            return Err(pending_error(self.session.state));
        }
        let at: Option<Option<time::OffsetDateTime>> = sqlx::query_scalar(
            "SELECT reauthenticated_at FROM sessions WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(self.session.id)
        .fetch_optional(&state.pool)
        .await?;
        let at = at.ok_or_else(|| ApiError(AppError::unauthenticated()))?;
        if reauth_is_recent(at, time::OffsetDateTime::now_utc()) {
            Ok(())
        } else {
            Err(ApiError::code(
                ErrorCode::ReauthenticationRequired,
                "this action requires a recent re-authentication",
            ))
        }
    }

    pub fn actor(&self) -> app_core::audit::Actor {
        app_core::audit::Actor::user(self.user.id, self.user.username.clone())
    }
}

async fn authenticate(parts: &mut Parts, state: &AppState) -> Result<Authenticated, ApiError> {
    if let Some(a) = parts.extensions.get::<Authenticated>() {
        return Ok(a.clone());
    }
    let jar = CookieJar::from_headers(&parts.headers);
    let token = jar
        .get(state.config.session_cookie_name())
        .map(|c| c.value().to_owned())
        .ok_or_else(|| ApiError(AppError::unauthenticated()))?;
    let session = state
        .auth
        .resolve_session(&token)
        .await?
        .ok_or_else(|| ApiError(AppError::unauthenticated()))?;
    let user = app_core::repo::users::find_by_id(&state.pool, session.user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(|| ApiError(AppError::unauthenticated()))?;
    let role = app_core::repo::role_from_db(&user.role)?;
    let a = Authenticated {
        session,
        user,
        role,
    };
    parts.extensions.insert(a.clone());
    Ok(a)
}

fn pending_error(state: SessionState) -> ApiError {
    let code = match state {
        SessionState::PendingSecondFactor => ErrorCode::SecondFactorRequired,
        SessionState::PendingTotpEnrolment => ErrorCode::TotpEnrolmentRequired,
        SessionState::PendingPasswordChange => ErrorCode::PasswordChangeRequired,
        SessionState::Full => ErrorCode::Forbidden,
    };
    ApiError::code(code, "the session must complete another login step first")
}

macro_rules! session_guard {
    ($(#[$doc:meta])* $name:ident, |$s:ident| $allowed:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name(pub Authenticated);

        impl FromRequestParts<AppState> for $name {
            type Rejection = ApiError;

            async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
                let a = authenticate(parts, state).await?;
                let $s = a.session.state;
                if $allowed { Ok(Self(a)) } else { Err(pending_error($s)) }
            }
        }
    };
}

session_guard!(
    /// Any live session, pending or full.
    AnySession, |_s| true
);
session_guard!(
    /// Only sessions waiting for the second factor.
    SecondFactorSession, |s| s == SessionState::PendingSecondFactor
);
session_guard!(
    /// Sessions that must change the password, or full sessions.
    PasswordChangeSession, |s| matches!(s, SessionState::PendingPasswordChange | SessionState::Full)
);
session_guard!(
    /// Sessions that must enrol TOTP, or full sessions.
    EnrolmentSession, |s| matches!(s, SessionState::PendingTotpEnrolment | SessionState::Full)
);
session_guard!(
    /// Fully authenticated sessions.
    FullSession, |s| s == SessionState::Full
);

/// Full session of a global admin.
#[derive(Debug, Clone)]
pub struct AdminSession(pub Authenticated);

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let FullSession(a) = FullSession::from_request_parts(parts, state).await?;
        if a.is_admin() {
            Ok(Self(a))
        } else {
            Err(ApiError(AppError::forbidden()))
        }
    }
}

/// Pure step-up window check: `true` when `reauthenticated_at` lies within the last
/// [`api_types::auth::REAUTH_WINDOW_SECS`] seconds before `now` (a timestamp in the future, e.g.
/// from clock skew between replicas, is not accepted).
pub fn reauth_is_recent(
    reauthenticated_at: Option<time::OffsetDateTime>,
    now: time::OffsetDateTime,
) -> bool {
    let window = time::Duration::seconds(api_types::auth::REAUTH_WINDOW_SECS as i64);
    match reauthenticated_at {
        Some(at) => at <= now && now - at <= window,
        None => false,
    }
}

/// Full session re-authenticated within the step-up window (ADR 0012). Use for endpoints that
/// are always sensitive for any role (passkey register/rename/delete, TOTP disable, recovery-code
/// regenerate).
#[derive(Debug, Clone)]
pub struct RecentAuthSession(pub Authenticated);

impl FromRequestParts<AppState> for RecentAuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let FullSession(a) = FullSession::from_request_parts(parts, state).await?;
        a.require_recent_auth(state).await?;
        Ok(Self(a))
    }
}

/// Admin full session re-authenticated within the step-up window (ADR 0012). Use for admin
/// endpoints that are always sensitive (reset-password, reset-mfa, deleting a GitHub credential).
/// The role check runs first, so non-admins get `403 forbidden`, not
/// `403 reauthentication_required`.
#[derive(Debug, Clone)]
pub struct RecentAuthAdminSession(pub Authenticated);

impl FromRequestParts<AppState> for RecentAuthAdminSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let AdminSession(a) = AdminSession::from_request_parts(parts, state).await?;
        a.require_recent_auth(state).await?;
        Ok(Self(a))
    }
}

#[cfg(test)]
mod tests {
    use super::reauth_is_recent;
    use time::macros::datetime;

    #[test]
    fn reauth_window_is_ten_minutes() {
        let now = datetime!(2026-12-18 10:10:00 UTC);
        assert!(!reauth_is_recent(None, now));
        assert!(reauth_is_recent(Some(now), now));
        assert!(reauth_is_recent(
            Some(datetime!(2026-12-18 10:00:00 UTC)),
            now
        ));
        assert!(!reauth_is_recent(
            Some(datetime!(2026-12-18 09:59:59 UTC)),
            now
        ));
        assert!(!reauth_is_recent(
            Some(datetime!(2026-12-18 10:10:01 UTC)),
            now
        ));
    }
}
