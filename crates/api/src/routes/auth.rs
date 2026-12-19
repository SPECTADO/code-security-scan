//! Login state machine endpoints. See `docs/api/stage1.md` § Login.

use api_types::OkResponse;
use api_types::auth::{
    LoginResponse, PasskeyChallengeResponse, PasskeyFinishRequest, PasswordLoginRequest,
    ReauthRequest, ReauthResponse, RecoveryCodeLoginRequest, SessionState, TotpLoginRequest,
};
use app_core::AppError;
use auth::service::{LoginOutcome, ReauthOutcome};
use axum::Json;
use axum::extract::State;
use axum_extra::extract::cookie::CookieJar;

use crate::error::ApiResult;
use crate::extract::{AnySession, ApiJson, ClientContext, FullSession, SecondFactorSession};
use crate::state::{AppState, Audience};
use crate::{dto, routes};

/// Sets the (rotated) cookie and builds the [`LoginResponse`]; loads `me` for full sessions.
pub(crate) async fn login_reply(
    state: &AppState,
    jar: CookieJar,
    outcome: LoginOutcome,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let session = &outcome.issued.session;
    let me = if session.state == SessionState::Full {
        let user = app_core::repo::users::get_with_credentials(&state.pool, session.user_id)
            .await?
            .ok_or_else(AppError::unauthenticated)?;
        Some(dto::me(&user, session)?)
    } else {
        None
    };
    let jar = routes::set_session_cookie(jar, state, &outcome.issued.token.value);
    Ok((
        jar,
        Json(dto::login_response(
            session,
            outcome.second_factor_methods,
            me,
        )),
    ))
}

/// `POST /auth/login` (public).
pub async fn login_password(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    jar: CookieJar,
    ApiJson(req): ApiJson<PasswordLoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let outcome = state
        .auth
        .login_password(&req.username, &req.password, &ctx)
        .await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /auth/login/totp` (pending_second_factor).
pub async fn login_totp(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    SecondFactorSession(who): SecondFactorSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<TotpLoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let outcome = state.auth.login_totp(&who.session, &req.code, &ctx).await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /auth/login/recovery-code` (pending_second_factor).
pub async fn login_recovery_code(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    SecondFactorSession(who): SecondFactorSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<RecoveryCodeLoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let outcome = state
        .auth
        .login_recovery_code(&who.session, &req.code, &ctx)
        .await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /auth/login/passkey/start` (pending_second_factor).
pub async fn login_passkey_start(
    State(state): State<AppState>,
    SecondFactorSession(who): SecondFactorSession,
) -> ApiResult<Json<PasskeyChallengeResponse>> {
    Ok(Json(
        state.auth.passkey_second_factor_start(&who.session).await?,
    ))
}

/// `POST /auth/login/passkey/finish` (pending_second_factor).
pub async fn login_passkey_finish(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    SecondFactorSession(who): SecondFactorSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<PasskeyFinishRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let outcome = state
        .auth
        .passkey_second_factor_finish(&who.session, req.challenge_id, req.credential, &ctx)
        .await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /auth/passkey/start` (public) — passwordless.
pub async fn passwordless_start(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
) -> ApiResult<Json<PasskeyChallengeResponse>> {
    Ok(Json(state.auth.passwordless_start(&ctx).await?))
}

/// `POST /auth/passkey/finish` (public) — passwordless.
pub async fn passwordless_finish(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    jar: CookieJar,
    ApiJson(req): ApiJson<PasskeyFinishRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let outcome = state
        .auth
        .passwordless_finish(req.challenge_id, req.credential, &ctx)
        .await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /auth/logout` (any session). Always clears the cookie.
pub async fn logout(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    AnySession(who): AnySession,
    jar: CookieJar,
) -> ApiResult<(CookieJar, Json<OkResponse>)> {
    state.auth.logout(&who.session, &ctx).await?;
    // Ends this session's WebSockets at once (they re-validate on own `session.revoked`).
    state.publish(
        Audience::User(who.user.id),
        "session.revoked",
        serde_json::json!({ "session_id": who.session.id, "reason": "logout" }),
    );
    Ok((
        routes::clear_session_cookie(jar, &state),
        Json(OkResponse::OK),
    ))
}

/// Sets the rotated cookie, tells the session's open sockets the new step-up window
/// (`session.reauthenticated`, audience: this session only) and builds the [`ReauthResponse`].
fn reauth_reply(
    state: &AppState,
    jar: CookieJar,
    outcome: ReauthOutcome,
) -> (CookieJar, Json<ReauthResponse>) {
    let session_id = outcome.issued.session.id;
    state.publish(
        Audience::Session(session_id),
        "session.reauthenticated",
        serde_json::json!({
            "session_id": session_id,
            "reauthenticated_until": outcome
                .reauthenticated_until
                .format(&time::format_description::well_known::Rfc3339)
                .ok(),
        }),
    );
    let jar = routes::set_session_cookie(jar, state, &outcome.issued.token.value);
    (
        jar,
        Json(ReauthResponse {
            reauthenticated_until: outcome.reauthenticated_until,
        }),
    )
}

/// `POST /auth/reauth` (full session) — step-up with the password or a TOTP code.
pub async fn reauth(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<ReauthRequest>,
) -> ApiResult<(CookieJar, Json<ReauthResponse>)> {
    let outcome = state.auth.reauth(&who.session, &req, &ctx).await?;
    Ok(reauth_reply(&state, jar, outcome))
}

/// `POST /auth/reauth/passkey/start` (full session).
pub async fn reauth_passkey_start(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
) -> ApiResult<Json<PasskeyChallengeResponse>> {
    Ok(Json(
        state.auth.reauth_passkey_start(&who.session, &ctx).await?,
    ))
}

/// `POST /auth/reauth/passkey/finish` (full session).
pub async fn reauth_passkey_finish(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<PasskeyFinishRequest>,
) -> ApiResult<(CookieJar, Json<ReauthResponse>)> {
    let outcome = state
        .auth
        .reauth_passkey_finish(&who.session, req.challenge_id, req.credential, &ctx)
        .await?;
    Ok(reauth_reply(&state, jar, outcome))
}
