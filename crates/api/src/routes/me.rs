//! The REST part of the own account: the session bootstrap and the steps that rotate the
//! cookie or advance a pending session. Everything else is a WebSocket method
//! ([`crate::ops::me`], `docs/api/ws-protocol.md`).

use api_types::NoParams;
use api_types::auth::LoginResponse;
use api_types::me::{
    ChangePasswordRequest, MeResponse, TotpEnrolStartResponse, TotpVerifyRequest,
    TotpVerifyResponse,
};
use axum::Json;
use axum::extract::State;
use axum_extra::extract::cookie::CookieJar;

use crate::error::ApiResult;
use crate::extract::{AnySession, ApiJson, ClientContext, EnrolmentSession, PasswordChangeSession};
use crate::ops;
use crate::routes::auth::login_reply;
use crate::state::AppState;

/// `GET /me` (any session) — the session bootstrap: also answers pending sessions, which cannot
/// open the WebSocket, so the UI can route to the next login step.
pub async fn get_me(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    AnySession(who): AnySession,
) -> ApiResult<Json<MeResponse>> {
    Ok(Json(ops::me::get(&state, &who, &ctx, NoParams {}).await?))
}

/// `POST /me/password` (pending_password_change or full).
pub async fn change_password(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    PasswordChangeSession(who): PasswordChangeSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    auth::password::validate_policy(&req.new_password, &who.user.username)?;
    let outcome = state
        .auth
        .change_password(&who.session, &req.current_password, &req.new_password, &ctx)
        .await?;
    login_reply(&state, jar, outcome).await
}

/// `POST /me/totp/enrol` (pending_totp_enrolment, or full + step-up window: checked by the
/// auth service).
pub async fn totp_enrol(
    State(state): State<AppState>,
    EnrolmentSession(who): EnrolmentSession,
) -> ApiResult<Json<TotpEnrolStartResponse>> {
    Ok(Json(state.auth.totp_enrol_start(&who.session).await?))
}

/// `POST /me/totp/verify` (pending_totp_enrolment, or full + step-up window: checked by the
/// auth service).
pub async fn totp_verify(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    EnrolmentSession(who): EnrolmentSession,
    jar: CookieJar,
    ApiJson(req): ApiJson<TotpVerifyRequest>,
) -> ApiResult<(CookieJar, Json<TotpVerifyResponse>)> {
    let (codes, outcome) = state
        .auth
        .totp_enrol_verify(&who.session, &req.code, &ctx)
        .await?;
    let (jar, Json(login)) = login_reply(&state, jar, outcome).await?;
    Ok((
        jar,
        Json(TotpVerifyResponse {
            recovery_codes: codes,
            login,
        }),
    ))
}
