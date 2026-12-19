//! The current user's own account.

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::auth::LoginResponse;
use api_types::me::{
    ChangePasswordRequest, MeResponse, RecoveryCodesResponse, RecoveryCodesStatus, SessionSummary,
    TotpEnrolStartResponse, TotpVerifyRequest, TotpVerifyResponse, UpdateMeRequest,
};
use app_core::AppError;
use app_core::audit::{self, AuditEvent};
use app_core::repo::users::{self, UserPatch};
use axum::Json;
use axum::extract::State;
use axum_extra::extract::cookie::CookieJar;
use uuid::Uuid;

use crate::error::ApiResult;
use crate::extract::{
    AnySession, ApiJson, ApiPath, ClientContext, EnrolmentSession, FullSession,
    PasswordChangeSession, RecentAuthSession,
};
use crate::routes::auth::login_reply;
use crate::state::{AppState, Audience};
use crate::{dto, validate};

/// `GET /me` (any session).
pub async fn get_me(
    State(state): State<AppState>,
    AnySession(who): AnySession,
) -> ApiResult<Json<MeResponse>> {
    let user = app_core::repo::users::get_with_credentials(&state.pool, who.user.id)
        .await?
        .ok_or_else(AppError::unauthenticated)?;
    Ok(Json(dto::me(&user, &who.session)?))
}

/// `PATCH /me` (full) — display name and UI locale.
pub async fn update_me(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    ApiJson(req): ApiJson<UpdateMeRequest>,
) -> ApiResult<Json<MeResponse>> {
    let mut v = validate::Validator::new();
    v.check(
        req.display_name
            .as_deref()
            .is_none_or(validate::display_name),
        "display_name",
        "invalid_format",
    );
    v.finish()?;
    let patch = UserPatch {
        display_name: req.display_name.map(|d| d.trim().to_owned()),
        locale: req.locale,
        ..UserPatch::default()
    };
    let mut tx = state.pool.begin().await?;
    let change = users::update(&mut tx, who.user.id, &patch).await?;
    let (b, a) = (&change.before, &change.after);
    let mut before = serde_json::Map::new();
    let mut after = serde_json::Map::new();
    if b.display_name != a.display_name {
        before.insert("display_name".into(), b.display_name.clone().into());
        after.insert("display_name".into(), a.display_name.clone().into());
    }
    if b.locale != a.locale {
        before.insert("locale".into(), b.locale.clone().into());
        after.insert("locale".into(), a.locale.clone().into());
    }
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            &ctx,
            &AuditEvent::new(who.actor(), actions::USER_PREFERENCES_UPDATED)
                .target("user", who.user.id)
                .summary(serde_json::json!({ "before": before, "after": after })),
        )
        .await?;
    }
    tx.commit().await?;
    let user = users::get_with_credentials(&state.pool, who.user.id)
        .await?
        .ok_or_else(AppError::unauthenticated)?;
    Ok(Json(dto::me(&user, &who.session)?))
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

/// `POST /me/totp/disable` (user+reauth; not for admins). No body.
pub async fn totp_disable(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    RecentAuthSession(who): RecentAuthSession,
) -> ApiResult<Json<OkResponse>> {
    state.auth.totp_disable(&who.session, &ctx).await?;
    Ok(Json(OkResponse::OK))
}

/// `GET /me/recovery-codes` (full).
pub async fn recovery_codes_status(
    State(state): State<AppState>,
    FullSession(who): FullSession,
) -> ApiResult<Json<RecoveryCodesStatus>> {
    Ok(Json(state.auth.recovery_codes_status(who.user.id).await?))
}

/// `POST /me/recovery-codes/regenerate` (user+reauth). No body.
pub async fn recovery_codes_regenerate(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    RecentAuthSession(who): RecentAuthSession,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    let codes = state
        .auth
        .regenerate_recovery_codes(&who.session, &ctx)
        .await?;
    Ok(Json(RecoveryCodesResponse { codes }))
}

/// `GET /me/sessions` (full).
pub async fn list_sessions(
    State(state): State<AppState>,
    FullSession(who): FullSession,
) -> ApiResult<Json<Vec<SessionSummary>>> {
    Ok(Json(state.auth.list_sessions(&who.session).await?))
}

/// `DELETE /me/sessions/{id}` (full).
pub async fn revoke_session(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<OkResponse>> {
    state
        .auth
        .revoke_own_session(&who.session, id, &ctx)
        .await?;
    state.publish(
        Audience::User(who.user.id),
        "session.revoked",
        serde_json::json!({ "session_id": id }),
    );
    Ok(Json(OkResponse::OK))
}
