//! Passkey management for the current user (full session; register/rename/delete need a recent
//! step-up re-authentication, ADR 0012).

use api_types::OkResponse;
use api_types::auth::PasskeyChallengeResponse;
use api_types::passkeys::{
    Passkey, PasskeyRegisterFinishRequest, PasskeyRegisterStartRequest, RenamePasskeyRequest,
};
use axum::Json;
use axum::extract::State;
use uuid::Uuid;

use crate::error::ApiResult;
use crate::extract::{ApiJson, ApiPath, ClientContext, FullSession, RecentAuthSession};
use crate::state::AppState;
use crate::validate;

/// `GET /me/passkeys` (user).
pub async fn list(
    State(state): State<AppState>,
    FullSession(who): FullSession,
) -> ApiResult<Json<Vec<Passkey>>> {
    Ok(Json(state.auth.list_passkeys(who.user.id).await?))
}

/// `POST /me/passkeys/register/start` (user+reauth).
pub async fn register_start(
    State(state): State<AppState>,
    RecentAuthSession(who): RecentAuthSession,
    ApiJson(req): ApiJson<PasskeyRegisterStartRequest>,
) -> ApiResult<Json<PasskeyChallengeResponse>> {
    let mut v = validate::Validator::new();
    v.check(validate::label(&req.name, 64), "name", "invalid_format");
    v.finish()?;
    Ok(Json(
        state
            .auth
            .passkey_register_start(&who.session, req.name.trim())
            .await?,
    ))
}

/// `POST /me/passkeys/register/finish` (user; only a challenge issued to this session).
pub async fn register_finish(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    ApiJson(req): ApiJson<PasskeyRegisterFinishRequest>,
) -> ApiResult<Json<Passkey>> {
    Ok(Json(
        state
            .auth
            .passkey_register_finish(&who.session, req.challenge_id, req.credential, &ctx)
            .await?,
    ))
}

/// `PATCH /me/passkeys/{id}` (user+reauth).
pub async fn rename(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    RecentAuthSession(who): RecentAuthSession,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RenamePasskeyRequest>,
) -> ApiResult<Json<Passkey>> {
    let mut v = validate::Validator::new();
    v.check(validate::label(&req.name, 64), "name", "invalid_format");
    v.finish()?;
    Ok(Json(
        state
            .auth
            .rename_passkey(&who.session, id, req.name.trim(), &ctx)
            .await?,
    ))
}

/// `DELETE /me/passkeys/{id}` (user+reauth).
pub async fn delete(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    RecentAuthSession(who): RecentAuthSession,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<OkResponse>> {
    state.auth.delete_passkey(&who.session, id, &ctx).await?;
    Ok(Json(OkResponse::OK))
}
