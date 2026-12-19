//! Passkey management for the current user (full session; register/rename/delete need a recent
//! step-up re-authentication, ADR 0012).

use api_types::auth::PasskeyChallengeResponse;
use api_types::passkeys::{
    Passkey, PasskeyRegisterFinishRequest, PasskeyRegisterStartRequest, RenamePasskeyParams,
};
use api_types::{IdParams, NoParams, OkResponse};
use app_core::{AppResult, RequestContext};

use crate::extract::Authenticated;
use crate::state::AppState;
use crate::validate;

/// `me.passkeys.list` (user).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<Vec<Passkey>> {
    who.require_full()?;
    state.auth.list_passkeys(who.user.id).await
}

/// `me.passkeys.register_start` (user+reauth).
pub async fn register_start(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    req: PasskeyRegisterStartRequest,
) -> AppResult<PasskeyChallengeResponse> {
    who.require_recent_auth(state).await?;
    let mut v = validate::Validator::new();
    v.check(validate::label(&req.name, 64), "name", "invalid_format");
    v.finish()?;
    state
        .auth
        .passkey_register_start(&who.session, req.name.trim())
        .await
}

/// `me.passkeys.register_finish` (user; only a challenge issued to this session).
pub async fn register_finish(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: PasskeyRegisterFinishRequest,
) -> AppResult<Passkey> {
    who.require_full()?;
    state
        .auth
        .passkey_register_finish(&who.session, req.challenge_id, req.credential, ctx)
        .await
}

/// `me.passkeys.rename` (user+reauth).
pub async fn rename(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: RenamePasskeyParams,
) -> AppResult<Passkey> {
    who.require_recent_auth(state).await?;
    let mut v = validate::Validator::new();
    v.check(validate::label(&p.name, 64), "name", "invalid_format");
    v.finish()?;
    state
        .auth
        .rename_passkey(&who.session, p.id, p.name.trim(), ctx)
        .await
}

/// `me.passkeys.delete` (user+reauth).
pub async fn delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_recent_auth(state).await?;
    state.auth.delete_passkey(&who.session, p.id, ctx).await?;
    Ok(OkResponse::OK)
}
