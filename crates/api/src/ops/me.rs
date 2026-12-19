//! The current user's own account (the operations that are not part of a login flow).

use api_types::audit::actions;
use api_types::me::{
    MeResponse, RecoveryCodesResponse, RecoveryCodesStatus, SessionSummary, UpdateMeRequest,
};
use api_types::{IdParams, NoParams, OkResponse};
use app_core::audit::{self, AuditEvent};
use app_core::repo::users::{self, UserPatch};
use app_core::{AppError, AppResult, RequestContext};

use crate::extract::Authenticated;
use crate::state::{AppState, Audience};
use crate::{dto, validate};

/// `me.get` (WebSocket, full session) and the REST session bootstrap `GET /me` (any session:
/// the only operation that also answers pending sessions, so the UI can route to the next
/// login step).
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<MeResponse> {
    let user = users::get_with_credentials(&state.pool, who.user.id)
        .await?
        .ok_or_else(AppError::unauthenticated)?;
    dto::me(&user, &who.session)
}

/// `me.update` (user) — display name and UI locale.
pub async fn update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: UpdateMeRequest,
) -> AppResult<MeResponse> {
    who.require_full()?;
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
            ctx,
            &AuditEvent::new(who.actor(), actions::USER_PREFERENCES_UPDATED)
                .target("user", who.user.id)
                .summary(serde_json::json!({ "before": before, "after": after })),
        )
        .await?;
    }
    tx.commit().await?;
    if !after.is_empty() {
        let changed: Vec<&String> = after.keys().collect();
        state.publish(
            Audience::User(who.user.id),
            "me.updated",
            serde_json::json!({ "changed": changed }),
        );
    }
    let user = users::get_with_credentials(&state.pool, who.user.id)
        .await?
        .ok_or_else(AppError::unauthenticated)?;
    dto::me(&user, &who.session)
}

/// `me.totp.disable` (user+reauth; not for admins).
pub async fn totp_disable(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<OkResponse> {
    who.require_recent_auth(state).await?;
    state.auth.totp_disable(&who.session, ctx).await?;
    Ok(OkResponse::OK)
}

/// `me.recovery_codes.status` (user).
pub async fn recovery_codes_status(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<RecoveryCodesStatus> {
    who.require_full()?;
    state.auth.recovery_codes_status(who.user.id).await
}

/// `me.recovery_codes.regenerate` (user+reauth).
pub async fn recovery_codes_regenerate(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<RecoveryCodesResponse> {
    who.require_recent_auth(state).await?;
    let codes = state
        .auth
        .regenerate_recovery_codes(&who.session, ctx)
        .await?;
    Ok(RecoveryCodesResponse { codes })
}

/// `me.sessions.list` (user).
pub async fn sessions_list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<Vec<SessionSummary>> {
    who.require_full()?;
    state.auth.list_sessions(&who.session).await
}

/// `me.sessions.revoke` (user). Revoking the current session ends its sockets (`4001`).
pub async fn sessions_revoke(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    state
        .auth
        .revoke_own_session(&who.session, p.id, ctx)
        .await?;
    state.publish(
        Audience::User(who.user.id),
        "session.revoked",
        serde_json::json!({ "session_id": p.id }),
    );
    Ok(OkResponse::OK)
}
