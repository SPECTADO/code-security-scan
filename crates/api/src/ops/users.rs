//! User administration (admin only). Rules: `docs/api/stage1.md` § Users, ADR 0005 and 0012.

use api_types::audit::actions;
use api_types::users::{
    AdminResetPasswordParams, CreateUserRequest, UpdateUserParams, User, UserListQuery,
};
use api_types::{GlobalRole, IdParams, OkResponse, Page};
use app_core::audit::{self, AuditEvent};
use app_core::repo::members::RemovedMembership;
use app_core::repo::users::{self, NewUser, UserFilter, UserPatch, UserRow};
use app_core::repo::{level_to_db, role_to_db};
use app_core::{AppError, AppResult, RequestContext};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::state::{AppState, Audience};
use crate::{dto, validate};

/// `users.list` (admin).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    q: UserListQuery,
) -> AppResult<Page<User>> {
    who.require_admin()?;
    let (page, per_page) = app_core::repo::clamp_page(q.page, q.per_page);
    let filter = UserFilter {
        q: q.q,
        role: q.role,
        include_disabled: q.include_disabled,
        page,
        per_page,
    };
    let (rows, total) = users::list(&state.pool, &filter).await?;
    let items = rows.iter().map(dto::user).collect::<Result<Vec<_>, _>>()?;
    Ok(Page {
        items,
        page,
        per_page,
        total,
    })
}

/// `users.get` (admin).
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<User> {
    who.require_admin()?;
    load_user_dto(state, p.id).await
}

async fn load_user_dto(state: &AppState, id: Uuid) -> AppResult<User> {
    let u = users::get_with_credentials(&state.pool, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    dto::user(&u)
}

/// Audits the memberships removed by a promotion or a delete, one entry per project.
async fn audit_removed_memberships(
    conn: &mut PgConnection,
    ctx: &RequestContext,
    who: &Authenticated,
    user_id: Uuid,
    removed: &[RemovedMembership],
    reason: &str,
) -> app_core::AppResult<()> {
    for m in removed {
        audit::record(
            &mut *conn,
            ctx,
            &AuditEvent::new(who.actor(), actions::PROJECT_MEMBER_REMOVED)
                .target("project", m.project_id)
                .summary(serde_json::json!({
                    "user_id": user_id,
                    "before": { "level": level_to_db(m.level) },
                    "after": null,
                    "reason": reason,
                })),
        )
        .await?;
    }
    Ok(())
}

/// `users.create` (admin; step-up when `role = admin`). The account must change its password
/// at first login.
pub async fn create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: CreateUserRequest,
) -> AppResult<User> {
    who.require_admin()?;
    if req.role == GlobalRole::Admin {
        who.require_recent_auth(state).await?;
    }
    let mut v = validate::Validator::new();
    v.check(
        validate::username(&req.username),
        "username",
        "invalid_format",
    )
    .check(
        validate::display_name(&req.display_name),
        "display_name",
        "invalid_format",
    )
    .check(
        req.email.as_deref().is_none_or(validate::email),
        "email",
        "invalid_format",
    );
    v.finish()?;
    auth::password::validate_policy(&req.initial_password, &req.username)?;

    let mut tx = state.pool.begin().await?;
    let row = users::insert(
        &mut tx,
        &NewUser {
            username: req.username.clone(),
            display_name: req.display_name.trim().to_owned(),
            email: req.email.clone(),
            role: req.role,
            locale: req.locale,
            is_bootstrap_admin: false,
            password_change_required: true,
        },
    )
    .await?;
    state
        .auth
        .set_initial_password(&mut tx, row.id, &req.initial_password)
        .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::USER_CREATED)
            .target("user", row.id)
            .summary(serde_json::json!({
                "username": row.username,
                "role": row.role,
                "locale": row.locale,
                "email": row.email,
            })),
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Admins,
        "user.created",
        serde_json::json!({ "user_id": row.id }),
    );
    load_user_dto(state, row.id).await
}

/// Before/after of the profile fields that changed (`user.updated` summary).
fn profile_diff(b: &UserRow, a: &UserRow) -> Option<serde_json::Value> {
    let mut before = serde_json::Map::new();
    let mut after = serde_json::Map::new();
    let mut diff = |field: &str, x: serde_json::Value, y: serde_json::Value| {
        if x != y {
            before.insert(field.into(), x);
            after.insert(field.into(), y);
        }
    };
    diff(
        "display_name",
        b.display_name.clone().into(),
        a.display_name.clone().into(),
    );
    diff("email", b.email.clone().into(), a.email.clone().into());
    diff("locale", b.locale.clone().into(), a.locale.clone().into());
    if after.is_empty() {
        None
    } else {
        Some(serde_json::json!({ "before": before, "after": after }))
    }
}

/// `users.update` (admin; step-up when `role` changes or an admin is disabled).
///
/// Rules in contract order: step-up, bootstrap-admin protection, self, last active admin. A role
/// change or disabling revokes the user's sessions; promotion removes memberships.
pub async fn update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateUserParams,
) -> AppResult<User> {
    who.require_admin()?;
    let (id, req) = (p.id, p.patch);
    let mut tx = state.pool.begin().await?;
    let target = users::lock_by_id(&mut tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let role_change = req.role.is_some_and(|r| role_to_db(r) != target.role);
    let demote = role_change && req.role == Some(GlobalRole::User);
    let disable = req.disabled == Some(true);

    // 1. step-up
    if role_change || (disable && target.is_admin()) {
        who.require_recent_auth(state).await?;
    }
    // 2. bootstrap admin
    if target.is_bootstrap_admin && (demote || disable) {
        return Err(AppError::bootstrap_admin_protected());
    }
    // 3. self
    if target.id == who.user.id && (role_change || disable) {
        return Err(AppError::forbidden());
    }
    // 4. last active admin
    if target.is_admin() && (demote || disable) {
        users::ensure_not_last_active_admin(&mut tx, target.id).await?;
    }

    let mut v = validate::Validator::new();
    v.check(
        req.display_name
            .as_deref()
            .is_none_or(validate::display_name),
        "display_name",
        "invalid_format",
    )
    .check(
        req.email
            .as_ref()
            .and_then(|e| e.as_deref())
            .is_none_or(validate::email),
        "email",
        "invalid_format",
    );
    v.finish()?;

    let patch = UserPatch {
        display_name: req.display_name.map(|d| d.trim().to_owned()),
        email: req.email,
        role: req.role,
        locale: req.locale,
        disabled: req.disabled,
        password_change_required: None,
    };
    let change = users::update(&mut tx, id, &patch).await?;
    let now_disabled = change.disabled_changed() && change.after.disabled_at.is_some();
    let sessions_revoked = if change.role_changed() || now_disabled {
        auth::session::revoke_all_for_user(&mut tx, id, None).await?
    } else {
        0
    };

    if let Some(summary) = profile_diff(&change.before, &change.after) {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::USER_UPDATED)
                .target("user", id)
                .summary(summary),
        )
        .await?;
    }
    if change.role_changed() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::USER_ROLE_CHANGED)
                .target("user", id)
                .summary(serde_json::json!({
                    "username": change.after.username,
                    "before": { "role": change.before.role },
                    "after": { "role": change.after.role },
                    "memberships_removed": change.removed_memberships.len(),
                })),
        )
        .await?;
        audit_removed_memberships(
            &mut tx,
            ctx,
            who,
            id,
            &change.removed_memberships,
            "promoted_to_admin",
        )
        .await?;
    }
    if change.disabled_changed() {
        let action = if now_disabled {
            actions::USER_DISABLED
        } else {
            actions::USER_ENABLED
        };
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), action)
                .target("user", id)
                .summary(serde_json::json!({ "username": change.after.username })),
        )
        .await?;
    }
    tx.commit().await?;

    state.publish(
        Audience::Admins,
        "user.updated",
        serde_json::json!({ "user_id": id }),
    );
    if sessions_revoked > 0 {
        state.publish(
            Audience::User(id),
            "session.revoked",
            serde_json::json!({ "all": true }),
        );
    }
    for m in &change.removed_memberships {
        state.publish(
            Audience::User(id),
            "project.access.changed",
            serde_json::json!({ "project_id": m.project_id, "level": null }),
        );
    }
    load_user_dto(state, id).await
}

/// `users.delete` (admin; step-up when the target is an admin). Soft delete that removes
/// every credential (and its secrets), memberships and sessions in one transaction.
pub async fn delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    let id = p.id;
    let mut tx = state.pool.begin().await?;
    let target = users::lock_by_id(&mut tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if target.is_admin() {
        who.require_recent_auth(state).await?;
    }
    if target.is_bootstrap_admin {
        return Err(AppError::bootstrap_admin_protected());
    }
    if target.id == who.user.id {
        return Err(AppError::forbidden());
    }
    users::ensure_not_last_active_admin(&mut tx, target.id).await?;
    let deleted = users::soft_delete(&mut tx, id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::USER_DELETED)
            .target("user", id)
            .summary(serde_json::json!({
                "username": deleted.user.username,
                "role": deleted.user.role,
                "sessions_revoked": deleted.sessions_revoked,
                "memberships_removed": deleted.removed_memberships.len(),
                "credentials": {
                    "password": deleted.credentials.password,
                    "totp": deleted.credentials.totp,
                    "recovery_codes": deleted.credentials.recovery_codes,
                    "passkeys": deleted.credentials.passkeys,
                },
            })),
    )
    .await?;
    audit_removed_memberships(
        &mut tx,
        ctx,
        who,
        id,
        &deleted.removed_memberships,
        "user_deleted",
    )
    .await?;
    tx.commit().await?;
    state.publish(
        Audience::Admins,
        "user.deleted",
        serde_json::json!({ "user_id": id }),
    );
    state.publish(
        Audience::User(id),
        "session.revoked",
        serde_json::json!({ "all": true }),
    );
    Ok(OkResponse::OK)
}

/// `users.reset_password` (admin+reauth; not for oneself).
pub async fn reset_password(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: AdminResetPasswordParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let id = p.id;
    state
        .auth
        .admin_reset_password(&who.session, id, &p.new_password, ctx)
        .await?;
    state.publish(
        Audience::User(id),
        "session.revoked",
        serde_json::json!({ "all": true }),
    );
    Ok(OkResponse::OK)
}

/// `users.reset_mfa` (admin+reauth; not for oneself).
pub async fn reset_mfa(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let id = p.id;
    state.auth.admin_reset_mfa(&who.session, id, ctx).await?;
    state.publish(
        Audience::User(id),
        "session.revoked",
        serde_json::json!({ "all": true }),
    );
    Ok(OkResponse::OK)
}

/// `users.unlock` (admin).
pub async fn unlock(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    state.auth.admin_unlock(&who.session, p.id, ctx).await?;
    Ok(OkResponse::OK)
}
