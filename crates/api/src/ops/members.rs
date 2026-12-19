//! Project membership. Reading needs membership (or admin); changes are admin-only. Non-members
//! get `404` for every project ([`rbac::require_project`]).

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::members::{MemberRefParams, ProjectIdParams, ProjectMember, PutMemberParams};
use app_core::audit::{self, AuditEvent};
use app_core::repo::{level_to_db, members};
use app_core::{AppError, AppResult, RequestContext};

use crate::dto;
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::{AppState, Audience};

/// `projects.members.list` — any member or admin.
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<Vec<ProjectMember>> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Read).await?;
    let rows = members::list(&state.pool, p.project_id).await?;
    rows.iter().map(dto::member).collect()
}

/// `projects.members.put` (admin). Idempotent upsert. The target must be an
/// enabled user with role `user` (`404` otherwise; an admin target is `validation_failed`
/// `user_id` `admin_has_access`).
pub async fn put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    req: PutMemberParams,
) -> AppResult<ProjectMember> {
    who.require_full()?;
    let (id, user_id) = (req.project_id, req.user_id);
    rbac::require_project(state, who, id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let (before, row) = members::upsert(&mut tx, id, user_id, req.level, who.user.id).await?;
    if before != Some(req.level) {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::PROJECT_MEMBER_SET)
                .target("project", id)
                .summary(serde_json::json!({
                    "user_id": user_id,
                    "username": row.username,
                    "before": before.map(|l| serde_json::json!({ "level": level_to_db(l) })),
                    "after": { "level": level_to_db(req.level) },
                })),
        )
        .await?;
    }
    tx.commit().await?;
    if before != Some(req.level) {
        let payload = serde_json::json!({
            "project_id": id,
            "user_id": user_id,
            "level": level_to_db(req.level),
        });
        state.publish(
            Audience::User(user_id),
            "project.access.changed",
            payload.clone(),
        );
        state.publish(Audience::Project(id), "project.member.set", payload);
    }
    dto::member(&row)
}

/// `projects.members.remove` (admin). `404` also when not a member.
pub async fn remove(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: MemberRefParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    let (id, user_id) = (p.project_id, p.user_id);
    rbac::require_project(state, who, id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let before = members::remove(&mut tx, id, user_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_MEMBER_REMOVED)
            .target("project", id)
            .summary(serde_json::json!({
                "user_id": user_id,
                "before": { "level": level_to_db(before) },
                "after": null,
            })),
    )
    .await?;
    tx.commit().await?;
    let payload = serde_json::json!({ "project_id": id, "user_id": user_id, "level": null });
    state.publish(
        Audience::User(user_id),
        "project.access.changed",
        payload.clone(),
    );
    state.publish(Audience::Project(id), "project.member.removed", payload);
    Ok(OkResponse::OK)
}
