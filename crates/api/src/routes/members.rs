//! Project membership. Reading needs membership (or admin); changes are admin-only. Non-members
//! get `404` for every project URL ([`rbac::require_project`]).

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::members::{ProjectMember, PutMemberRequest};
use app_core::AppError;
use app_core::audit::{self, AuditEvent};
use app_core::repo::{level_to_db, members};
use axum::Json;
use axum::extract::State;
use uuid::Uuid;

use crate::dto;
use crate::error::ApiResult;
use crate::extract::{ApiJson, ApiPath, ClientContext, FullSession};
use crate::rbac::{self, Need};
use crate::state::{AppState, Audience};

/// `GET /projects/{id}/members` — any member or admin.
pub async fn list(
    State(state): State<AppState>,
    FullSession(who): FullSession,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<Vec<ProjectMember>>> {
    rbac::require_project(&state, &who, id, Need::Read).await?;
    let rows = members::list(&state.pool, id).await?;
    Ok(Json(
        rows.iter()
            .map(dto::member)
            .collect::<Result<Vec<_>, _>>()?,
    ))
}

/// `PUT /projects/{id}/members/{user_id}` (admin). Idempotent upsert. The target must be an
/// enabled user with role `user` (`404` otherwise; an admin target is `validation_failed`
/// `user_id` `admin_has_access`).
pub async fn put(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    ApiPath((id, user_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<PutMemberRequest>,
) -> ApiResult<Json<ProjectMember>> {
    rbac::require_project(&state, &who, id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let (before, row) = members::upsert(&mut tx, id, user_id, req.level, who.user.id).await?;
    if before != Some(req.level) {
        audit::record(
            &mut *tx,
            &ctx,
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
        state.publish(Audience::Admins, "project.member.set", payload);
    }
    Ok(Json(dto::member(&row)?))
}

/// `DELETE /projects/{id}/members/{user_id}` (admin). `404` also when not a member.
pub async fn remove(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    FullSession(who): FullSession,
    ApiPath((id, user_id)): ApiPath<(Uuid, Uuid)>,
) -> ApiResult<Json<OkResponse>> {
    rbac::require_project(&state, &who, id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let before = members::remove(&mut tx, id, user_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    audit::record(
        &mut *tx,
        &ctx,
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
    state.publish(Audience::Admins, "project.member.removed", payload);
    Ok(Json(OkResponse::OK))
}
