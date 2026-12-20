//! Scan schedules of a project (docs/design/stage2.md § 17).
//!
//! Members read the schedules; only project admins (global admins) change them, because a
//! schedule decides what is scanned and when. A schedule is a five-field cron expression in an
//! IANA time zone (default UTC), at most one run per 15 minutes, at most 20 per project. An
//! update names the project and is scoped to it: a schedule id of another project is
//! `not_found` (WP1 gate). Guard order: session -> role -> project access -> validation ->
//! write.

use api_types::audit::actions;
use api_types::members::ProjectIdParams;
use api_types::settings::{PutScheduleParams, ScanSchedule};
use api_types::ws::stage2_events as ev;
use api_types::{IdParams, OkResponse};
use app_core::audit::{self, AuditEvent};
use app_core::repo::schedules::{self, CronSchedule, MAX_PER_PROJECT, ScheduleInput, ScheduleRow};
use app_core::repo::{self, ProjectOf};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;
use crate::validate;

/// Upcoming runs shown with each schedule.
const PREVIEW_RUNS: usize = 5;

fn dto(
    r: &ScheduleRow,
    users: &std::collections::HashMap<uuid::Uuid, api_types::UserRef>,
    now: OffsetDateTime,
) -> ScanSchedule {
    let next_runs = if r.enabled {
        CronSchedule::parse(&r.cron, &r.time_zone)
            .map(|c| c.next_runs(now, PREVIEW_RUNS))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    ScanSchedule {
        id: r.id,
        project_id: r.project_id,
        cron: r.cron.clone(),
        time_zone: r.time_zone.clone(),
        branch: r.branch.clone(),
        kind: r.kind,
        enabled: r.enabled,
        next_run_at: r.next_run_at,
        last_run_at: r.last_run_at,
        last_scan_id: r.last_scan_id,
        next_runs,
        created_by: user_ref(users, r.created_by),
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

fn audit_view(r: &ScheduleRow) -> Value {
    json!({
        "cron": r.cron,
        "time_zone": r.time_zone,
        "branch": r.branch,
        "kind": r.kind,
        "enabled": r.enabled,
    })
}

/// `projects.schedules.list` — member.
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<Vec<ScanSchedule>> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let rows = schedules::list(&state.pool, project_id).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.created_by)).await?;
    let now = OffsetDateTime::now_utc();
    Ok(rows.iter().map(|r| dto(r, &users, now)).collect())
}

/// `projects.schedules.put` — project-admin.
pub async fn put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: PutScheduleParams,
) -> AppResult<ScanSchedule> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    // `full` or `quick` (ADR 0040); omitted: `full` for a new schedule, unchanged otherwise.
    let kind = p
        .kind
        .map(|k| super::scans::startable_kind(Some(k)))
        .transpose()?;
    let cron = p.cron.trim().to_owned();
    let time_zone = p
        .time_zone
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("UTC")
        .to_owned();
    let branch = p
        .branch
        .map(|b| b.trim().to_owned())
        .filter(|b| !b.is_empty());
    if branch.as_deref().is_some_and(|b| !validate::branch(b)) {
        return Err(AppError::invalid_field("branch", "invalid_format"));
    }
    let refuse = |e: schedules::ScheduleRefused| AppError::invalid_field(e.field(), e.reason());
    let parsed = CronSchedule::parse(&cron, &time_zone).map_err(refuse)?;
    let now = OffsetDateTime::now_utc();
    parsed.check_interval(now).map_err(refuse)?;
    let next_run_at = if p.enabled {
        parsed.next_run(now)
    } else {
        None
    };
    let input = ScheduleInput {
        id: p.id,
        project_id,
        cron,
        time_zone,
        branch,
        kind,
        enabled: p.enabled,
        next_run_at,
        by: who.user.id,
    };
    let mut tx = state.pool.begin().await?;
    if p.id.is_none() && schedules::count(&mut tx, project_id).await? >= MAX_PER_PROJECT as i64 {
        return Err(AppError::invalid_field("schedules", "too_many"));
    }
    let (before, after) = schedules::upsert(&mut tx, &input).await?;
    let action = if before.is_some() {
        actions::SCAN_SCHEDULE_UPDATE
    } else {
        actions::SCAN_SCHEDULE_CREATE
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), action)
            .target("scan_schedule", after.id)
            .summary(json!({
                "project_id": project_id,
                "before": before.as_ref().map(audit_view),
                "after": audit_view(&after),
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::PROJECT_SCHEDULE_UPDATED,
            Some(project_id),
            json!({ "schedule_id": after.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let users = user_refs(&state.pool, [after.created_by]).await?;
    Ok(dto(&after, &users, now))
}

/// `projects.schedules.delete` — project-admin.
pub async fn delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Schedule, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let row = schedules::delete(&mut tx, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::SCAN_SCHEDULE_DELETE)
            .target("scan_schedule", row.id)
            .summary(json!({ "project_id": project_id, "before": audit_view(&row) })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::PROJECT_SCHEDULE_UPDATED,
            Some(project_id),
            json!({ "schedule_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    Ok(OkResponse::OK)
}
