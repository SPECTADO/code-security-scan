//! Project profile operations (`docs/design/stage2.md` § 31.11, ADR 0045).
//!
//! Guards: session -> project access, `404` for non-members; every member reads the profile, a
//! project admin (global admin) refreshes or cancels. The stored JSON is written only by the
//! worker after validation; the model layer is model output and the UI renders it as text.

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::llm::JobAccepted;
use api_types::members::ProjectIdParams;
use api_types::profile::{
    ArchitectureMap, ProfileGetParams, ProfileModelLayer, ProfileResponse, ProfileStats,
    ProfileVersionSummary, ProfileWaitingFor, ProjectProfile, RefreshProfileParams, Technology,
};
use app_core::audit::{self, AuditEvent};
use app_core::domain::ProfileRunTrigger;
use app_core::domain::jobs::{self as k, ProfileBuildJob};
use app_core::profile::MODEL_LAYER_MIN_INTERVAL_SECS;
use app_core::repo::profiles::{self, ProfileRow};
use app_core::repo::{projects, settings};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`).
pub const PENDING: &[&str] = &[];

/// Versions listed by `projects.profile.versions`.
const VERSIONS_LISTED: i64 = 100;

fn parse<T: serde::de::DeserializeOwned>(v: &serde_json::Value, what: &str) -> AppResult<T> {
    serde_json::from_value(v.clone())
        .map_err(|e| AppError::Internal(format!("stored profile {what} is invalid: {e}")))
}

async fn view(state: &AppState, row: ProfileRow) -> AppResult<ProjectProfile> {
    let last = profiles::latest_run(&state.pool, row.project_id).await?;
    let mut conn = state.pool.acquire().await?;
    let eff = settings::effective(&mut conn, row.project_id).await?;
    let last_start = last.as_ref().map(|r| r.started_at.unwrap_or(r.created_at));
    let next = last_start
        .map(|t| t + time::Duration::seconds(MODEL_LAYER_MIN_INTERVAL_SECS))
        .filter(|t| *t > OffsetDateTime::now_utc());
    let model_layer: Option<ProfileModelLayer> = row
        .model_layer
        .as_ref()
        .map(|l| parse(l, "model layer"))
        .transpose()?;
    Ok(ProjectProfile {
        id: row.id,
        project_id: row.project_id,
        version_no: row.version_no,
        commit_sha: row.commit_sha.clone(),
        source_scan_id: row.source_scan_id,
        detector_version: row.detector_version,
        technologies: parse::<Vec<Technology>>(&row.technologies, "technologies")?,
        stats: parse::<ProfileStats>(&row.stats, "stats")?,
        architecture_map: parse::<ArchitectureMap>(&row.architecture_map, "map")?,
        model_status: row.model_status,
        model_layer,
        last_run: last.as_ref().map(|r| r.info()),
        next_model_run_after: next,
        effective_ceiling_micros: eff.profile_ceiling_micros,
        created_at: row.created_at,
    })
}

/// `projects.profile.get` — member. The latest version, or `version_id` of this project (an
/// unknown id is `validation_failed` on `version_id`: the project itself is visible).
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProfileGetParams,
) -> AppResult<ProfileResponse> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Read).await?;
    let row = match p.version_id {
        Some(id) => Some(
            profiles::get(&state.pool, p.project_id, id)
                .await?
                .ok_or_else(|| AppError::invalid_field("version_id", "not_found"))?,
        ),
        None => profiles::latest_of(&state.pool, p.project_id).await?,
    };
    if let Some(row) = row {
        return Ok(ProfileResponse {
            profile: Some(view(state, row).await?),
            waiting_for: None,
        });
    }
    let project = projects::find_active(&state.pool, p.project_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let waiting_for = if !project.scan_ready() {
        ProfileWaitingFor::ProjectNotReady
    } else if profiles::auto_scan_pending(&state.pool, p.project_id).await? {
        ProfileWaitingFor::FirstScan
    } else {
        ProfileWaitingFor::NoScan
    };
    Ok(ProfileResponse {
        profile: None,
        waiting_for: Some(waiting_for),
    })
}

/// `projects.profile.versions` — member. Newest first.
pub async fn versions(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<Vec<ProfileVersionSummary>> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Read).await?;
    profiles::versions(&state.pool, p.project_id, VERSIONS_LISTED).await
}

/// `projects.profile.refresh` — project-admin. Enqueues `profile.build` (`manual`, latest
/// snapshot); `model_layer` defaults to true and the daily window still applies (§ 31.8). A build
/// already queued or running for the project is returned instead of a second one.
pub async fn refresh(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: RefreshProfileParams,
) -> AppResult<JobAccepted> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Admin).await?;
    let model_layer = p.model_layer.unwrap_or(true);
    let job = k::profile_build_job(ProfileBuildJob {
        project_id: p.project_id,
        scan_id: None,
        trigger: ProfileRunTrigger::Manual,
        requested_by: Some(who.user.id),
        model_layer,
    });
    let mut tx = state.pool.begin().await?;
    let job_id = match app_core::jobs::enqueue(&mut *tx, &job).await? {
        Some(id) => id,
        None => sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM jobs WHERE dedupe_key = $1 AND status IN ('queued', 'running') \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(job.dedupe_key.as_deref())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::conflict("a profile build is finishing; try again"))?,
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_PROFILE_REFRESH)
            .target("project", p.project_id)
            .summary(json!({ "job_id": job_id, "model_layer": model_layer })),
    )
    .await?;
    tx.commit().await?;
    Ok(JobAccepted { job_id })
}

/// `projects.profile.cancel` — project-admin. Requests cancellation of the active model-layer
/// run; the worker stops before its next call. `conflict` when no run is active.
pub async fn cancel(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    let run_id = profiles::request_cancel(&mut tx, p.project_id, who.user.id)
        .await?
        .ok_or_else(|| AppError::conflict("no model-layer run is active"))?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_PROFILE_CANCEL)
            .target("project", p.project_id)
            .summary(json!({ "run_id": run_id })),
    )
    .await?;
    tx.commit().await?;
    Ok(OkResponse::OK)
}
