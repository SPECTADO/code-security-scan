//! Scans: list, detail, start, cancel, coverage, candidates, analyser hits, usage, LLM calls
//! (docs/design/stage2.md § 6, § 21.1).
//!
//! Members read; resolvers may start and cancel scans but never change what is scanned:
//! `scans.start` takes only `{project_id}` and uses the admin's configuration (branch, models,
//! ceilings). Admin-only: the LLM call log and the debug payloads (which contain source code;
//! reading one needs a recent step-up and is audited). Guard order: session -> role -> project
//! access -> step-up -> validation -> write.
//!
//! Continuing an unfinished scan (§ 32, ADR 0046): `scans.continue` with the guards and limits of
//! `scans.start`; whether a scan can be continued is decided only by
//! [`app_core::continuation`], whose answer `scans.get`, `scans.list` and `scans.availability`
//! carry.

use api_types::audit::actions;
use api_types::scans::{
    AnalyserHitInfo, AnalyserHitsQuery, Candidate, ContinueScanParams, CoverageNode, LlmCallInfo,
    LlmCallsQuery, LlmCallsResponse, LlmPayload, LlmPayloadParams, Scan, ScanAvailability,
    ScanAvailabilityQuery, ScanBudget, ScanContinueReason, ScanCoverageQuery, ScanCoverageResponse,
    ScanItemsQuery, ScanKind, ScanKindAvailability, ScanListItem, ScanListQuery, ScanListResponse,
    ScanPhaseInfo, ScanSubmodule, ScanTrigger, ScanUnavailableReason, ScanUsage, StartScanParams,
    SubmoduleStatus, UsageRow,
};
use api_types::scans::{CallFailureRow, LlmRefusal, UsageRole};
use api_types::ws::stage2_events as ev;
use api_types::{ErrorCode, IdParams, Page};
use app_core::audit::{self, AuditEvent};
use app_core::availability::{self, ModelBlock};
use app_core::continuation::{self, Caller};
use app_core::domain::ParseStatus;
use app_core::domain::jobs::{phase_job, repo_visibility_job};
use app_core::repo::scans::{self as scan_repo, NewScan, ScanRow};
use app_core::repo::settings::{self, EffectiveSettings};
use app_core::repo::{self, ProjectOf, analysers, coverage, findings as finding_repo, index};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::{AppState, PendingEvent};

/// Most file paths listed as parse failures in a coverage response.
const MAX_PARSE_FAILURES: usize = 200;

fn budget(r: &ScanRow) -> ScanBudget {
    ScanBudget {
        cost_ceiling_micros: r.cost_ceiling_micros,
        token_ceiling: r.token_ceiling,
        cost_spent_micros: r.cost_spent_micros,
        cost_reserved_micros: r.cost_reserved_micros,
        tokens_in: r.tokens_in,
        tokens_out: r.tokens_out,
        cost_incomplete: r.cost_incomplete,
    }
}

/// The scan's stored configuration as members may see it: the admin-only parts (commands,
/// egress hosts) are removed for non-admins, like in `projects.scan_config.get`.
fn config_view(snapshot: &serde_json::Value, admin: bool) -> serde_json::Value {
    let mut v = snapshot.clone();
    if !admin && let Some(s) = v.get_mut("settings").and_then(|s| s.as_object_mut()) {
        for k in ["install_command", "build_command", "egress_hosts"] {
            s.remove(k);
        }
    }
    v
}

/// The refusals of the scan typed (§ 33.6): derived from its `group_exhausted` model events
/// (§ 34.8) and, for scans before § 34, read from `config_snapshot.llm_refused`; with the model's
/// name (from the scan's own model snapshot) when only a model was out. Class and ids only:
/// never provider text.
fn llm_refusals(
    snapshot: &serde_json::Value,
    events: &[scan_repo::ModelEventRow],
) -> Vec<LlmRefusal> {
    let name_of = |id: Uuid| -> Option<String> {
        snapshot
            .pointer("/models/groups")?
            .as_array()?
            .iter()
            .flat_map(|g| {
                ["fallback", "ensemble"]
                    .into_iter()
                    .filter_map(move |k| g.get(k).and_then(serde_json::Value::as_array))
                    .flatten()
            })
            .find(|m| m.get("id").and_then(serde_json::Value::as_str) == Some(&id.to_string()))
            .and_then(|m| m.get("model_name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
    };
    let mut refused = scan_repo::exhaustion_of(events).0;
    refused.extend(scan_repo::llm_refused_of(snapshot));
    refused.sort();
    refused.dedup_by_key(|e| (e.connector_id, e.model_id));
    refused
        .into_iter()
        .map(|r| LlmRefusal {
            connector_id: r.connector_id,
            model_id: r.model_id,
            model_name: r.model_id.and_then(name_of),
            error_class: r.error_class,
        })
        .collect()
}

/// One stored model event as members and admins see it (§ 34.17).
fn model_switch(r: &scan_repo::ModelEventRow) -> api_types::scans::ModelSwitch {
    let e = &r.event;
    api_types::scans::ModelSwitch {
        at: r.at,
        agent_group: e.agent_group,
        kind: e.kind,
        from_model_id: e.from_model_id,
        from_model_name: e.from_model_name.clone(),
        from_role: e.from_role,
        to_model_id: e.to_model_id,
        to_model_name: e.to_model_name.clone(),
        to_role: e.to_role,
        error_class: e.error_class,
        http_status: e.http_status,
        cause: e.cause,
        out_until: e.out_until,
    }
}

/// The place of a usage row (§ 34.17): the lowest chain position its calls were recorded with,
/// else an ensemble member of the group in the scan's model snapshot, else `other`.
fn usage_role(
    snapshot: &serde_json::Value,
    group: api_types::llm::AgentGroup,
    model_id: Option<Uuid>,
    position: Option<i16>,
) -> UsageRole {
    match position {
        Some(0) => return UsageRole::Primary,
        Some(1) => return UsageRole::Backup1,
        Some(2) => return UsageRole::Backup2,
        _ => {}
    }
    let ensemble = model_id.is_some_and(|id| {
        snapshot
            .pointer("/models/groups")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|g| g.get("group").and_then(serde_json::Value::as_str) == Some(group.as_str()))
            .filter_map(|g| g.get("ensemble").and_then(serde_json::Value::as_array))
            .flatten()
            .any(|m| m.get("id").and_then(serde_json::Value::as_str) == Some(&id.to_string()))
    });
    if ensemble {
        UsageRole::Ensemble
    } else {
        UsageRole::Other
    }
}

/// The eligibility caller of a request with project access `access`.
fn caller_of(access: api_types::ProjectAccess) -> Caller {
    Caller {
        admin: access == api_types::ProjectAccess::Admin,
        may_resolve: access != api_types::ProjectAccess::Reader,
    }
}

/// The full scan view for a caller who may start scans of the project (the answers of
/// `scans.start`, `scans.continue`, `scans.cancel` and `findings.reverify`, all resolver
/// methods).
pub(crate) async fn scan_view(state: &AppState, r: &ScanRow, admin: bool) -> AppResult<Scan> {
    scan_view_as(
        state,
        r,
        Caller {
            admin,
            may_resolve: true,
        },
    )
    .await
}

/// The full scan view (phases, submodules, display names, the chain and whether `caller` can
/// continue it, § 32.10).
pub(crate) async fn scan_view_as(state: &AppState, r: &ScanRow, caller: Caller) -> AppResult<Scan> {
    let admin = caller.admin;
    let pool = &state.pool;
    let phases = scan_repo::phases(pool, r.id).await?;
    let submodules = scan_repo::submodules(pool, r.id).await?;
    let events = scan_repo::model_events(pool, r.id).await?;
    let users = user_refs(pool, [r.requested_by, r.cancel_requested_by]).await?;
    Ok(Scan {
        id: r.id,
        project_id: r.project_id,
        kind: r.kind,
        target_finding_id: r.target_finding_id,
        trigger: r.trigger,
        requested_by: user_ref(&users, r.requested_by),
        schedule_id: r.schedule_id,
        branch: r.branch.clone(),
        commit_sha: r.commit_sha.clone(),
        status: r.status,
        phase: r.phase,
        partial_reasons: r.partial_reasons.clone(),
        error: r.error.clone(),
        error_code: r.error_code,
        cancel_requested_at: r.cancel_requested_at,
        cancel_requested_by: user_ref(&users, r.cancel_requested_by),
        budget: budget(r),
        phases: phases
            .into_iter()
            .map(|p| ScanPhaseInfo {
                phase: p.phase,
                status: p.status,
                started_at: p.started_at,
                finished_at: p.finished_at,
                detail: p.detail,
            })
            .collect(),
        submodules: submodules
            .into_iter()
            .map(|s| ScanSubmodule {
                path: s.path,
                url_host: s.url_host,
                repo: s.repo,
                commit_sha: s.commit_sha,
                status: s.status,
            })
            .collect(),
        threat_model_version_id: r.threat_model_version_id,
        threat_model_unapproved: r.threat_model_unapproved,
        config_snapshot: config_view(&r.config_snapshot, admin),
        estimate: r.estimate.clone(),
        summary: r.summary.clone(),
        llm_refusals: llm_refusals(&r.config_snapshot, &events),
        // § 34.17: from `scan_model_events` (at most 200, no provider text).
        model_switches: events.iter().map(model_switch).collect(),
        llm_wait: app_core::repo::llm_schedule::scan_wait(pool, r.id)
            .await?
            .map(|w| api_types::llm_activity::ScanLlmWait {
                waits_for: if w.scan_id.is_some() {
                    api_types::llm_activity::LlmWaitsFor::Scan
                } else {
                    api_types::llm_activity::LlmWaitsFor::Evaluation
                },
                project_id: w.project_id,
                since: w.since,
            }),
        continues_scan_id: r.continues_scan_id,
        continued_by_scan_id: scan_repo::continued_by(pool, r.id).await?,
        chain: continuation::chain(pool, r).await?,
        continuation: continuation::eligibility(pool, caller, r).await?,
        created_at: r.created_at,
        started_at: r.started_at,
        finished_at: r.finished_at,
    })
}

/// `scans.list` — member.
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ScanListQuery,
) -> AppResult<ScanListResponse> {
    who.require_full()?;
    let project_id = p.project_id;
    let access = rbac::require_project(state, who, project_id, Need::Read).await?;
    let limit = i64::from(p.limit.unwrap_or(50).clamp(1, 200));
    let rows = scan_repo::list(&state.pool, project_id, p.status, p.before, limit).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.requested_by)).await?;
    let next_before = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.created_at))
        .flatten();
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let continued: std::collections::HashMap<Uuid, Uuid> =
        scan_repo::continued_by_many(&state.pool, &ids)
            .await?
            .into_iter()
            .collect();
    // One context for the page: settings, caps, model blocks and active scans are shared.
    let mut ctx = continuation::Context::load(&state.pool, caller_of(access), project_id).await?;
    let mut answers = Vec::with_capacity(rows.len());
    for r in &rows {
        answers.push(ctx.answer(&state.pool, r).await?);
    }
    Ok(ScanListResponse {
        items: rows
            .iter()
            .zip(answers)
            .map(|(r, continuation)| ScanListItem {
                id: r.id,
                project_id: r.project_id,
                kind: r.kind,
                trigger: r.trigger,
                requested_by: user_ref(&users, r.requested_by),
                branch: r.branch.clone(),
                commit_sha: r.commit_sha.clone(),
                status: r.status,
                phase: r.phase,
                partial_reasons: r.partial_reasons.clone(),
                budget: budget(r),
                findings_delta: r
                    .summary
                    .as_ref()
                    .and_then(|s| s.get("findings_delta").cloned()),
                threat_model_unapproved: r.threat_model_unapproved,
                continues_scan_id: r.continues_scan_id,
                continued_by_scan_id: continued.get(&r.id).copied(),
                continuation,
                created_at: r.created_at,
                started_at: r.started_at,
                finished_at: r.finished_at,
            })
            .collect(),
        next_before,
    })
}

/// `scans.get` — member.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<Scan> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.id).await?;
    let access = rbac::require_project(state, who, project_id, Need::Read).await?;
    let row = scan_repo::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    scan_view_as(state, &row, caller_of(access)).await
}

/// ADR 0039, ADR 0052 (§ 6.1, § 35.1): a project can be scanned when it has a GitHub credential
/// whose access check does not fail, or no credential and a repository verified public
/// (`bench_local` needs neither). A failing access check (`token_invalid`, `repo_not_visible`)
/// is refused with `validation_failed` (`repository`, `repository_not_accessible`); when that
/// result is older than `REPO_ACCESS_RECHECK_SECS` a fresh check is queued first. Otherwise the
/// call is refused with (`repository`, `credential_required`); when the visibility is `unknown`
/// a fresh check is queued first. Queued checks are committed on their own, so the refusal does
/// not roll them back, and the UI updates through the `project.repo_*.updated` events.
pub(crate) async fn require_repository_access(state: &AppState, project_id: Uuid) -> AppResult<()> {
    let project = repo::projects::find_active(&state.pool, project_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if project.scan_ready() {
        return Ok(());
    }
    if project.access_blocks() {
        let mut conn = state.pool.acquire().await?;
        app_core::repo_access::recheck_if_stale(&mut conn, &project).await?;
        return Err(AppError::invalid_field(
            "repository",
            ScanUnavailableReason::RepositoryNotAccessible.as_str(),
        ));
    }
    if project.source_kind == "github"
        && project.visibility() == api_types::projects::RepoVisibility::Unknown
    {
        let mut conn = state.pool.acquire().await?;
        app_core::jobs::enqueue(&mut *conn, &repo_visibility_job(project_id)).await?;
    }
    Err(AppError::invalid_field("repository", "credential_required"))
}

/// D10 daily caps (§ 21.1): at most `limit` user-started scans of `kind` per project per UTC
/// calendar day; admins are never limited (their scans still count). Beyond it:
/// `too_many_requests` with the seconds until the next UTC midnight. Called once early (cheap
/// refusal, fixed error order) and again inside the creating transaction after
/// [`scan_repo::lock_scan_starts`], which makes the count and the insert atomic.
pub(crate) async fn check_daily_cap(
    conn: &mut PgConnection,
    who: &Authenticated,
    project_id: Uuid,
    kind: ScanKind,
    limit: i16,
) -> AppResult<()> {
    if who.is_admin() {
        return Ok(());
    }
    let (started, retry) = cap_usage(conn, project_id, kind).await?;
    if started >= i64::from(limit) {
        return Err(AppError::throttled(ErrorCode::TooManyRequests, retry));
    }
    Ok(())
}

/// User-started scans counted toward `kind`'s cap today (UTC) and the seconds until the next
/// UTC midnight (`app_core::availability::cap_usage`, shared with the continuation answer).
async fn cap_usage(
    conn: &mut PgConnection,
    project_id: Uuid,
    kind: ScanKind,
) -> AppResult<(i64, u64)> {
    availability::cap_usage(conn, project_id, kind).await
}

/// The daily cap of user-started scans of `kind` (D10): full and quick scans (and their
/// continuations) share `manual_scans_per_day`; tools-only scans have
/// `tools_only_scans_per_day` (ADR 0043).
pub(crate) fn daily_cap(kind: ScanKind, s: &EffectiveSettings) -> i16 {
    availability::daily_cap(kind, s)
}

/// The scan types `scans.start` and schedules accept, in the order `scans.availability` lists
/// them.
pub(crate) const STARTABLE: [ScanKind; 3] = [ScanKind::Full, ScanKind::Quick, ScanKind::ToolsOnly];

/// The effective settings of a project (`not_found` once archived).
pub(crate) async fn effective(state: &AppState, project_id: Uuid) -> AppResult<EffectiveSettings> {
    let mut conn = state.pool.acquire().await?;
    settings::effective(&mut conn, project_id).await
}

/// Refuses a scan whose agent groups have no usable model (§ 4.9, `app_core::availability`):
/// `validation_failed`, field `models`, reason `no_connector` (no LLM provider configured at all)
/// or `no_usable_models` (message naming the first group the scan type needs). A tools-only scan
/// is never refused here.
pub(crate) async fn require_usable_models(
    state: &AppState,
    project_id: Uuid,
    s: &EffectiveSettings,
    kind: ScanKind,
) -> AppResult<()> {
    match availability::model_block(&state.pool, project_id, kind, s.isolated_tests).await? {
        Some(b) => Err(model_refusal(b)),
        None => Ok(()),
    }
}

fn model_refusal(b: ModelBlock) -> AppError {
    AppError::Client {
        code: ErrorCode::ValidationFailed,
        message: b.message(),
        fields: vec![api_types::FieldError {
            field: "models".into(),
            reason: b.reason().into(),
        }],
        retry_after_seconds: None,
    }
}

/// Inserts the scan, queues its first phase and writes `scan.created`; the caller audits and
/// commits.
pub(crate) async fn create_scan(
    state: &AppState,
    conn: &mut PgConnection,
    new: &NewScan,
) -> AppResult<(ScanRow, PendingEvent)> {
    let row = scan_repo::insert(&mut *conn, new).await?;
    let job = phase_job(row.id, api_types::scans::ScanPhase::Source)
        .ok_or_else(|| AppError::Internal("no job for the source phase".into()))?;
    app_core::jobs::enqueue(&mut *conn, &job).await?;
    let mut data = json!({ "scan_id": row.id });
    if let Some(earlier) = row.continues_scan_id {
        data["continues_scan_id"] = json!(earlier);
    }
    let pending = state
        .notify(conn, ev::SCAN_CREATED, Some(row.project_id), data)
        .await?;
    Ok((row, pending))
}

/// The scan type `scans.start` and schedules accept: `full` (default), `quick` (ADR 0040),
/// `tools_only` (ADR 0042) or `targeted` (ADR 0048).
/// `reverify` is started from a finding only: `validation_failed` (`kind`, `not_allowed`).
pub(crate) fn startable_kind(kind: Option<ScanKind>) -> AppResult<ScanKind> {
    match kind.unwrap_or(ScanKind::Full) {
        ScanKind::Reverify => Err(AppError::invalid_field("kind", "not_allowed")),
        k => Ok(k),
    }
}

/// `scans.start` — resolver. `{project_id, kind?}`: the scan type (`full` by default, `quick`,
/// `targeted` or `tools_only`); branch, models and ceilings come from the admin's configuration
/// (a targeted scan has its own cost ceiling, § 36.9.1). A quick or targeted scan counts toward
/// the same daily cap as a full one; a targeted scan is refused with `no_pack_applies` (field
/// `kind`) when no check pack fits the project's profile; a tools-only scan has its own cap and
/// needs no model (ADR 0043). One full, quick, targeted or tools-only scan per project and branch at a
/// time. The refusals are those `scans.availability` reports, in the same order.
pub async fn start(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: StartScanParams,
) -> AppResult<Scan> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let kind = startable_kind(p.kind)?;
    require_repository_access(state, project_id).await?;
    let s = effective(state, project_id).await?;
    let cap = daily_cap(kind, &s);
    check_daily_cap(
        &mut *state.pool.acquire().await?,
        who,
        project_id,
        kind,
        cap,
    )
    .await?;
    require_usable_models(state, project_id, &s, kind).await?;
    if kind == ScanKind::Targeted {
        // § 36.9.6: last, like `no_pack_applies` in the preview.
        super::targeted::require_pack_applies(&state.pool, project_id).await?;
    }
    let new = NewScan::full(
        project_id,
        ScanTrigger::Manual,
        Some(who.user.id),
        None,
        None,
        &s,
    )
    .with_kind(kind);
    let mut tx = state.pool.begin().await?;
    scan_repo::lock_scan_starts(&mut tx, project_id).await?;
    check_daily_cap(&mut tx, who, project_id, kind, cap).await?;
    let (row, pending) = create_scan(state, &mut tx, &new).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::SCAN_START)
            .target("scan", row.id)
            .summary(json!({
                "project_id": project_id,
                "kind": row.kind,
                "branch": row.branch,
                "cost_ceiling_micros": row.cost_ceiling_micros,
            })),
    )
    .await?;
    tx.commit().await?;
    state.emit([pending]);
    scan_view(state, &row, who.is_admin()).await
}

/// `scans.availability` — member. Per startable scan type: can the caller start it now, and if
/// not the first reason in the order `scans.start` checks (role, repository, daily cap, models,
/// active scan). The single source of truth the UI mirrors (ADR 0043, § 6.9); nothing is
/// queued or changed.
pub async fn availability(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ScanAvailabilityQuery,
) -> AppResult<ScanAvailability> {
    who.require_full()?;
    let project_id = p.project_id;
    let access = rbac::require_project(state, who, project_id, Need::Read).await?;
    let project = repo::projects::find_active(&state.pool, project_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let s = effective(state, project_id).await?;
    let active = availability::scan_active(&state.pool, project_id, &s.branch).await?;
    let mut conn = state.pool.acquire().await?;
    let mut kinds = Vec::with_capacity(STARTABLE.len());
    for kind in STARTABLE {
        let (used, retry) = cap_usage(&mut conn, project_id, kind).await?;
        let cap = (!who.is_admin()).then(|| daily_cap(kind, &s));
        let block =
            availability::model_block(&state.pool, project_id, kind, s.isolated_tests).await?;
        let cap_reached = cap.is_some_and(|c| used >= i64::from(c));
        let reason = if access == api_types::ProjectAccess::Reader {
            Some(ScanUnavailableReason::NotAllowed)
        } else if project.access_blocks() {
            Some(ScanUnavailableReason::RepositoryNotAccessible)
        } else if !project.scan_ready() {
            Some(ScanUnavailableReason::ProjectNotReady)
        } else if cap_reached {
            Some(ScanUnavailableReason::CapReached)
        } else if let Some(b) = block {
            Some(match b {
                ModelBlock::NoConnector => ScanUnavailableReason::NoConnector,
                ModelBlock::NoUsableModels(_) => ScanUnavailableReason::NoUsableModels,
                ModelBlock::ModelsOutOfRotation(_) => ScanUnavailableReason::ModelsOutOfRotation,
            })
        } else if active {
            Some(ScanUnavailableReason::ScanActive)
        } else {
            None
        };
        kinds.push(ScanKindAvailability {
            kind,
            available: reason.is_none(),
            group: match reason {
                Some(
                    ScanUnavailableReason::NoUsableModels
                    | ScanUnavailableReason::ModelsOutOfRotation,
                ) => block.and_then(|b| b.group()),
                _ => None,
            },
            retry_after_seconds: (reason == Some(ScanUnavailableReason::CapReached))
                .then_some(retry),
            reason,
            used_today: used,
            daily_cap: cap,
            needs_model: availability::needs_model(kind),
        });
    }
    drop(conn);
    let caller = Caller {
        admin: who.is_admin(),
        may_resolve: access != api_types::ProjectAccess::Reader,
    };
    let continuable = match continuation::continuable_candidate(&state.pool, project_id).await? {
        Some(scan) => continuation::eligibility(&state.pool, caller, &scan).await?,
        None => None,
    };
    Ok(ScanAvailability {
        project_id,
        kinds,
        continuable,
    })
}

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`;
/// `docs/design/stage2.md` § 32.13). Empty since `scans.continue` was built.
pub const PENDING: &[&str] = &[];

/// The refusal of reasons 2-8 of § 32.4: `validation_failed`, field `scan_id`, the reason as the
/// field reason. The start reasons are refused by the same checks as `scans.start`.
fn continue_refusal(reason: ScanContinueReason) -> AppError {
    AppError::invalid_field("scan_id", reason.as_str())
}

/// `scans.continue` — resolver (§ 32, ADR 0046). Continues an unfinished full or quick scan as a
/// new linked scan on the same commit, with the guards and limits of `scans.start` for its kind
/// (no step-up, like `scans.start`). Guard order: session -> project of the scan (`not_found`
/// for non-members) -> `Need::Resolve` -> reasons 2-8 of § 32.4 (`validation_failed`,
/// `scan_id`) -> repository access -> daily cap of the kind -> models -> in one transaction
/// under the per-project start lock: the reasons and the cap again, the insert, `scan.source`,
/// `scan.created` and the `scan.continue` audit entry.
pub async fn continue_scan(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ContinueScanParams,
) -> AppResult<Scan> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.scan_id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let earlier = scan_repo::get(&state.pool, p.scan_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    {
        let mut conn = state.pool.acquire().await?;
        if let Some(r) =
            continuation::static_reason(&mut conn, &earlier, OffsetDateTime::now_utc()).await?
        {
            return Err(continue_refusal(r));
        }
    }
    require_repository_access(state, project_id).await?;
    let s = effective(state, project_id).await?;
    let cap = daily_cap(earlier.kind, &s);
    check_daily_cap(
        &mut *state.pool.acquire().await?,
        who,
        project_id,
        earlier.kind,
        cap,
    )
    .await?;
    require_usable_models(state, project_id, &s, earlier.kind).await?;
    let new = NewScan::continuation(&earlier, Some(who.user.id), &s);
    let mut tx = state.pool.begin().await?;
    scan_repo::lock_scan_starts(&mut tx, project_id).await?;
    // Re-checked under the lock: a concurrent continuation or a scan that finished meanwhile
    // (reasons 5 and 6) and the cap. `scans_continues_uq` is the last line (§ 32.3).
    if let Some(r) =
        continuation::static_reason(&mut tx, &earlier, OffsetDateTime::now_utc()).await?
    {
        return Err(continue_refusal(r));
    }
    check_daily_cap(&mut tx, who, project_id, earlier.kind, cap).await?;
    let (row, pending) = create_scan(state, &mut tx, &new).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::SCAN_CONTINUE)
            .target("scan", row.id)
            .summary(json!({
                "project_id": project_id,
                "kind": row.kind,
                "continues_scan_id": earlier.id,
                "chain_root_id": row.chain_root_id,
                "commit_sha": row.commit_sha,
                "cost_ceiling_micros": row.cost_ceiling_micros,
            })),
    )
    .await?;
    tx.commit().await?;
    state.emit([pending]);
    scan_view(state, &row, who.is_admin()).await
}

/// `scans.cancel` — resolver. Sets the cancel request; the worker stops the scan at the next
/// check. `conflict` once the scan ended.
pub async fn cancel(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<Scan> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let mut tx = state.pool.begin().await?;
    let row = scan_repo::request_cancel(&mut tx, p.id, who.user.id)
        .await?
        .ok_or_else(|| AppError::conflict("the scan already ended"))?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::SCAN_CANCEL)
            .target("scan", row.id)
            .summary(json!({ "project_id": project_id, "status": row.status, "phase": row.phase })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::SCAN_UPDATED,
            Some(project_id),
            json!({ "scan_id": row.id, "status": row.status, "phase": row.phase }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    scan_view(state, &row, who.is_admin()).await
}

/// `scans.coverage` — member.
pub async fn coverage(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ScanCoverageQuery,
) -> AppResult<ScanCoverageResponse> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.scan_id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let pool = &state.pool;
    let scan = scan_repo::get(pool, p.scan_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let (page, per_page) = repo::clamp_page(p.page, p.per_page);
    let prefix = p
        .path_prefix
        .as_deref()
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty());
    if prefix.is_some_and(|s| s.len() > 1024 || s.chars().any(char::is_control)) {
        return Err(AppError::invalid_field("path_prefix", "invalid_format"));
    }
    let (nodes, total) =
        coverage::aggregate(pool, p.scan_id, prefix, p.gaps_only, page, per_page).await?;
    let submodules = scan_repo::submodules(pool, p.scan_id)
        .await?
        .into_iter()
        .filter(|s| s.status != SubmoduleStatus::Fetched)
        .map(|s| s.path)
        .collect();
    let parse_failures = match scan.index_snapshot_id {
        Some(snap) => index::files(pool, snap)
            .await?
            .into_iter()
            .filter(|f| matches!(f.parse_status, ParseStatus::Failed))
            .map(|f| f.path)
            .take(MAX_PARSE_FAILURES)
            .collect(),
        None => Vec::new(),
    };
    Ok(ScanCoverageResponse {
        items: nodes
            .into_iter()
            .map(|n| CoverageNode {
                path: n.path,
                kind: n.kind.to_owned(),
                units: n.units,
                units_complete: n.units_complete,
                gaps: n.gaps,
                reasons: n.reasons,
                tier: n.tier,
            })
            .collect(),
        page,
        per_page,
        total,
        submodules,
        parse_failures,
    })
}

/// `scans.candidates` — member. Rejected and unverified candidates.
pub async fn candidates(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ScanItemsQuery,
) -> AppResult<Page<Candidate>> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.scan_id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let (page, per_page) = repo::clamp_page(p.page, p.per_page);
    let (rows, total) =
        finding_repo::list_candidates(&state.pool, p.scan_id, &p.statuses, page, per_page).await?;
    Ok(Page {
        items: rows
            .into_iter()
            .map(|r| Candidate {
                id: r.id,
                scan_id: r.candidate.scan_id,
                agent_class: r.candidate.agent_class,
                cwe: r.candidate.cwe,
                title: r.candidate.title,
                file_path: r.candidate.file_path,
                symbol: r.candidate.symbol,
                start_line: r.candidate.start_line,
                end_line: r.candidate.end_line,
                claim: r.candidate.claim,
                status: r.status,
                finding_id: r.finding_id,
                created_at: r.created_at,
            })
            .collect(),
        page,
        per_page,
        total: total.max(0) as u64,
    })
}

/// `scans.analyser_hits` — member. Secrets are redacted by the worker before storage.
pub async fn analyser_hits(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: AnalyserHitsQuery,
) -> AppResult<Page<AnalyserHitInfo>> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.scan_id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let (page, per_page) = repo::clamp_page(p.page, p.per_page);
    let filter = analysers::HitFilter {
        tool: p.tool,
        disposition: p.disposition,
        path_prefix: None,
    };
    let offset = u32::try_from(repo::offset(page, per_page)).unwrap_or(u32::MAX);
    let (rows, total) =
        analysers::list_hits(&state.pool, p.scan_id, &filter, per_page, offset).await?;
    Ok(Page {
        items: rows
            .into_iter()
            .map(|r| AnalyserHitInfo {
                id: r.id,
                tool: r.hit.tool,
                rule_id: r.hit.rule_id,
                file_path: r.hit.file_path,
                start_line: r.hit.start_line,
                end_line: r.hit.end_line,
                tool_severity: r.hit.tool_severity,
                message: r.hit.message,
                cwe: r.hit.cwe,
                package: r.hit.package,
                package_version: r.hit.package_version,
                advisory_id: r.hit.advisory_id,
                disposition: r.disposition,
            })
            .collect(),
        page,
        per_page,
        total: total.max(0) as u64,
    })
}

/// `scans.usage` — member.
pub async fn usage(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<ScanUsage> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Scan, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let scan = scan_repo::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let rows = scan_repo::usage(&state.pool, p.id).await?;
    // § 33.7: members see classes, statuses and counts; the provider's (sanitised) words go to
    // global administrators only.
    let admin = who.is_admin();
    let failures = scan_repo::call_failures(&state.pool, p.id).await?;
    Ok(ScanUsage {
        scan_id: p.id,
        rows: rows
            .into_iter()
            .map(|u| UsageRow {
                agent_group: u.agent_group,
                // § 34.17: the model's place in the group and the tasks it answered.
                role: usage_role(
                    &scan.config_snapshot,
                    u.agent_group,
                    u.model_id,
                    u.chain_position,
                ),
                model_name: u.model_name,
                tasks: u.tasks,
                calls: u.calls,
                input_tokens: u.input_tokens,
                output_tokens: u.output_tokens,
                cost_micros: u.cost_micros,
                failed_calls: u.failed_calls,
            })
            .collect(),
        budget: budget(&scan),
        failures: failures
            .into_iter()
            .map(|f| CallFailureRow {
                agent_group: f.agent_group,
                model_name: f.model_name,
                error_class: f.error_class,
                http_status: f.http_status,
                calls: f.calls,
                last_at: f.last_at,
                message: if admin { f.message } else { None },
            })
            .collect(),
    })
}

/// `scans.llm_calls` — admin. Keyset by call id (newest first).
pub async fn llm_calls(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: LlmCallsQuery,
) -> AppResult<LlmCallsResponse> {
    who.require_admin()?;
    scan_repo::get(&state.pool, p.scan_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let limit = i64::from(p.limit.unwrap_or(50).clamp(1, 200));
    let rows = scan_repo::list_calls(&state.pool, p.scan_id, p.before_id, limit).await?;
    let next_before_id = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.id))
        .flatten();
    Ok(LlmCallsResponse {
        items: rows
            .into_iter()
            .map(|r| LlmCallInfo {
                id: r.id,
                task_id: r.call.task_id,
                agent_group: r.call.agent_group,
                model_name: r.call.model_name,
                prompt_id: r.call.prompt_id,
                prompt_version: r.call.prompt_version,
                attempt: r.call.attempt,
                outcome: r.call.outcome,
                chain_position: r.call.chain_position,
                trial: r.call.trial,
                error_class: r.call.error_class,
                http_status: r.call.http_status,
                error_message: r.call.error_message,
                input_tokens: r.call.input_tokens,
                output_tokens: r.call.output_tokens,
                cost_micros: r.call.cost_micros,
                cost_source: r.call.cost_source,
                temperature_applied: r.call.temperature_applied,
                seed_applied: r.call.seed_applied,
                latency_ms: r.call.latency_ms,
                has_payload: r.has_payload,
                created_at: r.created_at,
            })
            .collect(),
        next_before_id,
    })
}

/// `scans.llm_payload.get` — admin+reauth. The payload contains source code: every read is
/// audited as `llm_payload.view` (the summary names the call, never the content).
pub async fn llm_payload_get(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: LlmPayloadParams,
) -> AppResult<LlmPayload> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let (project_id, request, response, expires_at) =
        scan_repo::get_payload(&state.pool, p.call_id)
            .await?
            .ok_or_else(AppError::not_found)?;
    if expires_at <= OffsetDateTime::now_utc() {
        return Err(AppError::not_found());
    }
    let mut conn = state.pool.acquire().await?;
    audit::record(
        &mut *conn,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_PAYLOAD_VIEW)
            .target("llm_call", p.call_id)
            .summary(json!({ "call_id": p.call_id, "project_id": project_id })),
    )
    .await?;
    Ok(LlmPayload {
        call_id: p.call_id,
        request,
        response,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_do_not_see_commands_or_egress_hosts_in_the_snapshot() {
        let snap = json!({"settings": {
            "install_command": "npm ci", "build_command": "make", "egress_hosts": ["a.example"],
            "isolated_tests": true
        }});
        let member = config_view(&snap, false);
        assert_eq!(member, json!({"settings": {"isolated_tests": true}}));
        assert_eq!(config_view(&snap, true), snap);
    }
}
