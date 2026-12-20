//! Findings: list, detail, history, comments, lifecycle, assignment, review resolution,
//! re-verification, severity overrides and the isolated test (docs/design/stage2.md § 12, § 15,
//! § 21.1).
//!
//! Members read everything of a project's findings; resolvers (and admins) act on them through
//! the lifecycle of § 15 (`fixed` is never set by hand); only project admins decide severity
//! overrides, and a proposal can be withdrawn only by its author. Free text written here
//! (reasons, notes, comments) is stored as data and reaches later prompts only fenced. Guard
//! order: session -> role -> project access -> validation -> write.

use std::collections::HashMap;

use api_types::audit::actions;
use api_types::findings::{
    AssignFindingParams, CreateFindingCommentParams, DecideSeverityParams, EventActorKind,
    ExploitPath, Finding, FindingComment, FindingCounts, FindingCountsQuery, FindingEvent,
    FindingEventKind, FindingEvidence, FindingFacts, FindingGetParams, FindingHistoryQuery,
    FindingHistoryResponse, FindingListItem, FindingListQuery, FindingOutcome, FindingSort,
    FindingState, FindingTest, FindingTestResponse, FindingTestRun, FindingTestSummary,
    OverrideStatus, ProposeSeverityParams, ProtectingControl, ResolveReviewParams, ReverifyParams,
    ReviewAction, SetFindingStateParams, SeverityEstimate, SeverityOverride,
};
use api_types::scans::{Scan, ScanKind};
use api_types::ws::stage2_events as ev;
use api_types::{IdParams, Page, UserRef};
use app_core::audit::{self, AuditEvent};
use app_core::findings::lifecycle;
use app_core::findings::overrides::facts_hash;
use app_core::repo::findings::{
    self as repo_f, FindingFilter, FindingRow, NewFindingEvent, OverrideRow,
};
use app_core::repo::scans::NewScan;
use app_core::repo::{self, ProjectOf};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;
use sqlx::PgPool;
use time::Date;
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use super::scans as scan_ops;
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::{AppState, PendingEvent};

/// Longest reason, note or justification (§ 15).
const MAX_REASON: usize = 4000;
/// Longest text search and path prefix.
const MAX_QUERY: usize = 200;

fn date_str(d: Option<Date>) -> Option<String> {
    d.map(|d| d.to_string())
}

fn parse_date(s: &str) -> AppResult<Date> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    Date::parse(s, &fmt).map_err(|_| AppError::invalid_field("review_date", "invalid_format"))
}

/// Optional free text: trimmed, at most [`MAX_REASON`] characters, no NUL.
fn text(field: &str, s: Option<&str>) -> AppResult<Option<String>> {
    let Some(s) = s.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > MAX_REASON {
        return Err(AppError::invalid_field(field, "too_long"));
    }
    if s.contains('\0') {
        return Err(AppError::invalid_field(field, "invalid_format"));
    }
    Ok(Some(s.to_owned()))
}

fn override_dto(o: &OverrideRow, users: &HashMap<Uuid, UserRef>) -> SeverityOverride {
    SeverityOverride {
        id: o.id,
        finding_id: o.finding_id,
        proposed_severity: o.proposed_severity,
        reason: o.reason.clone(),
        requested_by: user_ref(users, o.requested_by),
        status: o.status,
        decided_by: user_ref(users, o.decided_by),
        decided_at: o.decided_at,
        decision_note: o.decision_note.clone(),
        created_at: o.created_at,
    }
}

async fn override_view(pool: &PgPool, o: &OverrideRow) -> AppResult<SeverityOverride> {
    let users = user_refs(pool, [o.requested_by, o.decided_by]).await?;
    Ok(override_dto(o, &users))
}

/// `true` when the project's latest scan ran without an approved threat model (§ 13: findings
/// carry the flag while the model is unapproved).
async fn threat_model_unapproved(pool: &PgPool, project_id: Uuid) -> AppResult<bool> {
    Ok(app_core::repo::threat_models::approved(pool, project_id)
        .await?
        .is_none())
}

/// `finding_evidence` with its id (the WP7 repository row has none; the API needs it).
#[derive(sqlx::FromRow)]
struct EvidenceDb {
    id: Uuid,
    role: String,
    file_path: Option<String>,
    start_line: Option<i32>,
    end_line: Option<i32>,
    commit_sha: Option<String>,
    excerpt: String,
    note: Option<String>,
    position: i16,
}

/// `protecting_controls` with its id.
#[derive(sqlx::FromRow)]
struct ControlDb {
    id: Uuid,
    kind: String,
    file_path: Option<String>,
    symbol: Option<String>,
    description: String,
    status: String,
}

/// The full finding view.
pub(crate) async fn finding_view(state: &AppState, f: &FindingRow) -> AppResult<Finding> {
    let pool = &state.pool;
    let overrides = repo_f::overrides(pool, f.id).await?;
    let active = f
        .active_override_id
        .and_then(|id| overrides.iter().find(|o| o.id == id));
    let pending = overrides
        .iter()
        .find(|o| o.status == OverrideStatus::Pending);
    let users = user_refs(
        pool,
        [f.assignee_id, f.state_changed_by]
            .into_iter()
            .chain(active.iter().flat_map(|o| [o.requested_by, o.decided_by]))
            .chain(pending.iter().flat_map(|o| [o.requested_by, o.decided_by])),
    )
    .await?;
    let evidence: Vec<EvidenceDb> = sqlx::query_as(
        "SELECT id, role, file_path, start_line, end_line, commit_sha, excerpt, note, position \
         FROM finding_evidence WHERE finding_id = $1 ORDER BY position, id",
    )
    .bind(f.id)
    .fetch_all(pool)
    .await?;
    let controls: Vec<ControlDb> = sqlx::query_as(
        "SELECT id, kind, file_path, symbol, description, status \
         FROM protecting_controls WHERE finding_id = $1 ORDER BY control_fingerprint, id",
    )
    .bind(f.id)
    .fetch_all(pool)
    .await?;
    let test = repo_f::test_of(pool, f.id)
        .await?
        .map(|(t, runs)| FindingTestSummary {
            framework: t.framework,
            last_result: runs.first().map(|r| r.result),
            runs: i32::try_from(runs.len()).unwrap_or(i32::MAX),
        });
    let bad = |what: &str| AppError::Internal(format!("unexpected {what} in the database"));
    Ok(Finding {
        id: f.id,
        project_id: f.project_id,
        number: f.number,
        fingerprint: f.fingerprint.clone(),
        agent_class: f.agent_class,
        cwe: f.cwe.clone(),
        cwe_class: f.cwe_class.clone(),
        title: f.title.clone(),
        file_path: f.file_path.clone(),
        submodule_path: f.submodule_path.clone(),
        symbol: f.symbol.clone(),
        start_line: f.start_line,
        end_line: f.end_line,
        entry_points: f.entry_points.clone(),
        state: f.state,
        is_regression: f.is_regression,
        outcome: f.outcome,
        needs_review_reason: f.needs_review_reason,
        needs_review_note: f.needs_review_note.clone(),
        level: f.level,
        severity: f.severity,
        computed_severity: f.computed_severity,
        severity_rule_version: f.severity_rule_version,
        severity_source: f.severity_source,
        severity_estimate: f
            .severity_estimate
            .clone()
            .and_then(|e| serde_json::from_value::<SeverityEstimate>(e).ok()),
        counted: f.counted,
        active_override: active.map(|o| override_dto(o, &users)),
        pending_override: pending.map(|o| override_dto(o, &users)),
        facts: serde_json::from_value::<FindingFacts>(f.facts.clone()).ok(),
        cvss_vector: f.cvss_vector.clone(),
        cvss_score: f.cvss_score,
        exploit_path: f
            .exploit_path
            .clone()
            .and_then(|p| serde_json::from_value::<ExploitPath>(p).ok()),
        description: f.description.clone(),
        impact: f.impact.clone(),
        fix_proposal: f.fix_proposal.clone(),
        report_language: f.report_language.clone(),
        accepted_risk_reason: f.accepted_risk_reason.clone(),
        review_date: date_str(f.review_date),
        false_positive_reason: f.false_positive_reason.clone(),
        assignee: user_ref(&users, f.assignee_id),
        changed_since_decision: f.changed_since_decision,
        evidence: evidence
            .into_iter()
            .map(|e| {
                Ok(FindingEvidence {
                    id: e.id,
                    role: api_types::findings::EvidenceRole::parse(&e.role)
                        .ok_or_else(|| bad("evidence role"))?,
                    file_path: e.file_path,
                    start_line: e.start_line,
                    end_line: e.end_line,
                    commit_sha: e.commit_sha,
                    excerpt: e.excerpt,
                    note: e.note,
                    position: e.position,
                })
            })
            .collect::<AppResult<_>>()?,
        controls: controls
            .into_iter()
            .map(|c| {
                Ok(ProtectingControl {
                    id: c.id,
                    kind: api_types::findings::ControlKind::parse(&c.kind)
                        .ok_or_else(|| bad("control kind"))?,
                    file_path: c.file_path,
                    symbol: c.symbol,
                    description: c.description,
                    status: api_types::findings::ControlStatus::parse(&c.status)
                        .ok_or_else(|| bad("control status"))?,
                })
            })
            .collect::<AppResult<_>>()?,
        test,
        first_seen_scan_id: f.first_seen_scan_id,
        last_seen_scan_id: f.last_seen_scan_id,
        last_verified_scan_id: f.last_verified_scan_id,
        threat_model_unapproved: threat_model_unapproved(pool, f.project_id).await?,
        state_changed_by: user_ref(&users, f.state_changed_by),
        state_changed_at: f.state_changed_at,
        created_at: f.created_at,
        updated_at: f.updated_at,
    })
}

async fn load(state: &AppState, id: Uuid) -> AppResult<FindingRow> {
    repo_f::get(&state.pool, id)
        .await?
        .ok_or_else(AppError::not_found)
}

/// `finding.updated` with the names of what changed.
async fn finding_updated(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    f: &FindingRow,
    changed: &[&str],
) -> AppResult<PendingEvent> {
    state
        .notify(
            conn,
            ev::FINDING_UPDATED,
            Some(f.project_id),
            json!({ "finding_id": f.id, "changed": changed }),
        )
        .await
}

/// `findings.list` — member. Offset pagination in the requested order (WP7 `list_sorted`).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: FindingListQuery,
) -> AppResult<Page<FindingListItem>> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let trim = |s: Option<String>| s.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let path_prefix = trim(p.path_prefix);
    let q = trim(p.q);
    for (field, v) in [("path_prefix", &path_prefix), ("q", &q)] {
        if v.as_deref()
            .is_some_and(|s| s.chars().count() > MAX_QUERY || s.chars().any(char::is_control))
        {
            return Err(AppError::invalid_field(field, "invalid_format"));
        }
    }
    let filter = FindingFilter {
        project_id,
        states: p.states,
        outcomes: p.outcomes,
        severities: p.severities,
        levels: p.levels,
        classes: p.classes,
        regression: p.regression,
        assignee_id: p.assignee_id,
        changed_since_decision: p.changed_since_decision,
        review_due: p.review_due,
        path_prefix,
        text: q,
        scope: p.scope,
    };
    let (page, per_page) = repo::clamp_page(p.page, p.per_page);
    let (rows, total) = repo_f::list_sorted(
        &state.pool,
        &filter,
        p.sort.unwrap_or(FindingSort::Severity),
        page,
        per_page,
    )
    .await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.assignee_id)).await?;
    let unapproved = threat_model_unapproved(&state.pool, project_id).await?;
    Ok(Page {
        items: rows
            .iter()
            .map(|f| FindingListItem {
                id: f.id,
                number: f.number,
                title: f.title.clone(),
                agent_class: f.agent_class,
                cwe: f.cwe.clone(),
                file_path: f.file_path.clone(),
                submodule_path: f.submodule_path.clone(),
                symbol: f.symbol.clone(),
                state: f.state,
                is_regression: f.is_regression,
                outcome: f.outcome,
                needs_review_reason: f.needs_review_reason,
                level: f.level,
                severity: f.severity,
                computed_severity: f.computed_severity,
                severity_source: f.severity_source,
                counted: f.counted,
                override_active: f.active_override_id.is_some(),
                assignee: user_ref(&users, f.assignee_id),
                changed_since_decision: f.changed_since_decision,
                review_date: date_str(f.review_date),
                threat_model_unapproved: unapproved,
                updated_at: f.updated_at,
            })
            .collect(),
        page,
        per_page,
        total: total.max(0) as u64,
    })
}

/// `findings.counts` — member. The project's open findings counted in SQL by the rule of ADR
/// 0043: unverified findings are kept out of the regular counts (except leaked secrets and
/// vulnerable dependencies) and counted on their own.
pub async fn counts(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: FindingCountsQuery,
) -> AppResult<FindingCounts> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Read).await?;
    let c = repo_f::counts(&state.pool, p.project_id).await?;
    Ok(FindingCounts {
        project_id: p.project_id,
        open: c.open,
        protected: c.protected,
        needs_review: c.needs_review,
        not_model_verified: c.not_model_verified,
        unverified: c.unverified,
    })
}

/// `findings.get` — member. `{id}` or `{project_id, number}`.
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: FindingGetParams,
) -> AppResult<Finding> {
    who.require_full()?;
    let project_id = finding_project(state, &p).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let row = match p.id {
        Some(id) => repo_f::get(&state.pool, id).await?,
        None => {
            repo_f::get_by_number(&state.pool, project_id, p.number.unwrap_or_default()).await?
        }
    }
    .ok_or_else(AppError::not_found)?;
    finding_view(state, &row).await
}

/// `findings.history` — member. Keyset by event id (newest first).
pub async fn history(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: FindingHistoryQuery,
) -> AppResult<FindingHistoryResponse> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let limit = i64::from(p.limit.unwrap_or(50).clamp(1, 200));
    let rows = repo_f::history(&state.pool, p.id, p.before_id, limit).await?;
    let users = user_refs(&state.pool, rows.iter().map(|r| r.event.actor_user_id)).await?;
    let next_before_id = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| r.id))
        .flatten();
    Ok(FindingHistoryResponse {
        items: rows
            .into_iter()
            .map(|r| FindingEvent {
                id: r.id,
                kind: r.event.kind,
                scan_id: r.event.scan_id,
                actor_kind: r.event.actor_kind,
                actor: user_ref(&users, r.event.actor_user_id),
                data: r.event.data,
                occurred_at: r.occurred_at,
            })
            .collect(),
        next_before_id,
    })
}

/// `findings.comments.list` — member.
pub async fn comments_list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<Vec<FindingComment>> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    let rows = repo_f::comments(&state.pool, p.id).await?;
    let users = user_refs(&state.pool, rows.iter().map(|c| c.author_id)).await?;
    Ok(rows
        .into_iter()
        .map(|c| FindingComment {
            id: c.id,
            finding_id: c.finding_id,
            author: user_ref(&users, c.author_id),
            body: c.body,
            created_at: c.created_at,
            edited_at: c.edited_at,
        })
        .collect())
}

/// `findings.comments.create` — resolver. The body is stored as data (never interpreted).
pub async fn comments_create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: CreateFindingCommentParams,
) -> AppResult<FindingComment> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    if p.body.contains('\0') {
        return Err(AppError::invalid_field("body", "invalid_format"));
    }
    let mut tx = state.pool.begin().await?;
    let c = repo_f::add_comment(&mut tx, p.id, who.user.id, &p.body).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_COMMENT)
            .target("finding", p.id)
            .summary(json!({ "project_id": project_id, "comment_id": c.id })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::FINDING_COMMENTED,
            Some(project_id),
            json!({ "finding_id": p.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let users = user_refs(&state.pool, [c.author_id]).await?;
    Ok(FindingComment {
        id: c.id,
        finding_id: c.finding_id,
        author: user_ref(&users, c.author_id),
        body: c.body,
        created_at: c.created_at,
        edited_at: c.edited_at,
    })
}

/// `findings.set_state` — resolver. § 15: `fixed` is never set by hand; false positive and
/// accepted risk need a reason; reopening needs a reason; `review_date` only for accepted risk.
pub async fn set_state(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: SetFindingStateParams,
) -> AppResult<Finding> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    if p.state == FindingState::Fixed {
        return Err(AppError::invalid_field("state", "not_allowed"));
    }
    let reason = text("reason", p.reason.as_deref())?;
    let review_date = p
        .review_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_date)
        .transpose()?;
    let before = load(state, p.id).await?;
    let mut tx = state.pool.begin().await?;
    let after = repo_f::set_state(
        &mut tx,
        p.id,
        p.state,
        reason.as_deref(),
        review_date,
        None,
        Some(who.user.id),
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_STATE_CHANGE)
            .target("finding", p.id)
            .summary(json!({
                "project_id": project_id,
                "number": after.number,
                "before": { "state": before.state },
                "after": { "state": after.state, "review_date": date_str(after.review_date) },
                "reason_given": reason.is_some(),
            })),
    )
    .await?;
    let pending = finding_updated(state, &mut tx, &after, &["state"]).await?;
    tx.commit().await?;
    state.emit([pending]);
    finding_view(state, &after).await
}

/// Whether `user_id` may be assigned in the project: an active admin or a project member.
async fn assignable(pool: &PgPool, project_id: Uuid, user_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users u WHERE u.id = $1 AND u.deleted_at IS NULL \
           AND u.disabled_at IS NULL AND (u.role = 'admin' OR EXISTS ( \
             SELECT 1 FROM project_members m WHERE m.project_id = $2 AND m.user_id = u.id)))",
    )
    .bind(user_id)
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// `findings.assign` — resolver. The assignee must be an admin or a member of the project
/// (§ 15); `null` unassigns. Writes the `assigned` event with the acting user.
pub async fn assign(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: AssignFindingParams,
) -> AppResult<Finding> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    if let Some(a) = p.assignee_id
        && !assignable(&state.pool, project_id, a).await?
    {
        return Err(AppError::invalid_field("assignee_id", "not_a_member"));
    }
    let before = load(state, p.id).await?;
    let mut tx = state.pool.begin().await?;
    let after = repo_f::assign(&mut tx, p.id, p.assignee_id).await?;
    repo_f::add_event(
        &mut tx,
        &NewFindingEvent {
            finding_id: p.id,
            scan_id: None,
            kind: FindingEventKind::Assigned,
            actor_kind: EventActorKind::User,
            actor_user_id: Some(who.user.id),
            data: json!({ "from": before.assignee_id, "to": p.assignee_id }),
        },
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_ASSIGN)
            .target("finding", p.id)
            .summary(json!({
                "project_id": project_id,
                "before": { "assignee_id": before.assignee_id },
                "after": { "assignee_id": after.assignee_id },
            })),
    )
    .await?;
    let pending = finding_updated(state, &mut tx, &after, &["assignee"]).await?;
    tx.commit().await?;
    state.emit([pending]);
    finding_view(state, &after).await
}

/// Creates the re-verification scan of a finding (§ 11.5): repository access, the daily cap
/// (`reverify_per_day`, admins not limited), usable models, one active per finding; event
/// `reverify_requested` and audit `finding.reverify` (`via` names the calling method).
async fn start_reverify(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    f: &FindingRow,
    note: Option<String>,
    via: &str,
) -> AppResult<(Scan, Vec<PendingEvent>)> {
    if !lifecycle::is_open(f.state) {
        return Err(AppError::conflict(
            "only an open finding can be re-verified",
        ));
    }
    scan_ops::require_repository_access(state, f.project_id).await?;
    let s = scan_ops::effective(state, f.project_id).await?;
    scan_ops::check_daily_cap(
        &mut *state.pool.acquire().await?,
        who,
        f.project_id,
        ScanKind::Reverify,
        s.reverify_per_day,
    )
    .await?;
    scan_ops::require_usable_models(state, f.project_id, &s, ScanKind::Reverify).await?;
    let new = NewScan::reverify(f.project_id, f.id, Some(who.user.id), note.clone(), &s);
    let mut tx = state.pool.begin().await?;
    app_core::repo::scans::lock_scan_starts(&mut tx, f.project_id).await?;
    scan_ops::check_daily_cap(
        &mut tx,
        who,
        f.project_id,
        ScanKind::Reverify,
        s.reverify_per_day,
    )
    .await?;
    let (scan, created) = scan_ops::create_scan(state, &mut tx, &new).await?;
    repo_f::add_event(
        &mut tx,
        &NewFindingEvent {
            finding_id: f.id,
            scan_id: Some(scan.id),
            kind: FindingEventKind::ReverifyRequested,
            actor_kind: EventActorKind::User,
            actor_user_id: Some(who.user.id),
            data: json!({ "scan_id": scan.id, "note": note }),
        },
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_REVERIFY)
            .target("finding", f.id)
            .summary(json!({
                "project_id": f.project_id,
                "number": f.number,
                "scan_id": scan.id,
                "cost_ceiling_micros": scan.cost_ceiling_micros,
                "via": via,
            })),
    )
    .await?;
    let updated = finding_updated(state, &mut tx, f, &["history"]).await?;
    tx.commit().await?;
    let view = scan_ops::scan_view(state, &scan, who.is_admin()).await?;
    Ok((view, vec![created, updated]))
}

/// `findings.resolve_review` — resolver. On a `needs_review` finding: `confirm` (outcome
/// exploitable, state confirmed; WP7 `confirm_review`), `false_positive` (the note is the
/// required reason) or `reverify` (a re-verification scan, capped like `findings.reverify`).
pub async fn resolve_review(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ResolveReviewParams,
) -> AppResult<Finding> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let note = text("note", p.note.as_deref())?;
    let before = load(state, p.id).await?;
    if before.outcome != FindingOutcome::NeedsReview || !lifecycle::is_open(before.state) {
        return Err(AppError::conflict("the finding does not need review"));
    }
    let audit_review = async |tx: &mut sqlx::PgConnection, after: &FindingRow| {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::FINDING_RESOLVE_REVIEW)
                .target("finding", p.id)
                .summary(json!({
                    "project_id": project_id,
                    "number": after.number,
                    "action": p.action,
                    "before": { "state": before.state, "outcome": before.outcome },
                    "after": { "state": after.state, "outcome": after.outcome },
                })),
        )
        .await
    };
    match p.action {
        ReviewAction::Confirm => {
            let mut tx = state.pool.begin().await?;
            let after = repo_f::confirm_review(&mut tx, p.id, who.user.id, note.as_deref()).await?;
            audit_review(&mut tx, &after).await?;
            let pending =
                finding_updated(state, &mut tx, &after, &["state", "outcome", "severity"]).await?;
            tx.commit().await?;
            state.emit([pending]);
            finding_view(state, &after).await
        }
        ReviewAction::FalsePositive => {
            let Some(reason) = note else {
                return Err(AppError::invalid_field("note", "required"));
            };
            let mut tx = state.pool.begin().await?;
            let after = repo_f::set_state(
                &mut tx,
                p.id,
                FindingState::FalsePositive,
                Some(&reason),
                None,
                None,
                Some(who.user.id),
            )
            .await?;
            audit_review(&mut tx, &after).await?;
            let pending = finding_updated(state, &mut tx, &after, &["state"]).await?;
            tx.commit().await?;
            state.emit([pending]);
            finding_view(state, &after).await
        }
        ReviewAction::Reverify => {
            let (_scan, pending) =
                start_reverify(state, who, ctx, &before, note, "findings.resolve_review").await?;
            state.emit(pending);
            finding_view(state, &load(state, p.id).await?).await
        }
    }
}

/// `findings.reverify` — resolver. Creates a `reverify` scan with `reverify_ceiling_micros`;
/// `conflict` if one is active for the finding; `too_many_requests` beyond `reverify_per_day`
/// (admins are not limited); the repository-access rule of `scans.start`.
pub async fn reverify(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ReverifyParams,
) -> AppResult<Scan> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let note = text("note", p.note.as_deref())?;
    let f = load(state, p.id).await?;
    let (scan, pending) = start_reverify(state, who, ctx, &f, note, "findings.reverify").await?;
    state.emit(pending);
    Ok(scan)
}

/// `findings.severity.propose` — resolver. Reason required; one pending request per finding.
pub async fn severity_propose(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ProposeSeverityParams,
) -> AppResult<SeverityOverride> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let reason = text("reason", Some(&p.reason))?.unwrap_or_default();
    let f = load(state, p.id).await?;
    if f.outcome == FindingOutcome::Unverified {
        // ADR 0043: an analyser-only finding has a tool estimate, not a rule severity to
        // override; a quick or full scan (or a re-verification) verifies it first.
        return Err(AppError::conflict(
            "the finding is not verified yet; its severity is the tool's estimate",
        ));
    }
    let basis_facts = facts_hash(&f.facts)?;
    let mut tx = state.pool.begin().await?;
    let o = repo_f::propose_override(
        &mut tx,
        f.id,
        p.severity,
        &reason,
        who.user.id,
        &f.code_context_fingerprint,
        &basis_facts,
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_SEVERITY_PROPOSE)
            .target("finding", f.id)
            .summary(json!({
                "project_id": project_id,
                "request_id": o.id,
                "before": { "severity": f.severity },
                "proposed_severity": o.proposed_severity,
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::SEVERITY_OVERRIDE_UPDATED,
            Some(project_id),
            json!({ "finding_id": f.id, "request_id": o.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    override_view(&state.pool, &o).await
}

/// `findings.severity.decide` — project-admin. Approve or reject a pending request with a note.
pub async fn severity_decide(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: DecideSeverityParams,
) -> AppResult<SeverityOverride> {
    who.require_full()?;
    let project_id =
        repo::project_of(&state.pool, ProjectOf::SeverityOverride, p.request_id).await?;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let note = text("note", p.note.as_deref())?;
    let status = if p.approve {
        OverrideStatus::Approved
    } else {
        OverrideStatus::Rejected
    };
    let before = repo_f::get_override(&state.pool, p.request_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if before.status != OverrideStatus::Pending {
        return Err(AppError::conflict("the request is no longer pending"));
    }
    let mut tx = state.pool.begin().await?;
    let o = repo_f::close_override(
        &mut tx,
        p.request_id,
        status,
        Some(who.user.id),
        note.as_deref(),
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_SEVERITY_DECIDE)
            .target("finding", o.finding_id)
            .summary(json!({
                "project_id": project_id,
                "request_id": o.id,
                "decision": o.status,
                "proposed_severity": o.proposed_severity,
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::SEVERITY_OVERRIDE_UPDATED,
            Some(project_id),
            json!({ "finding_id": o.finding_id, "request_id": o.id }),
        )
        .await?;
    let mut events = vec![pending];
    if p.approve {
        // The approved override changed the finding's effective severity.
        events.push(
            state
                .notify(
                    &mut tx,
                    ev::FINDING_UPDATED,
                    Some(project_id),
                    json!({ "finding_id": o.finding_id, "changed": ["severity"] }),
                )
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(events);
    override_view(&state.pool, &o).await
}

/// `findings.severity.withdraw` — resolver, own request only (WP1 gate): another user's request
/// is refused with `forbidden` (the caller can see the project, so the request is no secret).
pub async fn severity_withdraw(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<SeverityOverride> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::SeverityOverride, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Resolve).await?;
    let before = repo_f::get_override(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if before.requested_by != Some(who.user.id) {
        return Err(AppError::forbidden());
    }
    if before.status != OverrideStatus::Pending {
        return Err(AppError::conflict("the request is no longer pending"));
    }
    let mut tx = state.pool.begin().await?;
    let o = repo_f::close_override(
        &mut tx,
        p.id,
        OverrideStatus::Withdrawn,
        Some(who.user.id),
        None,
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::FINDING_SEVERITY_WITHDRAW)
            .target("finding", o.finding_id)
            .summary(json!({ "project_id": project_id, "request_id": o.id })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::SEVERITY_OVERRIDE_UPDATED,
            Some(project_id),
            json!({ "finding_id": o.finding_id, "request_id": o.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    override_view(&state.pool, &o).await
}

/// `findings.test.get` — member. The test code is plain text (rendered, never run, by the UI).
pub async fn test_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<FindingTestResponse> {
    who.require_full()?;
    let project_id = repo::project_of(&state.pool, ProjectOf::Finding, p.id).await?;
    rbac::require_project(state, who, project_id, Need::Read).await?;
    Ok(match repo_f::test_of(&state.pool, p.id).await? {
        None => FindingTestResponse {
            test: None,
            runs: Vec::new(),
        },
        Some((t, runs)) => FindingTestResponse {
            test: Some(FindingTest {
                id: t.id,
                framework: t.framework,
                file_path: t.file_path,
                code: t.code,
                target_package: t.target_package,
                created_scan_id: t.created_scan_id,
                review: t.review,
                created_at: t.created_at,
            }),
            runs: runs
                .into_iter()
                .map(|r| FindingTestRun {
                    id: r.id,
                    scan_id: r.scan_id,
                    purpose: r.purpose,
                    result: r.result,
                    exit_code: r.exit_code,
                    output_tail: r.output_tail,
                    duration_ms: r.duration_ms,
                    created_at: r.created_at,
                })
                .collect(),
        },
    })
}

/// Project of a finding addressed by `id` or by `project_id` + `number`; `not_found` when
/// neither form is complete or no such finding exists.
async fn finding_project(state: &AppState, p: &FindingGetParams) -> AppResult<uuid::Uuid> {
    match (p.id, p.project_id, p.number) {
        (Some(id), _, _) => repo::project_of(&state.pool, ProjectOf::Finding, id).await,
        (None, Some(project_id), Some(number)) => {
            repo::finding_project_by_number(&state.pool, project_id, number).await
        }
        _ => Err(app_core::AppError::not_found()),
    }
}
