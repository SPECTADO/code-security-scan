//! `scan.finalise` (§ 6.4, § 6.6, § 9.6): the final status (`completed`, `partial` with its
//! reasons, or `cancelled`), the exact coverage gaps with their reasons, unverified candidates,
//! analyser hits nobody reviewed, the summary, `scan.finished` and the `scan.finish` audit entry.
//! A continuation's summary counts this link only and adds `continuation` (§ 32.9). Provider
//! refusals give the partial reason `llm_refused` and `summary.llm_refused` (§ 33.6). A targeted
//! scan stores the final state of each check first and adds `quick` and `targeted` (§ 36.9.3).

use std::collections::BTreeMap;
use std::sync::Arc;

use api_types::audit::actions;
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::jobs;
use app_core::domain::{
    CoverageReason, PartialReason, ProfileRunTrigger, ScanKind, ScanPhase, ScanStatus, TaskKind,
    TaskStatus,
};
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::{analysers as hits_repo, coverage, tasks};
use serde_json::{Value, json};

use super::ScanEnv;
use super::state::Outcome;
use super::task::HuntTaskInput;

fn coverage_reason(s: TaskStatus) -> Option<CoverageReason> {
    match s {
        TaskStatus::SkippedBudget => Some(CoverageReason::Budget),
        TaskStatus::SkippedTime => Some(CoverageReason::TimeLimit),
        TaskStatus::Failed => Some(CoverageReason::TaskFailed),
        TaskStatus::Cancelled => Some(CoverageReason::Cancelled),
        _ => None,
    }
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let cancel = scan.cancel_requested_at.is_some();
    let all = tasks::list(&env.pool, scan.id).await?;
    let readme = profile_readme(env, scan).await;
    // § 36.9.3: the final state of every check, before the cancelled tasks are written below
    // (queued tasks of a cancelled scan count as cancelled there).
    let targeted = if scan.kind == ScanKind::Targeted {
        super::targeted::finalise_checks(env, scan, &all).await?
    } else {
        Value::Null
    };
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    if cancel {
        tasks::skip_queued(&mut tx, scan.id, TaskStatus::Cancelled).await?;
    }
    // Exact gaps: the target units of every hunt task that did not complete get its reason.
    for t in all.iter().filter(|t| t.kind == TaskKind::Hunt) {
        let status = if cancel && t.status == TaskStatus::Queued {
            TaskStatus::Cancelled
        } else {
            t.status
        };
        if let Some(reason) = coverage_reason(status)
            && let Ok(input) = serde_json::from_value::<HuntTaskInput>(t.input.clone())
            && !input.hunt.target_units.is_empty()
        {
            coverage::set_reason_for(&mut tx, scan.id, &input.hunt.target_units, reason).await?;
        }
    }
    let has = |s: TaskStatus| all.iter().any(|t| t.status == s);
    let mut reasons: Vec<PartialReason> = Vec::new();
    let token_limited = scan
        .token_ceiling
        .is_some_and(|c| scan.tokens_in + scan.tokens_out >= c);
    if has(TaskStatus::SkippedBudget) {
        reasons.push(if token_limited {
            PartialReason::TokenLimit
        } else {
            PartialReason::BudgetExhausted
        });
    }
    if has(TaskStatus::SkippedTime) {
        reasons.push(PartialReason::TimeLimit);
    }
    if has(TaskStatus::Failed) {
        reasons.push(PartialReason::TasksFailed);
    }
    // § 34.8: a group had no model left. Its `group_exhausted` events say why: models out for
    // a hard refusal (`llm_refused`, § 33.6) or for soft failures only (`llm_unreachable`). The
    // `config_snapshot` keys of scans before § 34 are still read (a continued old scan).
    let events = scans::model_events(&env.pool, scan.id).await?;
    let (mut refused, mut unreachable) = scans::exhaustion_of(&events);
    refused.extend(scans::llm_refused_of(&scan.config_snapshot));
    refused.sort();
    refused.dedup_by_key(|e| (e.connector_id, e.model_id));
    unreachable.extend(super::task::unreachable_connectors(&scan.config_snapshot));
    unreachable.sort();
    unreachable.dedup();
    if !unreachable.is_empty() {
        reasons.push(PartialReason::LlmUnreachable);
    }
    if !refused.is_empty() {
        reasons.push(PartialReason::LlmRefused);
    }
    // Anything still open without a cause gets the scan-level one.
    let fallback = if cancel {
        Some(CoverageReason::Cancelled)
    } else if has(TaskStatus::SkippedTime) {
        Some(CoverageReason::TimeLimit)
    } else if has(TaskStatus::SkippedBudget) {
        Some(CoverageReason::Budget)
    } else if has(TaskStatus::Failed) {
        Some(CoverageReason::TaskFailed)
    } else {
        None
    };
    if let Some(r) = fallback {
        coverage::set_gap_reason(&mut tx, scan.id, r).await?;
    }
    // Candidates the Critic could not verify (not findings, D6).
    sqlx::query(
        "UPDATE candidates c SET status = CASE \
             WHEN EXISTS (SELECT 1 FROM scan_tasks t WHERE t.scan_id = c.scan_id \
                          AND t.task_key = 'critic:' || c.fingerprint AND t.status = 'skipped_time') \
             THEN 'unverified_time' ELSE 'unverified_budget' END \
         WHERE c.scan_id = $1 AND c.status = 'pending'",
    )
    .bind(scan.id)
    .execute(&mut *tx)
    .await?;
    hits_repo::finalise_pending(&mut tx, scan.id).await?;
    scans::release_stale_reservations(&mut tx, scan.id).await?;

    let status = if cancel {
        ScanStatus::Cancelled
    } else if reasons.is_empty() {
        ScanStatus::Completed
    } else {
        ScanStatus::Partial
    };
    let mut summary = summary(env, scan, &all).await?;
    if matches!(scan.kind, ScanKind::Quick | ScanKind::Targeted) {
        summary["quick"] = super::quick::summary(env, scan).await?;
    }
    if !targeted.is_null() {
        summary["targeted"] = targeted;
    }
    if scan.kind == ScanKind::ToolsOnly {
        summary["tools_only"] = super::tools_only::summary(env, scan).await?;
    }
    if !unreachable.is_empty() {
        summary["llm_unreachable_connectors"] = json!(unreachable);
    }
    if !refused.is_empty() {
        summary["llm_refused"] = json!(refused);
    }
    if let Some(c) = super::continuation::summary(env, scan).await? {
        summary["continuation"] = c;
    }
    scans::set_summary(&mut tx, scan.id, &summary).await?;
    scans::set_status(
        &mut tx,
        scan.id,
        status,
        ScanPhase::Cleanup,
        if status == ScanStatus::Partial {
            &reasons
        } else {
            &[]
        },
        None,
    )
    .await?;
    scans::skip_pending_phases(
        &mut tx,
        scan.id,
        &[ScanPhase::Finalise, ScanPhase::Cleanup],
        if cancel {
            "cancelled"
        } else {
            "not_applicable"
        },
    )
    .await?;
    super::state::publish(
        &mut tx,
        ev::SCAN_FINISHED,
        scan.project_id,
        json!({"scan_id": scan.id, "status": status.as_str()}),
    )
    .await;
    audit::record(
        &mut *tx,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::SCAN_FINISH)
            .target("scan", scan.id)
            .summary(json!({
                "project_id": scan.project_id,
                "status": status.as_str(),
                "partial_reasons": reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                "kind": scan.kind.as_str(),
            })),
    )
    .await?;
    // § 31.3: every full, quick, targeted and tools-only scan with a usable snapshot refreshes
    // the profile (a targeted scan that computed the layer at its start stores it here, § 36.9).
    if matches!(status, ScanStatus::Completed | ScanStatus::Partial)
        && matches!(
            scan.kind,
            ScanKind::Full | ScanKind::Quick | ScanKind::Targeted | ScanKind::ToolsOnly
        )
        && let Some(snapshot) = scan.index_snapshot_id
    {
        if let Some(r) = &readme {
            app_core::repo::index::set_readme(&mut tx, snapshot, r).await?;
        }
        app_core::jobs::enqueue(
            &mut *tx,
            &jobs::profile_build_job(jobs::ProfileBuildJob {
                project_id: scan.project_id,
                scan_id: Some(scan.id),
                trigger: ProfileRunTrigger::Auto,
                requested_by: None,
                model_layer: true,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Outcome::done(json!({"status": status.as_str()})))
}

/// The README excerpt for the profile's summary call (§ 31.8), masked with the scan's final
/// masking set; only when this replica still holds the source copy (never cloned for it).
async fn profile_readme(env: &Arc<ScanEnv>, scan: &ScanRow) -> Option<String> {
    let root = env.runtime.get_plain(scan.id).source.lock().await.clone()?;
    let text = tokio::task::spawn_blocking(move || crate::profile::collect::readme(&root))
        .await
        .ok()??;
    match env.runtime.get_plain(scan.id).masker(env, scan).await {
        Ok(m) => Some(m.mask(&text)),
        Err(e) => {
            tracing::warn!(scan_id = %scan.id, error = %e, "README not masked; left out");
            None
        }
    }
}

async fn summary(env: &ScanEnv, scan: &ScanRow, all: &[tasks::TaskRow]) -> anyhow::Result<Value> {
    let mut by_status: BTreeMap<&str, i64> = BTreeMap::new();
    for t in all {
        *by_status.entry(t.status.as_str()).or_default() += 1;
    }
    let sev: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, count(*) FROM findings WHERE project_id = $1 AND last_seen_scan_id = $2 \
           AND state IN ('new', 'confirmed') AND counted GROUP BY severity",
    )
    .bind(scan.project_id)
    .bind(scan.id)
    .fetch_all(&env.pool)
    .await?;
    // ADR 0043: unverified findings are counted on their own, not among the regular ones
    // (leaked secrets and vulnerable dependencies excepted, `findings.counted`).
    let (created, unverified_created): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE counted), count(*) FILTER (WHERE outcome = 'unverified') \
         FROM findings WHERE project_id = $1 AND first_seen_scan_id = $2",
    )
    .bind(scan.project_id)
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let unverified_open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM findings WHERE project_id = $1 AND outcome = 'unverified' \
           AND state IN ('new', 'confirmed')",
    )
    .bind(scan.project_id)
    .fetch_one(&env.pool)
    .await?;
    let (units, complete, gaps): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE classes_done = classes_planned), \
           count(*) FILTER (WHERE classes_done <> classes_planned) \
         FROM scan_unit_coverage WHERE scan_id = $1",
    )
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let (cands_unverified,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM candidates WHERE scan_id = $1 \
           AND status IN ('pending', 'unverified_budget', 'unverified_time')",
    )
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let fresh = scans::get(&env.pool, scan.id)
        .await?
        .unwrap_or_else(|| scan.clone());
    // The keys the web reads (§ 29.1 WP10 record): new, fixed, regressions, protected,
    // needs_review, open, by_severity, library_mode and findings_delta.
    let (fixed, regressions, dismissed): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(DISTINCT e.finding_id) FILTER (WHERE e.kind = 'state_changed' AND f.state = 'fixed'), \
                count(DISTINCT e.finding_id) FILTER (WHERE e.kind = 'regression'), \
                count(DISTINCT e.finding_id) FILTER (WHERE e.kind = 'state_changed' \
                  AND e.data->>'dismissed_by' = 'critic') \
         FROM finding_events e JOIN findings f ON f.id = e.finding_id \
         WHERE f.project_id = $1 AND e.scan_id = $2",
    )
    .bind(scan.project_id)
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let (protected, needs_review): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE outcome = 'protected'), \
                count(*) FILTER (WHERE outcome = 'needs_review') \
         FROM findings WHERE project_id = $1 AND last_seen_scan_id = $2 AND counted",
    )
    .bind(scan.project_id)
    .bind(scan.id)
    .fetch_one(&env.pool)
    .await?;
    let open_sev: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, count(*) FROM findings WHERE project_id = $1 \
           AND state IN ('new', 'confirmed') AND counted GROUP BY severity",
    )
    .bind(scan.project_id)
    .fetch_all(&env.pool)
    .await?;
    let mut by_severity: BTreeMap<String, i64> = ["critical", "high", "medium", "low", "info"]
        .into_iter()
        .map(|k| (k.to_owned(), 0))
        .collect();
    let mut open = 0i64;
    for (sev, n) in open_sev {
        open += n;
        *by_severity.entry(sev).or_default() += n;
    }
    let library_mode = {
        let mut conn = env.pool.acquire().await?;
        scans::phase(&mut conn, scan.id, ScanPhase::Plan)
            .await?
            .and_then(|p| p.detail.get("library_mode").and_then(Value::as_bool))
            .unwrap_or(false)
    };
    Ok(json!({
        "new": created,
        "fixed": fixed,
        "regressions": regressions,
        "protected": protected,
        "needs_review": needs_review,
        "open": open,
        "by_severity": by_severity,
        "library_mode": library_mode,
        "findings_delta": {"new": created, "fixed": fixed, "regressions": regressions, "open": open,
                           "unverified_new": unverified_created},
        "unverified_new": unverified_created,
        "unverified_open": unverified_open,
        "unverified_dismissed": dismissed,
        "kind": scan.kind.as_str(),
        "tasks": by_status,
        "findings_open_seen": sev.into_iter().collect::<BTreeMap<_, _>>(),
        "findings_created": created,
        "candidates_unverified": cands_unverified,
        "coverage": {"units": units, "units_complete": complete, "gaps": gaps},
        "cost_micros": fresh.cost_spent_micros,
        "tokens_in": fresh.tokens_in,
        "tokens_out": fresh.tokens_out,
        "cost_incomplete": fresh.cost_incomplete,
        "reverify_finding_id": if scan.kind == ScanKind::Reverify { json!(scan.target_finding_id) } else { Value::Null },
    }))
}
