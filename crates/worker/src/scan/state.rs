//! The phase state machine (§ 6.1): the exactly-once guard, the transitions (next phase enqueued
//! in the transaction that ends this one), the join of prepare/index/analysers, scan failure,
//! cancellation routing (§ 6.4) and the progress events (§ 6.7).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::Context as _;
use api_types::audit::actions;
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::jobs::phase_job;
use app_core::domain::{PhaseStatus, ScanErrorCode, ScanKind, ScanPhase, ScanStatus};
use app_core::events;
use app_core::jobs;
use app_core::repo::llm_schedule;
use app_core::repo::scans::{self, PhaseStart, ScanRow};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::ScanEnv;

/// What a phase body decided.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The phase succeeded; the next phase follows.
    Done(Value),
    /// The phase failed but the scan continues (prepare, analysers, mapping).
    PhaseFailed(Value),
    /// The phase did not apply.
    Skipped(Value),
    /// The scan fails (`failed`, error code); cleanup follows.
    ScanFailed {
        code: ScanErrorCode,
        message: String,
        detail: Value,
    },
}

impl Outcome {
    pub fn done(detail: Value) -> Self {
        Outcome::Done(detail)
    }

    pub fn fail(code: ScanErrorCode, message: &str) -> Self {
        Outcome::ScanFailed {
            code,
            message: message.chars().take(500).collect(),
            detail: json!({ "error_code": code.as_str() }),
        }
    }

    fn status(&self) -> PhaseStatus {
        match self {
            Outcome::Done(_) => PhaseStatus::Done,
            Outcome::PhaseFailed(_) | Outcome::ScanFailed { .. } => PhaseStatus::Failed,
            Outcome::Skipped(_) => PhaseStatus::Skipped,
        }
    }

    fn detail(&self) -> &Value {
        match self {
            Outcome::Done(d) | Outcome::PhaseFailed(d) | Outcome::Skipped(d) => d,
            Outcome::ScanFailed { detail, .. } => detail,
        }
    }
}

/// Phases whose failure does not fail the scan.
fn soft_phase(p: ScanPhase) -> bool {
    matches!(
        p,
        ScanPhase::Prepare
            | ScanPhase::Analysers
            | ScanPhase::Mapping
            | ScanPhase::Isotest
            | ScanPhase::Report
    )
}

/// Runs one phase job.
pub async fn run_phase(
    env: &Arc<ScanEnv>,
    scan_id: Uuid,
    phase: ScanPhase,
    last_attempt: bool,
) -> anyhow::Result<()> {
    let Some(scan) = scans::get(&env.pool, scan_id).await? else {
        return Ok(());
    };
    if scan.status == ScanStatus::Queued && phase == ScanPhase::Source {
        wait_for_providers(env, &scan).await?;
    }
    {
        let mut conn = env.pool.acquire().await?;
        // The API (as `scanner_app`) cannot write `scan_phases`; the worker creates them.
        scans::ensure_phases(&mut conn, scan_id).await?;
        if scan.is_finished() && !matches!(phase, ScanPhase::Cleanup | ScanPhase::Finalise) {
            // A late job of a scan that already ended (failure or cancel): record and stop.
            scans::finish_phase(
                &mut conn,
                scan_id,
                phase,
                PhaseStatus::Skipped,
                &json!({"reason": "scan_finished"}),
            )
            .await?;
            return Ok(());
        }
        if let PhaseStart::AlreadyFinished(_) =
            scans::start_phase(&mut conn, scan_id, phase).await?
        {
            return Ok(());
        }
        if scan.status == ScanStatus::Queued {
            let mut tx = sqlx::Connection::begin(&mut *conn).await?;
            scans::set_status(&mut tx, scan_id, ScanStatus::Running, phase, &[], None).await?;
            publish_updated(&mut tx, &scan, ScanStatus::Running, phase).await;
            tx.commit().await?;
        } else if !scan.is_finished() {
            scans::set_phase(&mut conn, scan_id, phase).await?;
        }
    }

    // Cancellation (§ 6.4): every phase before finalise is skipped once a cancel is requested.
    let cancelled = scan.cancel_requested_at.is_some();
    let outcome = if cancelled && !matches!(phase, ScanPhase::Finalise | ScanPhase::Cleanup) {
        Ok(Outcome::Skipped(json!({"reason": "cancelled"})))
    } else if phase == ScanPhase::Finalise && scan.is_finished() {
        // Finalise committed before a crash: only the transition to cleanup is left.
        Ok(Outcome::Done(json!({"resumed": true})))
    } else {
        run_body(env, &scan, phase).await
    };
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(scan_id = %scan_id, phase = %phase, error = %e, "phase failed");
            if !last_attempt {
                return Err(e);
            }
            let msg = super::short_error(&e);
            if matches!(phase, ScanPhase::Cleanup) || soft_phase(phase) {
                Outcome::PhaseFailed(json!({ "error": msg }))
            } else if matches!(phase, ScanPhase::Index) {
                Outcome::fail(ScanErrorCode::IndexFailed, &msg)
            } else {
                Outcome::fail(ScanErrorCode::Internal, &msg)
            }
        }
    };
    transition(env, scan_id, phase, outcome).await
}

/// § 37: scans that need the same limited provider run one after another. Returns
/// [`crate::runner::Defer`] while another scan, or an evaluation that already runs, has it. The
/// scan stays `queued`, so its time limit has not started. A cancelled scan does not wait.
async fn wait_for_providers(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<()> {
    if scan.cancel_requested_at.is_some() {
        let mut conn = env.pool.acquire().await?;
        llm_schedule::end_wait(&mut conn, scan.id).await?;
        return Ok(());
    }
    let groups = super::models::groups_of(scan.kind);
    if groups.is_empty() {
        return Ok(());
    }
    let connectors = env
        .models
        .snapshot(&env.pool, scan.project_id)
        .await?
        .first_connectors(groups);
    if llm_schedule::admit_scan(&env.pool, scan.id, &connectors).await? {
        return Ok(());
    }
    Err(crate::runner::Defer(env.timing.scan_wait).into())
}

async fn run_body(env: &Arc<ScanEnv>, scan: &ScanRow, phase: ScanPhase) -> anyhow::Result<Outcome> {
    match phase {
        ScanPhase::Source => super::source::run(env, scan).await,
        ScanPhase::Sandbox => super::sandbox::run_sandbox_phase(env, scan).await,
        ScanPhase::Prepare => super::prepare::run(env, scan).await,
        ScanPhase::Index => super::index::run(env, scan).await,
        ScanPhase::Analysers => super::analysers::run(env, scan).await,
        ScanPhase::Mapping => super::mapping::run(env, scan).await,
        ScanPhase::Plan => super::plan::run(env, scan).await,
        ScanPhase::Hunt => super::dispatch::run(env, scan).await,
        ScanPhase::Isotest => super::isotest::run(env, scan).await,
        ScanPhase::Report => super::report::run(env, scan).await,
        ScanPhase::Finalise => super::finalise::run(env, scan).await,
        ScanPhase::Cleanup => super::cleanup::run(env, scan).await,
        ScanPhase::Queued | ScanPhase::Done => Ok(Outcome::Skipped(json!({}))),
    }
}

/// The phase after `phase` on the normal path (`None`: the join decides, or the end).
fn next_phases(kind: ScanKind, phase: ScanPhase) -> &'static [ScanPhase] {
    use ScanPhase as P;
    match (kind, phase) {
        (_, P::Source) => &[P::Sandbox],
        (ScanKind::Full, P::Sandbox) => &[P::Prepare, P::Index, P::Analysers],
        (ScanKind::Reverify, P::Sandbox) => &[P::Index],
        // Quick (§ 6.8): no install, no mapping, no isolated tests.
        (ScanKind::Quick, P::Sandbox) => &[P::Index, P::Analysers],
        (ScanKind::Quick, P::Plan) => &[P::Hunt],
        (ScanKind::Quick, P::Hunt) => &[P::Report],
        (ScanKind::Quick, P::Report) => &[P::Finalise],
        // Targeted (§ 36.9): the phases of a quick scan; plan and hunt also carry the packs.
        (ScanKind::Targeted, P::Sandbox) => &[P::Index, P::Analysers],
        (ScanKind::Targeted, P::Plan) => &[P::Hunt],
        (ScanKind::Targeted, P::Hunt) => &[P::Report],
        (ScanKind::Targeted, P::Report) => &[P::Finalise],
        // Tools-only (§ 6.9): no install, no model call of any kind.
        (ScanKind::ToolsOnly, P::Sandbox) => &[P::Index, P::Analysers],
        (ScanKind::ToolsOnly, P::Plan) => &[P::Finalise],
        (ScanKind::Full, P::Mapping) => &[P::Plan],
        (ScanKind::Full, P::Plan) => &[P::Hunt],
        (ScanKind::Full, P::Hunt) => &[P::Isotest],
        (ScanKind::Reverify, P::Hunt) => &[P::Finalise],
        (ScanKind::Full, P::Isotest) => &[P::Report],
        (ScanKind::Full, P::Report) => &[P::Finalise],
        (_, P::Finalise) => &[P::Cleanup],
        _ => &[],
    }
}

const JOIN: [ScanPhase; 3] = [ScanPhase::Prepare, ScanPhase::Index, ScanPhase::Analysers];

/// Ends `phase` with `outcome` and enqueues what follows, in one transaction under the scan
/// row lock. A duplicate run that lost the race changes nothing.
pub async fn transition(
    env: &ScanEnv,
    scan_id: Uuid,
    phase: ScanPhase,
    outcome: Outcome,
) -> anyhow::Result<()> {
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let scan = scans::lock(&mut tx, scan_id)
        .await?
        .context("scan disappeared")?;
    if !scans::finish_phase(&mut tx, scan_id, phase, outcome.status(), outcome.detail()).await? {
        return Ok(());
    }
    match &outcome {
        Outcome::ScanFailed { code, message, .. } if !scan.is_finished() => {
            fail_in_tx(&mut tx, &scan, *code, message).await?;
        }
        _ if matches!(phase, ScanPhase::Cleanup) => {
            if scan.is_finished() {
                scans::set_phase(&mut tx, scan_id, ScanPhase::Done).await?;
            }
        }
        // Finalise set the final status itself; cleanup always follows.
        _ if phase == ScanPhase::Finalise => {
            if let Some(job) = phase_job(scan_id, ScanPhase::Cleanup) {
                jobs::enqueue(&mut *tx, &job).await?;
            }
        }
        _ if scan.is_finished() => {}
        _ => {
            let to_finalise = scan.cancel_requested_at.is_some() && phase != ScanPhase::Finalise;
            let mut next: Vec<ScanPhase> = if to_finalise {
                vec![ScanPhase::Finalise]
            } else {
                next_phases(scan.kind, phase).to_vec()
            };
            if JOIN.contains(&phase) && !to_finalise {
                // The join (§ 6.1): the last of the three enqueues what follows.
                let phases = scans::phases_in(&mut tx, scan_id).await?;
                let all_ended = phases.iter().filter(|p| JOIN.contains(&p.phase)).all(|p| {
                    matches!(
                        p.status,
                        PhaseStatus::Done | PhaseStatus::Failed | PhaseStatus::Skipped
                    )
                });
                if all_ended {
                    next = match scan.kind {
                        ScanKind::Full => vec![ScanPhase::Mapping],
                        ScanKind::Reverify => vec![ScanPhase::Hunt],
                        ScanKind::Quick | ScanKind::ToolsOnly | ScanKind::Targeted => {
                            vec![ScanPhase::Plan]
                        }
                    };
                }
            }
            if phase == ScanPhase::Sandbox && !to_finalise {
                let (skip, reason): (&[ScanPhase], &str) = match scan.kind {
                    ScanKind::Full => (&[], ""),
                    ScanKind::Reverify => (&[ScanPhase::Prepare, ScanPhase::Analysers], "reverify"),
                    ScanKind::Quick => (
                        &[ScanPhase::Prepare, ScanPhase::Mapping, ScanPhase::Isotest],
                        "quick",
                    ),
                    ScanKind::Targeted => (
                        &[ScanPhase::Prepare, ScanPhase::Mapping, ScanPhase::Isotest],
                        "targeted",
                    ),
                    ScanKind::ToolsOnly => (
                        &[
                            ScanPhase::Prepare,
                            ScanPhase::Mapping,
                            ScanPhase::Hunt,
                            ScanPhase::Isotest,
                            ScanPhase::Report,
                        ],
                        "tools_only",
                    ),
                };
                for p in skip {
                    scans::finish_phase(
                        &mut tx,
                        scan_id,
                        *p,
                        PhaseStatus::Skipped,
                        &json!({ "reason": reason }),
                    )
                    .await?;
                }
            }
            for p in &next {
                if let Some(job) = phase_job(scan_id, *p) {
                    jobs::enqueue(&mut *tx, &job).await?;
                }
            }
            if let Some(p) = next.first() {
                scans::set_phase(&mut tx, scan_id, *p).await?;
                publish_updated(&mut tx, &scan, scan.status, *p).await;
            }
        }
    }
    tx.commit().await?;
    if phase == ScanPhase::Cleanup {
        env.runtime.forget(scan_id);
        env.agents.release(scan_id);
    }
    Ok(())
}

/// Fails the scan inside the caller's transaction: status `failed`, every pending phase except
/// cleanup `skipped`, cleanup enqueued, `scan.finished` published, `scan.finish` audited.
pub async fn fail_in_tx(
    tx: &mut PgConnection,
    scan: &ScanRow,
    code: ScanErrorCode,
    message: &str,
) -> anyhow::Result<()> {
    scans::set_status(
        tx,
        scan.id,
        ScanStatus::Failed,
        ScanPhase::Cleanup,
        &[],
        Some((code, message)),
    )
    .await?;
    scans::skip_pending_phases(tx, scan.id, &[ScanPhase::Cleanup], "scan_failed").await?;
    if let Some(job) = phase_job(scan.id, ScanPhase::Cleanup) {
        jobs::enqueue(&mut *tx, &job).await?;
    }
    publish(
        tx,
        ev::SCAN_FINISHED,
        scan.project_id,
        json!({"scan_id": scan.id, "status": ScanStatus::Failed.as_str()}),
    )
    .await;
    audit::record(
        &mut *tx,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::SCAN_FINISH)
            .target("scan", scan.id)
            .summary(json!({
                "project_id": scan.project_id,
                "status": "failed",
                "error_code": code.as_str(),
            })),
    )
    .await?;
    Ok(())
}

/// Fails a scan outside a phase transition (e.g. the hunt dispatcher's last attempt).
pub async fn fail_scan(
    env: &ScanEnv,
    scan_id: Uuid,
    code: ScanErrorCode,
    message: &str,
) -> anyhow::Result<()> {
    let mut conn = env.pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let Some(scan) = scans::lock(&mut tx, scan_id).await? else {
        return Ok(());
    };
    if !scan.is_finished() {
        fail_in_tx(&mut tx, &scan, code, message).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Publishes an event; a payload the closed schema refuses is logged and dropped (an event is
/// an invalidation hint, never worth failing a transition for).
pub async fn publish(conn: &mut PgConnection, name: &str, project_id: Uuid, data: Value) {
    if let Err(e) = events::publish(conn, name, Some(project_id), data).await {
        tracing::warn!(event = name, error = %e, "event not published");
    }
}

async fn publish_updated(
    conn: &mut PgConnection,
    scan: &ScanRow,
    status: ScanStatus,
    phase: ScanPhase,
) {
    publish(
        conn,
        ev::SCAN_UPDATED,
        scan.project_id,
        json!({"scan_id": scan.id, "status": status.as_str(), "phase": phase.as_str()}),
    )
    .await;
}

fn throttle() -> &'static Mutex<HashMap<Uuid, Instant>> {
    static T: OnceLock<Mutex<HashMap<Uuid, Instant>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `scan.progress`, at most once per scan per throttle period (§ 6.7); `force` bypasses the
/// throttle (the last update of a phase).
pub async fn progress(
    env: &ScanEnv,
    scan: &ScanRow,
    phase: ScanPhase,
    done: i64,
    total: i64,
    force: bool,
) {
    {
        let mut t = throttle().lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if !force
            && t.get(&scan.id)
                .is_some_and(|last| now.duration_since(*last) < env.timing.progress_throttle)
        {
            return;
        }
        t.insert(scan.id, now);
        if t.len() > 10_000 {
            t.clear();
        }
    }
    let Ok(mut conn) = env.pool.acquire().await else {
        return;
    };
    publish(
        &mut conn,
        ev::SCAN_PROGRESS,
        scan.project_id,
        json!({"scan_id": scan.id, "phase": phase.as_str(), "done": done.max(0), "total": total.max(0)}),
    )
    .await;
}
