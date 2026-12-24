//! `llm.evaluate` (`docs/design/stage2.md` § 34.12) and the automatic proposal (§ 34.13).
//!
//! One loop per job: pick the oldest `queued` model whose connector is in rotation (`FOR UPDATE
//! SKIP LOCKED`), insert its probe run and mark it `running` in the same transaction, run the
//! probe (`super::Probe::probe`, chat and decision task sets), map the run to `evaluated` or
//! `not_evaluated`, repeat. A model no group can use ends `not_evaluated` /
//! `no_applicable_group` without a run.
//!
//! **One evaluation at a time.** The run insert keeps `llm_probe_runs_one_active_uq`. When it is
//! refused, another `llm.evaluate` job that is `running` owns the active run and this job ends
//! (the API queues a follow-up job while one runs, `repo::llm_models::kick_evaluation`, so no
//! queued model is left behind); with no such job the active run is a crashed attempt's and is
//! resumed here. This replaces the design's "re-enqueue in 30 s".
//!
//! **Thorough evaluation (§ 38).** A model queued with depth `deep` is evaluated quickly first
//! when its quick result is missing or old, then goes back to the queue for the thorough run. A
//! thorough run never takes the quick result away: the model ends `evaluated` again, and the
//! scores (or why there are none) are read from the run.
//!
//! **A scan goes first (§ 37).** An evaluation that stopped for a scan keeps its active run; the
//! deferred job continues it before it takes another model.
//!
//! When the queue drains after at least one model reached `evaluated`, a rule-only proposal is
//! stored `ready` with the groups that are a clear gain (`better_groups`); nothing is written to
//! `agent_group_configs` (the admin applies).

use std::collections::HashMap;

use api_types::audit::actions;
use api_types::llm::{EvaluationDepth, EvaluationReason};
use api_types::llm_setup::ProbeRunStatus;
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::AgentGroup;
use app_core::domain::ProbeOrigin;
use app_core::domain::jobs::LLM_EVALUATE;
use app_core::error::AppError;
use app_core::jobs::Job;
use app_core::llm_setup::evaluation::{self, RunOutcome};
use app_core::llm_setup::proposal::{CurrentChain, StoredProposal, is_better};
use app_core::llm_setup::rank::Candidate;
use app_core::llm_setup::{
    DECISION_PROBE_VERSION, DEEP_PROBE_VERSION, PROBE_VERSION, RANK_RULE_VERSION, plan, suitability,
};
use app_core::repo::agent_configs;
use app_core::repo::llm_connectors;
use app_core::repo::llm_models;
use app_core::repo::llm_schedule;
use app_core::repo::llm_setup::{self as repo, NewProbeRun};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::{Pool, Probe, Setup, publish};
use crate::handlers::{JobContext, JobHandler};
use crate::runner::Defer;

/// How long the evaluation queue sleeps while a scan has the provider (§ 37).
pub(super) const SCAN_FIRST_RETRY: std::time::Duration = std::time::Duration::from_secs(15);

/// `llm.evaluate` (§ 34.12).
pub struct Evaluate(pub Setup);

/// The next step of the loop.
enum Next {
    /// No queued model is left that can run now.
    Empty,
    /// Another `llm.evaluate` job owns the active run.
    Busy,
    /// A model was settled without a run (`no_applicable_group`).
    Settled,
    /// Run (or resume) `run_id` for `model_id` (`None`: a resumed run whose model is not
    /// `running` any more).
    Run {
        model_id: Option<Uuid>,
        run_id: Uuid,
    },
}

#[derive(Default)]
struct Tally {
    evaluated: usize,
    not_evaluated: usize,
}

#[async_trait::async_trait]
impl JobHandler for Evaluate {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<Value>> {
        let mut tally = Tally::default();
        let mut current: Option<(Option<Uuid>, Uuid)> = None;
        let res = self
            .evaluate(&ctx.pool, job, &mut tally, &mut current)
            .await;
        match res {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.downcast_ref::<Defer>().is_some() => Err(e),
            Err(e) if job.attempts >= job.max_attempts => {
                tracing::warn!(error = %e, "evaluation failed");
                if let Some((model_id, run_id)) = current {
                    internal_error(&ctx.pool, model_id, run_id).await;
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

/// `llm_model.updated` (the event names the connector too).
async fn model_updated(pool: &PgPool, model_id: Uuid, connector_id: Uuid) {
    publish(
        pool,
        ev::LLM_MODEL_UPDATED,
        json!({"connector_id": connector_id, "model_id": model_id}),
    )
    .await;
}

/// Last attempt: the run ends `failed` and its model `not_evaluated` / `internal_error`.
async fn internal_error(pool: &PgPool, model_id: Option<Uuid>, run_id: Uuid) {
    let res = async {
        let mut conn = pool.acquire().await?;
        repo::finish_probe_run(
            &mut conn,
            run_id,
            ProbeRunStatus::Failed,
            &[],
            Some("internal_error"),
        )
        .await?;
        let ids = match model_id {
            Some(id) => vec![id],
            None => llm_models::running_for_run(&mut conn, run_id).await?,
        };
        for id in &ids {
            llm_models::finish_not_evaluated(
                &mut conn,
                *id,
                Some(run_id),
                EvaluationReason::InternalError,
                None,
            )
            .await?;
        }
        Ok::<_, AppError>(ids)
    }
    .await;
    match res {
        Ok(ids) => {
            publish(pool, ev::LLM_PROBE_UPDATED, json!({"run_id": run_id})).await;
            for id in ids {
                if let Ok(Some(m)) = llm_models::get(pool, id).await {
                    model_updated(pool, id, m.connector_id).await;
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "evaluation failure not recorded"),
    }
}

impl Evaluate {
    async fn evaluate(
        &self,
        pool: &PgPool,
        job: &Job,
        tally: &mut Tally,
        current: &mut Option<(Option<Uuid>, Uuid)>,
    ) -> anyhow::Result<Value> {
        loop {
            match next(pool, job.id).await? {
                Next::Empty => break,
                Next::Busy => {
                    return Ok(json!({"skipped": "another_evaluation_running"}));
                }
                Next::Settled => tally.not_evaluated += 1,
                Next::Run { model_id, run_id } => {
                    *current = Some((model_id, run_id));
                    match Probe(self.0.clone()).probe(pool, run_id).await {
                        Ok(_) => {}
                        // Stopped for a scan: `evaluation_waits_for_scan` is true below.
                        Err(e) if e.downcast_ref::<Defer>().is_some() => {
                            *current = None;
                            break;
                        }
                        Err(e) => return Err(e.context("evaluation run")),
                    }
                    if let Some(id) = model_id {
                        if settle(pool, id, run_id).await? {
                            tally.evaluated += 1;
                        } else {
                            tally.not_evaluated += 1;
                        }
                    }
                    *current = None;
                }
            }
        }
        // § 37: models that wait only because a scan goes first are taken up after it.
        let waits = llm_schedule::evaluation_waits_for_scan(pool).await?;
        let proposal = if tally.evaluated > 0 {
            auto_propose(pool).await?
        } else {
            None
        };
        if waits {
            return Err(Defer(SCAN_FIRST_RETRY).into());
        }
        Ok(json!({
            "evaluated": tally.evaluated,
            "not_evaluated": tally.not_evaluated,
            "auto_proposal_id": proposal,
        }))
    }
}

/// What to run next for a queued model: its depth and groups.
fn planned(m: &llm_models::LlmModelRow, cand: &Candidate) -> (EvaluationDepth, Vec<AgentGroup>) {
    let quick = plan::servable_groups(cand, &[]);
    if m.evaluation.depth == EvaluationDepth::Quick {
        return (EvaluationDepth::Quick, quick);
    }
    let deep = suitability::deep_groups(cand);
    let current = m.evaluation.version.is_some_and(|v| v >= PROBE_VERSION);
    if deep.is_empty() || (!current && !quick.is_empty()) {
        (EvaluationDepth::Quick, quick)
    } else {
        (EvaluationDepth::Deep, deep)
    }
}

/// Whether another live `llm.evaluate` job runs.
async fn other_job_runs(pool: &PgPool, job_id: Uuid) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs
          WHERE kind = $1 AND status = 'running' AND id <> $2
            AND (lease_expires_at IS NULL OR lease_expires_at > now()))",
    )
    .bind(LLM_EVALUATE)
    .bind(job_id)
    .fetch_one(pool)
    .await?)
}

/// The unfinished evaluation run of a crashed or deferred attempt, with its model.
async fn unfinished(pool: &PgPool) -> anyhow::Result<Option<(Option<Uuid>, Uuid)>> {
    let mut conn = pool.acquire().await?;
    let Some(run) = repo::active_probe_run(&mut conn).await? else {
        return Ok(None);
    };
    let model = llm_models::running_for_run(&mut conn, run.id)
        .await?
        .first()
        .copied();
    Ok(Some((model, run.id)))
}

/// One step of the queue (§ 34.12 step 1).
async fn next(pool: &PgPool, job_id: Uuid) -> anyhow::Result<Next> {
    if let Some((Some(model_id), run_id)) = unfinished(pool).await? {
        if other_job_runs(pool, job_id).await? {
            return Ok(Next::Busy);
        }
        // Still a scan first: nothing else can start either, one evaluation runs at a time. A
        // cancelled run ends now; that needs no call.
        let mut conn = pool.acquire().await?;
        let cancelled = repo::probe_cancel_requested(&mut conn, run_id).await?;
        drop(conn);
        if !cancelled && !llm_schedule::resume_run(pool, run_id, model_id).await? {
            return Ok(Next::Empty);
        }
        return Ok(Next::Run {
            model_id: Some(model_id),
            run_id,
        });
    }
    let mut tx = pool.begin().await?;
    let Some(m) = llm_models::lock_next_queued(&mut tx).await? else {
        tx.commit().await?;
        return Ok(Next::Empty);
    };
    let Some(c) = llm_connectors::get(pool, m.connector_id).await? else {
        tx.commit().await?;
        return Ok(Next::Empty);
    };
    let cand = plan::candidate(&m, c.kind, c.enabled);
    let (depth, groups) = planned(&m, &cand);
    if groups.is_empty() {
        llm_models::finish_not_evaluated(
            &mut tx,
            m.id,
            None,
            EvaluationReason::NoApplicableGroup,
            None,
        )
        .await?;
        tx.commit().await?;
        model_updated(pool, m.id, m.connector_id).await;
        return Ok(Next::Settled);
    }
    let new = NewProbeRun {
        model_ids: vec![m.id],
        decision_version: groups
            .contains(&AgentGroup::Decision)
            .then_some(DECISION_PROBE_VERSION),
        groups,
        depth,
        probe_version: match depth {
            EvaluationDepth::Quick => PROBE_VERSION,
            EvaluationDepth::Deep => DEEP_PROBE_VERSION,
        },
        origin: ProbeOrigin::Auto,
        cost_ceiling_micros: m
            .evaluation
            .ceiling_micros
            .unwrap_or(app_core::llm_setup::EVALUATION_CEILING_DEFAULT),
        requested_by: None,
    };
    match repo::insert_probe_run(&mut tx, &new).await {
        Ok(run) => {
            llm_models::set_running(&mut tx, m.id, run.id).await?;
            tx.commit().await?;
            model_updated(pool, m.id, m.connector_id).await;
            Ok(Next::Run {
                model_id: Some(m.id),
                run_id: run.id,
            })
        }
        Err(AppError::Client { .. }) => {
            tx.rollback().await?;
            if other_job_runs(pool, job_id).await? {
                return Ok(Next::Busy);
            }
            Ok(match unfinished(pool).await? {
                Some((model_id, run_id)) => Next::Run { model_id, run_id },
                // It finished meanwhile: try again.
                None => Next::Settled,
            })
        }
        Err(e) => Err(e.into()),
    }
}

/// Maps a finished run to its model (§ 34.12 step 3); `true` when it is `evaluated`.
async fn settle(pool: &PgPool, model_id: Uuid, run_id: Uuid) -> anyhow::Result<bool> {
    let results = repo::probe_results(pool, run_id).await?;
    let mine: Vec<&repo::ProbeResultRow> =
        results.iter().filter(|r| r.model_id == model_id).collect();
    let run = repo::get_probe_run(pool, run_id).await?;
    let mut conn = pool.acquire().await?;
    let cancelled = run
        .as_ref()
        .is_some_and(|r| r.status == ProbeRunStatus::Cancelled)
        || repo::probe_cancel_requested(&mut conn, run_id).await?;
    let deep = run
        .as_ref()
        .is_some_and(|r| r.depth == EvaluationDepth::Deep);
    let evaluated = match evaluation::run_outcome(&mine, cancelled) {
        outcome if deep => {
            llm_models::finish_deep(&mut conn, model_id, run_id, PROBE_VERSION).await?;
            matches!(outcome, RunOutcome::Evaluated { .. })
        }
        RunOutcome::Evaluated { chat, decision } => {
            llm_models::finish_evaluated(
                &mut conn,
                model_id,
                run_id,
                chat.then_some(PROBE_VERSION),
                decision.then_some(DECISION_PROBE_VERSION),
            )
            .await?;
            // A thorough evaluation was asked for and the quick one was missing (§ 38).
            llm_models::requeue_for_deep(&mut conn, model_id).await?;
            true
        }
        RunOutcome::NotEvaluated { reason, class } => {
            llm_models::finish_not_evaluated(&mut conn, model_id, Some(run_id), reason, class)
                .await?;
            false
        }
    };
    drop(conn);
    if let Some(m) = llm_models::get(pool, model_id).await? {
        model_updated(pool, model_id, m.connector_id).await;
    }
    Ok(evaluated)
}

/// The automatic, rule-only proposal (§ 34.13). `None` while an admin's proposal is queued or
/// running. Never writes `agent_group_configs`.
pub async fn auto_propose(pool: &PgPool) -> anyhow::Result<Option<Uuid>> {
    let mut conn = pool.acquire().await?;
    if repo::proposal_active(&mut conn).await? {
        return Ok(None);
    }
    drop(conn);
    let data = Pool::load(pool, None).await?;
    let groups: Vec<AgentGroup> = AgentGroup::ALL
        .iter()
        .copied()
        .filter(|g| *g != AgentGroup::Decision)
        .collect();
    let (mut stored, _) = data.rank(&groups, None, false).await;
    let current: HashMap<AgentGroup, CurrentChain> = agent_configs::list_global(pool)
        .await?
        .into_iter()
        .map(|r| {
            (
                r.agent_group,
                CurrentChain {
                    primary: Some(r.primary_model_id),
                    backups: r.backup_model_ids.clone(),
                },
            )
        })
        .collect();
    let unusable = |id: Uuid| match data.rows.iter().find(|(m, _)| m.id == id) {
        Some((m, c)) => !m.enabled || !c.enabled || !m.priced() || data.health.out_hard(m),
        None => true,
    };
    for g in &mut stored {
        let cur = current.get(&g.agent_group).cloned().unwrap_or_default();
        g.better = is_better(g, &cur, unusable);
    }
    let proposal = StoredProposal::new(stored);
    let better = proposal.better_groups();
    let content = serde_json::to_value(&proposal)?;
    let mut conn = pool.acquire().await?;
    // The admin discarded this very proposal: it comes back only when its inputs change.
    if repo::auto_proposal_discarded(&mut conn, &content).await? {
        return Ok(None);
    }
    let row = repo::insert_auto_proposal(
        &mut conn,
        &groups,
        &content,
        &better,
        RANK_RULE_VERSION,
        &app_core::llm_setup::catalogue::catalogue().version,
    )
    .await?;
    drop(conn);
    let audited = audit::record(
        pool,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::LLM_ASSIGNMENT_AUTO_PROPOSE)
            .target("llm_setup_proposal", row.id)
            .summary(json!({
                "better_groups": better.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
                "rank_rule_version": RANK_RULE_VERSION,
            })),
    )
    .await;
    if let Err(e) = audited {
        tracing::warn!(error = %e, "auto proposal not audited");
    }
    publish(
        pool,
        ev::LLM_ASSIGNMENT_UPDATED,
        json!({"proposal_id": row.id}),
    )
    .await;
    Ok(Some(row.id))
}
