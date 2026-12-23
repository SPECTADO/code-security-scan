//! `scan.hunt`: the long-running dispatcher (§ 6.2, § 9.4).
//!
//! One job loops every [`super::Timing::dispatch_tick`]; after a crash the lease expires, the job
//! is re-claimed and the loop resumes from the `scan_tasks` state. Each tick: reconcile tasks
//! whose job failed or vanished, then move queued tasks to `scan.task` jobs in priority order
//! (Critic work first) while the budget allows the next task's estimate plus the Critic reserve
//! and the Reporter reserve, the wall clock allows, the scan is not cancelled and at most
//! `max_parallel_tasks` run. When nothing is queued or running, the phase ends.
//!
//! § 34.8: when no model of an agent group is left (every model of its chain and ensemble out of
//! rotation in the instance-wide health view, no trial due), the group's `group_exhausted` model
//! event is written and its queued Hunter tasks are failed in one statement without a call, so
//! the scan reaches finalise quickly.

use std::sync::Arc;

use app_core::domain::jobs::task_job;
use app_core::domain::{AgentGroup, ScanKind, ScanPhase, TaskKind, TaskStatus};
use app_core::jobs;
use app_core::repo::llm_schedule;
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::tasks::{self, NewTask, TaskRow};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;

use api_types::scans::ModelSwitchKind;
use llm::health::OutInfo;

use super::ScanEnv;
use super::models::ModelRef;
use super::state::Outcome;
use super::task::FindingTaskInput;

fn is_critic_like(k: TaskKind) -> bool {
    matches!(
        k,
        TaskKind::Critic | TaskKind::Reexamine | TaskKind::ControlRecheck
    )
}

/// § 37: the hunters' and the Critic's models share a provider that holds one of them, and the
/// hunters' model is loaded: hunts go first for a while instead of a model switch per candidate.
async fn stay_with_hunters(
    env: &ScanEnv,
    conn: &mut PgConnection,
    scan: &ScanRow,
) -> anyhow::Result<bool> {
    let models = super::models::ModelSnapshot::of(&scan.config_snapshot);
    let first = |g| models.chain(g).first().copied();
    let (Some((hunter, on)), Some((critic, critic_on))) =
        (first(AgentGroup::Hunters), first(AgentGroup::Critic))
    else {
        return Ok(false);
    };
    if hunter == critic || on != critic_on {
        return Ok(false);
    }
    Ok(llm_schedule::stay_with(conn, on, hunter, critic, env.timing.model_switch).await?)
}

/// Budget figures of one dispatch decision (micro-USD).
#[derive(Debug, Clone, Copy)]
pub struct BudgetView {
    pub ceiling: i64,
    pub spent: i64,
    pub reserved: i64,
    pub est_hunt: i64,
    pub est_critic: i64,
    pub pending_critic: i64,
    pub reporter_reserve: i64,
    pub critic_reserve_cap: i64,
}

impl BudgetView {
    /// § 9.4: a hunt task is dispatched only if `spent + reserved + est(hunt) + est_critic x
    /// (pending candidates + expected candidates of the task) + reporter_reserve <= ceiling`; the
    /// Critic reserve is capped at `critic_reserve_pct` of the ceiling (WP5 record, § 29.1).
    pub fn hunt_fits(&self) -> bool {
        let reserve = self
            .est_critic
            .saturating_mul(self.pending_critic + 1)
            .min(self.critic_reserve_cap);
        self.spent + self.reserved + self.est_hunt + reserve + self.reporter_reserve <= self.ceiling
    }

    /// A Critic task needs its own estimate plus the Reporter reserve.
    pub fn critic_fits(&self) -> bool {
        self.spent + self.reserved + self.est_critic + self.reporter_reserve <= self.ceiling
    }
}

async fn budget_view(conn: &mut PgConnection, scan: &ScanRow) -> anyhow::Result<BudgetView> {
    let (spent, reserved, ceiling): (i64, i64, i64) = sqlx::query_as(
        "SELECT cost_spent_micros, cost_reserved_micros, cost_ceiling_micros FROM scans WHERE id = $1",
    )
    .bind(scan.id)
    .fetch_one(&mut *conn)
    .await?;
    let ceiling = ceiling.max(0);
    let est_hunt = tasks::mean_cost(conn, scan.id, &[TaskKind::Hunt])
        .await?
        .filter(|m| *m > 0)
        .unwrap_or(ceiling / 500);
    let est_critic = tasks::mean_cost(
        conn,
        scan.id,
        &[
            TaskKind::Critic,
            TaskKind::Reexamine,
            TaskKind::ControlRecheck,
        ],
    )
    .await?
    .filter(|m| *m > 0)
    .unwrap_or(ceiling / 200);
    let pending_critic: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status IN ('queued', 'running') \
           AND kind IN ('critic', 'reexamine', 'control_recheck')",
    )
    .bind(scan.id)
    .fetch_one(&mut *conn)
    .await?;
    let pct = i64::from(scan.config().critic_reserve_pct.clamp(0, 100));
    // Full and quick scans end with the Reporter; a re-verification does not.
    let report_needed = scan.kind != ScanKind::Reverify;
    Ok(BudgetView {
        ceiling,
        spent,
        reserved,
        est_hunt,
        est_critic,
        pending_critic,
        reporter_reserve: if report_needed { ceiling / 20 } else { 0 },
        critic_reserve_cap: ceiling.saturating_mul(pct) / 100,
    })
}

/// Enqueues the `scan.task` job of a task and marks it dispatched (one transaction).
async fn dispatch_one(
    conn: &mut PgConnection,
    scan_id: uuid::Uuid,
    t: &TaskRow,
) -> anyhow::Result<()> {
    let job = task_job(scan_id, t.id);
    let id = match jobs::enqueue(&mut *conn, &job).await? {
        Some(id) => id,
        None => sqlx::query_scalar(
            "SELECT id FROM jobs WHERE dedupe_key = $1 AND status IN ('queued', 'running') LIMIT 1",
        )
        .bind(job.dedupe_key.as_deref())
        .fetch_one(&mut *conn)
        .await?,
    };
    tasks::mark_dispatched(conn, t.id, id).await?;
    Ok(())
}

/// The agent group a dispatched task kind calls.
fn group_of(k: TaskKind) -> Option<AgentGroup> {
    match k {
        TaskKind::Hunt => Some(AgentGroup::Hunters),
        TaskKind::Critic | TaskKind::Reexamine | TaskKind::ControlRecheck => {
            Some(AgentGroup::Critic)
        }
        _ => None,
    }
}

/// Agent groups that have models configured for the scan but none left to call now (§ 34.8):
/// every model of the chain and the ensemble is out of rotation with its out time ahead. With
/// the deciding model (the first one out for a hard refusal, else the first) and the task note:
/// `llm refused` for a hard class, else `llm unreachable`.
pub async fn groups_without_models(
    env: &ScanEnv,
    config_snapshot: &serde_json::Value,
) -> Vec<(AgentGroup, ModelRef, OutInfo, &'static str)> {
    let models = super::models::ModelSnapshot::of(config_snapshot);
    let view = env.runtime.health(env);
    let mut out = Vec::new();
    for g in &models.groups {
        let all: Vec<&ModelRef> = g.fallback.iter().chain(g.ensemble.iter()).collect();
        let pairs: Vec<(uuid::Uuid, uuid::Uuid)> =
            all.iter().map(|m| (m.id, m.connector_id)).collect();
        let Some((id, info)) = view.exhausted(&pairs).await else {
            continue;
        };
        let Some(m) = all.iter().find(|m| m.id == id) else {
            continue;
        };
        let note = if info.hard {
            super::task::LLM_REFUSED_NOTE
        } else {
            super::task::LLM_UNREACHABLE_NOTE
        };
        out.push((g.group, (*m).clone(), info, note));
    }
    out
}

/// The task kinds of `group` the dispatcher may fail without running them when no model of the
/// group is left: Hunter tasks only. A Critic, re-examination or control re-check task must run
/// its own fail-safe path (the client answers "out of rotation" at once, without a call), which
/// records the candidate or finding as `needs_review` (§ 33.6, § 34.8, D3); failing it here would
/// leave the candidate `unverified_budget` and no finding.
pub fn kinds_failed_without_models(group: AgentGroup) -> Vec<TaskKind> {
    [TaskKind::Hunt]
        .into_iter()
        .filter(|k| group_of(*k) == Some(group))
        .collect()
}

/// Writes the `group_exhausted` event of every group none of whose models is left and fails
/// its queued Hunter tasks (no call, no reservation); returns how many tasks.
async fn fail_groups_without_models(
    env: &ScanEnv,
    conn: &mut PgConnection,
    scan: &ScanRow,
) -> anyhow::Result<u64> {
    let mut failed = 0;
    for (group, model, info, note) in groups_without_models(env, &scan.config_snapshot).await {
        // Only a group the queued work still needs counts as exhausted for this scan (a group
        // whose tasks are all done loses nothing).
        let needed: Vec<&str> = [
            TaskKind::Hunt,
            TaskKind::Critic,
            TaskKind::Reexamine,
            TaskKind::ControlRecheck,
        ]
        .into_iter()
        .filter(|k| group_of(*k) == Some(group))
        .map(TaskKind::as_str)
        .collect();
        if needed.is_empty() {
            continue;
        }
        let queued: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status = 'queued' \
               AND kind = ANY($2)",
        )
        .bind(scan.id)
        .bind(&needed)
        .fetch_one(&mut *conn)
        .await?;
        if queued == 0 {
            continue;
        }
        let event = scans::NewModelEvent {
            agent_group: group,
            kind: ModelSwitchKind::GroupExhausted,
            from_model_id: Some(model.id),
            from_model_name: Some(model.model_name.clone()),
            from_role: model.role,
            to_model_id: None,
            to_model_name: None,
            to_role: None,
            error_class: Some(info.class),
            http_status: info.http_status,
            cause: Some(info.cause),
            out_until: info.out_until,
            episode: info.episode,
        };
        if let Err(e) = scans::insert_model_event(&env.pool, scan.id, &event).await {
            tracing::warn!(scan_id = %scan.id, error = %e, "group_exhausted not recorded");
        }
        let kinds: Vec<&str> = kinds_failed_without_models(group)
            .into_iter()
            .map(TaskKind::as_str)
            .collect();
        if kinds.is_empty() {
            continue;
        }
        let r = sqlx::query(
            "UPDATE scan_tasks SET status = 'failed', error = $3, finished_at = now() \
             WHERE scan_id = $1 AND status = 'queued' AND kind = ANY($2)",
        )
        .bind(scan.id)
        .bind(&kinds)
        .bind(note)
        .execute(&mut *conn)
        .await?;
        if r.rows_affected() > 0 {
            tracing::warn!(scan_id = %scan.id, agent_group = %group, tasks = r.rows_affected(), note, "no model left for the group: queued tasks failed without a call");
        }
        failed += r.rows_affected();
    }
    Ok(failed)
}

async fn queued_ids(
    conn: &mut PgConnection,
    scan_id: uuid::Uuid,
    critic_like: Option<bool>,
) -> anyhow::Result<Vec<uuid::Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM scan_tasks WHERE scan_id = $1 AND status = 'queued' \
           AND ($2::bool IS NULL OR (kind IN ('critic', 'reexamine', 'control_recheck')) = $2)",
    )
    .bind(scan_id)
    .bind(critic_like)
    .fetch_all(conn)
    .await?)
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    if scan.kind == ScanKind::Reverify
        && let Some(fid) = scan.target_finding_id
    {
        let mut conn = env.pool.acquire().await?;
        // Mapping does not run in a re-verification: the Critic judges against the project's
        // approved threat model, as a full scan would (and the verdict cache key matches).
        if scan.threat_model_version_id.is_none() {
            let approved =
                app_core::repo::threat_models::approved(&env.pool, scan.project_id).await?;
            scans::set_threat_model(
                &mut conn,
                scan.id,
                approved.as_ref().map(|v| v.id),
                approved.is_none(),
            )
            .await?;
        }
        tasks::insert_many(
            &mut conn,
            scan.id,
            &[NewTask {
                kind: TaskKind::Reexamine,
                task_key: format!("reexamine:{fid}"),
                agent_class: None,
                priority: super::plan::priority(0, 0),
                tier: 0,
                input: serde_json::to_value(FindingTaskInput { finding_id: fid })?,
            }],
        )
        .await?;
    }
    let mut skipped_budget = 0u64;
    let mut skipped_time = 0u64;
    loop {
        let Some(scan) = scans::get(&env.pool, scan.id).await? else {
            return Ok(Outcome::Skipped(json!({"reason": "scan_gone"})));
        };
        let mut conn = env.pool.acquire().await?;
        tasks::reconcile(&mut conn, scan.id).await?;
        let cancelled = scan.cancel_requested_at.is_some() || scan.is_finished();
        if cancelled {
            tasks::skip_queued(&mut conn, scan.id, TaskStatus::Cancelled).await?;
        }
        let limit = i64::from(scan.config().wall_clock_limit_secs.max(1));
        let time_up = scan
            .started_at
            .is_some_and(|s| (OffsetDateTime::now_utc() - s).whole_seconds() >= limit);
        if time_up && !cancelled {
            skipped_time += tasks::skip_queued(&mut conn, scan.id, TaskStatus::SkippedTime).await?;
        }
        if !cancelled && !time_up {
            fail_groups_without_models(env, &mut conn, &scan).await?;
            let running = tasks::count_running(&mut conn, scan.id).await?;
            let mut slots = env.timing.max_parallel_tasks - running;
            let mut hunts_first = stay_with_hunters(env, &mut conn, &scan).await?;
            while slots > 0 {
                let mut tx = sqlx::Connection::begin(&mut *conn).await?;
                let next = tasks::next_queued(&mut tx, scan.id, 1, hunts_first).await?;
                let Some(t) = next.into_iter().next() else {
                    tx.commit().await?;
                    break;
                };
                let b = budget_view(&mut tx, &scan).await?;
                let critic = is_critic_like(t.kind);
                if (critic && b.critic_fits()) || (!critic && b.hunt_fits()) {
                    dispatch_one(&mut tx, scan.id, &t).await?;
                    tx.commit().await?;
                    slots -= 1;
                    continue;
                }
                if hunts_first && !critic {
                    // Out of the usual order only to save a model switch: never a reason to skip.
                    hunts_first = false;
                    tx.commit().await?;
                    continue;
                }
                // The next task does not fit: it and every lower-priority task of its kind are
                // skipped; a Critic task not fitting ends all dispatching (§ 9.4).
                let ids =
                    queued_ids(&mut tx, scan.id, if critic { None } else { Some(false) }).await?;
                skipped_budget +=
                    tasks::skip_tasks(&mut tx, &ids, TaskStatus::SkippedBudget).await?;
                tx.commit().await?;
                if critic {
                    break;
                }
            }
        }
        let counts = tasks::counts(&env.pool, scan.id).await?;
        let n = |s: TaskStatus| counts.iter().find(|(x, _)| *x == s).map_or(0, |(_, n)| *n);
        let total: i64 = counts.iter().map(|(_, n)| *n).sum();
        let finished = total - n(TaskStatus::Queued) - n(TaskStatus::Running);
        super::state::progress(env, &scan, ScanPhase::Hunt, finished, total, false).await;
        if n(TaskStatus::Queued) == 0 && n(TaskStatus::Running) == 0 {
            super::state::progress(env, &scan, ScanPhase::Hunt, finished, total, true).await;
            return Ok(Outcome::done(json!({
                "tasks": total,
                "done": n(TaskStatus::Done),
                "failed": n(TaskStatus::Failed),
                "skipped_budget": n(TaskStatus::SkippedBudget),
                "skipped_time": n(TaskStatus::SkippedTime),
                "cancelled": n(TaskStatus::Cancelled),
                "skipped_now": {"budget": skipped_budget, "time": skipped_time},
            })));
        }
        drop(conn);
        tokio::time::sleep(env.timing.dispatch_tick).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hunter_tasks_are_failed_without_running_when_no_model_is_left() {
        assert_eq!(
            kinds_failed_without_models(AgentGroup::Hunters),
            vec![TaskKind::Hunt]
        );
        // The Critic group keeps its fail-safe (needs_review), so none of its kinds is failed
        // by the dispatcher.
        assert!(kinds_failed_without_models(AgentGroup::Critic).is_empty());
    }

    #[test]
    fn critic_reserve_blocks_hunts_before_critics() {
        let b = BudgetView {
            ceiling: 1000,
            spent: 700,
            reserved: 0,
            est_hunt: 100,
            est_critic: 50,
            pending_critic: 2,
            reporter_reserve: 50,
            critic_reserve_cap: 250,
        };
        // 700 + 100 + 150 + 50 = 1000 fits exactly; one more pending candidate does not.
        assert!(b.hunt_fits());
        assert!(
            !BudgetView {
                pending_critic: 3,
                ..b
            }
            .hunt_fits()
        );
        assert!(
            BudgetView {
                pending_critic: 3,
                ..b
            }
            .critic_fits()
        );
        // The cap bounds the reserve.
        assert!(
            BudgetView {
                pending_critic: 3,
                critic_reserve_cap: 100,
                ..b
            }
            .hunt_fits()
        );
    }
}
