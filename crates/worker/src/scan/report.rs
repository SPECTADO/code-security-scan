//! `scan.report` (§ 6.1): the Reporter writes title, description, impact and fix proposal in the
//! project's output language for every open finding verified in this scan. Output is masked
//! before it is stored. A Reporter failure leaves the Critic's title and is reported in the phase
//! detail; the scan continues. A continuation (§ 32.5) reports the open findings verified by any
//! link of its chain that no earlier link reported.

use std::sync::Arc;

use agents::{AgentError, ReportInput};
use app_core::domain::{ScanPhase, TaskKind};
use app_core::repo::findings as frepo;
use app_core::repo::scans::ScanRow;
use llm::LlmError;
use serde_json::json;
use uuid::Uuid;

use super::ScanEnv;
use super::state::Outcome;

/// Most findings reported per scan (the Reporter share of the budget bounds it further).
const MAX_REPORTS: i64 = 200;

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let chain = super::continuation::chain_ids(env, scan).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT f.id FROM findings f WHERE f.project_id = $1 AND f.last_verified_scan_id = ANY($2) \
           AND f.state IN ('new', 'confirmed') \
           AND NOT EXISTS (SELECT 1 FROM scan_tasks t WHERE t.scan_id = ANY($2) \
             AND t.scan_id <> $4 AND t.task_key = 'report:' || f.id::text AND t.status = 'done') \
         ORDER BY f.number LIMIT $3",
    )
    .bind(scan.project_id)
    .bind(&chain)
    .bind(MAX_REPORTS)
    .bind(scan.id)
    .fetch_all(&env.pool)
    .await?;
    if ids.is_empty() {
        return Ok(Outcome::Skipped(json!({"reason": "nothing_to_report"})));
    }
    let rt = env.runtime.get(env, scan.id);
    let mut done = 0i64;
    let mut failed = 0i64;
    let mut stopped = None;
    let total = i64::try_from(ids.len()).unwrap_or(i64::MAX);
    for id in ids {
        let key = format!("report:{id}");
        let task = match super::task::start_inline(
            env,
            scan.id,
            TaskKind::Report,
            &key,
            json!({"finding_id": id}),
        )
        .await?
        {
            Ok(t) => t,
            Err(_) => {
                done += 1;
                continue;
            }
        };
        let call = super::task::agent_call(env, scan, task.id).await?;
        match call
            .agents
            .report(&call.cx, &call.llm, ReportInput { finding_id: id })
            .await
        {
            Ok(r) => {
                let m = rt.masker(env, scan).await?;
                let mut conn = env.pool.acquire().await?;
                frepo::set_report(
                    &mut conn,
                    scan.project_id,
                    id,
                    &frepo::ReportText {
                        title: m.mask(&r.title),
                        description: m.mask(&r.description),
                        impact: m.mask(&r.impact),
                        fix_proposal: m.mask(&r.fix_proposal),
                        language: r.language.clone(),
                    },
                )
                .await?;
                drop(conn);
                super::task::finish_inline(env, task.id, Ok(json!({"finding_id": id}))).await?;
                let mut conn = env.pool.acquire().await?;
                super::state::publish(
                    &mut conn,
                    api_types::ws::stage2_events::FINDING_UPDATED,
                    scan.project_id,
                    json!({"finding_id": id, "changed": ["title", "description", "impact", "fix_proposal"]}),
                )
                .await;
                done += 1;
            }
            Err(e) => {
                super::task::finish_inline(env, task.id, Err(&e)).await?;
                match e {
                    AgentError::Llm(LlmError::Budget(_)) => {
                        stopped = Some("budget");
                        break;
                    }
                    AgentError::Cancelled | AgentError::Llm(LlmError::Cancelled) => {
                        anyhow::bail!("cancelled")
                    }
                    _ => failed += 1,
                }
            }
        }
        super::state::progress(env, scan, ScanPhase::Report, done + failed, total, false).await;
    }
    let detail = json!({"reported": done, "failed": failed, "stopped": stopped});
    Ok(if failed > 0 && done == 0 {
        Outcome::PhaseFailed(detail)
    } else {
        Outcome::Done(detail)
    })
}
