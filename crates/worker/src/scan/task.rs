//! `scan.task` (§ 6.2, § 6.3, § 10, § 11): one hunt, Critic, re-examination or control recheck
//! task, plus the helpers the inline tasks of other phases share (agent context, per-task LLM
//! client, accounting).
//!
//! A task's result is written in the same transaction as its status `done`; a re-run of a `done`
//! task returns at once ([`tasks::begin`]). A crashed task re-runs from the start after its open
//! reservation is released.

use std::sync::Arc;

use agents::{
    AgentContext, AgentError, AgentSettings, Agents, CandidateClaim, CodeLocation, CriticInput,
    CriticOutput, HuntInput,
};
use anyhow::Context as _;
use api_types::threat_models::ThreatModelContent;
use app_core::domain::{
    AgentClass, CandidateStatus, FindingState, HitDisposition, ScanKind, TaskKind, TaskStatus,
};
use app_core::findings::cwe;
use app_core::repo::findings::{self as frepo, NewCandidate};
use app_core::repo::scans::{self, ScanRow};
use app_core::repo::tasks::{self, NewTask, TaskRow};
use app_core::repo::{analysers as hits_repo, coverage, projects, threat_models};
use llm::{LlmClient, LlmError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::ScanEnv;
use super::budget::{SqlBudget, SqlRecorder};
use super::verdicts::{self, Applied};

/// Builds the agents of a scan (production: `agents::LlmAgents` over `PgStore`; tests: a
/// scripted fake). `needles` is the scan's masking set, which the agents apply to prompts and
/// results as well.
pub trait AgentsFactory: Send + Sync {
    fn for_scan(
        &self,
        scan_id: Uuid,
        settings: AgentSettings,
        needles: Vec<String>,
    ) -> Arc<dyn Agents>;

    /// Drops what the factory keeps for a scan that ended here (its masking set).
    fn release(&self, _scan_id: Uuid) {}
}

/// The production factory.
pub struct LlmAgentsFactory {
    pub store: agents::PgStore,
}

impl AgentsFactory for LlmAgentsFactory {
    fn for_scan(
        &self,
        scan_id: Uuid,
        settings: AgentSettings,
        needles: Vec<String>,
    ) -> Arc<dyn Agents> {
        // One atomic replace: concurrent tasks of the scan share the store, and a `clear` then
        // `add` would leave a window in which another task's prompt is masked without them.
        self.store.extra.set(scan_id, needles);
        Arc::new(agents::LlmAgents::new(
            Arc::new(self.store.clone()),
            settings,
        ))
    }

    fn release(&self, scan_id: Uuid) {
        self.store.extra.clear(scan_id);
    }
}

/// Input of a hunt task (`scan_tasks.input`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HuntTaskInput {
    pub hunt: HuntInput,
    pub entry_points: Vec<String>,
}

/// Input of a Critic task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CriticTaskInput {
    pub candidate_id: Uuid,
    pub claim: CandidateClaim,
    pub class: AgentClass,
    pub entry_points: Vec<String>,
    pub submodule_path: Option<String>,
}

/// Input of a re-examination or control recheck.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingTaskInput {
    pub finding_id: Uuid,
}

/// How a task ended.
pub enum TaskEnd {
    Done(Value),
    Skipped(TaskStatus, String),
}

/// Everything an agent call needs.
pub struct AgentCall {
    pub cx: AgentContext,
    pub llm: LlmClient,
    pub agents: Arc<dyn Agents>,
}

/// The agent context, task LLM client and agents of a task.
pub async fn agent_call(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    task_id: Uuid,
) -> anyhow::Result<AgentCall> {
    let rt = env.runtime.get(env, scan.id);
    let (client, settings) = rt.llm(env, scan).await?;
    let llm = client.for_task(
        task_id,
        Arc::new(SqlBudget::new(env.pool.clone(), scan.id, Some(task_id))),
        Arc::new(SqlRecorder::new(
            env.pool.clone(),
            scan.config().llm_debug_log_days,
        )),
    );
    let masker = rt.masker(env, scan).await?;
    let agents = env
        .agents
        .for_scan(scan.id, settings, masker.needles().to_vec());
    let root = super::source::root(env, scan).await?;
    let threat_model: Option<ThreatModelContent> = match scan.threat_model_version_id {
        Some(id) => threat_models::get(&env.pool, id)
            .await?
            .and_then(|v| serde_json::from_value(v.content).ok()),
        None => None,
    };
    let language = projects::find_active(&env.pool, scan.project_id)
        .await?
        .map(|p| p.output_language)
        .unwrap_or_else(|| "en".into());
    let resolver_context = scan
        .config_snapshot
        .get("resolver_note")
        .and_then(Value::as_str)
        .map(|s| vec![s.to_owned()])
        .unwrap_or_default();
    Ok(AgentCall {
        cx: AgentContext {
            scan_id: scan.id,
            task_id: Some(task_id),
            source_root: root,
            index_snapshot_id: scan.index_snapshot_id.context("no index snapshot")?,
            threat_model,
            threat_model_unapproved: scan.threat_model_unapproved,
            output_language: language,
            resolver_context,
            cancel: rt.cancel.child_token(),
        },
        llm,
        agents,
    })
}

/// Inserts (idempotently) and starts an inline task of a phase. `Ok(None)` with the stored row
/// when it is already done (a re-run of the phase uses the stored result).
pub async fn start_inline(
    env: &ScanEnv,
    scan_id: Uuid,
    kind: TaskKind,
    key: &str,
    input: Value,
) -> anyhow::Result<Result<TaskRow, TaskRow>> {
    let mut conn = env.pool.acquire().await?;
    tasks::insert_many(
        &mut conn,
        scan_id,
        &[NewTask {
            kind,
            task_key: key.to_owned(),
            agent_class: None,
            priority: 0,
            tier: 0,
            input,
        }],
    )
    .await?;
    let row = tasks::get_by_key(&mut conn, scan_id, key)
        .await?
        .context("inline task vanished")?;
    if row.status == TaskStatus::Done {
        return Ok(Err(row));
    }
    match tasks::begin_inline(&mut conn, row.id).await? {
        Some(r) => Ok(Ok(r)),
        None => Ok(Err(row)),
    }
}

/// Ends an inline task (result or error).
pub async fn finish_inline(
    env: &ScanEnv,
    task_id: Uuid,
    result: Result<Value, &AgentError>,
) -> anyhow::Result<()> {
    let mut conn = env.pool.acquire().await?;
    match result {
        Ok(v) => {
            let models = tasks::call_models(&mut conn, task_id).await?;
            tasks::complete(&mut conn, task_id, &v, 0, &models).await?;
        }
        Err(AgentError::Llm(LlmError::Budget(_))) => {
            tasks::end_running(&mut conn, task_id, TaskStatus::SkippedBudget, "budget").await?;
        }
        Err(AgentError::Cancelled | AgentError::Llm(LlmError::Cancelled)) => {
            tasks::end_running(&mut conn, task_id, TaskStatus::Cancelled, "cancelled").await?;
        }
        Err(e) => {
            tasks::fail(&mut conn, task_id, &short_agent_error(e)).await?;
        }
    }
    Ok(())
}

/// A short error text without model output.
pub fn short_agent_error(e: &AgentError) -> String {
    match e {
        AgentError::Llm(LlmError::Exhausted(_)) => "all models failed".into(),
        AgentError::Llm(LlmError::SchemaInvalid(_)) => "output did not match the schema".into(),
        AgentError::Tool(_) => "tool error".into(),
        other => other.to_string().chars().take(200).collect(),
    }
}

fn budget_or_cancel(e: &AgentError) -> Option<TaskEnd> {
    match e {
        AgentError::Llm(LlmError::Budget(_)) => Some(TaskEnd::Skipped(
            TaskStatus::SkippedBudget,
            "budget exhausted".into(),
        )),
        AgentError::Cancelled | AgentError::Llm(LlmError::Cancelled) => {
            Some(TaskEnd::Skipped(TaskStatus::Cancelled, "cancelled".into()))
        }
        _ => None,
    }
}

/// Runs one `scan.task` job.
pub async fn run_task(
    env: &Arc<ScanEnv>,
    scan_id: Uuid,
    task_id: Uuid,
    last_attempt: bool,
) -> anyhow::Result<()> {
    let Some(scan) = scans::get(&env.pool, scan_id).await? else {
        return Ok(());
    };
    let mut conn = env.pool.acquire().await?;
    let Some(task) = tasks::begin(&mut conn, task_id).await? else {
        return Ok(());
    };
    drop(conn);
    if scan.is_finished() || scan.cancel_requested_at.is_some() {
        let mut conn = env.pool.acquire().await?;
        tasks::end_running(&mut conn, task.id, TaskStatus::Cancelled, "cancelled").await?;
        return Ok(());
    }
    let res = match task.kind {
        TaskKind::Hunt => hunt(env, &scan, &task).await,
        TaskKind::Critic => critic(env, &scan, &task, last_attempt).await,
        TaskKind::Reexamine | TaskKind::ControlRecheck => {
            reexamine(env, &scan, &task, last_attempt).await
        }
        other => Err(anyhow::anyhow!("task kind {other} is not run as a job")),
    };
    let mut conn = env.pool.acquire().await?;
    match res {
        Ok(TaskEnd::Done(v)) => {
            let models = tasks::call_models(&mut conn, task.id).await?;
            match tasks::complete(&mut conn, task.id, &v, 0, &models).await {
                Ok(()) => {}
                // Reconciled meanwhile (the job was considered lost): the result stays unused.
                Err(e) if e.code() == api_types::ErrorCode::Conflict => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(TaskEnd::Skipped(status, note)) => {
            tasks::end_running(&mut conn, task.id, status, &note).await?;
        }
        Err(e) => {
            if !last_attempt {
                return Err(e);
            }
            tasks::fail(&mut conn, task.id, &super::short_error(&e)).await?;
        }
    }
    let rt = env.runtime.get(env, scan.id);
    if rt.cancel.is_cancelled() && scan.cancel_requested_at.is_none() {
        // The token belongs to a scan that just ended; nothing else to do.
    }
    Ok(())
}

/// The fetched submodule that contains `file`, if any (D12).
async fn submodule_of(env: &ScanEnv, scan_id: Uuid, file: &str) -> anyhow::Result<Option<String>> {
    Ok(scans::submodules(&env.pool, scan_id)
        .await?
        .into_iter()
        .filter(|s| s.status == app_core::domain::SubmoduleStatus::Fetched)
        .find(|s| file.starts_with(&format!("{}/", s.path)))
        .map(|s| s.path))
}

async fn hunt(env: &Arc<ScanEnv>, scan: &ScanRow, task: &TaskRow) -> anyhow::Result<TaskEnd> {
    let input: HuntTaskInput =
        serde_json::from_value(task.input.clone()).context("invalid hunt task input")?;
    let class = input.hunt.class;
    let call = agent_call(env, scan, task.id).await?;
    let out = match call
        .agents
        .hunt(&call.cx, &call.llm, input.hunt.clone())
        .await
    {
        Ok(o) => o,
        Err(e) => {
            if let Some(end) = budget_or_cancel(&e) {
                return Ok(end);
            }
            anyhow::bail!("hunt failed: {}", short_agent_error(&e));
        }
    };
    let rt = env.runtime.get(env, scan.id);
    let m = rt.masker(env, scan).await?;
    let snapshot = scan.index_snapshot_id.context("no snapshot")?;
    let mut new_critic = 0usize;
    let mut merged = 0usize;
    let mut skipped = 0usize;
    for claim in out.candidates.iter().take(50) {
        let Ok(cwe_id) = cwe::normalise(&claim.cwe) else {
            skipped += 1;
            continue;
        };
        let Ok(cwe_class) = cwe::class_of(&cwe_id) else {
            skipped += 1;
            continue;
        };
        if super::source::safe_relative(&claim.location.file_path).is_none() {
            skipped += 1;
            continue;
        }
        let mut claim = claim.clone();
        claim.cwe = cwe_id.clone();
        claim.title = m.mask(&claim.title).chars().take(300).collect();
        claim.claim = m.mask(&claim.claim).chars().take(8000).collect();
        claim.preconditions = claim
            .preconditions
            .iter()
            .take(20)
            .map(|p| m.mask(p).chars().take(1000).collect())
            .collect();
        let (key, enclosing) =
            match verdicts::resolve(&env.pool, snapshot, &cwe_id, &claim.location).await {
                Ok(k) => k,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
        let fp = key.fingerprint()?;
        let submodule_path = submodule_of(env, scan.id, &key.file_path).await?;
        let mut conn = env.pool.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        let existing = frepo::lock_by_fingerprint(&mut tx, scan.project_id, &fp).await?;
        let dup: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM candidates WHERE scan_id = $1 AND fingerprint = $2 \
               AND status <> 'merged' LIMIT 1",
        )
        .bind(scan.id)
        .bind(&fp)
        .fetch_optional(&mut *tx)
        .await?;
        let cand = NewCandidate {
            scan_id: scan.id,
            task_id: Some(task.id),
            fingerprint: fp.clone(),
            agent_class: class,
            cwe: cwe_id.clone(),
            cwe_class: cwe_class.clone(),
            title: claim.title.clone(),
            file_path: key.file_path.clone(),
            symbol: enclosing.as_ref().map(|u| u.qualified_name.clone()),
            start_line: claim.location.start_line,
            end_line: claim.location.end_line,
            path: m.mask_json(&serde_json::to_value(&claim.path)?),
            claim: claim.claim.clone(),
            hunter_confidence: claim.confidence,
            analyser_hit_ids: claim.analyser_hit_ids.clone(),
        };
        let cid = frepo::insert_candidate(&mut tx, &cand).await?;
        let open_or_decided = existing.as_ref().filter(|f| f.state != FindingState::Fixed);
        if dup.is_some() {
            frepo::set_candidate_status(&mut tx, cid, CandidateStatus::Merged, None).await?;
            merged += 1;
        } else if let Some(f) = open_or_decided {
            // Found again: an open finding is re-examined by the plan (tier 0); a decided one
            // keeps its decision (§ 14.4).
            frepo::set_candidate_status(&mut tx, cid, CandidateStatus::Merged, Some(f.id)).await?;
            frepo::mark_seen(&mut tx, f.id, scan.id, &input.entry_points, false).await?;
            merged += 1;
        } else {
            let critic_input = CriticTaskInput {
                candidate_id: cid,
                claim: claim.clone(),
                class,
                entry_points: input.entry_points.clone(),
                submodule_path: submodule_path.clone(),
            };
            tasks::insert_many(
                &mut tx,
                scan.id,
                &[NewTask {
                    kind: TaskKind::Critic,
                    task_key: format!("critic:{fp}"),
                    agent_class: Some(class),
                    priority: task.priority + 1_000_000,
                    tier: task.tier,
                    input: serde_json::to_value(&critic_input)?,
                }],
            )
            .await?;
            new_critic += 1;
        }
        if !claim.analyser_hit_ids.is_empty() {
            hits_repo::set_dispositions(
                &mut tx,
                scan.id,
                &claim.analyser_hit_ids,
                HitDisposition::UsedInCandidate,
            )
            .await?;
        }
        tx.commit().await?;
    }
    let mut conn = env.pool.acquire().await?;
    let dismissed: Vec<i64> = out.dismissed_hits.iter().map(|d| d.hit_id).collect();
    if !dismissed.is_empty() {
        hits_repo::set_dispositions(
            &mut conn,
            scan.id,
            &dismissed,
            HitDisposition::DismissedByHunter,
        )
        .await?;
    }
    coverage::mark_done(&mut conn, scan.id, &input.hunt.target_units, class).await?;
    Ok(TaskEnd::Done(json!({
        "candidates": out.candidates.len(),
        "critic_tasks": new_critic,
        "merged": merged,
        "skipped": skipped,
        "dismissed_hits": dismissed.len(),
    })))
}

async fn critic(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    task: &TaskRow,
    last_attempt: bool,
) -> anyhow::Result<TaskEnd> {
    let input: CriticTaskInput =
        serde_json::from_value(task.input.clone()).context("invalid critic task input")?;
    let snapshot = scan.index_snapshot_id.context("no snapshot")?;
    let (key, enclosing) =
        verdicts::resolve(&env.pool, snapshot, &input.claim.cwe, &input.claim.location).await?;
    let fp = key.fingerprint()?;
    let existing = {
        let mut conn = env.pool.acquire().await?;
        let mut tx = sqlx::Connection::begin(&mut *conn).await?;
        let f = frepo::lock_by_fingerprint(&mut tx, scan.project_id, &fp).await?;
        tx.commit().await?;
        f
    };
    // A decided or open finding was created meanwhile by another task: merge.
    if let Some(f) = existing.as_ref().filter(|f| f.state != FindingState::Fixed) {
        let mut conn = env.pool.acquire().await?;
        frepo::set_candidate_status(
            &mut conn,
            input.candidate_id,
            CandidateStatus::Merged,
            Some(f.id),
        )
        .await?;
        return Ok(TaskEnd::Done(
            json!({"effect": "merged", "finding_id": f.id}),
        ));
    }
    let cached = verdicts::cached(
        env,
        scan,
        snapshot,
        &key,
        enclosing.as_ref(),
        &input.claim.path,
    )
    .await?;
    let critic_out: Result<CriticOutput, AgentError> = match cached {
        Some(c) => Ok(c),
        None => {
            let call = agent_call(env, scan, task.id).await?;
            let r = call
                .agents
                .critic(
                    &call.cx,
                    &call.llm,
                    CriticInput {
                        claim: input.claim.clone(),
                        finding_id: existing.as_ref().map(|f| f.id),
                        resolver_note: None,
                    },
                )
                .await;
            if let Err(e) = &r {
                if let Some(end) = budget_or_cancel(e) {
                    return Ok(end);
                }
                if !last_attempt && !matches!(e, AgentError::IterationLimit) {
                    anyhow::bail!("critic failed: {}", short_agent_error(e));
                }
            }
            r
        }
    };
    let rt = env.runtime.get(env, scan.id);
    let m = rt.masker(env, scan).await?;
    let root = super::source::root(env, scan).await?;
    let applied = verdicts::apply(
        env,
        verdicts::Apply {
            scan,
            snapshot,
            root: &root,
            masker: &m,
            claim: &input.claim,
            class: input.class,
            key: &key,
            enclosing: enclosing.as_ref(),
            existing,
            entry_points: input.entry_points.clone(),
            submodule_path: input.submodule_path.clone(),
            critic: &critic_out,
        },
    )
    .await?;
    let (status, finding) = match &applied {
        Applied::Rejected => (CandidateStatus::Rejected, None),
        Applied::Created(id)
        | Applied::Updated(id)
        | Applied::Regression(id)
        | Applied::Fixed(id) => (CandidateStatus::Verified, Some(*id)),
    };
    let mut conn = env.pool.acquire().await?;
    frepo::set_candidate_status(&mut conn, input.candidate_id, status, finding).await?;
    Ok(TaskEnd::Done(verdicts::applied_json(&applied)))
}

async fn reexamine(
    env: &Arc<ScanEnv>,
    scan: &ScanRow,
    task: &TaskRow,
    last_attempt: bool,
) -> anyhow::Result<TaskEnd> {
    let input: FindingTaskInput =
        serde_json::from_value(task.input.clone()).context("invalid task input")?;
    let Some(f) = frepo::get(&env.pool, input.finding_id).await? else {
        return Ok(TaskEnd::Done(json!({"effect": "gone"})));
    };
    if f.project_id != scan.project_id
        || !matches!(f.state, FindingState::New | FindingState::Confirmed)
    {
        return Ok(TaskEnd::Done(json!({"effect": "not_open"})));
    }
    let snapshot = scan.index_snapshot_id.context("no snapshot")?;
    let claim = CandidateClaim {
        cwe: f.cwe.clone(),
        title: f.title.clone(),
        location: CodeLocation {
            file_path: f.file_path.clone(),
            start_line: f.start_line,
            end_line: f.end_line,
            unit_ref: f.symbol.clone(),
        },
        path: Vec::new(),
        claim: f.description.clone().unwrap_or_else(|| f.title.clone()),
        preconditions: Vec::new(),
        confidence: None,
        analyser_hit_ids: Vec::new(),
    };
    let (key, enclosing) = verdicts::resolve(&env.pool, snapshot, &f.cwe, &claim.location).await?;
    let resolver_note = if scan.kind == ScanKind::Reverify {
        scan.config_snapshot
            .get("resolver_note")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    let call = agent_call(env, scan, task.id).await?;
    let r = call
        .agents
        .critic(
            &call.cx,
            &call.llm,
            CriticInput {
                claim: claim.clone(),
                finding_id: Some(f.id),
                resolver_note,
            },
        )
        .await;
    if let Err(e) = &r {
        if let Some(end) = budget_or_cancel(e) {
            return Ok(end);
        }
        if !last_attempt && !matches!(e, AgentError::IterationLimit) {
            anyhow::bail!("re-examination failed: {}", short_agent_error(e));
        }
    }
    let rt = env.runtime.get(env, scan.id);
    let m = rt.masker(env, scan).await?;
    let root = super::source::root(env, scan).await?;
    let class = f.agent_class;
    let eps = f.entry_points.clone();
    let applied = verdicts::apply(
        env,
        verdicts::Apply {
            scan,
            snapshot,
            root: &root,
            masker: &m,
            claim: &claim,
            class,
            key: &key,
            enclosing: enclosing.as_ref(),
            existing: Some(f),
            entry_points: eps,
            submodule_path: None,
            critic: &r,
        },
    )
    .await?;
    Ok(TaskEnd::Done(verdicts::applied_json(&applied)))
}
