//! Worker side of the LLM settings (`docs/design/stage2.md` § 30.12, § 34.12-34.14):
//! `llm.list_models`, `llm.probe`, `llm.propose` and `llm.evaluate` ([`evaluate`]).
//!
//! - `llm.list_models` lists a connector's models through its adapter (`llm::listing`) and
//!   replaces the stored list, or records the failure class and keeps the old list.
//! - `llm.probe` runs the aptitude tasks (`agents::probe`) for every (model, group) pair of a run,
//!   and the decision task set (`agents::probe::decision`) for the `decision` group (§ 34.14):
//!   each call reserves its worst case on the run's ledger first (`repo::llm_spend`), goes
//!   through `LlmClient::with_run(Probe, run_id)` and is recorded in `llm_calls`. A retried job
//!   releases open reservations and skips tasks that already have a result. A call that produced
//!   no model answer is recorded `not_run` with its class (§ 33.5); after the first hard refusal
//!   (`insufficient_credit`, `auth`, `model_not_found`) the model's remaining tasks are recorded
//!   `not_run` without a call, and for credit and key refusals so are the tasks of the other
//!   models of the same connector; the run then ends `partial` with `llm_refused`.
//! - `llm.propose` ranks every requested group by `rank.v2` (primary and two backups, § 34.13),
//!   optionally asks the decision model as referee (opaque labels and facts only), and stores the
//!   proposal (ids and codes only).
//! - A run of depth `deep` (§ 38) runs the cases of [`deep`] with the agents of a scan instead of
//!   the probe tasks. Between two cases or tasks an evaluation stops when a scan needs its
//!   limited provider (§ 37): the job is deferred and the run continues where it stopped.
//! - `llm.evaluate` works through the evaluation queue of `llm_models` one model at a time
//!   ([`evaluate`]).
//!
//! Keys are read from `secrets` only to build the connector; they are never logged, stored in
//! results, events or audit rows.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub mod deep;
pub mod evaluate;

use agents::probe::decision::{self as dprobe, DecisionTask};
use agents::probe::{self, TaskId, judge};
use anyhow::Context;
use api_types::audit::actions;
use api_types::llm::{EvaluationDepth, LlmConnectorKind, LlmErrorClass, ModelSuitability};
use api_types::llm_setup::{ProbeOutcome, ProbeRunStatus, ProposalWarning, RankMethod};
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::crypto::Keyring;
use app_core::domain::jobs::{self as k, ConnectorJob, RunJob};
use app_core::domain::{AgentGroup, LlmCallPurpose};
use app_core::jobs::Job;
use app_core::llm_setup::proposal::{StoredGroup, StoredProposal};
use app_core::llm_setup::rank::{self, Candidate};
use app_core::llm_setup::{plan, roles, suitability};
use app_core::repo::llm_connectors::{self, LlmConnectorRow};
use app_core::repo::llm_models::{self, HealthFlags, LlmModelRow};
use app_core::repo::llm_schedule;
use app_core::repo::llm_setup::{self as repo, ProbeResultRow};
use app_core::repo::llm_spend::{self, Reserve, Settle, SpendRun};
use app_core::secrets::{self, SecretPurpose};
use llm::{
    ApiKey, Budget, BudgetDenied, ConnectorConfig, ConnectorHandle, Cost, LlmClient, LlmError,
    Lookup, Reservation, ResolvedGroup, ResolvedModel, RetryPolicy, StackAddresses, SystemLookup,
    Usage,
};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};
use crate::runner::Defer;
use crate::scan::budget::SqlRecorder;

/// Shortest interval between two `llm_probe.updated` events while results arrive (§ 30.7).
pub const EVENT_INTERVAL: Duration = Duration::from_secs(2);
/// Most calls at a time per connector during a probe (§ 30.7).
pub const PROBE_CONNECTOR_CONCURRENCY: usize = 2;

/// Adds the wizard's job handlers to the stage-2 registry.
pub fn register(
    m: &mut HashMap<&'static str, Arc<dyn JobHandler>>,
    env: &Arc<crate::scan::ScanEnv>,
    stack: &StackAddresses,
) {
    let setup = Setup {
        keyring: env.keyring.clone(),
        stack: stack.clone(),
        retry: None,
        lookup: None,
    };
    m.insert(k::LLM_LIST_MODELS, Arc::new(ListModels(setup.clone())));
    m.insert(k::LLM_PROBE, Arc::new(Probe(setup.clone())));
    m.insert(k::LLM_PROPOSE, Arc::new(Propose(setup.clone())));
    m.insert(k::LLM_EVALUATE, Arc::new(evaluate::Evaluate(setup)));
}

/// What the three handlers share. Fields are public so tests build handlers directly.
#[derive(Clone)]
pub struct Setup {
    pub keyring: Option<Arc<Keyring>>,
    pub stack: StackAddresses,
    /// `None` = the client's default policy.
    pub retry: Option<RetryPolicy>,
    /// Name resolution of the connectors' hosts; `None` = the system resolver (tests point a
    /// provider's host name at a local fake server).
    pub lookup: Option<Arc<dyn Lookup>>,
}

impl Setup {
    async fn key(&self, pool: &PgPool, c: &LlmConnectorRow) -> anyhow::Result<Option<String>> {
        let Some(id) = c.key_secret_id else {
            return Ok(None);
        };
        let keyring = self
            .keyring
            .as_deref()
            .context("an LLM key needs the master key")?;
        let mut conn = pool.acquire().await?;
        let plain = secrets::read(&mut conn, keyring, SecretPurpose::LlmApiKey, id).await?;
        Ok(Some(
            String::from_utf8(plain).context("LLM key is not UTF-8")?,
        ))
    }

    /// The connector handle (key, SSRF policy), or `None` when it is disabled or unusable.
    async fn handle(&self, pool: &PgPool, c: &LlmConnectorRow) -> Option<ConnectorHandle> {
        if !c.enabled {
            return None;
        }
        let key = match self.key(pool, c).await {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!(connector_id = %c.id, error = %e, "connector key unavailable");
                return None;
            }
        };
        let lookup = self
            .lookup
            .clone()
            .unwrap_or_else(|| Arc::new(SystemLookup));
        ConnectorHandle::with_lookup(
            ConnectorConfig::from_row(c),
            key.map(ApiKey::new),
            self.stack.clone(),
            lookup,
        )
        .map_err(|e| tracing::warn!(connector_id = %c.id, error = %e, "connector unusable"))
        .ok()
    }

    fn client(
        &self,
        pool: &PgPool,
        groups: Vec<ResolvedGroup>,
        budget: Arc<RunBudget>,
        purpose: LlmCallPurpose,
        run_id: Uuid,
    ) -> LlmClient {
        let c = LlmClient::new(
            groups,
            budget,
            Arc::new(SqlRecorder::new(pool.clone(), 0)),
            CancellationToken::new(),
        )
        .with_run(purpose, run_id, None)
        .with_limiter(Arc::new(crate::llm_limits::DbLimiter::new(
            pool.clone(),
            Default::default(),
        )));
        match &self.retry {
            Some(p) => c.with_retry_policy(p.clone()),
            None => c,
        }
    }
}

pub(crate) async fn publish(pool: &PgPool, name: &str, data: serde_json::Value) {
    let res = async {
        let mut conn = pool.acquire().await?;
        app_core::events::publish(&mut conn, name, None, data).await
    }
    .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, event = name, "event not published");
    }
}

// ---------------------------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------------------------

/// `llm::Budget` over a run's ledger (`repo::llm_spend`, § 30.12). Every denial is final (no
/// other reservation of a run waits to settle: one job per run). Counts what was settled so the
/// caller can charge each task its cost.
pub struct RunBudget {
    pool: PgPool,
    run: SpendRun,
    settled: AtomicI64,
    /// Input and output tokens settled since the last [`RunBudget::take_tokens`].
    tokens: (AtomicI64, AtomicI64),
}

impl RunBudget {
    pub fn new(pool: PgPool, run: SpendRun) -> Self {
        Self {
            pool,
            run,
            settled: AtomicI64::new(0),
            tokens: (AtomicI64::new(0), AtomicI64::new(0)),
        }
    }

    /// Cost settled since the last call.
    pub fn take_settled(&self) -> i64 {
        self.settled.swap(0, Ordering::SeqCst)
    }

    /// Input and output tokens reported since the last call.
    fn take_tokens(&self) -> (i64, i64) {
        (
            self.tokens.0.swap(0, Ordering::SeqCst),
            self.tokens.1.swap(0, Ordering::SeqCst),
        )
    }

    fn run_id(&self) -> Uuid {
        match self.run {
            SpendRun::Probe(id) | SpendRun::Proposal(id) | SpendRun::Profile(id) => id,
        }
    }
}

#[async_trait::async_trait]
impl Budget for RunBudget {
    async fn reserve(&self, micros: i64, tokens: i64) -> Result<Reservation, BudgetDenied> {
        let denied = BudgetDenied { final_denial: true };
        let mut conn = self.pool.acquire().await.map_err(|e| {
            tracing::warn!(error = %e, "run budget: no database connection");
            denied
        })?;
        match llm_spend::reserve(&mut conn, self.run, micros).await {
            Ok(Reserve::Granted) => Ok(Reservation {
                scan_id: self.run_id(),
                task_id: None,
                micros,
                tokens,
            }),
            Ok(Reserve::Denied) => Err(denied),
            Err(e) => {
                tracing::warn!(error = %e, "run budget: reservation failed");
                Err(denied)
            }
        }
    }

    async fn settle(
        &self,
        r: Reservation,
        usage: Option<&Usage>,
        cost: Cost,
    ) -> Result<(), LlmError> {
        let tokens =
            |f: fn(&Usage) -> u64| usage.map_or(0, |u| i64::try_from(f(u)).unwrap_or(i64::MAX));
        let (tokens_in, tokens_out) = (tokens(|u| u.input_tokens), tokens(|u| u.output_tokens));
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| LlmError::Transient(format!("settle: {e}")))?;
        llm_spend::settle(
            &mut conn,
            self.run,
            Settle {
                reserved: r.micros,
                actual: cost.micros,
                tokens_in,
                tokens_out,
                incomplete: usage.is_none(),
            },
        )
        .await
        .map_err(|e| LlmError::Transient(format!("settle: {e}")))?;
        self.settled.fetch_add(cost.micros.max(0), Ordering::SeqCst);
        self.tokens.0.fetch_add(tokens_in, Ordering::SeqCst);
        self.tokens.1.fetch_add(tokens_out, Ordering::SeqCst);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// llm.list_models
// ---------------------------------------------------------------------------------------------

/// `llm.list_models` (§ 30.3).
pub struct ListModels(pub Setup);

#[async_trait::async_trait]
impl JobHandler for ListModels {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: ConnectorJob = serde_json::from_value(job.payload.clone())?;
        let Some(c) = llm_connectors::get(&ctx.pool, p.connector_id).await? else {
            return Ok(Some(json!({"skipped": "connector_gone"})));
        };
        if c.kind == LlmConnectorKind::Systemone {
            return Ok(Some(json!({"skipped": "not_supported"})));
        }
        let key = self.0.key(&ctx.pool, &c).await?;
        let listed =
            llm::listing::list_connector_models(&c, key.as_deref(), &self.0.stack.snapshot()).await;
        drop(key);
        let mut conn = ctx.pool.acquire().await?;
        let out = match listed {
            Ok(l) => {
                repo::replace_provider_models(&mut conn, c.id, &l.models).await?;
                // § 34.14: the listing may flag a model as a decision model that was evaluated
                // as a chat model (or no longer flag one): evaluate it again.
                if let Err(e) = llm_models::requeue_changed_decision_models(&ctx.pool).await {
                    tracing::warn!(connector_id = %c.id, error = %e, "decision status not reconciled");
                }
                json!({"status": "ok", "models": l.models.len(), "truncated": l.truncated})
            }
            Err(class) => {
                repo::record_list_failure(&mut conn, c.id, class).await?;
                json!({"status": "failed", "error": class.as_str()})
            }
        };
        drop(conn);
        publish(
            &ctx.pool,
            ev::LLM_CONNECTOR_MODELS_LISTED,
            json!({"connector_id": c.id}),
        )
        .await;
        Ok(Some(out))
    }
}

// ---------------------------------------------------------------------------------------------
// llm.probe
// ---------------------------------------------------------------------------------------------

/// `llm.probe` (§ 30.7).
pub struct Probe(pub Setup);

/// Throttles `llm_probe.updated` while results arrive.
struct Updates {
    pool: PgPool,
    run_id: Uuid,
    last: Mutex<Option<Instant>>,
}

impl Updates {
    async fn tick(&self) {
        let due = {
            let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
            let due = last.is_none_or(|t| t.elapsed() >= EVENT_INTERVAL);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if due {
            self.now().await;
        }
    }

    async fn now(&self) {
        publish(
            &self.pool,
            ev::LLM_PROBE_UPDATED,
            json!({"run_id": self.run_id}),
        )
        .await;
    }
}

/// What the model loops report back.
#[derive(Default)]
struct Flags {
    budget_exhausted: bool,
    tasks_failed: bool,
    unreachable: bool,
    /// A hard refusal stopped a model (§ 33.5).
    refused: bool,
    cancelled: bool,
    /// A scan needs the provider: the run stops here and continues later (§ 37).
    paused: bool,
    results: usize,
    /// Connectors refused for credit or key: their models are not called any more.
    refused_connectors: HashMap<Uuid, LlmErrorClass>,
}

/// One task of a run: a chat task (§ 30.7), a decision task (§ 34.14) or a case of the thorough
/// evaluation (§ 38, its place in `DEEP_CASES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Work {
    Chat(TaskId),
    Decision(DecisionTask),
    Deep(usize),
}

impl Work {
    fn as_str(self) -> &'static str {
        match self {
            Work::Chat(t) => t.as_str(),
            Work::Decision(t) => t.as_str(),
            Work::Deep(i) => suitability::DEEP_CASES[i].0,
        }
    }

    /// The tasks of one group: the cases of a thorough run, else the decision set for `decision`
    /// and the chat tasks for the others.
    fn for_group(g: AgentGroup, depth: EvaluationDepth) -> Vec<Work> {
        if depth == EvaluationDepth::Deep {
            (0..suitability::DEEP_CASES.len())
                .filter(|i| suitability::DEEP_CASES[*i].1 == g)
                .map(Work::Deep)
                .collect()
        } else if g == AgentGroup::Decision {
            DecisionTask::ALL
                .iter()
                .map(|t| Work::Decision(*t))
                .collect()
        } else {
            probe::tasks_for(g).into_iter().map(Work::Chat).collect()
        }
    }
}

struct ModelWork {
    model: LlmModelRow,
    resolved: Option<ResolvedModel>,
    /// A decision model (§ 34.14, any connector kind): its decision tasks go to the provider's
    /// decision endpoint and it gets no chat task.
    decision_engine: bool,
    pairs: Vec<(AgentGroup, Work)>,
}

#[async_trait::async_trait]
impl JobHandler for Probe {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: RunJob = serde_json::from_value(job.payload.clone())?;
        match self.probe(&ctx.pool, p.run_id).await {
            Ok(v) => Ok(v),
            Err(e) if job.attempts >= job.max_attempts => {
                // Last attempt: the run ends `failed` with a short class (never provider text).
                tracing::warn!(run_id = %p.run_id, error = %e, "probe run failed");
                let mut conn = ctx.pool.acquire().await?;
                repo::finish_probe_run(
                    &mut conn,
                    p.run_id,
                    ProbeRunStatus::Failed,
                    &[],
                    Some("internal_error"),
                )
                .await?;
                drop(conn);
                finish_audit(&ctx.pool, p.run_id).await;
                publish(
                    &ctx.pool,
                    ev::LLM_PROBE_UPDATED,
                    json!({"run_id": p.run_id}),
                )
                .await;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

async fn finish_audit(pool: &PgPool, run_id: Uuid) {
    let res = async {
        let Some(run) = repo::get_probe_run(pool, run_id).await? else {
            return Ok::<_, app_core::AppError>(());
        };
        let results = repo::probe_results(pool, run_id).await?.len();
        audit::record(
            pool,
            &RequestContext::default(),
            &AuditEvent::new(Actor::system(), actions::LLM_PROBE_FINISH)
                .target("llm_probe_run", run_id)
                .summary(json!({
                    "status": run.status.as_str(),
                    "spent_micros": run.cost_spent_micros,
                    "results": results,
                })),
        )
        .await?;
        Ok::<_, app_core::AppError>(())
    }
    .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "probe finish not audited");
    }
}

impl Probe {
    pub(crate) async fn probe(
        &self,
        pool: &PgPool,
        run_id: Uuid,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        let mut conn = pool.acquire().await?;
        let Some(run) = repo::get_probe_run(pool, run_id).await? else {
            return Ok(Some(json!({"skipped": "run_gone"})));
        };
        if !matches!(run.status, ProbeRunStatus::Queued | ProbeRunStatus::Running) {
            return Ok(Some(json!({"skipped": "finished"})));
        }
        // A retried attempt: nothing of this run is in flight now.
        llm_spend::release_all(&mut conn, SpendRun::Probe(run_id)).await?;
        let Some(run) = repo::start_probe_run(&mut conn, run_id).await? else {
            return Ok(Some(json!({"skipped": "finished"})));
        };
        drop(conn);
        let updates = Arc::new(Updates {
            pool: pool.clone(),
            run_id,
            last: Mutex::new(None),
        });
        updates.now().await;

        // What to run: every servable (model, group) pair and its tasks, minus stored results.
        let done: HashSet<(Uuid, AgentGroup, String)> = repo::probe_results(pool, run_id)
            .await?
            .into_iter()
            .map(|r| (r.model_id, r.agent_group, r.task_id))
            .collect();
        let models = llm_models::get_many(pool, &run.model_ids).await?;
        let mut connectors: HashMap<Uuid, LlmConnectorRow> = HashMap::new();
        for m in &models {
            if !connectors.contains_key(&m.connector_id)
                && let Some(c) = llm_connectors::get(pool, m.connector_id).await?
            {
                connectors.insert(c.id, c);
            }
        }
        let mut handles: HashMap<Uuid, Option<ConnectorHandle>> = HashMap::new();
        for c in connectors.values() {
            handles.insert(c.id, self.0.handle(pool, c).await);
        }
        let mut work: Vec<ModelWork> = Vec::new();
        for m in models {
            let Some(c) = connectors.get(&m.connector_id) else {
                continue;
            };
            let cand = plan::candidate(&m, c.kind, c.enabled);
            let mut pairs = Vec::new();
            let groups = match run.depth {
                EvaluationDepth::Quick => plan::servable_groups(&cand, &run.groups),
                EvaluationDepth::Deep => suitability::deep_groups(&cand)
                    .into_iter()
                    .filter(|g| run.groups.contains(g))
                    .collect(),
            };
            for g in groups {
                for t in Work::for_group(g, run.depth) {
                    if !done.contains(&(m.id, g, t.as_str().to_owned())) {
                        pairs.push((g, t));
                    }
                }
            }
            let resolved = handles
                .get(&m.connector_id)
                .and_then(Option::as_ref)
                .and_then(|h| {
                    h.resolve(&m)
                        .map_err(|e| tracing::warn!(model_id = %m.id, error = %e, "model unusable"))
                        .ok()
                });
            work.push(ModelWork {
                decision_engine: plan::is_decision_model(c.kind, &m),
                model: m,
                resolved,
                pairs,
            });
        }

        let sample = match run.depth {
            EvaluationDepth::Quick => None,
            EvaluationDepth::Deep => Some(Arc::new(deep::Sample::create().await?)),
        };

        // Models in parallel, at most two per connector; one model's tasks in sequence.
        let sems: HashMap<Uuid, Arc<Semaphore>> = connectors
            .values()
            .map(|c| {
                let n = usize::try_from(c.max_concurrency.max(1))
                    .unwrap_or(1)
                    .min(PROBE_CONNECTOR_CONCURRENCY);
                (c.id, Arc::new(Semaphore::new(n)))
            })
            .collect();
        let flags = Arc::new(Mutex::new(Flags::default()));
        let mut set = tokio::task::JoinSet::new();
        for w in work {
            let Some(sem) = sems.get(&w.model.connector_id).cloned() else {
                continue;
            };
            let setup = self.0.clone();
            let pool = pool.clone();
            let updates = updates.clone();
            let flags = flags.clone();
            let sample = sample.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                probe_model(
                    &setup,
                    &pool,
                    run_id,
                    w,
                    sample.as_deref(),
                    &updates,
                    &flags,
                )
                .await
            });
        }
        while let Some(r) = set.join_next().await {
            r.context("probe task panicked")??;
        }

        let f = std::mem::take(&mut *flags.lock().unwrap_or_else(|e| e.into_inner()));
        let mut conn = pool.acquire().await?;
        let cancelled = f.cancelled || repo::probe_cancel_requested(&mut conn, run_id).await?;
        if f.paused && !cancelled {
            // The run stays `running`; the next attempt continues after its stored results.
            llm_schedule::pause_run(pool, run_id).await?;
            return Err(Defer(evaluate::SCAN_FIRST_RETRY).into());
        }
        let mut reasons: Vec<&str> = Vec::new();
        if f.budget_exhausted {
            reasons.push("budget_exhausted");
        }
        if f.tasks_failed {
            reasons.push("tasks_failed");
        }
        if f.unreachable {
            reasons.push("llm_unreachable");
        }
        if f.refused {
            reasons.push("llm_refused");
        }
        let status = if cancelled {
            ProbeRunStatus::Cancelled
        } else if reasons.is_empty() {
            ProbeRunStatus::Completed
        } else {
            ProbeRunStatus::Partial
        };
        repo::finish_probe_run(&mut conn, run_id, status, &reasons, None).await?;
        drop(conn);
        finish_audit(pool, run_id).await;
        updates.now().await;
        Ok(Some(json!({
            "status": status.as_str(),
            "results": f.results,
            "partial_reasons": reasons,
        })))
    }
}

async fn probe_model(
    setup: &Setup,
    pool: &PgPool,
    run_id: Uuid,
    w: ModelWork,
    sample: Option<&deep::Sample>,
    updates: &Updates,
    flags: &Mutex<Flags>,
) -> anyhow::Result<()> {
    let flag = |f: &dyn Fn(&mut Flags)| f(&mut flags.lock().unwrap_or_else(|e| e.into_inner()));
    let budget = Arc::new(RunBudget::new(pool.clone(), SpendRun::Probe(run_id)));
    let groups: Vec<AgentGroup> = {
        let mut g: Vec<AgentGroup> = w.pairs.iter().map(|p| p.0).collect();
        g.dedup();
        g
    };
    // A case may call the model as another agent too (the test writer's review by the Critic), so
    // a thorough run has every chat group.
    let served: Vec<AgentGroup> = match sample {
        None => groups,
        Some(_) => AgentGroup::ALL
            .iter()
            .copied()
            .filter(|g| *g != AgentGroup::Decision)
            .collect(),
    };
    let max_iterations = match sample {
        None => 3,
        Some(_) => deep::MAX_ITERATIONS,
    };
    let resolved: Option<Vec<ResolvedGroup>> = w.resolved.as_ref().map(|r| {
        served
            .iter()
            .map(|g| ResolvedGroup {
                group: *g,
                models: vec![r.clone()],
                ensemble: Vec::new(),
                max_iterations,
            })
            .collect()
    });
    let settings = agents::AgentSettings::from_groups(resolved.as_deref().unwrap_or_default());
    let client = resolved
        .map(|groups| setup.client(pool, groups, budget.clone(), LlmCallPurpose::Probe, run_id));
    // A task shared by several groups is run once and its result recorded for each of them;
    // `schema` of a large-schema group (§ 35.11) is run for that group alone, because its result
    // carries the group's production-schema check.
    let mut ran: HashMap<(Work, Option<AgentGroup>), probe::TaskResult> = HashMap::new();
    // The hard refusal that stopped this model (§ 33.5).
    let mut stopped: Option<LlmErrorClass> = None;
    for (group, task) in &w.pairs {
        let key = (
            *task,
            match task {
                Work::Chat(t) => probe::schema_key(*group, *t),
                Work::Decision(_) | Work::Deep(_) => None,
            },
        );
        let mut conn = pool.acquire().await?;
        if repo::probe_cancel_requested(&mut conn, run_id).await? {
            flag(&|f| f.cancelled = true);
            return Ok(());
        }
        drop(conn);
        if llm_schedule::gives_way(pool, w.model.id).await? {
            flag(&|f| f.paused = true);
            return Ok(());
        }
        let connector_refused = {
            let f = flags.lock().unwrap_or_else(|e| e.into_inner());
            f.refused_connectors.get(&w.model.connector_id).copied()
        };
        let result = match &client {
            _ if ran.contains_key(&key) => ran[&key].clone(),
            // Not called again after a hard refusal of this model or of its connector.
            _ if stopped.or(connector_refused).is_some() => not_run(
                stopped
                    .or(connector_refused)
                    .unwrap_or(LlmErrorClass::Other),
            ),
            None => {
                flag(&|f| f.unreachable = true);
                not_run(LlmErrorClass::Other)
            }
            Some(_)
                if matches!(task, Work::Chat(t) if t.needs_tools()) && !w.model.supports_tools =>
            {
                skipped(ProbeOutcome::SkippedCapability)
            }
            Some(_)
                if matches!(task, Work::Deep(_))
                    && roles::role(*group).needs.tools
                    && !w.model.supports_tools =>
            {
                skipped(ProbeOutcome::SkippedCapability)
            }
            Some(c) => match *task {
                Work::Deep(i) => match sample {
                    Some(sample) => {
                        let mut r = deep::run_case(c, &settings, sample, i).await;
                        let (input, output) = budget.take_tokens();
                        r.input_tokens = Some(input);
                        r.output_tokens = Some(output);
                        r
                    }
                    None => not_run(LlmErrorClass::Other),
                },
                Work::Decision(t) if w.decision_engine => dprobe::run_systemone(c, t).await,
                Work::Decision(t) => dprobe::run_chat(c, w.model.id, t).await,
                Work::Chat(_) if w.decision_engine => skipped(ProbeOutcome::SkippedCapability),
                Work::Chat(t) => probe::run_chat_task(c, *group, w.model.id, t).await,
            },
        };
        ran.entry(key).or_insert_with(|| result.clone());
        let mut outcome = result.outcome;
        if outcome == ProbeOutcome::SkippedBudget {
            // The ledger also refuses after a cancel: tell the two apart.
            let mut conn = pool.acquire().await?;
            if repo::probe_cancel_requested(&mut conn, run_id).await? {
                outcome = ProbeOutcome::Cancelled;
                flag(&|f| f.cancelled = true);
            } else {
                flag(&|f| f.budget_exhausted = true);
            }
        }
        if outcome == ProbeOutcome::NotRun {
            match result.error_class {
                Some(class) if class.is_hard_refusal() => {
                    if stopped.is_none() {
                        stopped = Some(class);
                        tracing::warn!(run_id = %run_id, model_id = %w.model.id, error_class = %class, "probe: provider refused; the model is not called again");
                    }
                    let connector = w.model.connector_id;
                    flag(&|f| {
                        f.refused = true;
                        if matches!(
                            class,
                            LlmErrorClass::InsufficientCredit | LlmErrorClass::Auth
                        ) {
                            f.refused_connectors.entry(connector).or_insert(class);
                        }
                    });
                }
                _ => flag(&|f| f.tasks_failed = true),
            }
        }
        let row = ProbeResultRow {
            run_id,
            model_id: w.model.id,
            agent_group: *group,
            task_id: task.as_str().to_owned(),
            outcome,
            score: if outcome == ProbeOutcome::NotRun {
                0
            } else {
                result.score
            },
            error_class: if outcome == ProbeOutcome::NotRun {
                Some(result.error_class.unwrap_or(LlmErrorClass::Other))
            } else {
                None
            },
            latency_ms: Some(result.latency_ms),
            input_tokens: result.input_tokens,
            output_tokens: result.output_tokens,
            cost_micros: budget.take_settled(),
            checks: {
                let mut checks = result.checks;
                // § 34.14: the provider said this is a decision model; the evaluation then asks
                // the admin to mark it (`decision_model`).
                if outcome == ProbeOutcome::NotRun
                    && client
                        .as_ref()
                        .is_some_and(|c| c.provider_said_decision_model())
                {
                    checks.push((
                        app_core::llm_setup::evaluation::DECISION_MODEL_CHECK.to_owned(),
                        true,
                    ));
                }
                checks
            },
            created_at: time::OffsetDateTime::now_utc(),
        };
        let mut conn = pool.acquire().await?;
        if repo::insert_probe_result(&mut conn, &row).await? {
            flag(&|f| f.results += 1);
        }
        drop(conn);
        updates.tick().await;
        if outcome == ProbeOutcome::Cancelled {
            return Ok(());
        }
    }
    Ok(())
}

/// A task that was not called (§ 33.5).
fn not_run(class: LlmErrorClass) -> probe::TaskResult {
    probe::TaskResult {
        error_class: Some(class),
        ..skipped(ProbeOutcome::NotRun)
    }
}

fn skipped(outcome: ProbeOutcome) -> probe::TaskResult {
    probe::TaskResult {
        outcome,
        score: 0,
        error_class: None,
        checks: Vec::new(),
        latency_ms: 0,
        input_tokens: None,
        output_tokens: None,
    }
}

// ---------------------------------------------------------------------------------------------
// llm.propose
// ---------------------------------------------------------------------------------------------

/// `llm.propose` (§ 30.9, § 30.10).
pub struct Propose(pub Setup);

#[async_trait::async_trait]
impl JobHandler for Propose {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: RunJob = serde_json::from_value(job.payload.clone())?;
        match self.propose(&ctx.pool, p.run_id).await {
            Ok(v) => Ok(v),
            Err(e) if job.attempts >= job.max_attempts => {
                tracing::warn!(proposal_id = %p.run_id, error = %e, "proposal failed");
                let mut conn = ctx.pool.acquire().await?;
                repo::finish_proposal_failed(&mut conn, p.run_id, "internal_error").await?;
                drop(conn);
                publish(
                    &ctx.pool,
                    ev::LLM_ASSIGNMENT_UPDATED,
                    json!({"proposal_id": p.run_id}),
                )
                .await;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

/// Every model with its connector, as candidates with aptitude for each group (§ 34.13: with
/// the health facts and the decision-model recognition of `rank.v2`).
pub(crate) struct Pool {
    pub(crate) rows: Vec<(LlmModelRow, LlmConnectorRow)>,
    pub(crate) results: Vec<ProbeResultRow>,
    /// Scores of the thorough evaluations (§ 38).
    pub(crate) suitability: HashMap<Uuid, ModelSuitability>,
    pub(crate) health: HealthFlags,
}

impl Pool {
    /// Every model of the instance with the latest results (`probe_run_id`: that run's results win
    /// for its models) and the health snapshot.
    pub(crate) async fn load(pool: &PgPool, probe_run_id: Option<Uuid>) -> anyhow::Result<Self> {
        let mut rows = Vec::new();
        for c in llm_connectors::list(pool).await? {
            for m in llm_models::list_for_connector(pool, c.id).await? {
                rows.push((m, c.clone()));
            }
        }
        let ids: Vec<Uuid> = rows.iter().map(|r| r.0.id).collect();
        let results = repo::latest_results(pool, &ids, probe_run_id).await?;
        let runs = repo::deep_runs(pool, &ids).await?;
        let suitability = rows
            .iter()
            .filter_map(|(m, c)| {
                let cand = plan::candidate(m, c.kind, c.enabled);
                Some((m.id, suitability::from_runs(runs.get(&m.id)?, &cand)?))
            })
            .collect();
        let mut conn = pool.acquire().await?;
        let health = llm_models::health_flags(&mut conn).await?;
        Ok(Self {
            rows,
            results,
            suitability,
            health,
        })
    }

    pub(crate) fn candidates(&self, group: AgentGroup) -> Vec<Candidate> {
        self.rows
            .iter()
            .map(|(m, c)| {
                let mut cand = plan::candidate(m, c.kind, c.enabled);
                cand.out_hard = self.health.out_hard(m);
                cand.out_soft = self.health.out_soft(m);
                let mine: Vec<&ProbeResultRow> = self
                    .results
                    .iter()
                    .filter(|r| r.model_id == m.id && r.agent_group == group)
                    .collect();
                match rank::aptitude(&mine) {
                    Some(a) => {
                        cand.facts.aptitude = Some(a.score);
                        cand.facts.median_latency_ms = a.median_latency_ms;
                    }
                    // § 33.5: probed, but no call answered (the owner's all-zero run).
                    None => {
                        cand.probe_not_run = !mine.is_empty()
                            && mine.iter().all(|r| {
                                matches!(r.outcome, ProbeOutcome::NotRun | ProbeOutcome::Error)
                            });
                    }
                }
                cand.facts.suitability = self
                    .suitability
                    .get(&m.id)
                    .and_then(|s| suitability::score_for(s, group));
                cand.probe_schema_failed = mine
                    .iter()
                    .any(|r| r.task_id == "schema" && r.outcome == ProbeOutcome::SchemaInvalid);
                cand
            })
            .collect()
    }

    /// Ranks `groups` (dependency order: hunters before the critic) by the rule, with the
    /// referee's answers when `referee` is given; returns the stored groups and whether the
    /// referee decided any group.
    pub(crate) async fn rank(
        &self,
        groups: &[AgentGroup],
        referee: Option<&Referee>,
        wants_referee: bool,
    ) -> (Vec<StoredGroup>, bool) {
        let mut hunters_family: Option<String> = None;
        let mut stored = Vec::new();
        let mut refereed_any = false;
        for g in AgentGroup::ALL
            .iter()
            .copied()
            .filter(|g| groups.contains(g))
        {
            if g == AgentGroup::Decision {
                continue; // § 34.14: the decision model is chosen, not ranked.
            }
            let role = roles::role(g);
            let cands = self.candidates(g);
            let mut ranking = rank::rank_group(role, &cands, hunters_family.as_deref(), None);
            if wants_referee {
                let eligible_ids: Vec<Uuid> = ranking.eligible().map(|c| c.model_id).collect();
                let eligible: Vec<&Candidate> = eligible_ids
                    .iter()
                    .filter_map(|id| cands.iter().find(|c| c.model_id == *id))
                    .collect();
                let answers = match referee {
                    Some(r) if !eligible.is_empty() => r.ask(g, &eligible).await,
                    _ => None,
                };
                match answers {
                    Some(a) => {
                        ranking =
                            rank::rank_group(role, &cands, hunters_family.as_deref(), Some(&a));
                        refereed_any = true;
                    }
                    None if !eligible.is_empty() || referee.is_none() => {
                        ranking
                            .warnings
                            .push(ProposalWarning::RefereeFailedRuleUsed);
                    }
                    None => {}
                }
            }
            if g == AgentGroup::Hunters {
                hunters_family = ranking
                    .chosen()
                    .first()
                    .and_then(|id| cands.iter().find(|c| c.model_id == *id))
                    .and_then(|c| c.facts.family.clone());
            }
            stored.push(StoredGroup::from_ranking(&ranking));
        }
        (stored, refereed_any)
    }
}

/// The referee's engine for one proposal (§ 34.13: the configured decision model).
pub(crate) struct Referee {
    client: LlmClient,
    /// The referee is a decision model (§ 34.14): asked on its provider's decision endpoint.
    decision_engine: bool,
}

impl Referee {
    /// P(yes) per model of `eligible`, or `None` when the referee failed (fails closed).
    async fn ask(&self, group: AgentGroup, eligible: &[&Candidate]) -> Option<HashMap<Uuid, f64>> {
        let eligible = &eligible[..eligible.len().min(judge::MAX_LABELS)];
        if eligible.is_empty() {
            return None;
        }
        let labels = judge::labels(eligible.len());
        let order = judge::shuffled(eligible.len());
        // label i (M{i+1}) -> eligible[order[i]]
        let cands: Vec<judge::JudgeCandidate> = labels
            .iter()
            .zip(&order)
            .map(|(l, &i)| judge::JudgeCandidate {
                label: l.clone(),
                facts: eligible[i].facts.clone(),
            })
            .collect();
        let role = roles::role(group);
        let answers = if self.decision_engine {
            let (req, prompt) = judge::decision_request(role, &cands);
            let (resp, _) = self.client.decide(req, prompt).await.ok()?;
            judge::parse_decision(&resp.answers, &labels).ok()?
        } else {
            let req = judge::chat_request(role, &cands);
            let out = self.client.run(AgentGroup::Decision, req).await.ok()?;
            let resp = out.outputs.first()?;
            let v = llm::validate::output_json(resp).ok()?;
            judge::parse_chat(&v, &labels).ok()?
        };
        Some(
            labels
                .iter()
                .zip(&order)
                .filter_map(|(l, &i)| answers.get(l).map(|p| (eligible[i].model_id, *p)))
                .collect(),
        )
    }
}

impl Propose {
    async fn propose(&self, pool: &PgPool, id: Uuid) -> anyhow::Result<Option<serde_json::Value>> {
        let mut conn = pool.acquire().await?;
        let Some(prop) = repo::get_proposal(pool, id).await? else {
            return Ok(Some(json!({"skipped": "proposal_gone"})));
        };
        if !matches!(
            prop.status,
            api_types::llm_setup::ProposalStatus::Queued
                | api_types::llm_setup::ProposalStatus::Running
        ) {
            return Ok(Some(json!({"skipped": "finished"})));
        }
        llm_spend::release_all(&mut conn, SpendRun::Proposal(id)).await?;
        let Some(prop) = repo::start_proposal(&mut conn, id).await? else {
            return Ok(Some(json!({"skipped": "finished"})));
        };
        drop(conn);
        publish(pool, ev::LLM_ASSIGNMENT_UPDATED, json!({"proposal_id": id})).await;

        let data = Pool::load(pool, prop.probe_run_id).await?;

        // The referee, when asked for and available (a decision model, enabled, in rotation);
        // otherwise every group falls back to the rule (§ 34.13).
        let wants_referee = prop.method == RankMethod::Referee;
        let referee = match (wants_referee, prop.referee_model_id) {
            (true, Some(rid)) => {
                let found = data.rows.iter().find(|(m, _)| m.id == rid);
                match found {
                    Some((m, c))
                        if m.enabled
                            && c.enabled
                            && !data.health.out_hard(m)
                            && !data.health.out_soft(m) =>
                    {
                        match self.0.handle(pool, c).await {
                            Some(h) => h.resolve(m).ok().map(|r| {
                                let decision_engine =
                                    matches!(r.handle, llm::ModelHandle::Decision(_));
                                let budget =
                                    Arc::new(RunBudget::new(pool.clone(), SpendRun::Proposal(id)));
                                Referee {
                                    client: self.0.client(
                                        pool,
                                        vec![ResolvedGroup {
                                            group: AgentGroup::Decision,
                                            models: vec![r],
                                            ensemble: Vec::new(),
                                            max_iterations: 1,
                                        }],
                                        budget,
                                        LlmCallPurpose::Judge,
                                        id,
                                    ),
                                    decision_engine,
                                }
                            }),
                            None => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        let groups: Vec<AgentGroup> = if prop.groups.is_empty() {
            AgentGroup::ALL.to_vec()
        } else {
            prop.groups.clone()
        };
        let (stored, refereed_any) = data.rank(&groups, referee.as_ref(), wants_referee).await;
        let content = serde_json::to_value(StoredProposal::new(stored))?;
        let method_applied = if refereed_any {
            RankMethod::Referee
        } else {
            RankMethod::Rule
        };
        let mut conn = pool.acquire().await?;
        repo::finish_proposal_ready(&mut conn, id, &content, method_applied).await?;
        drop(conn);
        publish(pool, ev::LLM_ASSIGNMENT_UPDATED, json!({"proposal_id": id})).await;
        Ok(Some(
            json!({"status": "ready", "method_applied": method_applied.as_str()}),
        ))
    }
}
