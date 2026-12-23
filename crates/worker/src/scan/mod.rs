//! Scan orchestration (WP5; `docs/design/stage2.md` § 6-17).
//!
//! Every phase is a job `scan.<phase>` (payload [`PhaseJob`]); fan-out LLM work is `scan_tasks`
//! rows executed by `scan.task` jobs. Exactly-once transitions come from `scan_phases`
//! ([`state`]); the hunt dispatcher ([`dispatch`]) is one long-running job that resumes from the
//! task table after a crash.
//!
//! Collaborators are traits so the pipeline runs with fakes in tests: the broker
//! ([`broker::client::SandboxClient`]), the agents ([`agents::Agents`]), the model resolution
//! ([`models::ModelProvider`]), the source ([`source::SourceProvider`]) and the anonymous
//! visibility check ([`source::VisibilityCheck`]).

pub mod analysers;
pub mod budget;
pub mod cleanup;
pub mod continuation;
pub mod dispatch;
pub mod evidence;
pub mod finalise;
pub mod git;
pub mod index;
pub mod isotest;
pub mod mapping;
pub mod mask;
pub mod models;
pub mod plan;
pub mod prepare;
pub mod quick;
pub mod report;
pub mod runtime;
pub mod sandbox;
pub mod source;
pub mod state;
pub mod tarball;
pub mod targeted;
pub mod task;
pub mod tools_only;
pub mod verdicts;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use app_core::config::ScanWorkerConfig;
use app_core::crypto::Keyring;
use app_core::domain::jobs::{PhaseJob, TaskJob, phase_of_job_kind};
use app_core::jobs::Job;
use app_core::repo::llm_schedule::SwitchRule;
use sqlx::PgPool;

use crate::handlers::{JobContext, JobHandler};

/// Timing knobs (production defaults; tests shorten them).
#[derive(Debug, Clone)]
pub struct Timing {
    /// Dispatcher loop period (§ 6.2: "every few seconds").
    pub dispatch_tick: Duration,
    /// How often a running broker step's status is polled.
    pub step_poll: Duration,
    /// `scan.progress` at most once per this period per scan (§ 6.7).
    pub progress_throttle: Duration,
    /// How often a replica checks `cancel_requested_at` of the scans it works on (§ 6.4).
    pub cancel_poll: Duration,
    /// Most tasks of one scan running at once (§ 6.2, default 8).
    pub max_parallel_tasks: i64,
    /// Upper bound for one broker step (the broker enforces the per-step limits of § 6.5).
    pub step_timeout: Duration,
    /// Clone limit (§ 6.5).
    pub clone_timeout: Duration,
    /// Replaces the LLM layer's retry policy (tests shorten the budget wait).
    pub retry_policy: Option<llm::RetryPolicy>,
    /// How often the model health view is read at most (§ 34.5, 5 s; tests use 0).
    pub health_refresh: Duration,
    /// When a model gives its place on a limited provider to another one (§ 37).
    pub model_switch: SwitchRule,
    /// How long a scan that waits for a limited provider sleeps between two tries (§ 37).
    pub scan_wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            dispatch_tick: Duration::from_secs(3),
            step_poll: Duration::from_secs(2),
            progress_throttle: Duration::from_secs(2),
            cancel_poll: Duration::from_secs(5),
            max_parallel_tasks: 8,
            step_timeout: Duration::from_secs(35 * 60),
            clone_timeout: Duration::from_secs(10 * 60),
            retry_policy: None,
            health_refresh: crate::llm_health::DEFAULT_REFRESH,
            model_switch: SwitchRule::default(),
            scan_wait: Duration::from_secs(10),
        }
    }
}

/// Everything the scan handlers share (one per worker process).
pub struct ScanEnv {
    pub pool: PgPool,
    pub cfg: ScanWorkerConfig,
    /// Decrypts GitHub tokens, LLM keys and registry tokens (`MASTER_KEY_FILE`). `None` only in
    /// tests that need no secret.
    pub keyring: Option<Arc<Keyring>>,
    pub sandbox: Arc<dyn broker::client::SandboxClient>,
    pub agents: Arc<dyn task::AgentsFactory>,
    pub models: Arc<dyn models::ModelProvider>,
    pub sources: Arc<dyn source::SourceProvider>,
    pub visibility: Arc<dyn source::VisibilityCheck>,
    pub timing: Timing,
    /// Per-scan state of this replica (LLM client, cancellation, masking set, source copy).
    pub runtime: runtime::Registry,
}

impl ScanEnv {
    pub fn keyring(&self) -> anyhow::Result<&Keyring> {
        self.keyring
            .as_deref()
            .context("the worker has no master key (MASTER_KEY_FILE)")
    }
}

/// Handler of every `scan.<phase>` job.
pub struct PhaseHandler {
    pub env: Arc<ScanEnv>,
}

#[async_trait::async_trait]
impl JobHandler for PhaseHandler {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let phase = phase_of_job_kind(&job.kind).context("not a scan phase job")?;
        let p: PhaseJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        let last_attempt = job.attempts >= job.max_attempts;
        state::run_phase(&self.env, p.scan_id, phase, last_attempt).await?;
        Ok(None)
    }
}

/// Handler of `scan.task` jobs.
pub struct TaskHandler {
    pub env: Arc<ScanEnv>,
}

#[async_trait::async_trait]
impl JobHandler for TaskHandler {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: TaskJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        let last_attempt = job.attempts >= job.max_attempts;
        task::run_task(&self.env, p.scan_id, p.task_id, last_attempt).await?;
        Ok(None)
    }
}

/// A short, secret-free description of an error for `scans.error` / `scan_tasks.error`: the
/// outermost message only, capped (inner causes can carry tool output).
pub fn short_error(e: &anyhow::Error) -> String {
    let s = e.to_string();
    s.chars().take(300).collect()
}
