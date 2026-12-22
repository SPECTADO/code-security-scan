//! `worker` binary: consumes the Postgres job queue (`app_core::jobs`).
//!
//! Stage 1 shipped the loop, lease handling and `system.ping`; stage 2 (WP5) adds the scan
//! orchestration (`scan.<phase>`, `scan.task`), the `llm.*` job bodies, the maintenance jobs, the
//! scheduler tick and the sweep of per-replica source copies. Handlers are idempotent: a job can
//! run again after a crash (lease expiry) or a retry.
//!
//! Queues (§ 6.1): unless `WORKER_QUEUES` is set, a worker serves `default`, `scan` and `agent`.
//! Each queue has its own claim loop and slots: `agent` runs `WORKER_AGENT_CONCURRENCY` tasks,
//! `scan` `WORKER_CONCURRENCY + 4` (each running scan's hunt dispatcher holds one slot while it
//! mostly sleeps), every other queue `WORKER_CONCURRENCY`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use app_core::config::{DatabaseConfig, ScanWorkerConfig, WorkerConfig};
use app_core::crypto::Keyring;
use app_core::domain::jobs::{QUEUE_AGENT, QUEUE_DEFAULT, QUEUE_SCAN};
use app_core::jobs;
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tracing::Instrument as _;
use worker::handlers::{self, JobHandler};
use worker::scan::{ScanEnv, Timing};

/// How often expired leases are reclaimed.
const REAPER_INTERVAL: Duration = Duration::from_secs(60);
/// Scheduler tick period (§ 17).
const SCHEDULER_INTERVAL: Duration = Duration::from_secs(30);
/// Sweep of source copies of scans that are no longer active (§ 6.3).
const SWEEP_INTERVAL: Duration = Duration::from_secs(300);
/// Refresh of the stack's own addresses (refused as LLM endpoints).
const STACK_REFRESH: Duration = Duration::from_secs(300);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app_core::telemetry::init("worker");
    let db_cfg = DatabaseConfig::from_env()?;
    let mut cfg = WorkerConfig::from_env()?;
    if std::env::var_os("WORKER_QUEUES").is_none() {
        cfg.queues = vec![QUEUE_DEFAULT.into(), QUEUE_SCAN.into(), QUEUE_AGENT.into()];
    }
    // A stage-1 `.env` carried over an upgrade often still says `WORKER_QUEUES=default`: scans
    // then stay queued for ever. Say so at start (another replica may serve the queues).
    for q in [QUEUE_SCAN, QUEUE_AGENT] {
        if !cfg.queues.iter().any(|x| x == q) {
            tracing::warn!(
                queue = q,
                "this worker does not serve the {q} queue; scans stay queued unless another \
                 worker does (set WORKER_QUEUES=default,scan,agent, docs/deployment.md)"
            );
        }
    }
    let scan_cfg = ScanWorkerConfig::from_env()?;
    // ADR 0056: refuse an unreadable value at start (the LLM layer reads it once, `llm::http`).
    if app_core::config::llm_localhost_is_docker_host()? {
        tracing::info!(
            "LLM_LOCALHOST_IS_DOCKER_HOST: LLM connector addresses on localhost, 127.0.0.1 or \
             [::1] are dialled at {} (the machine that runs Docker)",
            llm::http::DOCKER_HOST_NAME
        );
    }
    let pool = app_core::db::connect(&db_cfg)
        .await
        .context("connecting to PostgreSQL")?;
    let keyring = match Keyring::from_env() {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            tracing::warn!(error = %e, "no master key: scans of projects with secrets will fail");
            None
        }
    };
    let sandbox: Arc<dyn broker::client::SandboxClient> =
        match broker::client::HttpSandboxClient::from_config(&scan_cfg) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                tracing::warn!(error = %e, "broker client unavailable: scans will fail");
                Arc::new(broker::client::Unimplemented)
            }
        };
    let stack = llm::StackAddresses::new(worker::maintenance::resolve_stack().await);
    let env = Arc::new(ScanEnv {
        pool: pool.clone(),
        cfg: scan_cfg,
        keyring: keyring.clone(),
        sandbox,
        agents: Arc::new(worker::scan::task::LlmAgentsFactory {
            store: agents::PgStore::new(pool.clone()),
        }),
        models: Arc::new(worker::scan::models::DbModelProvider {
            keyring: keyring.clone(),
            stack: stack.clone(),
            lookup: None,
        }),
        sources: Arc::new(worker::scan::git::GitSource::default()),
        visibility: Arc::new(worker::repo_visibility::RepoVisibilityJob::github()),
        timing: Timing::default(),
        runtime: Default::default(),
    });
    let registry: Arc<HashMap<&'static str, Arc<dyn JobHandler>>> =
        Arc::new(handlers::stage2_registry(env.clone(), stack.clone()));
    tracing::info!(worker_id = %cfg.worker_id, queues = ?cfg.queues, kinds = registry.len(), "worker started");

    // § 34.14 (correction of 2026-12-21): models evaluated under the other decision status than
    // the rule gives now (a decision model run through the chat task set before decision models
    // were recognised per model, or after a catalogue update) are evaluated again.
    match app_core::repo::llm_models::requeue_changed_decision_models(&pool).await {
        Ok(ids) if !ids.is_empty() => {
            tracing::info!(
                models = ids.len(),
                "evaluation reset after a decision status change"
            );
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "decision status not reconciled"),
    }

    // § 34.29.4: models out for good (a disabled provider, a hard refusal) leave the global
    // assignment; this catches places written before § 34.29 and any place a crash left.
    match app_core::repo::llm_removals::reconcile(&pool).await {
        Ok(done) => {
            let places: usize = done.iter().map(|(_, r)| r.places.len()).sum();
            if places > 0 {
                tracing::info!(places, "models out for good left the global assignment");
            }
        }
        Err(e) => tracing::warn!(error = %e, "global assignment not reconciled"),
    }

    let shutdown = tokio::spawn(async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut term) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {},
                        _ = term.recv() => {},
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    });

    let mut loops = tokio::task::JoinSet::new();
    for queue in cfg.queues.clone() {
        let slots = match queue.as_str() {
            QUEUE_AGENT => env.cfg.agent_concurrency.max(1),
            QUEUE_SCAN => cfg.concurrency.max(1) + 4,
            _ => cfg.concurrency.max(1),
        };
        loops.spawn(run_queue(
            pool.clone(),
            cfg.clone(),
            queue,
            slots,
            registry.clone(),
        ));
    }
    loops.spawn(reaper(pool.clone()));
    if cfg.queues.iter().any(|q| q == QUEUE_SCAN) {
        loops.spawn(async move {
            worker::scheduler::run(pool.clone(), SCHEDULER_INTERVAL).await;
            Ok(())
        });
        let env2 = env.clone();
        loops.spawn(async move {
            let mut t = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                t.tick().await;
                match worker::scan::source::sweep_copies(&env2).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(removed = n, "swept source copies"),
                    Err(e) => tracing::warn!(error = %e, "source copy sweep failed"),
                }
            }
        });
    }
    loops.spawn(async move {
        let mut t = tokio::time::interval(STACK_REFRESH);
        t.tick().await;
        loop {
            t.tick().await;
            stack.set(worker::maintenance::resolve_stack().await);
        }
    });
    tokio::select! {
        r = loops.join_next() => {
            if let Some(Ok(Err(e))) = r {
                return Err(e);
            }
        }
        _ = shutdown => tracing::info!("shutdown requested"),
    }
    // In-flight jobs are abandoned on shutdown; their lease expires and they are retried.
    tracing::info!("worker stopped");
    Ok(())
}

async fn reaper(pool: PgPool) -> anyhow::Result<()> {
    let mut t = tokio::time::interval(REAPER_INTERVAL);
    loop {
        t.tick().await;
        match jobs::requeue_expired(&pool).await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(count = n, "requeued jobs with expired lease"),
            Err(e) => tracing::error!(error = %e, "lease reaper failed"),
        }
    }
}

async fn run_queue(
    pool: PgPool,
    cfg: WorkerConfig,
    queue: String,
    slots: usize,
    registry: Arc<HashMap<&'static str, Arc<dyn JobHandler>>>,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(slots));
    loop {
        let permit = slots
            .clone()
            .acquire_owned()
            .await
            .context("semaphore closed")?;
        match jobs::dequeue(&pool, &queue, &cfg.worker_id, cfg.lease).await {
            Ok(Some(job)) => {
                let (pool, cfg, registry) = (pool.clone(), cfg.clone(), registry.clone());
                let span = tracing::info_span!(
                    "job", id = %job.id, kind = %job.kind, attempt = job.attempts
                );
                tokio::spawn(
                    async move {
                        worker::runner::process(&pool, &cfg, &registry, job).await;
                        drop(permit);
                    }
                    .instrument(span),
                );
            }
            Ok(None) => {
                drop(permit);
                tokio::time::sleep(cfg.poll_interval).await;
            }
            Err(e) => {
                drop(permit);
                tracing::error!(error = %e, queue = %queue, "dequeue failed");
                tokio::time::sleep(cfg.poll_interval * 5).await;
            }
        }
    }
}
