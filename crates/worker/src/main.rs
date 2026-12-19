//! `worker` binary: consumes the Postgres job queue (`app_core::jobs`).
//!
//! Stage 1 ships the loop, lease handling and one diagnostic handler (`system.ping`). Stage 2
//! adds scan handlers (clone, analysers in a sandbox container, LLM agents). Handlers must be
//! idempotent: a job can run again after a crash (lease expiry) or a retry.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use app_core::config::{DatabaseConfig, WorkerConfig};
use app_core::jobs::{self, Job};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tracing::Instrument as _;
use worker::handlers::{self, JobHandler};

/// How often expired leases are reclaimed.
const REAPER_INTERVAL: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    app_core::telemetry::init("worker");
    let db_cfg = DatabaseConfig::from_env()?;
    let cfg = WorkerConfig::from_env()?;
    let pool = app_core::db::connect(&db_cfg)
        .await
        .context("connecting to PostgreSQL")?;

    let registry: Arc<HashMap<&'static str, Arc<dyn JobHandler>>> = Arc::new(handlers::registry());
    tracing::info!(worker_id = %cfg.worker_id, queues = ?cfg.queues, kinds = ?registry.keys().collect::<Vec<_>>(), "worker started");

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
    tokio::select! {
        r = run(pool, cfg, registry) => r?,
        _ = shutdown => tracing::info!("shutdown requested"),
    }
    // In-flight jobs are abandoned on shutdown; their lease expires and they are retried.
    tracing::info!("worker stopped");
    Ok(())
}

async fn run(
    pool: PgPool,
    cfg: WorkerConfig,
    registry: Arc<HashMap<&'static str, Arc<dyn JobHandler>>>,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
    let mut reaper = tokio::time::interval(REAPER_INTERVAL);
    loop {
        tokio::select! {
            _ = reaper.tick() => {
                match jobs::requeue_expired(&pool).await {
                    Ok(0) => {}
                    Ok(n) => tracing::warn!(count = n, "requeued jobs with expired lease"),
                    Err(e) => tracing::error!(error = %e, "lease reaper failed"),
                }
            }
            permit = slots.clone().acquire_owned() => {
                let permit = permit.context("semaphore closed")?;
                match next_job(&pool, &cfg).await {
                    Ok(Some(job)) => {
                        let (pool, cfg, registry) = (pool.clone(), cfg.clone(), registry.clone());
                        let span = tracing::info_span!(
                            "job", id = %job.id, kind = %job.kind, attempt = job.attempts
                        );
                        tokio::spawn(async move {
                            worker::runner::process(&pool, &cfg, &registry, job).await;
                            drop(permit);
                        }.instrument(span));
                    }
                    Ok(None) => {
                        drop(permit);
                        tokio::time::sleep(cfg.poll_interval).await;
                    }
                    Err(e) => {
                        drop(permit);
                        tracing::error!(error = %e, "dequeue failed");
                        tokio::time::sleep(cfg.poll_interval * 5).await;
                    }
                }
            }
        }
    }
}

async fn next_job(pool: &PgPool, cfg: &WorkerConfig) -> app_core::AppResult<Option<Job>> {
    for queue in &cfg.queues {
        if let Some(job) = jobs::dequeue(pool, queue, &cfg.worker_id, cfg.lease).await? {
            return Ok(Some(job));
        }
    }
    Ok(None)
}
