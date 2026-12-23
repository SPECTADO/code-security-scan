//! Runs one claimed job: the handler in its own task, a heartbeat that renews the lease, and the
//! result recording.
//!
//! Guarantees:
//! - a handler that **panics** is recorded as a failure (retried or failed per `max_attempts`);
//!   it never leaves a heartbeat behind that would keep the job `running` forever;
//! - when the lease is **lost** (another worker took the job after it expired, or the lease can
//!   no longer be renewed), the handler is cancelled, so two workers never run the same job at
//!   the same time; transient heartbeat errors are retried until the lease would expire;
//! - whatever way [`process`] ends (including being dropped), neither the heartbeat nor the
//!   handler task outlives it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use app_core::config::WorkerConfig;
use app_core::jobs::{self, Job};
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::handlers::{JobContext, JobHandler};

/// Base delay for retry backoff (doubles per attempt, capped by `jobs::MAX_RETRY_DELAY`).
pub const RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// How a job run ended (for logs and tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    /// The handler could not start its work yet ([`Defer`]); the job runs again later.
    Deferred,
    /// The handler returned an error or panicked; the failure was recorded.
    Failed(String),
    /// The lease was lost; the handler was cancelled and nothing was recorded (the job belongs
    /// to whoever holds the lease now, or to the reaper).
    LeaseLost,
    /// No handler is registered for the job's kind.
    NoHandler,
}

/// Returned (as an error) by a handler whose job cannot start yet: the job goes back to the queue
/// for this long and does not lose an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Defer(pub Duration);

impl std::fmt::Display for Defer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not started yet; next try in {} s", self.0.as_secs())
    }
}

impl std::error::Error for Defer {}

/// Aborts the task when dropped.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Heartbeat period for a lease: a third of it, at least 1 s.
pub fn heartbeat_period(lease: Duration) -> Duration {
    (lease / 3).max(Duration::from_secs(1))
}

/// Renews the lease every [`heartbeat_period`]; returns when the lease is lost: `conflict`
/// (the job is no longer ours) at once, other errors only once the lease would have expired.
async fn keep_lease(pool: PgPool, id: uuid::Uuid, worker_id: String, lease: Duration) {
    let period = heartbeat_period(lease);
    let mut valid_until = Instant::now() + lease;
    let mut tick = tokio::time::interval(period);
    tick.tick().await;
    loop {
        tick.tick().await;
        match jobs::heartbeat(&pool, id, &worker_id, lease).await {
            Ok(()) => valid_until = Instant::now() + lease,
            Err(e) if e.code() == api_types::ErrorCode::Conflict => {
                tracing::warn!("job lease lost");
                return;
            }
            Err(e) => {
                // Keep a safety margin of one period before the lease runs out.
                if Instant::now() + period >= valid_until {
                    tracing::warn!(error = %e, "heartbeat failing; giving the lease up");
                    return;
                }
                tracing::warn!(error = %e, "heartbeat failed; retrying");
            }
        }
    }
}

/// Runs `job` with its registered handler and records the result.
pub async fn process(
    pool: &PgPool,
    cfg: &WorkerConfig,
    registry: &HashMap<&'static str, Arc<dyn JobHandler>>,
    job: Job,
) -> Outcome {
    let Some(handler) = registry.get(job.kind.as_str()).cloned() else {
        tracing::error!("no handler for job kind");
        if let Err(e) = jobs::fail(
            pool,
            job.id,
            &cfg.worker_id,
            "no handler for job kind",
            RETRY_BACKOFF,
        )
        .await
        {
            tracing::error!(error = %e, "could not record job result");
        }
        return Outcome::NoHandler;
    };

    let ctx = JobContext {
        pool: pool.clone(),
        worker_id: cfg.worker_id.clone(),
    };
    let handler_job = job.clone();
    let mut task = AbortOnDrop(tokio::spawn(async move {
        handler.run(&ctx, &handler_job).await
    }));
    let lease_lost = keep_lease(pool.clone(), job.id, cfg.worker_id.clone(), cfg.lease);

    let joined = tokio::select! {
        joined = &mut task.0 => joined,
        () = lease_lost => {
            task.0.abort();
            tracing::warn!("handler cancelled after losing the lease");
            return Outcome::LeaseLost;
        }
    };
    let (recorded, outcome) = match joined {
        Ok(Ok(output)) => (
            jobs::complete(pool, job.id, &cfg.worker_id, output).await,
            Outcome::Succeeded,
        ),
        Ok(Err(e)) if e.downcast_ref::<Defer>().is_some() => {
            let delay = e.downcast_ref::<Defer>().map_or(RETRY_BACKOFF, |d| d.0);
            (
                jobs::defer(pool, job.id, &cfg.worker_id, delay).await,
                Outcome::Deferred,
            )
        }
        Ok(Err(e)) => {
            let msg = format!("{e:#}");
            tracing::warn!(error = %msg, "job failed");
            (
                jobs::fail(pool, job.id, &cfg.worker_id, &msg, RETRY_BACKOFF).await,
                Outcome::Failed(msg),
            )
        }
        Err(e) => {
            let msg = if e.is_panic() {
                "handler panicked".to_owned()
            } else {
                "handler task was cancelled".to_owned()
            };
            tracing::error!(error = %msg, "job failed");
            (
                jobs::fail(pool, job.id, &cfg.worker_id, &msg, RETRY_BACKOFF).await,
                Outcome::Failed(msg),
            )
        }
    };
    if let Err(e) = recorded {
        tracing::error!(error = %e, "could not record job result");
        if e.code() == api_types::ErrorCode::Conflict {
            return Outcome::LeaseLost;
        }
    }
    outcome
}
