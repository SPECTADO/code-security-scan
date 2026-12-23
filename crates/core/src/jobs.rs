//! Postgres-backed job queue.
//!
//! Producers (`api`, schedulers) call [`enqueue`]; the `worker` loops over [`dequeue`] which
//! claims one job with `SELECT ... FOR UPDATE SKIP LOCKED`, so any number of workers can poll
//! concurrently without double-processing. A claimed job holds a lease; the worker extends it
//! with [`heartbeat`]. Jobs whose lease expired (crashed worker) are put back by
//! [`requeue_expired`].
//!
//! Invariant (enforced by a CHECK): `status = 'running'` iff `locked_by` and `lease_expires_at`
//! are set.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

/// A job to insert.
#[derive(Debug, Clone)]
pub struct NewJob {
    pub queue: String,
    /// Handler key, e.g. `"system.ping"`, later `"scan.full"`.
    pub kind: String,
    pub payload: serde_json::Value,
    pub priority: i16,
    pub max_attempts: i32,
    /// Earliest start; `None` = now.
    pub run_at: Option<OffsetDateTime>,
    /// At most one queued/running job per key.
    pub dedupe_key: Option<String>,
}

impl NewJob {
    pub fn new(kind: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            queue: "default".into(),
            kind: kind.into(),
            payload,
            priority: 0,
            max_attempts: 3,
            run_at: None,
            dedupe_key: None,
        }
    }
}

/// A claimed job.
#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct Job {
    pub id: Uuid,
    pub queue: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub attempts: i32,
    pub max_attempts: i32,
    pub created_at: OffsetDateTime,
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

/// Largest accepted [`NewJob::max_attempts`] (also a CHECK constraint).
pub const MAX_ATTEMPTS_LIMIT: i32 = 25;
/// Longest retry delay [`fail`] schedules, whatever the attempt number.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(60 * 60);

/// Inserts a job. Returns `None` when an active job with the same `dedupe_key` already exists.
/// `max_attempts` must lie in `1..=`[`MAX_ATTEMPTS_LIMIT`] (`400 bad_request` otherwise).
pub async fn enqueue<'e, E: PgExecutor<'e>>(exec: E, job: &NewJob) -> AppResult<Option<Uuid>> {
    if !(1..=MAX_ATTEMPTS_LIMIT).contains(&job.max_attempts) {
        return Err(AppError::bad_request(format!(
            "max_attempts must be between 1 and {MAX_ATTEMPTS_LIMIT}"
        )));
    }
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO jobs (queue, kind, payload, priority, max_attempts, run_at, dedupe_key)
         VALUES ($1, $2, $3, $4, $5, COALESCE($6, now()), $7)
         ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running')
         DO NOTHING
         RETURNING id",
    )
    .bind(&job.queue)
    .bind(&job.kind)
    .bind(&job.payload)
    .bind(job.priority)
    .bind(job.max_attempts)
    .bind(job.run_at)
    .bind(job.dedupe_key.as_deref())
    .fetch_optional(exec)
    .await?;
    Ok(id)
}

/// Claims the next runnable job from `queue` for `worker_id`, or `None` when the queue is empty.
pub async fn dequeue(
    pool: &PgPool,
    queue: &str,
    worker_id: &str,
    lease: Duration,
) -> AppResult<Option<Job>> {
    let job = sqlx::query_as::<_, Job>(
        "UPDATE jobs SET
             status = 'running',
             attempts = attempts + 1,
             locked_by = $2,
             locked_at = now(),
             lease_expires_at = now() + make_interval(secs => $3)
         WHERE id = (
             SELECT id FROM jobs
             WHERE queue = $1 AND status = 'queued' AND run_at <= now()
             ORDER BY priority DESC, run_at, created_at
             FOR UPDATE SKIP LOCKED
             LIMIT 1
         )
         RETURNING id, queue, kind, payload, attempts, max_attempts, created_at",
    )
    .bind(queue)
    .bind(worker_id)
    .bind(secs(lease))
    .fetch_optional(pool)
    .await?;
    Ok(job)
}

/// Extends the lease of a running job. Fails with `conflict` if the job is no longer ours
/// (lease expired and another worker took it) — the handler should then abort.
pub async fn heartbeat(pool: &PgPool, id: Uuid, worker_id: &str, lease: Duration) -> AppResult<()> {
    let res = sqlx::query(
        "UPDATE jobs SET lease_expires_at = now() + make_interval(secs => $3)
         WHERE id = $1 AND status = 'running' AND locked_by = $2",
    )
    .bind(id)
    .bind(worker_id)
    .bind(secs(lease))
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::conflict("job lease lost"));
    }
    Ok(())
}

/// Marks a running job as succeeded.
pub async fn complete(
    pool: &PgPool,
    id: Uuid,
    worker_id: &str,
    result: Option<serde_json::Value>,
) -> AppResult<()> {
    let res = sqlx::query(
        "UPDATE jobs SET status = 'succeeded', result = $3, finished_at = now(),
             locked_by = NULL, locked_at = NULL, lease_expires_at = NULL, last_error = NULL
         WHERE id = $1 AND status = 'running' AND locked_by = $2",
    )
    .bind(id)
    .bind(worker_id)
    .bind(result)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::conflict("job lease lost"));
    }
    Ok(())
}

/// Records a failure. Requeues with exponential backoff (`base_backoff * 2^(attempts-1)`, capped
/// at [`MAX_RETRY_DELAY`]) while attempts remain, otherwise marks the job `failed`.
pub async fn fail(
    pool: &PgPool,
    id: Uuid,
    worker_id: &str,
    error: &str,
    base_backoff: Duration,
) -> AppResult<()> {
    let error: String = error.chars().take(4000).collect();
    let res = sqlx::query(
        "UPDATE jobs SET
             status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
             run_at = CASE WHEN attempts < max_attempts
                           THEN now() + make_interval(secs => LEAST(
                                    $4 * power(2, LEAST(GREATEST(attempts - 1, 0), 30)), $5))
                           ELSE run_at END,
             finished_at = CASE WHEN attempts < max_attempts THEN NULL ELSE now() END,
             last_error = $3,
             locked_by = NULL, locked_at = NULL, lease_expires_at = NULL
         WHERE id = $1 AND status = 'running' AND locked_by = $2",
    )
    .bind(id)
    .bind(worker_id)
    .bind(error)
    .bind(secs(base_backoff))
    .bind(secs(MAX_RETRY_DELAY))
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::conflict("job lease lost"));
    }
    Ok(())
}

/// Puts a running job back into the queue to run again after `delay`, without using up an attempt
/// (the job could not start yet; it did not fail).
pub async fn defer(pool: &PgPool, id: Uuid, worker_id: &str, delay: Duration) -> AppResult<()> {
    let res = sqlx::query(
        "UPDATE jobs SET status = 'queued', attempts = GREATEST(attempts - 1, 0),
             run_at = now() + make_interval(secs => $3),
             locked_by = NULL, locked_at = NULL, lease_expires_at = NULL
         WHERE id = $1 AND status = 'running' AND locked_by = $2",
    )
    .bind(id)
    .bind(worker_id)
    .bind(secs(delay))
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::conflict("job lease lost"));
    }
    Ok(())
}

/// Returns running jobs with an expired lease to the queue (or fails them when out of
/// attempts). Returns the number of jobs touched. Run periodically by every worker.
pub async fn requeue_expired(pool: &PgPool) -> AppResult<u64> {
    let res = sqlx::query(
        "UPDATE jobs SET
             status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
             finished_at = CASE WHEN attempts < max_attempts THEN NULL ELSE now() END,
             last_error = 'lease expired',
             locked_by = NULL, locked_at = NULL, lease_expires_at = NULL
         WHERE id IN (
             SELECT id FROM jobs WHERE status = 'running' AND lease_expires_at < now()
             FOR UPDATE SKIP LOCKED
         )",
    )
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}
