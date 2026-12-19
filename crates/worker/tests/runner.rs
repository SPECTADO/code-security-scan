//! Lease handling of the job runner against a real database (shared test database, one queue
//! per test). Run with `TEST_DATABASE_URL=postgres://… cargo test -p worker`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use app_core::config::WorkerConfig;
use app_core::jobs::{self, Job, NewJob};
use sqlx::PgPool;
use worker::handlers::{JobContext, JobHandler};
use worker::runner::{self, Outcome};

async fn pool() -> Option<PgPool> {
    let url = app_core::db::test_database_url()?;
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    Some(pool)
}

fn cfg(queue: &str, lease_secs: u64) -> WorkerConfig {
    WorkerConfig {
        worker_id: format!("w-{queue}"),
        queues: vec![queue.into()],
        concurrency: 1,
        poll_interval: Duration::from_millis(100),
        lease: Duration::from_secs(lease_secs),
    }
}

async fn claim(pool: &PgPool, cfg: &WorkerConfig, kind: &str, max_attempts: i32) -> Job {
    let queue = cfg.queues[0].clone();
    jobs::enqueue(
        pool,
        &NewJob {
            queue: queue.clone(),
            max_attempts,
            ..NewJob::new(kind, serde_json::json!({}))
        },
    )
    .await
    .unwrap()
    .unwrap();
    jobs::dequeue(pool, &queue, &cfg.worker_id, cfg.lease)
        .await
        .unwrap()
        .unwrap()
}

async fn status(pool: &PgPool, job: &Job) -> (String, Option<String>, Option<String>) {
    sqlx::query_as("SELECT status, locked_by, last_error FROM jobs WHERE id = $1")
        .bind(job.id)
        .fetch_one(pool)
        .await
        .unwrap()
}

struct Panics;

#[async_trait::async_trait]
impl JobHandler for Panics {
    async fn run(&self, _: &JobContext, _: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        panic!("handler bug");
    }
}

/// Sleeps, then records that it finished (it must not when cancelled).
struct Slow(Arc<AtomicBool>);

#[async_trait::async_trait]
impl JobHandler for Slow {
    async fn run(&self, _: &JobContext, _: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        tokio::time::sleep(Duration::from_secs(20)).await;
        self.0.store(true, Ordering::SeqCst);
        Ok(None)
    }
}

fn registry(
    entries: Vec<(&'static str, Arc<dyn JobHandler>)>,
) -> HashMap<&'static str, Arc<dyn JobHandler>> {
    entries.into_iter().collect()
}

/// data-2: a panicking handler is recorded as a failure (here: out of attempts -> `failed`)
/// and leaves no heartbeat that would keep the job `running`.
#[tokio::test]
async fn panicking_handler_fails_the_job() {
    let Some(pool) = pool().await else { return };
    let queue = format!("panic-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    let cfg = cfg(&queue, 3);
    let reg = registry(vec![("test.panic", Arc::new(Panics))]);
    let job = claim(&pool, &cfg, "test.panic", 1).await;
    let outcome = runner::process(&pool, &cfg, &reg, job.clone()).await;
    assert_eq!(outcome, Outcome::Failed("handler panicked".into()));
    let (st, locked_by, err) = status(&pool, &job).await;
    assert_eq!(st, "failed");
    assert_eq!(locked_by, None);
    assert_eq!(err.as_deref(), Some("handler panicked"));
    // No zombie heartbeat: nothing touches the row afterwards.
    let before: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT lease_expires_at FROM jobs WHERE id = $1")
            .bind(job.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let after: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT lease_expires_at FROM jobs WHERE id = $1")
            .bind(job.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((before, after), (None, None));

    // With attempts left it is requeued with backoff.
    let job = claim(&pool, &cfg, "test.panic", 3).await;
    runner::process(&pool, &cfg, &reg, job.clone()).await;
    assert_eq!(status(&pool, &job).await.0, "queued");
}

/// data-3: when the lease is lost (another worker took the job), the handler is cancelled at
/// the next heartbeat instead of running on next to the new owner.
#[tokio::test]
async fn lost_lease_cancels_the_handler() {
    let Some(pool) = pool().await else { return };
    let queue = format!("lease-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    // Lease 3 s -> heartbeat every 1 s.
    let cfg = cfg(&queue, 3);
    let finished = Arc::new(AtomicBool::new(false));
    let reg = registry(vec![("test.slow", Arc::new(Slow(finished.clone())))]);
    let job = claim(&pool, &cfg, "test.slow", 3).await;

    let started = Instant::now();
    let run = {
        let (pool, cfg, job) = (pool.clone(), cfg.clone(), job.clone());
        tokio::spawn(async move { runner::process(&pool, &cfg, &reg, job).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Another worker now owns the job.
    sqlx::query("UPDATE jobs SET locked_by = 'someone-else' WHERE id = $1")
        .bind(job.id)
        .execute(&pool)
        .await
        .unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("the runner stops after losing the lease")
        .unwrap();
    assert_eq!(outcome, Outcome::LeaseLost);
    assert!(started.elapsed() < Duration::from_secs(5));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !finished.load(Ordering::SeqCst),
        "the handler was cancelled"
    );
    // The new owner's claim is untouched.
    let (st, locked_by, _) = status(&pool, &job).await;
    assert_eq!(
        (st.as_str(), locked_by.as_deref()),
        ("running", Some("someone-else"))
    );
    sqlx::query("DELETE FROM jobs WHERE id = $1")
        .bind(job.id)
        .execute(&pool)
        .await
        .unwrap();
}

#[test]
fn heartbeat_period_is_never_zero() {
    assert_eq!(
        runner::heartbeat_period(Duration::ZERO),
        Duration::from_secs(1)
    );
    assert_eq!(
        runner::heartbeat_period(Duration::from_secs(300)),
        Duration::from_secs(100)
    );
}
