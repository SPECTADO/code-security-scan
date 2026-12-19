//! Database integration tests. Run against a throwaway PostgreSQL:
//!
//! ```sh
//! TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/css cargo test -p app-core --test db
//! ```
//!
//! Without `TEST_DATABASE_URL` every test prints `SKIPPED` and returns early, so `cargo test`
//! stays database-free; with `REQUIRE_TEST_DATABASE=1` (or `CI=true`) a missing database fails
//! the run instead (`app_core::db::test_database_url`).

use std::time::Duration;

use app_core::RequestContext;
use app_core::audit::{Actor, AuditEvent};
use app_core::crypto::Keyring;
use app_core::jobs::{self, NewJob};
use app_core::secrets::{self, SecretPurpose};
use sqlx::PgPool;

/// Key used by `tests/repo.rs` for the secrets it leaves in the shared test database.
const REPO_TEST_KEY_B64: &str = "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=";

async fn pool() -> Option<PgPool> {
    let url = app_core::db::test_database_url()?;
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    Some(pool)
}

#[tokio::test]
async fn secrets_roundtrip_and_reencrypt() {
    let Some(pool) = pool().await else { return };
    let old = Keyring::generate_key_base64().unwrap();
    let ring1 = Keyring::new("t1", &old, &[]).unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let id = secrets::create(&mut conn, &ring1, SecretPurpose::GithubToken, b"ghp_x")
        .await
        .unwrap();
    assert_eq!(
        secrets::read(&mut conn, &ring1, SecretPurpose::GithubToken, id)
            .await
            .unwrap(),
        b"ghp_x"
    );
    // Wrong purpose = not found (purpose is part of the lookup and the AAD).
    assert!(
        secrets::read(&mut conn, &ring1, SecretPurpose::TotpSeed, id)
            .await
            .is_err()
    );

    let ring2 = Keyring::new(
        "t2",
        &Keyring::generate_key_base64().unwrap(),
        // Also the fixed key of `tests/repo.rs`, whose secrets share this database.
        &[("t1", &old), ("repo-test", REPO_TEST_KEY_B64)],
    )
    .unwrap();
    assert!(
        secrets::reencrypt_all(&pool, &ring2, &Actor::system(), &RequestContext::default())
            .await
            .unwrap()
            >= 1
    );
    let key_id: String = sqlx::query_scalar("SELECT key_id FROM secrets WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(key_id, "t2");
    assert_eq!(
        secrets::read(&mut conn, &ring2, SecretPurpose::GithubToken, id)
            .await
            .unwrap(),
        b"ghp_x"
    );
    secrets::delete(&mut conn, id).await.unwrap();
}

#[tokio::test]
async fn audit_log_is_append_only() {
    let Some(pool) = pool().await else { return };
    let ctx = RequestContext {
        ip: Some("10.0.0.1".parse().unwrap()),
        user_agent: Some("test".into()),
        request_id: None,
    };
    let ev = AuditEvent::new(Actor::system(), api_types::audit::actions::SETUP_COMPLETED)
        .target("user", "x")
        .summary(serde_json::json!({"after": {"role": "admin"}}));
    let id = app_core::audit::record(&pool, &ctx, &ev).await.unwrap();
    assert!(
        sqlx::query("UPDATE audit_log SET action = 'x.y' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn job_queue_lifecycle() {
    let Some(pool) = pool().await else { return };
    let queue = format!("t{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let mut job = NewJob::new("system.ping", serde_json::json!({"n": 1}));
    job.queue = queue.clone();
    job.max_attempts = 2;
    job.dedupe_key = Some(format!("{queue}:ping"));
    let id = jobs::enqueue(&pool, &job).await.unwrap().expect("inserted");
    assert!(
        jobs::enqueue(&pool, &job).await.unwrap().is_none(),
        "dedupe while active"
    );

    let lease = Duration::from_secs(60);
    let claimed = jobs::dequeue(&pool, &queue, "w1", lease)
        .await
        .unwrap()
        .expect("claimed");
    assert_eq!(claimed.id, id);
    assert_eq!(claimed.attempts, 1);
    assert!(
        jobs::dequeue(&pool, &queue, "w2", lease)
            .await
            .unwrap()
            .is_none(),
        "locked"
    );
    jobs::heartbeat(&pool, id, "w1", lease).await.unwrap();
    assert!(
        jobs::heartbeat(&pool, id, "w2", lease).await.is_err(),
        "foreign worker"
    );

    // First failure requeues with backoff 0 s, second exhausts attempts.
    jobs::fail(&pool, id, "w1", "boom", Duration::ZERO)
        .await
        .unwrap();
    let again = jobs::dequeue(&pool, &queue, "w1", lease)
        .await
        .unwrap()
        .expect("retried");
    assert_eq!(again.attempts, 2);
    jobs::fail(&pool, id, "w1", "boom", Duration::ZERO)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "failed");

    // Success path.
    job.dedupe_key = None;
    let id2 = jobs::enqueue(&pool, &job).await.unwrap().unwrap();
    let c = jobs::dequeue(&pool, &queue, "w1", lease)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.id, id2);
    jobs::complete(&pool, id2, "w1", Some(serde_json::json!({"ok": true})))
        .await
        .unwrap();

    // Expired lease is reclaimed.
    let id3 = jobs::enqueue(&pool, &job).await.unwrap().unwrap();
    jobs::dequeue(&pool, &queue, "w1", Duration::from_millis(1))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(jobs::requeue_expired(&pool).await.unwrap() >= 1);
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(id3)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "queued");
}

/// data-8: retry backoff is capped (no `timestamp out of range` at high attempt numbers) and
/// `max_attempts` is bounded.
#[tokio::test]
async fn job_retry_backoff_is_capped() {
    let Some(pool) = pool().await else { return };
    let queue = format!(
        "backoff-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    );
    let mut new = NewJob::new("system.ping", serde_json::json!({}));
    new.queue = queue.clone();
    new.max_attempts = jobs::MAX_ATTEMPTS_LIMIT;
    let id = jobs::enqueue(&pool, &new).await.unwrap().unwrap();
    jobs::dequeue(&pool, &queue, "w-backoff", Duration::from_secs(60))
        .await
        .unwrap()
        .unwrap();
    // Simulate a job deep into its retries (attempt 24 of 25).
    sqlx::query("UPDATE jobs SET attempts = 24 WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    jobs::fail(&pool, id, "w-backoff", "boom", Duration::from_secs(30))
        .await
        .unwrap();
    let (status, delay): (String, f64) = sqlx::query_as(
        "SELECT status, EXTRACT(EPOCH FROM run_at - now())::float8 FROM jobs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "queued");
    assert!(
        delay <= jobs::MAX_RETRY_DELAY.as_secs_f64() + 5.0,
        "retry in {delay} s"
    );

    // Out-of-range max_attempts: refused by the API and by the database.
    new.max_attempts = 1000;
    assert!(jobs::enqueue(&pool, &new).await.is_err());
    new.max_attempts = 0;
    assert!(jobs::enqueue(&pool, &new).await.is_err());
    let raw = sqlx::query(
        "INSERT INTO jobs (queue, kind, payload, max_attempts) VALUES ($1, 'x', '{}', 26)",
    )
    .bind(&queue)
    .execute(&pool)
    .await;
    assert!(app_core::error::is_check_violation(
        &raw.unwrap_err(),
        Some("jobs_max_attempts_range")
    ));
    sqlx::query("DELETE FROM jobs WHERE queue = $1")
        .bind(&queue)
        .execute(&pool)
        .await
        .unwrap();
}
