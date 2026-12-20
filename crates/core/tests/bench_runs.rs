//! `repo::bench` against a throwaway PostgreSQL (`TEST_DATABASE_URL`; fails instead of skipping
//! with `REQUIRE_TEST_DATABASE=1`).

use app_core::repo::bench::{self, NewBenchRun};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

async fn pool() -> Option<PgPool> {
    let url = app_core::db::test_database_url()?;
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    Some(pool)
}

fn run(suite: &str, complete: bool, tag: &str) -> NewBenchRun {
    NewBenchRun {
        suite: suite.to_string(),
        profile: "p".into(),
        git_commit: Some("0123456789abcdef".into()),
        models: json!({"first_pass": {"model": "m"}}),
        prompt_versions: json!({"hunter": "1.0"}),
        summary: json!({"tag": tag}),
        complete,
        scan_kind: "full".into(),
    }
}

#[tokio::test]
async fn insert_list_and_latest_complete() {
    let Some(pool) = pool().await else {
        println!("SKIPPED: TEST_DATABASE_URL not set");
        return;
    };
    let suite = format!("suite-{}", Uuid::new_v4().simple());
    let mut conn = pool.acquire().await.unwrap();
    let first = bench::insert(&mut conn, &run(&suite, true, "first"))
        .await
        .unwrap();
    assert_eq!(first.git_commit.as_deref(), Some("0123456789abcdef"));
    assert_eq!(first.summary["tag"], "first");
    let incomplete = bench::insert(&mut conn, &run(&suite, false, "partial"))
        .await
        .unwrap();
    // A newer complete quick-scan run is stored apart and never gates (ADR 0040).
    let quick = bench::insert(
        &mut conn,
        &NewBenchRun {
            scan_kind: "quick".into(),
            ..run(&suite, true, "quick")
        },
    )
    .await
    .unwrap();
    assert_eq!(quick.scan_kind, "quick");
    assert_eq!(first.scan_kind, "full");
    drop(conn);

    let latest = bench::latest_complete(&pool, &suite)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.id, first.id, "an incomplete run never gates");
    assert!(
        bench::latest_complete(&pool, "no-such-suite")
            .await
            .unwrap()
            .is_none()
    );

    let all = bench::list(&pool, 500).await.unwrap();
    let pos = |id| all.iter().position(|r| r.id == id).unwrap();
    assert!(pos(incomplete.id) < pos(first.id), "newest first");
}

#[tokio::test]
async fn git_commit_must_be_hex() {
    let Some(pool) = pool().await else {
        println!("SKIPPED: TEST_DATABASE_URL not set");
        return;
    };
    let mut bad = run("s", true, "x");
    bad.git_commit = Some("not hex".into());
    let mut conn = pool.acquire().await.unwrap();
    assert!(bench::insert(&mut conn, &bad).await.is_err());
}
