//! `project.cleanup_sandboxes` (`docs/design/stage2.md` § 35.2, ADR 0051) through the worker,
//! with the fakes of `scan_flow.rs`: after a permanent delete the scan rows are gone, so the job
//! names each sandbox by its scan id, destroys it, removes this replica's source copy and writes
//! one `sandbox.destroy` audit entry per sandbox, as `scanner_worker`.
//!
//! Creates its own database on the `TEST_DATABASE_URL` cluster and drops it afterwards. Without
//! `TEST_DATABASE_URL` the test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or
//! `CI=true`).

// The shared support is written for every scan flow test; this crate uses a part of it.
#![allow(dead_code, unused_imports)]

include!("support/scan_harness.rs");

use app_core::domain::jobs::CleanupSandboxesJob;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sandboxes_and_copies_of_a_deleted_project_are_removed() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = Uuid::new_v4();
    let scans = [Uuid::new_v4(), Uuid::new_v4()];
    for s in scans {
        let dir = worker::scan::source::scratch_dir(&h.env, s);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/app.ts"), "export {}").unwrap();
    }
    let job = CleanupSandboxesJob {
        project_id: project,
        scan_ids: scans.to_vec(),
    };
    let out = worker::project_cleanup::run(&h.env, &job).await.unwrap();
    assert_eq!(out["sandboxes_destroyed"], 2);

    let (destroyed, killed) = {
        let log = h.sandbox.log.lock().unwrap();
        (log.destroyed.clone(), log.killed.clone())
    };
    let want: Vec<String> = scans.iter().map(Uuid::to_string).collect();
    assert_eq!(destroyed, want, "each sandbox is named by its scan id");
    assert_eq!(killed, want);
    for s in scans {
        assert!(!worker::scan::source::scratch_dir(&h.env, s).exists());
    }
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'sandbox.destroy' \
           AND summary->>'project_id' = $1 AND summary->>'reason' = 'project_deleted'",
    )
    .bind(project.to_string())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);

    // Running it again (a retry) is harmless.
    worker::project_cleanup::run(&h.env, &job).await.unwrap();
    drop(h);
    db.drop_db().await;
}
