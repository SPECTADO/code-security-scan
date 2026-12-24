//! Scan orchestration (WP5, `docs/design/stage2.md` § 6, § 29) against a real database with a
//! fake sandbox, a fake source provider, scripted agents and a fake chat model:
//! a whole scan through every phase, cancellation before each phase and during the hunt, a
//! budget stop with exact coverage, a crash with lease takeover by a second replica (which
//! materialises the source at the pinned commit), a re-verification scan, the visibility
//! re-check at scan start, the scheduler tick and the masking of gitleaks spans in stored text.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), runs the
//! worker as `scanner_worker` and drops the database afterwards. Without `TEST_DATABASE_URL`
//! every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or `CI=true`).

include!("support/scan_harness.rs");

// ---------------------------------------------------------------------------------------------
// Tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_scan_runs_through_every_phase() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, phase) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    assert_eq!(phase, "done");
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "mapping",
        "plan",
        "hunt",
        "report",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("done"),
            "phase {p}: {ph:?}"
        );
    }
    // Isolated tests are off by default: prepare and isotest are skipped, not failed.
    assert_eq!(ph.get("prepare").map(String::as_str), Some("skipped"));
    assert_eq!(ph.get("isotest").map(String::as_str), Some("skipped"));

    // The sandbox ran the index and the three analysers and was destroyed.
    {
        let log = h.sandbox.log.lock().unwrap();
        assert_eq!(log.created.len(), 1);
        assert_eq!(log.destroyed, log.created);
        assert_eq!(log.uploads, 1);
        for s in ["index", "semgrep", "gitleaks", "trivy"] {
            assert!(
                log.steps.iter().any(|x| x == s),
                "step {s}: {:?}",
                log.steps
            );
        }
    }
    assert_eq!(h.source.fetches.load(Ordering::SeqCst), 1);

    // One verified finding with the reporter's text; the candidate was verified.
    let findings: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT state, outcome, title, coalesce(description, '') FROM findings WHERE project_id = $1",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].1, "exploitable");
    assert_eq!(findings[0].2, "SQL injection in GET /users/:id");
    assert!(findings[0].3.contains("[REDACTED]"), "{}", findings[0].3);
    let statuses: Vec<String> =
        sqlx::query_scalar("SELECT status FROM candidates WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(statuses, vec!["verified".to_owned()]);

    // Every planned unit was scanned (exact coverage, no gap).
    let gaps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 AND classes_done <> classes_planned",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(gaps, 0);
    let planned: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(planned > 0);

    // Costs were recorded and settled; nothing is left reserved.
    let (spent, reserved): (i64, i64) =
        sqlx::query_as("SELECT cost_spent_micros, cost_reserved_micros FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(spent > 0);
    assert_eq!(reserved, 0);

    // The summary and estimate carry the keys the web reads (§ 29.1, WP10 record).
    let (summary, estimate): (serde_json::Value, serde_json::Value) =
        sqlx::query_as("SELECT summary, estimate FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(summary["new"], 1, "{summary}");
    assert_eq!(summary["open"], 1);
    assert_eq!(summary["findings_delta"]["new"], 1);
    assert!(summary["by_severity"].get("critical").is_some());
    assert!(estimate["cost_micros"].as_i64().unwrap() > 0, "{estimate}");
    assert_eq!(estimate["units"].as_i64(), Some(planned));

    // The gitleaks span was masked everywhere it could have been stored (§ 6.6).
    assert!(
        h_needles(&h).iter().any(|n| n == SECRET),
        "the agents receive the secret in their masking set"
    );
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    // A re-run of a finished phase is a no-op (exactly-once phase guard).
    let mut c = db.pool.acquire().await.unwrap();
    let job = jobs::NewJob {
        dedupe_key: Some(format!("scan:{scan}:hunt:again")),
        queue: "scan".into(),
        ..jobs::NewJob::new("scan.hunt", json!({"scan_id": scan}))
    };
    jobs::enqueue(&mut *c, &job).await.unwrap();
    drop(c);
    let before_tasks: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let cfg = worker_cfg("w2");
    let registry = handlers::stage2_registry(h.env.clone(), llm::StackAddresses::new(Vec::new()));
    let j = jobs::dequeue(&h.env.pool, "scan", "w2", cfg.lease)
        .await
        .unwrap()
        .unwrap();
    worker::runner::process(&h.env.pool, &cfg, &registry, j).await;
    let after_tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(before_tasks, after_tasks);
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_before_each_phase_and_during_the_hunt() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let project = seed_project(&db, "app", "public").await;
    const CANCEL: &str = "UPDATE scans SET cancel_requested_at = now() WHERE id = $1";
    for phase in [
        "scan.sandbox",
        "scan.index",
        "scan.analysers",
        "scan.mapping",
        "scan.plan",
        "scan.hunt",
        "scan.report",
    ] {
        let h = harness(&db, &fixture, models.clone(), Arc::default());
        let scan = start_scan(&db, project, None).await;
        let hook = move |kind: &str| (kind == phase).then_some(Hook::ScanSql(CANCEL));
        drive(&db, &h, "w1", scan, None, &hook).await;
        let (status, _, _) = scan_status(&db, scan).await;
        assert_eq!(
            status,
            "cancelled",
            "cancel before {phase}: {:?}",
            phases(&db, scan).await
        );
        let ph = phases(&db, scan).await;
        assert_eq!(
            ph.get("finalise").map(String::as_str),
            Some("done"),
            "{phase}: {ph:?}"
        );
        assert_eq!(
            ph.get("cleanup").map(String::as_str),
            Some("done"),
            "{phase}: {ph:?}"
        );
        // Cleanup always destroys the sandbox that was created.
        let log = h.sandbox.log.lock().unwrap();
        assert_eq!(log.destroyed, log.created, "{phase}");
    }

    // During the hunt: the hunters are slow, the cancellation lands while tasks run.
    let script = Arc::new(Script::default());
    *script.hunt_delay.lock().unwrap() = Duration::from_millis(400);
    let h = harness(&db, &fixture, models.clone(), script);
    let scan = start_scan(&db, project, None).await;
    let pool = db.pool.clone();
    let canceller = tokio::spawn(async move {
        loop {
            let running: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' AND status = 'running'",
            )
            .bind(scan)
            .fetch_one(&pool)
            .await
            .unwrap();
            if running > 0 {
                sqlx::query(CANCEL).bind(scan).execute(&pool).await.unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    canceller.await.unwrap();
    assert_eq!(scan_status(&db, scan).await.0, "cancelled");
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(open, 0, "no task stays open after a cancellation");
    let unexplained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 \
           AND classes_done <> classes_planned AND reason IS NULL",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(unexplained, 0);
    let reserved: i64 = sqlx::query_scalar("SELECT cost_reserved_micros FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reserved, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_budget_stop_ends_partial_with_exact_coverage() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    // Room for mapping, planner, the first pass and very few hunts (15,000 micros a call).
    let scan = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;

    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial", "phases {:?}", phases(&db, scan).await);
    assert!(
        reasons.iter().any(|r| r == "budget_exhausted"),
        "{reasons:?}"
    );

    // Exact coverage (D1): every gap has a reason, and the gaps are exactly the units whose
    // planned classes were not all hunted.
    let rows: Vec<(String, i16, i16, Option<String>)> = sqlx::query_as(
        "SELECT unit_ref, classes_planned, classes_done, reason FROM scan_unit_coverage WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(!rows.is_empty());
    let gaps: Vec<_> = rows.iter().filter(|r| r.1 != r.2).collect();
    assert!(!gaps.is_empty(), "a budget stop leaves units not scanned");
    for g in &gaps {
        assert_eq!(g.3.as_deref(), Some("budget"), "{g:?}");
    }
    for r in rows.iter().filter(|r| r.1 == r.2) {
        assert_eq!(r.3, None, "{r:?}");
    }
    let skipped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' AND status = 'skipped_budget'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(skipped > 0);
    let (spent, reserved, ceiling): (i64, i64, i64) = sqlx::query_as(
        "SELECT cost_spent_micros, cost_reserved_micros, cost_ceiling_micros FROM scans WHERE id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(spent <= ceiling, "spent {spent} over the ceiling {ceiling}");
    assert_eq!(reserved, 0);
    assert!(cleanup_ended(&db, scan).await);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crashed_replica_is_taken_over_after_its_lease_expires() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let a = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    // Replica A runs until it claims `scan.mapping`, starts the phase and dies.
    let job = drive(&db, &a, "replica-a", scan, Some("scan.mapping"), &no_hook)
        .await
        .expect("stopped before mapping");
    {
        let mut c = a.env.pool.acquire().await.unwrap();
        scans::start_phase(&mut c, scan, app_core::domain::ScanPhase::Mapping)
            .await
            .unwrap();
    }
    drop(a);
    // The lease expires; the reaper requeues the job.
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(job.id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(jobs::requeue_expired(&db.worker).await.unwrap(), 1);

    // Replica B has no copy of the source: it fetches the pinned commit and verifies it.
    let b = harness(&db, &fixture, models, Arc::default());
    drive(&db, &b, "replica-b", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, scan).await
    );
    assert_eq!(b.source.fetches.load(Ordering::SeqCst), 0);
    assert_eq!(b.source.pinned.load(Ordering::SeqCst), 1);
    // The phase ran exactly once to completion and the job is done.
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1")
        .bind(job.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    let mapping_tasks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'mapping'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(mapping_tasks, 1);
    // B destroyed the sandbox A created (the broker knows it by id).
    assert_eq!(b.sandbox.log.lock().unwrap().destroyed.len(), 1);
    let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(findings, 1);
    drop(b);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverify_scan_rechecks_one_finding() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, models, script.clone());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let finding: Uuid = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    script.calls.lock().unwrap().clear();

    let s = settings(&db, project).await;
    let new = NewScan::reverify(project, finding, None, None, &s);
    let rv = {
        let mut c = db.pool.acquire().await.unwrap();
        scans::create(&mut c, &new).await.unwrap().id
    };
    drive(&db, &h, "w1", rv, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, rv).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, rv).await
    );
    let ph = phases(&db, rv).await;
    for p in [
        "prepare",
        "analysers",
        "mapping",
        "plan",
        "isotest",
        "report",
    ] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    let calls = script.calls.lock().unwrap().clone();
    assert_eq!(calls, vec!["critic".to_owned()], "only the Critic runs");
    let last: Option<Uuid> =
        sqlx::query_scalar("SELECT last_verified_scan_id FROM findings WHERE id = $1")
            .bind(finding)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(last, Some(rv));
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// ADR 0058: a Critic that gives no usable answer changes neither the verdict nor the severity of
/// an open finding; only `protected`, which reads as safe, goes to `needs_review`. The scan says
/// that the task failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_reexamination_keeps_the_earlier_verdict() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, models, script.clone());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    script.critic_fails.store(true, Ordering::SeqCst);

    // The job is retried twice before the failure counts; do not wait for the backoff.
    let pool = db.pool.clone();
    let hurry = tokio::spawn(async move {
        loop {
            let _ = sqlx::query(
                "UPDATE jobs SET run_at = now() WHERE status = 'queued' AND run_at > now()",
            )
            .execute(&pool)
            .await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });

    let verdict = async || -> (Uuid, String, serde_json::Value, Option<Uuid>) {
        sqlx::query_as(
            "SELECT id, outcome, jsonb_build_array(severity, computed_severity, level, facts, \
               exploit_path, code_context_fingerprint), last_verified_scan_id \
             FROM findings WHERE project_id = $1",
        )
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    let before = verdict().await;
    assert_eq!(before.1, "exploitable");
    let reverify = async || {
        let s = settings(&db, project).await;
        let new = NewScan::reverify(project, before.0, None, None, &s);
        let id = {
            let mut c = db.pool.acquire().await.unwrap();
            scans::create(&mut c, &new).await.unwrap().id
        };
        drive(&db, &h, "w1", id, None, &no_hook).await;
        id
    };

    let rv = reverify().await;
    assert_eq!(verdict().await, before);
    let (status, partial, _, _) = scan_end(&db, rv).await;
    assert_eq!(status, "partial");
    assert!(partial.contains(&"tasks_failed".to_owned()), "{partial:?}");

    sqlx::query("UPDATE findings SET outcome = 'protected' WHERE id = $1")
        .bind(before.0)
        .execute(&db.pool)
        .await
        .unwrap();
    reverify().await;
    let after = verdict().await;
    assert_eq!(after.1, "needs_review");
    assert_eq!(after.2[3], before.2[3], "the facts stay");
    hurry.abort();
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anonymous_repository_that_turned_private_fails_at_scan_start() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    *h.visibility.0.lock().unwrap() = RepoVisibility::PrivateOrMissing;
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(status, "failed");
    assert_eq!(error.as_deref(), Some("repository_not_public"));
    assert_eq!(
        h.source.fetches.load(Ordering::SeqCst),
        0,
        "nothing is cloned"
    );
    assert!(h.sandbox.log.lock().unwrap().created.is_empty());
    let vis: String = sqlx::query_scalar("SELECT repo_visibility FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(vis, "private_or_missing");
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scheduler_starts_due_scans_and_skips_busy_projects() {
    let db = db_or_skip!();
    seed_models(&db).await;
    let project = seed_project(&db, "app", "public").await;
    let other = seed_project(&db, "other", "unknown").await;
    let now = time::OffsetDateTime::now_utc();
    for p in [project, other] {
        sqlx::query(
            "INSERT INTO scan_schedules (project_id, cron, time_zone, next_run_at) \
             VALUES ($1, '0 3 * * *', 'Europe/Prague', $2)",
        )
        .bind(p)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!(r.started.len(), 1, "the ready project starts");
    assert_eq!(
        r.skipped, 1,
        "the project without a verified public repository is skipped"
    );
    let (trigger, schedule): (String, Option<Uuid>) =
        sqlx::query_as("SELECT trigger, schedule_id FROM scans WHERE id = $1")
            .bind(r.started[0])
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(trigger, "schedule");
    assert!(schedule.is_some());
    let job: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'scan.source'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(job, 1);
    let next: Vec<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT next_run_at FROM scan_schedules ORDER BY project_id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert!(next.iter().all(|n| *n > now), "next runs advance: {next:?}");
    // Not due any more: a second tick does nothing.
    let r2 = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!(r2, worker::scheduler::TickReport::default());

    // Due again while the scheduled scan is still active: skipped and audited.
    sqlx::query("UPDATE scan_schedules SET next_run_at = $2 WHERE project_id = $1")
        .bind(project)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    let r3 = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r3.started.len(), r3.skipped), (0, 1));
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'scan.schedule_skipped'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(audited, 2);

    // Daily maintenance is enqueued once per day.
    worker::scheduler::enqueue_daily(&db.worker, now)
        .await
        .unwrap();
    worker::scheduler::enqueue_daily(&db.worker, now)
        .await
        .unwrap();
    let maint: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind LIKE 'maintenance.%'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(maint, 3, "trivy, osv-scanner and prune");

    // A failed one comes back the same day, but not at once.
    sqlx::query(
        "UPDATE jobs SET status = 'failed', finished_at = $1 WHERE kind = 'maintenance.trivy_db'",
    )
    .bind(now)
    .execute(&db.pool)
    .await
    .unwrap();
    for (minutes, jobs) in [(10, 1), (31, 2), (32, 2)] {
        worker::scheduler::enqueue_daily(&db.worker, now + time::Duration::minutes(minutes))
            .await
            .unwrap();
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'maintenance.trivy_db'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(n, jobs, "after {minutes} minutes");
    }
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wall_clock_limit_ends_the_hunt_partial() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    *script.hunt_delay.lock().unwrap() = Duration::from_millis(1500);
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan_with(&db, project, |s| s.wall_clock_limit_secs = 2).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial", "{:?}", phases(&db, scan).await);
    assert!(reasons.iter().any(|r| r == "time_limit"), "{reasons:?}");
    let reasons: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT reason FROM scan_unit_coverage WHERE scan_id = $1 AND classes_done <> classes_planned",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(reasons, vec![Some("time_limit".to_owned())]);
    let skipped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status = 'skipped_time'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(skipped > 0);
    assert!(cleanup_ended(&db, scan).await);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_preparation_does_not_stop_the_scan() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    std::fs::write(
        fixture.dir.join("package-lock.json"),
        "{\"lockfileVersion\": 3}\n",
    )
    .unwrap();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    h.sandbox.failing.lock().unwrap().push("prepare_node");
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan_with(&db, project, |s| {
        s.isolated_tests = true;
        s.install_mode = app_core::domain::CommandMode::Auto;
    })
    .await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, scan).await
    );
    let ph = phases(&db, scan).await;
    assert_eq!(
        ph.get("prepare").map(String::as_str),
        Some("failed"),
        "{ph:?}"
    );
    // Without a prepared tree no isolated test runs.
    assert_eq!(
        ph.get("isotest").map(String::as_str),
        Some("skipped"),
        "{ph:?}"
    );
    assert!(
        h.sandbox
            .log
            .lock()
            .unwrap()
            .steps
            .iter()
            .any(|s| s == "prepare_node")
    );
    let findings: i64 = sqlx::query_scalar("SELECT count(*) FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(findings, 1);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dispatcher_reconciles_a_task_whose_job_failed_for_good() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    let killed = AtomicUsize::new(0);
    let hook = |kind: &str| {
        (kind == "scan.task" && killed.fetch_add(1, Ordering::SeqCst) == 0).then_some(Hook::FailJob)
    };
    drive(&db, &h, "w1", scan, None, &hook).await;
    let (status, _, _) = scan_status(&db, scan).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial");
    assert_eq!(reasons, vec!["tasks_failed".to_owned()]);
    let failed: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT task_key, error, reserved_micros FROM scan_tasks WHERE scan_id = $1 AND status = 'failed'",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].1.as_deref(), Some("task job failed"));
    assert_eq!(failed[0].2, 0, "the reservation is released");
    let unexplained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 \
           AND classes_done <> classes_planned AND reason IS DISTINCT FROM 'task_failed'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(unexplained, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_role_can_create_a_scan_and_the_worker_creates_its_phases() {
    let db = db_or_skip!();
    let project = seed_project(&db, "app", "public").await;
    let s = settings(&db, project).await;
    let new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s);
    let mut c = db.pool.acquire().await.unwrap().detach();
    c.execute("SET ROLE scanner_app").await.unwrap();
    let scan = scans::create(&mut c, &new)
        .await
        .expect("scanner_app creates a scan")
        .id;
    drop(c);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_phases WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let mut w = db.worker.acquire().await.unwrap();
    scans::ensure_phases(&mut w, scan).await.unwrap();
    scans::ensure_phases(&mut w, scan).await.unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_phases WHERE scan_id = $1 AND status = 'pending'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(n, 12);
    drop(w);
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// Quick scan (ADR 0040) and the LLM circuit breaker

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_verifies_analyser_hits_without_mapping_or_hunters() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_quick_scan(&db, project).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, phase) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    assert_eq!(phase, "done");
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "plan",
        "hunt",
        "report",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(ph.get(p).map(String::as_str), Some("done"), "{p}: {ph:?}");
    }
    for p in ["prepare", "mapping", "isotest"] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    // Only the Critic and the Reporter were called: no mapping, Planner, first pass or Hunter.
    let calls = script.calls.lock().unwrap().clone();
    assert!(!calls.is_empty());
    assert!(
        calls.iter().all(|c| c == "critic" || c == "report"),
        "{calls:?}"
    );
    // No install step ran; gosec was skipped (no go.mod), osv-scanner ran.
    {
        let log = h.sandbox.log.lock().unwrap();
        assert!(
            !log.steps.iter().any(|s| s.starts_with("prepare_")),
            "{:?}",
            log.steps
        );
        assert!(
            log.steps.iter().any(|s| s == "osv_scanner"),
            "{:?}",
            log.steps
        );
        assert!(!log.steps.iter().any(|s| s == "gosec"), "{:?}", log.steps);
        assert_eq!(log.destroyed, log.created);
    }
    let runs: HashMap<String, String> =
        sqlx::query_as("SELECT tool, status FROM analyser_runs WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
    assert_eq!(runs.get("gosec").map(String::as_str), Some("skipped"));
    assert_eq!(runs.get("osv_scanner").map(String::as_str), Some("done"));

    // One candidate per identity: the semgrep SQL injection, the gitleaks secret and the
    // vulnerable package; each verified into a finding that records its analyser rule.
    let findings: Vec<(String, String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT cwe_class, agent_class, symbol, analyser_rules FROM findings \
         WHERE project_id = $1 ORDER BY cwe_class",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let classes: Vec<&str> = findings.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        classes,
        vec!["hardcoded_secret", "sql_injection", "vulnerable_dependency"],
        "{findings:?}"
    );
    let dep = &findings[2];
    assert_eq!(dep.1, "dependencies");
    assert_eq!(dep.2.as_deref(), Some("pkg:lodash"));
    assert_eq!(dep.3, vec!["osv_scanner:GHSA-p6mc-m468-83gw".to_owned()]);
    assert_eq!(
        findings[1].3,
        vec!["semgrep:css.js.sql-injection-template".to_owned()]
    );
    let cand: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT status, task_id FROM candidates WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(cand.len(), 3, "{cand:?}");
    assert!(cand.iter().all(|(s, t)| s == "verified" && t.is_none()));
    // No coverage rows: a quick scan plans no unit x class work.
    let cov: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(cov, 0);

    // The summary says what was and was not looked for.
    let (kind, summary): (String, serde_json::Value) =
        sqlx::query_as("SELECT kind, summary FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(kind, "quick");
    let q = &summary["quick"];
    assert_eq!(q["candidates"], 3, "{summary}");
    assert_eq!(q["tools"]["gosec"], "skipped");
    assert_eq!(q["not_looked_for"], json!(["authz", "business_logic"]));
    let statement = q["statement"].as_str().unwrap();
    assert!(statement.contains("not looked for"), "{statement}");
    assert!(statement.contains("gosec"), "{statement}");
    assert_eq!(summary["new"], 3);

    // No approved threat model and no draft used: not marked as judged against an unapproved
    // draft; the estimate has no unit count (no unit is planned) but counts the candidates.
    let (tm, unapproved, estimate): (Option<Uuid>, bool, serde_json::Value) = sqlx::query_as(
        "SELECT threat_model_version_id, threat_model_unapproved, estimate FROM scans WHERE id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((tm, unapproved), (None, false));
    assert!(estimate["units"].is_null(), "{estimate}");
    assert_eq!(estimate["candidates"], 3, "{estimate}");

    // Masking holds in a quick scan too.
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// D6 for quick scans: a finding the scan's analysers do not cover (no analyser rule of a tool
/// that completed in this scan) is never re-examined, closed or even marked seen, however the
/// Critic would judge it; the same finding covered by a completed tool is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_never_closes_a_finding_its_analysers_do_not_cover() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // A full scan creates the finding (the Hunters' SQL injection).
    let full = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", full, None, &no_hook).await;
    let finding: Uuid = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    // Make it a finding the analysers never reported (another identity, so no hit merges into
    // it) whose code changed since its verdict, and let every re-examination say "fixed".
    script.reexamine_fixed.store(true, Ordering::SeqCst);
    let prepare = |rules: &'static [&'static str]| {
        let pool = db.pool.clone();
        async move {
            sqlx::query(
                "UPDATE findings SET analyser_rules = $2, fingerprint = md5(random()::text), \
                   code_context_fingerprint = repeat('0', 64) WHERE id = $1",
            )
            .bind(finding)
            .bind(rules.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let state = |scan: Uuid| {
        let pool = db.pool.clone();
        async move {
            let (st, seen): (String, Option<Uuid>) =
                sqlx::query_as("SELECT state, last_seen_scan_id FROM findings WHERE id = $1")
                    .bind(finding)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let tasks: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND task_key LIKE '%' || $2",
            )
            .bind(scan)
            .bind(finding.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
            (st, seen == Some(scan), tasks)
        }
    };

    // 1. Found by Hunters only (no analyser rule): untouched.
    prepare(&[]).await;
    let q1 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q1, None, &no_hook).await;
    assert_eq!(scan_status(&db, q1).await.0, "completed");
    assert_eq!(state(q1).await, ("new".to_owned(), false, 0));

    // 2. Reported only by a tool that did not complete here (gosec: no go.mod): untouched.
    prepare(&["gosec:G201"]).await;
    let q2 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q2, None, &no_hook).await;
    assert_eq!(scan_status(&db, q2).await.0, "completed");
    assert_eq!(state(q2).await, ("new".to_owned(), false, 0));
    let fixed_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'finding.fixed' AND target_id = $1::text",
    )
    .bind(finding)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(fixed_events, 0);

    // 3. The control: covered by semgrep, which completed, the same verdict closes it.
    prepare(&["semgrep:css.js.sql-injection-template"]).await;
    let q3 = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", q3, None, &no_hook).await;
    assert_eq!(scan_status(&db, q3).await.0, "completed");
    let (st, _, tasks) = state(q3).await;
    assert_eq!((st.as_str(), tasks), ("fixed", 1));

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_llm_connector_takes_the_model_out_and_ends_the_scan_partial() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::unreachable());
    register_models(&db, &models).await;
    let (model, connector) = (models.model.id, models.model.connector_id);
    let calls = models.calls.clone();
    let h = harness(&db, &fixture, models, Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, partial, snapshot, summary) = scan_end(&db, scan).await;
    assert_eq!(status, "partial", "{:?}", phases(&db, scan).await);
    assert!(
        partial.contains(&"llm_unreachable".to_owned()),
        "{partial:?}"
    );
    assert!(!partial.contains(&"llm_refused".to_owned()), "{partial:?}");
    // § 34.9: the scan snapshot keys are no longer written; the summary still names the
    // connector (derived from the `group_exhausted` events).
    assert!(snapshot.get("llm_unreachable").is_none(), "{snapshot}");
    assert_eq!(
        summary["llm_unreachable_connectors"],
        json!([connector.to_string()])
    );
    // § 34.4: three soft failures in a row take the model out instance-wide (the connector row
    // stays healthy); at most the calls already in flight on parallel tasks follow.
    let row = app_core::repo::llm_health::get(&db.pool, app_core::llm_health::Kind::Model, model)
        .await
        .unwrap();
    assert_eq!(row.state, api_types::llm::HealthState::OutSoft);
    let c =
        app_core::repo::llm_health::get(&db.pool, app_core::llm_health::Kind::Connector, connector)
            .await
            .unwrap();
    assert!(c.is_healthy());
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let n = calls.load(Ordering::SeqCst);
    assert!(
        (3..=3 + 4).contains(&n),
        "{n} connection attempts for {tasks} tasks"
    );
    assert!(tasks > n as i64, "{tasks} tasks, {n} calls");
    // The out episode is in the scan's model events, without provider text.
    let kinds: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT kind, error_class FROM scan_model_events WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(
        kinds.iter().all(|(k, c)| k == "group_exhausted"
            && c.as_deref().is_some_and(|c| !c.starts_with("insufficient"))),
        "{kinds:?}"
    );
    assert!(!kinds.is_empty());
    // Each failed call was recorded; nothing stays reserved.
    let reserved: i64 = sqlx::query_scalar("SELECT cost_reserved_micros FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reserved, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// Provider refusals (§ 33.4, § 33.6, ADR 0047) with instance-wide health (§ 34, ADR 0049)

/// `(status, partial_reasons, config_snapshot, summary)` of a scan.
async fn scan_end(
    db: &TempDb,
    scan: Uuid,
) -> (String, Vec<String>, serde_json::Value, serde_json::Value) {
    sqlx::query_as(
        "SELECT status, partial_reasons, config_snapshot, coalesce(summary, 'null') \
         FROM scans WHERE id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

/// `(error_class, http_status, count)` of the scan's failed calls.
async fn failed_calls(db: &TempDb, scan: Uuid) -> Vec<(Option<String>, Option<i16>, i64)> {
    sqlx::query_as(
        "SELECT error_class, http_status, count(*) FROM llm_calls \
         WHERE scan_id = $1 AND outcome <> 'ok' GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// Asserts what every scan stopped by a credit refusal shows, and returns the 402s answered.
async fn assert_stopped_by_refusal(db: &TempDb, scan: Uuid, models: &FakeModels) -> usize {
    let (status, partial, snapshot, summary) = scan_end(db, scan).await;
    assert_eq!(status, "partial", "{:?}", phases(db, scan).await);
    assert!(partial.contains(&"llm_refused".to_owned()), "{partial:?}");
    let entry = json!([{"connector_id": models.model.connector_id.to_string(),
                        "model_id": null, "error_class": "insufficient_credit"}]);
    assert!(snapshot.get("llm_refused").is_none(), "{snapshot}");
    assert_eq!(summary["llm_refused"], entry);
    // § 34.4: one credit refusal takes the connector out at once; at most the calls already in
    // flight on the other parallel tasks (max_parallel_tasks = 4) follow.
    let refused = models.behaviour.refused.load(Ordering::SeqCst);
    assert!((1..=1 + 3).contains(&refused), "{refused} refused calls");
    let c = app_core::repo::llm_health::get(
        &db.pool,
        app_core::llm_health::Kind::Connector,
        models.model.connector_id,
    )
    .await
    .unwrap();
    assert_eq!(c.state, api_types::llm::HealthState::OutHard);
    assert_eq!(
        c.out_count, 1,
        "one out episode however many calls were refused"
    );
    // Every refused attempt is recorded with its class and status, nothing else failed.
    assert_eq!(
        failed_calls(db, scan).await,
        vec![(
            Some("insufficient_credit".into()),
            Some(402),
            refused as i64
        )]
    );
    // Nothing stays reserved.
    let reserved: i64 = sqlx::query_scalar("SELECT cost_reserved_micros FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(reserved, 0);
    // § 32.4: the partial scan stays continuable (by its static reasons).
    let row = scans::get(&db.pool, scan).await.unwrap().unwrap();
    let mut c = db.pool.acquire().await.unwrap();
    let reason =
        app_core::continuation::static_reason(&mut c, &row, time::OffsetDateTime::now_utc())
            .await
            .unwrap();
    assert_eq!(reason, None, "continuable");
    refused
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_scan_stops_when_the_provider_refuses_for_credit_and_its_continuation_runs() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    register_models(&db, &models).await;
    // The credit runs out after the first Hunter call.
    models
        .behaviour
        .refuse_after_task_calls
        .store(1, Ordering::SeqCst);
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let refused = assert_stopped_by_refusal(&db, scan, &models).await;
    let calls_at_end = models.calls.load(Ordering::SeqCst);
    // The rest of the hunt was failed without a call (§ 33.6, § 34.8): more tasks than refused
    // calls, most with the note `llm refused`.
    let (tasks, refused_tasks): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE error = 'llm refused') FROM scan_tasks \
         WHERE scan_id = $1 AND kind = 'hunt'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(refused_tasks > 0, "{refused_tasks} of {tasks}");
    assert!(
        tasks > refused as i64 + 1,
        "{tasks} tasks, {refused} refused calls"
    );
    // The dispatcher failed the queued rest without dispatching it (no job).
    let never_dispatched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' \
           AND error = 'llm refused' AND job_id IS NULL",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(never_dispatched > 0, "{never_dispatched} of {tasks}");
    let (_, partial, _, _) = scan_end(&db, scan).await;
    assert!(partial.contains(&"tasks_failed".to_owned()), "{partial:?}");

    // § 34.29: the refusal took the only model out of every global place (seven open removals),
    // so a start is refused: the groups have no usable model ...
    let block = app_core::availability::model_block(
        &db.pool,
        project,
        app_core::domain::ScanKind::Full,
        false,
    )
    .await
    .unwrap();
    assert!(
        matches!(
            block,
            Some(app_core::availability::ModelBlock::NoUsableModels(_))
        ),
        "{block:?}"
    );
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM llm_assignment_removals \
          WHERE resolved_at IS NULL AND reason = 'insufficient_credit'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(open, 7);
    // ... until an admin tops up the credit, puts the connector back (which returns no model to
    // its places) and assigns the model again; then the continuation calls the provider again.
    models.behaviour.top_up();
    let admin = seed_admin(&db).await;
    let mut c = db.pool.acquire().await.unwrap();
    app_core::repo::llm_health::put_back(
        &mut c,
        app_core::llm_health::Kind::Connector,
        models.model.connector_id,
        admin,
    )
    .await
    .unwrap()
    .expect("was out");
    drop(c);
    assert!(
        app_core::availability::model_block(
            &db.pool,
            project,
            app_core::domain::ScanKind::Full,
            false
        )
        .await
        .unwrap()
        .is_some(),
        "put back does not restore the places"
    );
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
         SELECT NULL, g, $1 FROM unnest(ARRAY['mapping', 'planner', 'first_pass', \
           'hunters', 'critic', 'reporter', 'test_writer']) AS g",
    )
    .bind(models.model.id)
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        app_core::availability::model_block(
            &db.pool,
            project,
            app_core::domain::ScanKind::Full,
            false
        )
        .await
        .unwrap(),
        None
    );
    let row = scans::get(&db.pool, scan).await.unwrap().unwrap();
    let s = settings(&db, row.project_id).await;
    let next = {
        let mut c = db.pool.acquire().await.unwrap();
        scans::create(&mut c, &NewScan::continuation(&row, None, &s))
            .await
            .unwrap()
            .id
    };
    assert!(drive(&db, &h, "w1", next, None, &no_hook).await.is_none());
    let (status, partial, _, summary) = scan_end(&db, next).await;
    assert!(
        models.calls.load(Ordering::SeqCst) > calls_at_end,
        "the continuation called the provider"
    );
    assert!(summary.get("llm_refused").is_none(), "{summary}");
    assert!(
        !partial.contains(&"llm_refused".to_owned()),
        "{status} {partial:?}"
    );
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// An instance administrator (for a put back).
async fn seed_admin(db: &TempDb) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (username, display_name, role) \
         VALUES ('admin-' || left(gen_random_uuid()::text, 8), 'Admin', 'admin') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_stops_when_the_provider_refuses_for_credit() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    register_models(&db, &models).await;
    // Every Critic call is refused.
    models
        .behaviour
        .refuse_after_task_calls
        .store(0, Ordering::SeqCst);
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_quick_scan(&db, project).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    assert_stopped_by_refusal(&db, scan, &models).await;
    // The Critic's fail-safe (D3): candidates that reached it are not dropped.
    let unverified: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM candidates WHERE scan_id = $1 AND status <> 'pending'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(unverified > 0);
    // Every Critic task ran its fail-safe path (§ 33.6): the candidate became a `needs_review`
    // finding. A Critic task failed by the dispatcher without running would leave the candidate
    // `unverified_budget` (no finding), which hides it.
    let (not_verified, needs_review): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE c.status <> 'verified'), \
                count(*) FILTER (WHERE f.outcome = 'needs_review') \
         FROM candidates c LEFT JOIN findings f ON f.id = c.finding_id \
         WHERE c.scan_id = $1 AND c.status NOT IN ('merged')",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(not_verified, 0, "candidates left without a verdict");
    assert!(needs_review > 0);
    let critic_failed_unrun: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'critic' \
           AND status = 'failed' AND job_id IS NULL",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        critic_failed_unrun, 0,
        "Critic tasks failed without running"
    );
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limit_burst_never_takes_a_model_out() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    register_models(&db, &models).await;
    // Five 429s in a row (more than the soft threshold), then normal answers; three attempts
    // per model, so the inline phases absorb most of the burst and the hunt tasks retry
    // through the rest. Five cannot fill the three attempts of two calls, so at most one call
    // gives up on the model (ADR 0055: one soft failure, below the threshold of three; a
    // burst of nine would take the model out, see crates/llm/tests/rate_limits.rs).
    models.behaviour.rate_limit_burst.store(5, Ordering::SeqCst);
    let h = harness_with_attempts(&db, &fixture, models.clone(), Arc::default(), 3);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (_, partial, _, summary) = scan_end(&db, scan).await;
    assert_eq!(models.behaviour.rate_limited.load(Ordering::SeqCst), 5);
    assert!(!partial.contains(&"llm_refused".to_owned()), "{partial:?}");
    assert!(
        !partial.contains(&"llm_unreachable".to_owned()),
        "{partial:?}"
    );
    assert!(summary.get("llm_refused").is_none(), "{summary}");
    // § 34.4: a burst that lifts takes nothing out: no health row out, no model event (a
    // call that gave up may have left a soft count, which the next answer reset).
    let rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM llm_model_health WHERE state <> 'healthy') \
              + (SELECT count(*) FROM llm_connector_health WHERE state <> 'healthy')",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM scan_model_events WHERE scan_id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(events, 0);
    // The provider kept being called after the burst.
    assert!(models.calls.load(Ordering::SeqCst) > 5);
    let failed = failed_calls(&db, scan).await;
    assert_eq!(failed, vec![(Some("rate_limited".into()), Some(429), 5)]);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// ADR 0055: a rate limit that never lifts (every answer 429) ends the scan instead of letting
/// it make thousands of useless calls: three calls in a row that give up on the model take it
/// out (soft, reason `rate_limited`), the group is exhausted and the scan ends `partial` with
/// `llm_unreachable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limit_that_never_lifts_takes_the_model_out_and_ends_the_scan_partial() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new());
    register_models(&db, &models).await;
    let model = models.model.id;
    models
        .behaviour
        .rate_limit_burst
        .store(usize::MAX, Ordering::SeqCst);
    let h = harness_with_attempts(&db, &fixture, models.clone(), Arc::default(), 3);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, partial, _, _) = scan_end(&db, scan).await;
    assert_eq!(status, "partial", "{:?}", phases(&db, scan).await);
    assert!(
        partial.contains(&"llm_unreachable".to_owned()),
        "{partial:?}"
    );
    assert!(!partial.contains(&"llm_refused".to_owned()), "{partial:?}");
    let row = app_core::repo::llm_health::get(&db.pool, app_core::llm_health::Kind::Model, model)
        .await
        .unwrap();
    assert_eq!(row.state, api_types::llm::HealthState::OutSoft);
    assert_eq!(
        row.reason.as_ref().map(|r| r.class),
        Some(api_types::llm::LlmErrorClass::RateLimited)
    );
    // Bounded: three give-ups of three attempts, plus at most the calls in flight on the
    // parallel tasks (four) with their attempts; many more tasks than calls.
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let n = models.behaviour.rate_limited.load(Ordering::SeqCst);
    assert!(
        (9..=(3 + 4) * 3).contains(&n),
        "{n} calls for {tasks} tasks"
    );
    let kinds: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT kind, error_class FROM scan_model_events WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(
        kinds.contains(&(
            "group_exhausted".to_owned(),
            Some("rate_limited".to_owned())
        )),
        "{kinds:?}"
    );
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

// ---------------------------------------------------------------------------------------------
// Tools-only scans (§ 6.9, ADR 0042, ADR 0043)

type FindingState6 = (
    String,
    String,
    String,
    String,
    bool,
    Option<Uuid>,
    Option<serde_json::Value>,
);

/// Per class: state, outcome, level, severity_source, counted, last_seen_scan_id, estimate.
async fn findings_by_class(db: &TempDb, project: Uuid) -> HashMap<String, FindingState6> {
    #[derive(sqlx::FromRow)]
    struct Row {
        cwe_class: String,
        state: String,
        outcome: String,
        level: String,
        severity_source: String,
        counted: bool,
        last_seen_scan_id: Option<Uuid>,
        severity_estimate: Option<serde_json::Value>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT cwe_class, state, outcome, level, severity_source, counted, last_seen_scan_id, \
           severity_estimate FROM findings WHERE project_id = $1",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|r| {
            (
                r.cwe_class,
                (
                    r.state,
                    r.outcome,
                    r.level,
                    r.severity_source,
                    r.counted,
                    r.last_seen_scan_id,
                    r.severity_estimate,
                ),
            )
        })
        .collect()
}

/// A tools-only scan runs without any model (nothing configured in the database, the provider
/// never asked), skips every model phase, stores the analysers' hits as unverified findings
/// with the tool's severity estimate and counts only the leaked secret and the vulnerable
/// dependency among the regular findings. A second run only marks them seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tools_only_scan_stores_unverified_findings_without_any_model() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let models = Arc::new(FakeModels::new());
    let h = harness(&db, &fixture, models.clone(), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let connectors: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_connectors")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(connectors, 0, "no LLM provider is configured");
    let scan = start_tools_only_scan(&db, project).await;
    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases: {:?}",
        phases(&db, scan).await
    );
    let ph = phases(&db, scan).await;
    for p in [
        "source",
        "sandbox",
        "index",
        "analysers",
        "plan",
        "finalise",
        "cleanup",
    ] {
        assert_eq!(ph.get(p).map(String::as_str), Some("done"), "{p}: {ph:?}");
    }
    for p in ["prepare", "mapping", "hunt", "isotest", "report"] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    // No model of any kind: no agent, no chat call, not even a model resolution.
    assert!(script.calls.lock().unwrap().is_empty());
    assert_eq!(models.calls.load(Ordering::SeqCst), 0);
    assert_eq!(models.resolutions.load(Ordering::SeqCst), 0);
    let (tokens, cost, snapshot): (i64, i64, serde_json::Value) = sqlx::query_as(
        "SELECT COALESCE(sum(input_tokens + output_tokens), 0)::bigint, \
           (SELECT cost_spent_micros FROM scans WHERE id = $1), \
           (SELECT config_snapshot FROM scans WHERE id = $1) \
         FROM llm_calls WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((tokens, cost), (0, 0));
    assert!(
        snapshot.get("models").is_none_or(|m| m.is_null()),
        "{snapshot}"
    );
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_tasks WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(tasks, 0);
    let cand: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(cand, 0, "no candidate is registered for a Critic");

    let f = findings_by_class(&db, project).await;
    let mut classes: Vec<&str> = f.keys().map(String::as_str).collect();
    classes.sort();
    assert_eq!(
        classes,
        vec!["hardcoded_secret", "sql_injection", "vulnerable_dependency"]
    );
    for (class, (state, outcome, level, source, counted, seen, estimate)) in &f {
        assert_eq!(
            (state.as_str(), outcome.as_str(), level.as_str()),
            ("new", "unverified", "code_only"),
            "{class}"
        );
        assert_eq!(source, "tool", "{class}");
        assert_eq!(*seen, Some(scan));
        let est = estimate.as_ref().expect("a tool estimate");
        assert!(
            est["tool"].is_string() && est["rule_id"].is_string(),
            "{est}"
        );
        assert_eq!(
            *counted,
            class != "sql_injection",
            "{class}: only secrets and dependencies count"
        );
    }
    // The secret's estimate is the gitleaks default; the title and description come from the
    // tool rule (no Reporter) and are masked.
    let (sev, title, description): (String, String, Option<String>) = sqlx::query_as(
        "SELECT severity, title, description FROM findings \
         WHERE project_id = $1 AND cwe_class = 'hardcoded_secret'",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(sev, "high");
    assert!(!title.is_empty());
    assert!(
        description
            .as_deref()
            .is_some_and(|d| d.contains("not verified by a model")),
        "{description:?}"
    );
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let t = &summary["tools_only"];
    assert_eq!(t["unverified_created"], 3, "{summary}");
    assert_eq!(t["counted_created"], 2, "{summary}");
    assert!(
        t["statement"]
            .as_str()
            .unwrap()
            .contains("without any model verification")
    );
    assert_eq!(summary["new"], 2, "only counted findings are new findings");
    assert_eq!(summary["unverified_new"], 3, "{summary}");
    let unapproved: bool =
        sqlx::query_scalar("SELECT threat_model_unapproved FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(
        !unapproved,
        "no threat model exists, so no unapproved draft was used"
    );
    let created: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'finding.created' \
           AND summary->>'outcome' = 'unverified'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(created, 3);

    // A second run creates nothing: the same hits only mark the findings seen.
    let again = start_tools_only_scan(&db, project).await;
    assert!(drive(&db, &h, "w1", again, None, &no_hook).await.is_none());
    assert_eq!(scan_status(&db, again).await.0, "completed");
    let f2 = findings_by_class(&db, project).await;
    assert_eq!(f2.len(), 3);
    assert!(
        f2.values()
            .all(|v| v.5 == Some(again) && v.1 == "unverified")
    );
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(again)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(summary["tools_only"]["seen_existing"], 3, "{summary}");
    assert_eq!(summary["tools_only"]["unverified_created"], 0);
    assert!(script.calls.lock().unwrap().is_empty());

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// D6 for tools-only scans: a verified finding the tools report again is only marked seen (never
/// downgraded to unverified), a fixed one is not reopened, and a finding the tools do not
/// report is left untouched (not closed, not even marked seen).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tools_only_scan_never_closes_reopens_or_downgrades() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // A quick scan verifies the three analyser identities (Critic: exploitable).
    let quick = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", quick, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick).await.0, "completed");
    let before = findings_by_class(&db, project).await;
    assert_eq!(before.len(), 3);
    assert!(
        before
            .values()
            .all(|v| v.1 == "exploitable" && v.3 == "rule")
    );
    let snapshot = |class: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, String, String, i64)>(
                "SELECT state, outcome, severity, level, \
                   (SELECT count(*) FROM finding_events e WHERE e.finding_id = f.id \
                      AND e.kind <> 'seen') FROM findings f \
                 WHERE project_id = $1 AND cwe_class = $2",
            )
            .bind(project)
            .bind(class)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let sqli_before = snapshot("sql_injection").await;
    // The secret was fixed meanwhile (by the rules: a Critic verdict), the dependency finding
    // becomes one no tool reports any more (another identity).
    sqlx::query(
        "UPDATE findings SET state = 'fixed' WHERE project_id = $1 AND cwe_class = 'hardcoded_secret'",
    )
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE findings SET fingerprint = md5(random()::text) \
         WHERE project_id = $1 AND cwe_class = 'vulnerable_dependency'",
    )
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    let calls_before = script.calls.lock().unwrap().len();

    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    assert_eq!(scan_status(&db, tools).await.0, "completed");
    assert_eq!(
        script.calls.lock().unwrap().len(),
        calls_before,
        "no model call"
    );
    let after = findings_by_class(&db, project).await;

    // The verified SQL injection: seen, otherwise unchanged (no downgrade).
    let sqli = &after["sql_injection"];
    assert_eq!(sqli.5, Some(tools));
    assert_eq!((sqli.1.as_str(), sqli.3.as_str()), ("exploitable", "rule"));
    let sqli_after = snapshot("sql_injection").await;
    assert_eq!(sqli_after, sqli_before, "only marked seen");
    // The fixed secret: not reopened, not even seen.
    let secret = &after["hardcoded_secret"];
    assert_eq!(secret.0, "fixed");
    assert_ne!(secret.5, Some(tools));
    let regressions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('finding.regression', 'finding.fixed')",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(regressions, 0);
    // The finding no tool reports: untouched (no close, not seen). The tools' dependency hit is
    // a new identity now; the Critic's verdict for that identity and code is cached (the quick
    // scan), so it is stored with that verdict, without a model call.
    let deps: Vec<(String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, last_seen_scan_id FROM findings \
         WHERE project_id = $1 AND cwe_class = 'vulnerable_dependency' ORDER BY number",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(deps.len(), 2, "{deps:?}");
    assert_eq!(
        (deps[0].0.as_str(), deps[0].1.as_str()),
        ("new", "exploitable")
    );
    assert_eq!(deps[0].2, Some(quick));
    assert_eq!(
        (deps[1].0.as_str(), deps[1].1.as_str(), deps[1].2),
        ("new", "exploitable", Some(tools))
    );
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(tools)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let t = &summary["tools_only"];
    assert_eq!(
        (
            &t["seen_existing"],
            &t["fixed_not_reopened"],
            &t["reused_verdicts"]
        ),
        (&json!(1), &json!(1), &json!(1)),
        "{summary}"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// A later quick scan picks unverified findings up for the Critic: confirmed ones become
/// regular findings (severity by the rule, counted), refuted ones are dismissed as false
/// positives by the scanner; a tools-only scan never reopens a dismissed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_verifies_or_dismisses_unverified_findings() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());

    // 1. Confirmed.
    let project = seed_project(&db, "app", "public").await;
    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(ids.len(), 3);
    let quick = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", quick, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick).await.0, "completed");
    let f = findings_by_class(&db, project).await;
    assert_eq!(f.len(), 3, "verified in place, no duplicates: {f:?}");
    for (class, v) in &f {
        assert_eq!(
            (v.0.as_str(), v.1.as_str(), v.3.as_str(), v.4),
            ("new", "exploitable", "rule", true),
            "{class}"
        );
        assert_eq!(v.5, Some(quick));
    }
    let after: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_all(&db.pool)
        .await
        .unwrap();
    let mut a = after.clone();
    a.sort();
    let mut b = ids.clone();
    b.sort();
    assert_eq!(a, b, "the same findings");

    // 2. Refuted.
    let other = seed_project(&db, "other", "public").await;
    let tools2 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools2, None, &no_hook).await;
    script.refute_all.store(true, Ordering::SeqCst);
    let quick2 = start_quick_scan(&db, other).await;
    drive(&db, &h, "w1", quick2, None, &no_hook).await;
    assert_eq!(scan_status(&db, quick2).await.0, "completed");
    let rows: Vec<(String, String, Option<String>, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, false_positive_reason, state_changed_by FROM findings \
         WHERE project_id = $1",
    )
    .bind(other)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (state, _, reason, by) in &rows {
        assert_eq!(state, "false_positive", "{rows:?}");
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("Refuted by the Critic")),
            "{reason:?}"
        );
        assert!(by.is_none(), "dismissed by the scanner, not a user");
    }
    let dismissed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'finding.dismissed'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(dismissed, 3);
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(quick2)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(summary["unverified_dismissed"], 3, "{summary}");

    // A tools-only scan reporting them again: seen, still dismissed.
    script.refute_all.store(false, Ordering::SeqCst);
    let tools3 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools3, None, &no_hook).await;
    let states: Vec<String> =
        sqlx::query_scalar("SELECT state FROM findings WHERE project_id = $1")
            .bind(other)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.iter().all(|s| s == "false_positive"), "{states:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// A schedule of a scan type whose models are not configured is skipped and audited with the
/// typed reason `scans.start` refuses with; a tools-only schedule needs no model and starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schedules_of_a_scan_type_without_models_are_skipped() {
    let db = db_or_skip!();
    let full = seed_project(&db, "full", "public").await;
    let tools = seed_project(&db, "tools", "public").await;
    let now = time::OffsetDateTime::now_utc();
    for (p, kind) in [(full, "full"), (tools, "tools_only")] {
        sqlx::query(
            "INSERT INTO scan_schedules (project_id, cron, time_zone, next_run_at, kind) \
             VALUES ($1, '0 3 * * *', 'UTC', $2, $3)",
        )
        .bind(p)
        .bind(now - time::Duration::minutes(1))
        .bind(kind)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r.started.len(), r.skipped), (1, 1));
    let kind: String = sqlx::query_scalar("SELECT kind FROM scans WHERE id = $1")
        .bind(r.started[0])
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(kind, "tools_only");
    let skipped: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'scan.schedule_skipped'")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["reason"], "no_connector");
    assert_eq!(skipped[0]["kind"], "full");

    // A connector without a usable critic model: still skipped, now for the group.
    seed_models(&db).await;
    sqlx::query("UPDATE llm_models SET price_input = NULL")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE scan_schedules SET next_run_at = $2 WHERE project_id = $1")
        .bind(full)
        .bind(now - time::Duration::minutes(1))
        .execute(&db.pool)
        .await
        .unwrap();
    let r = worker::scheduler::tick(&db.worker, now).await.unwrap();
    assert_eq!((r.started.len(), r.skipped), (0, 1));
    let reason: String = sqlx::query_scalar(
        "SELECT summary->>'reason' FROM audit_log WHERE action = 'scan.schedule_skipped' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(reason, "no_usable_models");
    db.drop_db().await;
}

/// A full scan re-examines open unverified findings (never reuses a verdict into them): the
/// Critic's confirmation verifies them in place, its refutation dismisses them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_scan_reexamines_unverified_findings() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let tools = start_tools_only_scan(&db, project).await;
    drive(&db, &h, "w1", tools, None, &no_hook).await;
    let unverified: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM findings WHERE project_id = $1 AND outcome = 'unverified'",
    )
    .bind(project)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(unverified.len(), 3);
    let full = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", full, None, &no_hook).await;
    assert_eq!(scan_status(&db, full).await.0, "completed");
    let rows: Vec<(String, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, outcome, severity_source, last_verified_scan_id FROM findings \
         WHERE id = ANY($1)",
    )
    .bind(&unverified)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    for r in &rows {
        assert_eq!(
            (r.0.as_str(), r.1.as_str(), r.2.as_str(), r.3),
            ("new", "exploitable", "rule", Some(full)),
            "{rows:?}"
        );
    }
    let reexamined: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'reexamine'",
    )
    .bind(full)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(reexamined >= 3, "{reexamined}");

    // Refuted in another project: dismissed by the scanner.
    let other = seed_project(&db, "other", "public").await;
    let tools2 = start_tools_only_scan(&db, other).await;
    drive(&db, &h, "w1", tools2, None, &no_hook).await;
    script.refute_all.store(true, Ordering::SeqCst);
    let full2 = start_scan(&db, other, None).await;
    drive(&db, &h, "w1", full2, None, &no_hook).await;
    assert_eq!(scan_status(&db, full2).await.0, "completed");
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM findings WHERE project_id = $1 AND outcome = 'unverified'",
    )
    .bind(other)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.iter().all(|s| s == "false_positive"), "{states:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 37: scans that need the same limited provider run one after another, oldest first; the
/// waiting one stays `queued` (its time limit has not started) and says what it waits for. An
/// evaluation neither starts next to a scan nor before a waiting one, and a running evaluation is
/// not interrupted.
#[tokio::test]
async fn scans_on_a_limited_provider_run_one_after_another() {
    use app_core::repo::{llm_models, llm_schedule};
    let db = db_or_skip!();
    let fixture = Fixture::new();
    seed_models(&db).await;
    let (connector, model): (Uuid, Uuid) =
        sqlx::query_as("SELECT connector_id, id FROM llm_models")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    sqlx::query("UPDATE llm_connectors SET max_models = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    let mut fake = FakeModels::new();
    fake.model.id = model;
    fake.model.connector_id = connector;
    let h = harness(&db, &fixture, Arc::new(fake), Arc::new(Script::default()));
    let first_project = seed_project(&db, "first", "public").await;
    let second_project = seed_project(&db, "second", "public").await;
    let first = start_scan(&db, first_project, None).await;
    let second = start_scan(&db, second_project, None).await;

    // The first one takes the provider; the second one and an evaluation wait.
    assert!(
        llm_schedule::admit_scan(&db.worker, first, &[connector])
            .await
            .unwrap()
    );
    assert!(
        !llm_schedule::admit_scan(&db.worker, second, &[connector])
            .await
            .unwrap()
    );
    let wait = llm_schedule::scan_wait(&db.pool, second)
        .await
        .unwrap()
        .expect("the second scan waits");
    assert_eq!(wait.scan_id, Some(first));
    assert_eq!(wait.project_name.as_deref(), Some("first"));
    let started: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT started_at FROM scans WHERE id = $1")
            .bind(second)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(started.is_none(), "the time limit starts with the scan");
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'queued', evaluation_requested_at = now(), \
         evaluation_ceiling_micros = 1000000",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let next_evaluation = async || {
        let mut tx = db.worker.begin().await.unwrap();
        let next = llm_models::lock_next_queued(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
        next.map(|m| m.id)
    };
    assert_eq!(next_evaluation().await, None);
    assert!(
        llm_schedule::evaluation_waits_for_scan(&db.worker)
            .await
            .unwrap()
    );
    let queue = llm_schedule::queue(&db.pool).await.unwrap();
    assert_eq!(queue.len(), 2);
    assert!(queue.iter().all(|q| q.waits_for_scan));

    // An evaluation that runs already holds a scan back, not the other way round.
    sqlx::query("UPDATE scans SET status = 'cancelled', finished_at = now() WHERE id = $1")
        .bind(first)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(next_evaluation().await, None, "the waiting scan goes first");
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_probe_runs (status, model_ids, groups, probe_version, cost_ceiling_micros) \
         VALUES ('running', ARRAY[$1], ARRAY['critic'], 1, 1000000) RETURNING id",
    )
    .bind(model)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(
        !llm_schedule::admit_scan(&db.worker, second, &[connector])
            .await
            .unwrap()
    );
    let wait = llm_schedule::scan_wait(&db.pool, second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wait.scan_id, None);
    sqlx::query(
        "UPDATE llm_probe_runs SET status = 'completed', finished_at = now() WHERE id = $1",
    )
    .bind(run)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE llm_models SET evaluation_status = 'none'")
        .execute(&db.pool)
        .await
        .unwrap();

    // Through the real jobs: both scans finish, one after the other, and no attempt is lost.
    let third = start_scan(&db, first_project, None).await;
    drive(&db, &h, "w1", second, None, &no_hook).await;
    drive(&db, &h, "w1", third, None, &no_hook).await;
    let span = async |id: Uuid| -> (time::OffsetDateTime, time::OffsetDateTime) {
        sqlx::query_as("SELECT started_at, finished_at FROM scans WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap()
    };
    let (a, b) = (span(second).await, span(third).await);
    assert!(b.0 >= a.1, "the third scan started before the second ended");
    let attempts: i32 =
        sqlx::query_scalar("SELECT max(attempts) FROM jobs WHERE kind = 'scan.source'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(attempts, 1, "waiting must not use up attempts");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 37: two workers never have two models at work on a provider with one place, nor more calls
/// than `max_concurrency`, and the work of the loaded model is finished first.
#[tokio::test]
async fn call_limits_hold_across_workers() {
    use app_core::repo::llm_schedule::{self, SwitchRule};
    use llm::limits::{CallInfo, CallLimiter};
    use worker::llm_limits::DbLimiter;
    let db = db_or_skip!();
    seed_models(&db).await;
    let (connector, a): (Uuid, Uuid) = sqlx::query_as("SELECT connector_id, id FROM llm_models")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let b: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed) VALUES ($1, 'n', 'n', 8000, 1000, true, true, false, false) RETURNING id",
    )
    .bind(connector)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE llm_connectors SET max_models = 1, max_concurrency = 2")
        .execute(&db.pool)
        .await
        .unwrap();
    // Long enough for every call below to register, also on a busy machine: a model that looks idle
    // before that would give its place away too early.
    let rule = SwitchRule {
        idle: Duration::from_secs(2),
        max_hold: Duration::from_secs(600),
    };
    let workers = [
        Arc::new(DbLimiter::new(db.worker.clone(), rule)),
        Arc::new(DbLimiter::new(db.worker.clone(), rule)),
    ];
    let running: Arc<Mutex<Vec<Uuid>>> = Arc::default();
    let order: Arc<Mutex<Vec<Uuid>>> = Arc::default();
    let mut set = tokio::task::JoinSet::new();
    for i in 0..12usize {
        let model = if i % 2 == 0 { a } else { b };
        let (w, running, order) = (workers[i % 4 / 2].clone(), running.clone(), order.clone());
        set.spawn(async move {
            let permit = w
                .acquire(CallInfo {
                    connector_id: connector,
                    model_id: model,
                    scan_id: None,
                    task_id: None,
                    run_id: None,
                    purpose: "scan",
                    agent_group: "critic",
                })
                .await;
            {
                let mut r = running.lock().unwrap();
                r.push(model);
                assert!(r.len() <= 2, "too many calls: {r:?}");
                assert!(r.iter().all(|m| *m == model), "two models at once: {r:?}");
                order.lock().unwrap().push(model);
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut r = running.lock().unwrap();
            let at = r.iter().position(|m| *m == model).unwrap();
            r.remove(at);
            drop(r);
            drop(permit);
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
    let order = order.lock().unwrap().clone();
    assert_eq!(order.len(), 12);
    let switches = order.windows(2).filter(|w| w[0] != w[1]).count();
    assert_eq!(switches, 1, "{order:?}");

    // The dispatcher keeps to the loaded model's work, and only for `max_hold`.
    let (loaded, other) = (order[11], order[0]);
    let mut conn = db.pool.acquire().await.unwrap();
    for (l, o, hold, want) in [
        (loaded, other, rule.max_hold, true),
        (other, loaded, rule.max_hold, false),
        (loaded, other, Duration::ZERO, false),
    ] {
        let rule = SwitchRule {
            max_hold: hold,
            ..rule
        };
        let stay = llm_schedule::stay_with(&mut conn, connector, l, o, rule).await;
        assert_eq!(stay.unwrap(), want);
    }
    drop(conn);

    // A finished call stays visible for a moment; an abandoned wait leaves nothing.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let seen = llm_schedule::activity(&db.pool).await.unwrap();
    assert!(
        seen.iter()
            .all(|r| r.active_calls == 0 && r.waiting_calls == 0)
    );
    assert!(!seen.is_empty());

    db.drop_db().await;
}
