//! Failover through instance-wide model health in whole scans (`docs/design/stage2.md` § 34.7,
//! § 34.8, § 34.21; ADR 0049 D26) against a real database, with the fake sandbox, source,
//! scripted agents and fake chat models of the scan harness (no provider is called):
//!
//! - the primary refuses for credit, backup 1 on another connector answers: the scan completes,
//!   the calls record their place in the chain, one `switched` event per group, and no Critic
//!   verdict of the backup is written to the verdict cache (a primary's verdict is);
//! - a model out for soft failures is not called by the next scan at all (instance-wide), the
//!   start is not blocked (soft outs come back by themselves), and the scan ends partial with
//!   `llm_unreachable`;
//! - two replicas see the same health: once one replica's calls took a connector out, the
//!   other replica sends nothing to it.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster and drops it after.

// The shared harness carries helpers other flows use.
#![allow(dead_code, clippy::type_complexity)]

include!("support/scan_harness.rs");

async fn count(db: &TempDb, sql: &'static str, scan: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_primary_refusing_switches_to_backup_1_and_the_scan_completes() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    // Every Hunter and Critic call of the primary is refused for credit.
    models
        .behaviour
        .refuse_after_task_calls
        .store(0, Ordering::SeqCst);
    let backup = &models.backups[0];
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        phases(&db, scan).await
    );
    // § 34.4: one refusal took the primary's connector out; in-flight calls aside, nothing more
    // went to it.
    let refused = models.behaviour.refused.load(Ordering::SeqCst);
    assert!((1..=4).contains(&refused), "{refused} refused calls");
    assert!(backup.calls.load(Ordering::SeqCst) > 0);
    // Every call records its place (0 primary, 1 backup 1).
    let places: Vec<(Uuid, Option<i16>, String)> = sqlx::query_as(
        "SELECT DISTINCT model_id, chain_position, outcome FROM llm_calls WHERE scan_id = $1 \
         ORDER BY 2, 3",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(
        places
            .iter()
            .all(|(m, p, _)| (*m == models.model.id && *p == Some(0))
                || (*m == backup.model.id && *p == Some(1))),
        "{places:?}"
    );
    assert!(
        places
            .iter()
            .any(|(m, _, o)| *m == backup.model.id && o == "ok")
    );
    // One `switched` event per group that switched (Hunters, Critic), never more per episode.
    let switched: Vec<(String, i64)> = sqlx::query_as(
        "SELECT agent_group, count(*) FROM scan_model_events WHERE scan_id = $1 \
           AND kind = 'switched' GROUP BY 1 ORDER BY 1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(!switched.is_empty());
    assert!(switched.iter().all(|(_, n)| *n == 1), "{switched:?}");
    let ev: (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<i16>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT from_role, to_role, error_class, http_status, cause FROM scan_model_events \
             WHERE scan_id = $1 AND kind = 'switched' LIMIT 1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        ev,
        (
            Some("primary".into()),
            Some("backup_1".into()),
            Some("insufficient_credit".into()),
            Some(402),
            Some("connector".into())
        )
    );
    // § 34.7: the Critic answered from backup 1, so no verdict was cached.
    let cached: i64 = count(
        &db,
        "SELECT count(*) FROM verdict_cache WHERE project_id = (SELECT project_id FROM scans \
         WHERE id = $1)",
        scan,
    )
    .await;
    let verified = count(
        &db,
        "SELECT count(*) FROM candidates WHERE scan_id = $1 AND status = 'verified'",
        scan,
    )
    .await;
    assert!(verified > 0, "the Critic judged candidates");
    assert_eq!(cached, 0, "a backup's verdict is not cached");
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_of_the_primary_is_cached() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;
    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());
    let (status, _, _) = scan_status(&db, scan).await;
    assert_eq!(status, "completed");
    assert_eq!(models.backups[0].calls.load(Ordering::SeqCst), 0);
    let cached: i64 = count(
        &db,
        "SELECT count(*) FROM verdict_cache WHERE project_id = (SELECT project_id FROM scans \
         WHERE id = $1)",
        scan,
    )
    .await;
    assert!(cached > 0, "the primary's verdicts are cached");
    let events = count(
        &db,
        "SELECT count(*) FROM scan_model_events WHERE scan_id = $1",
        scan,
    )
    .await;
    assert_eq!(events, 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_model_out_for_soft_failures_is_not_called_by_the_next_scan() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::unreachable());
    register_models(&db, &models).await;
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, None).await;
    assert!(drive(&db, &h, "w1", first, None, &no_hook).await.is_none());
    let after_first = models.calls.load(Ordering::SeqCst);
    assert!(after_first >= 3);

    // § 34.8: a soft out does not block a start.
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
    let second = start_scan(&db, project, None).await;
    assert!(drive(&db, &h, "w1", second, None, &no_hook).await.is_none());
    // Instance-wide: the second scan sends nothing to the model that is out.
    assert_eq!(models.calls.load(Ordering::SeqCst), after_first);
    let (status, partial): (String, Vec<String>) =
        sqlx::query_as("SELECT status, partial_reasons FROM scans WHERE id = $1")
            .bind(second)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(status, "partial");
    assert!(
        partial.contains(&"llm_unreachable".to_owned()),
        "{partial:?}"
    );
    assert!(!partial.contains(&"llm_refused".to_owned()), "{partial:?}");
    // No call of the second scan was recorded (skipped models leave no row).
    let calls = count(
        &db,
        "SELECT count(*) FROM llm_calls WHERE scan_id = $1",
        second,
    )
    .await;
    assert_eq!(calls, 0);
    // Hunter tasks were failed by the dispatcher with the soft note, without a job.
    let unreachable = count(
        &db,
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' \
           AND error = 'llm unreachable' AND job_id IS NULL",
        second,
    )
    .await;
    assert!(unreachable > 0);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_replica_sends_nothing_to_a_connector_the_first_took_out() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    models
        .behaviour
        .refuse_after_task_calls
        .store(0, Ordering::SeqCst);
    let h1 = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, None).await;
    assert!(drive(&db, &h1, "w1", first, None, &no_hook).await.is_none());
    let refused = models.behaviour.refused.load(Ordering::SeqCst);

    // Another replica (its own registry and health view) runs a scan of another project.
    let h2 = harness(&db, &fixture, models.clone(), Arc::default());
    let other = seed_project(&db, "other", "public").await;
    let second = start_scan(&db, other, None).await;
    assert!(
        drive(&db, &h2, "w2", second, None, &no_hook)
            .await
            .is_none()
    );
    assert_eq!(
        models.behaviour.refused.load(Ordering::SeqCst),
        refused,
        "the second replica called the refused connector"
    );
    let primary_calls = count(
        &db,
        "SELECT count(*) FROM llm_calls WHERE scan_id = $1 AND chain_position = 0 \
           AND agent_group IN ('hunters', 'critic')",
        second,
    )
    .await;
    assert_eq!(primary_calls, 0);
    let (status, _, _) = scan_status(&db, second).await;
    assert_eq!(status, "completed");
    drop(h1);
    drop(h2);
    drop(fixture);
    db.drop_db().await;
}
