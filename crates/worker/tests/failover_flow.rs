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

/// `(agent_group, chain)` of the global rows.
async fn global_chains(db: &TempDb) -> Vec<(String, Vec<Uuid>)> {
    let rows: Vec<(String, Uuid, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT agent_group, primary_model_id, backup1_model_id, backup2_model_id \
           FROM agent_group_configs WHERE project_id IS NULL ORDER BY agent_group",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(g, p, b1, b2)| (g, std::iter::once(p).chain(b1).chain(b2).collect()))
        .collect()
}

/// § 34.29: a hard refusal inside a scan takes the provider out, the scan carries on with backup
/// 1 and completes, and the worker (as `scanner_worker`) empties the primary's global places with
/// an open removal each; the next scan's snapshot starts on the backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credit_refusal_in_a_scan_empties_the_primary_places_and_the_next_scan_starts_on_the_backup()
 {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    models
        .behaviour
        .refuse_after_task_calls
        .store(0, Ordering::SeqCst);
    let (a, b) = (models.model.id, models.backups[0].model.id);
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!((status.as_str(), error), ("completed", None));
    assert!(models.backups[0].calls.load(Ordering::SeqCst) > 0);

    // Every chat group: the backup moved up to primary.
    let chains = global_chains(&db).await;
    assert_eq!(chains.len(), 7, "{chains:?}");
    assert!(chains.iter().all(|(_, c)| c == &vec![b]), "{chains:?}");
    let open: Vec<(String, String, Option<Uuid>, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT agent_group, place, model_id, reason, removed_by FROM llm_assignment_removals \
          WHERE resolved_at IS NULL ORDER BY agent_group",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(open.len(), 7, "{open:?}");
    assert!(
        open.iter()
            .all(|(_, place, m, reason, by)| place == "primary"
                && *m == Some(a)
                && reason == "insufficient_credit"
                && by.is_none()),
        "{open:?}"
    );
    // Once: one audit entry by the system, however many calls were refused.
    let audits: Vec<String> = sqlx::query_scalar(
        "SELECT actor_kind FROM audit_log WHERE action = 'llm_assignment.remove'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(audits, vec!["system".to_owned()]);

    // The next scan's snapshot (the production provider) starts on the backup, as primary.
    let provider = worker::scan::models::DbModelProvider {
        keyring: None,
        stack: llm::StackAddresses::new(Vec::new()),
        lookup: None,
    };
    let snap = provider.snapshot(&db.worker, project).await.unwrap();
    let hunters = snap
        .groups
        .iter()
        .find(|g| g.group == AgentGroup::Hunters)
        .unwrap();
    assert_eq!(hunters.fallback.len(), 1);
    assert_eq!(hunters.fallback[0].id, b);
    assert_eq!(
        hunters.fallback[0].role,
        Some(api_types::llm::ModelRole::Primary)
    );
    // The start is not blocked: the chain no longer holds the model that is out.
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
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 34.29.6: a scan that is running when its primary's provider is disabled keeps its snapshot
/// and completes; the global places are emptied and recorded all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_running_while_its_provider_is_disabled_completes_with_its_snapshot() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    let (a, b) = (models.model.id, models.backups[0].model.id);
    let p = models.model.connector_id;
    let h = harness(&db, &fixture, models.clone(), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_scan(&db, project, None).await;

    // The admin disables P while the scan runs (what `llm_connectors.update` does).
    let pool = db.pool.clone();
    let admin = tokio::spawn(async move {
        loop {
            let running: Option<String> =
                sqlx::query_scalar("SELECT status FROM scans WHERE id = $1 AND status = 'running'")
                    .bind(scan)
                    .fetch_optional(&pool)
                    .await
                    .unwrap();
            if running.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut tx = pool.begin().await.unwrap();
        app_core::repo::llm_removals::lock_assignment(&mut tx)
            .await
            .unwrap();
        sqlx::query("UPDATE llm_connectors SET enabled = false WHERE id = $1")
            .bind(p)
            .execute(&mut *tx)
            .await
            .unwrap();
        let models = app_core::repo::llm_removals::models_of_connector(&mut tx, p)
            .await
            .unwrap();
        let removed = app_core::repo::llm_removals::remove_models(
            &mut tx,
            &app_core::RequestContext::default(),
            &models,
            api_types::llm_setup::RemovalReason::ProviderDisabled,
            &app_core::audit::Actor::system(),
            Some(p),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        removed.places.len()
    });

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());
    assert_eq!(admin.await.unwrap(), 7);
    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!((status.as_str(), error), ("completed", None));
    // The scan kept calling its primary (its client was built before the change).
    assert!(models.calls.load(Ordering::SeqCst) > 0);
    assert!(global_chains(&db).await.iter().all(|(_, c)| c == &vec![b]));
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM llm_assignment_removals WHERE resolved_at IS NULL \
           AND model_id = $1 AND reason = 'provider_disabled'",
    )
    .bind(a)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(open, 7);
    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 34.29.4: the start-up reconciliation removes places written before § 34.29 (a disabled
/// provider, a connector out for good), as `scanner_worker`; a second run changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_up_reconciliation_removes_models_out_for_good_once() {
    let db = db_or_skip!();
    let models = FakeModels::new().with_backup(false).with_backup(false);
    register_models(&db, &models).await;
    let (a, b, c) = (
        models.model.id,
        models.backups[0].model.id,
        models.backups[1].model.id,
    );
    // P disabled, Q out for good (written directly, as before § 34.29), R healthy.
    sqlx::query("UPDATE llm_connectors SET enabled = false WHERE id = $1")
        .bind(models.model.connector_id)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO llm_connector_health (connector_id, state, out_count, reason_class, \
           reason_http_status, out_since, out_until) \
         VALUES ($1, 'out_hard', 1, 'auth', 401, now(), now() + interval '1 hour')",
    )
    .bind(models.backups[0].model.connector_id)
    .execute(&db.pool)
    .await
    .unwrap();

    let done = app_core::repo::llm_removals::reconcile(&db.worker)
        .await
        .unwrap();
    let places: usize = done.iter().map(|(_, r)| r.places.len()).sum();
    assert_eq!(places, 14);
    assert!(
        global_chains(&db)
            .await
            .iter()
            .all(|(_, ch)| ch == &vec![c])
    );
    let reasons: Vec<(Option<Uuid>, String, i64)> = sqlx::query_as(
        "SELECT model_id, reason, count(*) FROM llm_assignment_removals GROUP BY 1, 2 ORDER BY 2",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        reasons,
        vec![
            (Some(b), "auth".to_owned(), 7),
            (Some(a), "provider_disabled".to_owned(), 7)
        ]
    );
    let again = app_core::repo::llm_removals::reconcile(&db.worker)
        .await
        .unwrap();
    assert!(again.iter().all(|(_, r)| r.is_empty()), "{again:?}");
    db.drop_db().await;
}
