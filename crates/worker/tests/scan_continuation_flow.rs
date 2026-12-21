//! Continuing an unfinished scan (`docs/design/stage2.md` § 32, ADR 0046) through the worker,
//! against a real database with the fakes of `scan_flow.rs`: a partial full scan continued on
//! the same commit (only the work left open is paid for, no Mapping, Planner or first pass, no
//! duplicated findings, the chain ends complete, the earlier scan stays as it was), a partial
//! quick scan continued (identities already judged cost no Critic call; a changed approved
//! threat model makes them judged again), a quick continuation that may not close a finding the
//! earlier link's analysers covered, and a continuation whose pinned commit is gone.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), runs the
//! worker as `scanner_worker` and drops the database afterwards. Without `TEST_DATABASE_URL`
//! every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or `CI=true`).

// The shared support is written for every scan flow test; this crate uses a part of it.
#![allow(dead_code, unused_imports)]

include!("support/scan_harness.rs");

use app_core::continuation::{self, Caller};

/// Creates the continuation of `earlier` the way `scans.continue` does (same commit and kind,
/// current settings, a fresh ceiling); `tweak` changes the current settings first.
async fn continue_scan(
    db: &TempDb,
    earlier: Uuid,
    tweak: impl FnOnce(&mut app_core::repo::settings::EffectiveSettings),
) -> Uuid {
    let row = scans::get(&db.pool, earlier).await.unwrap().unwrap();
    let mut s = settings(db, row.project_id).await;
    tweak(&mut s);
    let new = NewScan::continuation(&row, None, &s);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

/// The scan row as JSON (everything the database stores about it).
async fn row_json(db: &TempDb, scan: Uuid) -> serde_json::Value {
    sqlx::query_scalar("SELECT to_jsonb(s) FROM scans s WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

/// Everything a scan owns besides its row (coverage, tasks, candidates, hits), as JSON.
async fn owned_json(db: &TempDb, scan: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
           'coverage', (SELECT coalesce(jsonb_agg(c ORDER BY unit_ref), '[]') FROM scan_unit_coverage c WHERE scan_id = $1), \
           'tasks', (SELECT coalesce(jsonb_agg(t ORDER BY task_key), '[]') FROM scan_tasks t WHERE scan_id = $1), \
           'candidates', (SELECT coalesce(jsonb_agg(k ORDER BY id), '[]') FROM candidates k WHERE scan_id = $1), \
           'hits', (SELECT coalesce(jsonb_agg(h ORDER BY id), '[]') FROM analyser_hits h WHERE scan_id = $1), \
           'phases', (SELECT coalesce(jsonb_agg(p ORDER BY phase), '[]') FROM scan_phases p WHERE scan_id = $1))",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn hunt_keys(db: &TempDb, scan: Uuid, done: Option<bool>) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT task_key FROM scan_tasks WHERE scan_id = $1 AND kind = 'hunt' \
           AND ($2::bool IS NULL OR (status = 'done') = $2) ORDER BY task_key",
    )
    .bind(scan)
    .bind(done)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// An administrator approves a threat model for the project; returns the version id.
async fn approve_threat_model(db: &TempDb, project: Uuid) -> Uuid {
    let admin: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, role) VALUES ('ann', 'Ann', 'admin') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let content = serde_json::to_value(ThreatModelContent {
        application: TmApplication {
            r#type: "web_api".into(),
            purpose: "user management and billing".into(),
        },
        assets: Vec::new(),
        trust_boundaries: Vec::new(),
        entry_surfaces: Vec::new(),
        roles: Vec::new(),
        attacker_profiles: Vec::new(),
        security_controls: Vec::new(),
        not_a_vulnerability: Vec::new(),
        assumptions: Vec::new(),
    })
    .unwrap();
    let mut c = db.pool.acquire().await.unwrap();
    app_core::repo::threat_models::insert_approved(
        &mut c,
        project,
        api_types::threat_models::ThreatModelOrigin::AdminEdit,
        &content,
        &app_core::repo::threat_models::content_hash(&content),
        admin,
        None,
    )
    .await
    .unwrap()
    .id
}

fn calls_of(script: &Script, prefix: &str) -> usize {
    script
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with(prefix))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_full_scan_is_continued_paying_only_for_the_open_work() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // Room for mapping, planner, the first pass and very few hunts (15,000 micros a call).
    let first = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;
    assert_eq!(scan_status(&db, first).await.0, "partial");
    let open_before = hunt_keys(&db, first, Some(false)).await;
    let done_before = hunt_keys(&db, first, Some(true)).await;
    assert!(!open_before.is_empty(), "the budget left hunts open");
    let first_row = row_json(&db, first).await;
    let first_owned = owned_json(&db, first).await;
    let first_findings: i64 =
        sqlx::query_scalar("SELECT count(*) FROM findings WHERE project_id = $1")
            .bind(project)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    let fetches = h.source.fetches.load(Ordering::SeqCst);

    // A continuation with the current settings: a fresh ceiling of its own.
    script.calls.lock().unwrap().clear();
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, cont).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "phases {:?}",
        phases(&db, cont).await
    );

    // No Mapping, Planner or first-pass call: the plan was taken over.
    assert_eq!(calls_of(&script, "mapping"), 0, "{:?}", script.calls);
    assert_eq!(calls_of(&script, "planner"), 0);
    assert_eq!(calls_of(&script, "first_pass"), 0);
    assert_eq!(
        phases(&db, cont).await.get("mapping").map(String::as_str),
        Some("skipped")
    );
    // Only the hunts the earlier scan left open ran, each once; done hunts were not repeated.
    assert_eq!(hunt_keys(&db, cont, None).await, open_before);
    assert_eq!(calls_of(&script, "hunt:"), open_before.len());
    for k in &done_before {
        assert!(!open_before.contains(k));
    }
    // Coverage is cumulative and complete; the chain ends complete.
    let (units, gaps): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE classes_done <> classes_planned) \
         FROM scan_unit_coverage WHERE scan_id = $1",
    )
    .bind(cont)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        units,
        first_owned["coverage"].as_array().unwrap().len() as i64
    );
    assert_eq!(gaps, 0);
    // One finding identity for the whole chain (never duplicated).
    let findings: Vec<(String, String)> =
        sqlx::query_as("SELECT fingerprint, state FROM findings WHERE project_id = $1")
            .bind(project)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(first_findings <= 1);
    // The pinned commit: no branch fetch, the earlier commit and tree.
    assert_eq!(h.source.fetches.load(Ordering::SeqCst), fetches);
    let cont_row = scans::get(&db.pool, cont).await.unwrap().unwrap();
    assert_eq!(cont_row.commit_sha.as_deref(), Some(COMMIT));
    assert_eq!(cont_row.continues_scan_id, Some(first));
    assert_eq!(cont_row.chain_root_id, Some(first));
    // No approved model meanwhile: the earlier link's (Mapping's draft, still unapproved).
    let first_scan_row = scans::get(&db.pool, first).await.unwrap().unwrap();
    assert!(first_scan_row.threat_model_version_id.is_some());
    assert_eq!(
        (
            cont_row.threat_model_version_id,
            cont_row.threat_model_unapproved
        ),
        (first_scan_row.threat_model_version_id, true)
    );
    // Its own ceiling from the current settings, its own spending.
    let s = settings(&db, project).await;
    assert_eq!(cont_row.cost_ceiling_micros, s.cost_ceiling_micros);
    assert!(cont_row.cost_spent_micros > 0);
    let first_spent = first_row["cost_spent_micros"].as_i64().unwrap();
    // The earlier scan's row and data are unchanged (history, D19).
    assert_eq!(row_json(&db, first).await, first_row);
    assert_eq!(owned_json(&db, first).await, first_owned);
    // Chain totals.
    let chain = continuation::chain(&db.pool, &cont_row)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chain.root_scan_id, first);
    assert_eq!(
        chain.links.iter().map(|l| l.id).collect::<Vec<_>>(),
        vec![first, cont]
    );
    assert_eq!(
        chain.totals.cost_spent_micros,
        first_spent + cont_row.cost_spent_micros
    );
    assert_eq!(chain.totals.findings_new, 1);
    let summary = cont_row.summary.unwrap();
    assert_eq!(
        summary["continuation"]["snapshot_reused"], true,
        "{summary}"
    );
    assert_eq!(
        summary["continuation"]["hunt_tasks_copied"],
        open_before.len() as u64
    );
    // The earlier scan is now `already_continued`; the completed continuation is finished work.
    let first_scan = scans::get(&db.pool, first).await.unwrap().unwrap();
    let caller = Caller {
        admin: true,
        may_resolve: true,
    };
    let a = continuation::eligibility(&db.worker, caller, &first_scan)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        a.reason,
        Some(api_types::scans::ScanContinueReason::AlreadyContinued)
    );
    let b = continuation::eligibility(
        &db.worker,
        caller,
        &scans::get(&db.pool, cont).await.unwrap().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        b.reason,
        Some(api_types::scans::ScanContinueReason::NotUnfinished)
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// The identity a quick scan's Critic judged, from its stored candidates.
async fn judged_fingerprints(db: &TempDb, scan: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT fingerprint FROM candidates WHERE scan_id = $1 \
           AND status IN ('verified', 'rejected', 'merged') ORDER BY fingerprint",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

/// A partial quick scan whose Critic refuted one identity before the budget ran out (three
/// identities: the SQL injection, the leaked key and the vulnerable package).
async fn partial_quick_scan(db: &TempDb, h: &Harness, project: Uuid) -> Uuid {
    h.script.refute_all.store(true, Ordering::SeqCst);
    let s = settings(db, project).await;
    let mut new = NewScan::full(project, ScanTrigger::Manual, None, None, None, &s)
        .with_kind(app_core::domain::ScanKind::Quick);
    new.cost_ceiling_micros = 20_000;
    let mut c = db.pool.acquire().await.unwrap();
    let q = scans::create(&mut c, &new).await.unwrap().id;
    drop(c);
    drive(db, h, "w1", q, None, &no_hook).await;
    assert_eq!(scan_status(db, q).await.0, "partial");
    q
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_quick_scan_is_continued_without_judging_twice() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let first = partial_quick_scan(&db, &h, project).await;
    let judged = judged_fingerprints(&db, first).await;
    assert_eq!(judged.len(), 1, "one Critic call fitted the ceiling");

    script.calls.lock().unwrap().clear();
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    assert_eq!(scan_status(&db, cont).await.0, "completed");
    // Three identities again; the judged one is answered by the verdict cache: two Critic calls.
    let critic_calls: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM llm_calls WHERE scan_id = $1 AND agent_group = 'critic'",
    )
    .bind(cont)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(critic_calls, 2);
    assert_eq!(calls_of(&script, "critic"), 2, "{:?}", script.calls);
    let cands: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates WHERE scan_id = $1")
        .bind(cont)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(cands, 3);
    let plan: serde_json::Value =
        sqlx::query_scalar("SELECT detail FROM scan_phases WHERE scan_id = $1 AND phase = 'plan'")
            .bind(cont)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        plan["continuation"]["identities_judged_before"], 1,
        "{plan}"
    );
    assert_eq!(plan["continuation"]["identities_new"], 2);
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(cont)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        summary["continuation"]["continues_scan_id"],
        first.to_string()
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_approved_threat_model_means_earlier_verdicts_are_judged_again() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let first = partial_quick_scan(&db, &h, project).await;
    assert_eq!(judged_fingerprints(&db, first).await.len(), 1);

    // An administrator approves a threat model before the continuation.
    approve_threat_model(&db, project).await;

    script.calls.lock().unwrap().clear();
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    assert_eq!(scan_status(&db, cont).await.0, "completed");
    // The cache key changed: all three identities are judged again.
    assert_eq!(calls_of(&script, "critic"), 3, "{:?}", script.calls);

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_continuation_never_closes_a_finding_only_the_earlier_link_covered() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    // A full scan creates the finding; it becomes another identity (no hit merges into it)
    // whose code changed since its verdict.
    let full = start_scan(&db, project, None).await;
    drive(&db, &h, "w1", full, None, &no_hook).await;
    let finding: Uuid = sqlx::query_scalar("SELECT id FROM findings WHERE project_id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE findings SET analyser_rules = '{}', fingerprint = md5(random()::text), \
           code_context_fingerprint = repeat('0', 64) WHERE id = $1",
    )
    .bind(finding)
    .execute(&db.pool)
    .await
    .unwrap();
    let first = partial_quick_scan(&db, &h, project).await;
    // The finding is covered by gosec, which completed in the earlier link only (gosec does not
    // run on this fixture: no go.mod). Every re-examination would say "fixed".
    sqlx::query("UPDATE findings SET analyser_rules = '{gosec:G201}' WHERE id = $1")
        .bind(finding)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO analyser_runs (scan_id, tool, status, stats) VALUES ($1, 'gosec', 'done', '{}') \
         ON CONFLICT (scan_id, tool) DO UPDATE SET status = 'done'",
    )
    .bind(first)
    .execute(&db.pool)
    .await
    .unwrap();
    script.refute_all.store(false, Ordering::SeqCst);
    script.reexamine_fixed.store(true, Ordering::SeqCst);

    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    assert_eq!(scan_status(&db, cont).await.0, "completed");
    let (state, seen): (String, Option<Uuid>) =
        sqlx::query_as("SELECT state, last_seen_scan_id FROM findings WHERE id = $1")
            .bind(finding)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(state, "new");
    assert_ne!(seen, Some(cont));
    let tasks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND task_key LIKE '%' || $2",
    )
    .bind(cont)
    .bind(finding.to_string())
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        tasks, 0,
        "no re-examination of a finding this link does not cover"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_that_failed_after_its_plan_is_continued_with_its_unfinished_tasks() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;
    // Made into what a failure mid-hunt leaves (§ 32.2): no finalise, so one hunt still
    // `running`, the rest `queued`, and the open coverage without a reason.
    let done = hunt_keys(&db, first, Some(true)).await;
    assert!(!done.is_empty());
    let running = done[0].clone();
    sqlx::query(
        "UPDATE scans SET status = 'failed', error_code = 'internal', error = 'x', \
           partial_reasons = '{}' WHERE id = $1",
    )
    .bind(first)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE scan_tasks SET status = CASE WHEN task_key = $2 THEN 'running' ELSE 'queued' END \
         WHERE scan_id = $1 AND kind = 'hunt' AND (status <> 'done' OR task_key = $2)",
    )
    .bind(first)
    .bind(&running)
    .execute(&db.pool)
    .await
    .unwrap();
    let open_before = hunt_keys(&db, first, Some(false)).await;
    assert!(open_before.contains(&running));

    script.calls.lock().unwrap().clear();
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    // The hunt that was running when the scan failed is done again, the done ones are not.
    let copied = hunt_keys(&db, cont, None).await;
    assert_eq!(copied, open_before);
    assert!(copied.contains(&running));
    assert_eq!(calls_of(&script, "planner"), 0);
    assert_eq!(calls_of(&script, "first_pass"), 0);
    assert_eq!(calls_of(&script, "mapping"), 0);
    assert_ne!(scan_status(&db, cont).await.0, "failed");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_continuation_whose_commit_is_gone_fails_with_commit_unavailable() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;
    assert_eq!(scan_status(&db, first).await.0, "partial");

    h.source.pinned_gone.store(true, Ordering::SeqCst);
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, cont).await;
    assert_eq!(
        (status.as_str(), error.as_deref()),
        ("failed", Some("commit_unavailable"))
    );
    // The branch was never fetched instead.
    assert_eq!(h.source.fetches.load(Ordering::SeqCst), 1);
    // The earlier scan was continued; the failed continuation left nothing to take over.
    let caller = Caller {
        admin: true,
        may_resolve: true,
    };
    for (scan, reason) in [
        (
            first,
            api_types::scans::ScanContinueReason::AlreadyContinued,
        ),
        (cont, api_types::scans::ScanContinueReason::NoUsableWork),
    ] {
        let row = scans::get(&db.pool, scan).await.unwrap().unwrap();
        let a = continuation::eligibility(&db.worker, caller, &row)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.reason, Some(reason));
    }

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_continuation_that_fetches_another_tree_fails_with_commit_unavailable() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;
    assert_eq!(scan_status(&db, first).await.0, "partial");
    // The repository serves something else under the pinned commit id.
    h.source.pinned_changed.store(true, Ordering::SeqCst);
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, cont).await;
    assert_eq!(
        (status.as_str(), error.as_deref()),
        ("failed", Some("commit_unavailable"))
    );
    let index: String =
        sqlx::query_scalar("SELECT status FROM scan_phases WHERE scan_id = $1 AND phase = 'index'")
            .bind(cont)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(index, "skipped", "nothing ran on the wrong tree");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_snapshot_rebuilds_the_plan_and_keeps_the_done_coverage() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let first = start_scan(&db, project, Some(80_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;
    assert_eq!(scan_status(&db, first).await.0, "partial");
    let done_before = hunt_keys(&db, first, Some(true)).await;
    // As if the indexer was upgraded: the earlier snapshot no longer matches this worker's.
    sqlx::query(
        "UPDATE index_snapshots SET indexer_version = '0.0.0-old' \
         WHERE id = (SELECT index_snapshot_id FROM scans WHERE id = $1)",
    )
    .bind(first)
    .execute(&db.pool)
    .await
    .unwrap();
    // The earlier link judged against Mapping's unapproved draft; an approved model exists now.
    let first_row = scans::get(&db.pool, first).await.unwrap().unwrap();
    assert!(first_row.threat_model_unapproved);
    let approved = approve_threat_model(&db, project).await;

    script.calls.lock().unwrap().clear();
    let cont = continue_scan(&db, first, |_| {}).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    assert_eq!(scan_status(&db, cont).await.0, "completed");
    let cont_row = scans::get(&db.pool, cont).await.unwrap().unwrap();
    assert_eq!(
        (
            cont_row.threat_model_version_id,
            cont_row.threat_model_unapproved
        ),
        (Some(approved), false),
        "the continuation judges against the model approved now"
    );
    // The ordinary planner ran (paid), Mapping did not.
    assert_eq!(calls_of(&script, "mapping"), 0);
    assert_eq!(calls_of(&script, "planner"), 1);
    // A hunt the earlier link completed is not repeated.
    let now = hunt_keys(&db, cont, None).await;
    for k in &done_before {
        assert!(!now.contains(k), "{k} was hunted again");
    }
    let plan: serde_json::Value =
        sqlx::query_scalar("SELECT detail FROM scan_phases WHERE scan_id = $1 AND phase = 'plan'")
            .bind(cont)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(plan["continuation"]["snapshot_reused"], false, "{plan}");
    let gaps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 AND classes_done <> classes_planned",
    )
    .bind(cont)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(gaps, 0);

    drop(h);
    drop(fixture);
    db.drop_db().await;
}
