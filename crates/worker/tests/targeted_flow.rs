//! The targeted scan (`docs/design/stage2.md` § 36.9; ADR 0048) through the worker, against a
//! real database with the fakes of `scan_flow.rs` (the fixture is a small Express app):
//! the quick part plus the `express` pack (pack rule hits kept only for checks that run, question
//! tasks asked by the Hunters with the check's question, candidates tagged with the check, the
//! Critic, the state of every check), a short budget (questions in priority order, the rest
//! `not_run`, the scan `partial`), its continuation (completed batches are not asked again, the
//! chain ends with every check decided), failover to a backup model, and a quick scan that never
//! keeps a pack hit.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), runs the
//! worker as `scanner_worker` and drops the database afterwards. Without `TEST_DATABASE_URL`
//! every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1` or `CI=true`).

// The shared support is written for every scan flow test; this crate uses a part of it.
#![allow(dead_code, unused_imports, clippy::type_complexity)]

include!("support/scan_harness.rs");

use std::collections::{BTreeMap, BTreeSet};

/// A semgrep result of a rule in a fixture file (the shape of `semgrep --json`).
fn semgrep_hit(rule: &str, file: &str, line: u32, cwe: &str) -> serde_json::Value {
    json!({
        "check_id": rule,
        "path": format!("/work/src/{file}"),
        "start": {"line": line, "col": 1}, "end": {"line": line, "col": 40},
        "extra": {"message": "Check this place.", "severity": "WARNING",
                  "metadata": {"cwe": [cwe], "confidence": "HIGH"}}
    })
}

/// The pack hits of the fixture: one of an `express` rule check that runs, one of a rule no
/// applying pack names (dropped by the plan).
fn pack_hits(h: &Harness) {
    let mut extra = h.sandbox.semgrep_extra.lock().unwrap();
    extra.push(semgrep_hit(
        "css.pack.express.trust-proxy-any",
        "src/server.ts",
        6,
        "CWE-348: Use of Less Trusted Source",
    ));
    extra.push(semgrep_hit(
        "css.pack.go-unknown.not-applying",
        "src/server.ts",
        7,
        "CWE-693",
    ));
}

#[derive(Debug, Clone, PartialEq)]
struct CheckOut {
    state: String,
    reason: Option<String>,
    incomplete: bool,
    units_selected: Option<i32>,
    units_checked: Option<i32>,
    rule_hits: Option<i32>,
    refuted: i32,
    priority: i32,
    kind: String,
}

async fn checks(db: &TempDb, scan: Uuid) -> BTreeMap<String, CheckOut> {
    let rows: Vec<(
        String,
        String,
        Option<String>,
        bool,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        i32,
        i32,
        String,
    )> = sqlx::query_as(
        "SELECT check_id, state, reason, incomplete, units_selected, units_checked, rule_hits, \
           refuted, priority, kind FROM scan_checks WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|r| {
            (
                r.0,
                CheckOut {
                    state: r.1,
                    reason: r.2,
                    incomplete: r.3,
                    units_selected: r.4,
                    units_checked: r.5,
                    rule_hits: r.6,
                    refuted: r.7,
                    priority: r.8,
                    kind: r.9,
                },
            )
        })
        .collect()
}

async fn linked(db: &TempDb, scan: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT l.check_id, f.cwe FROM scan_check_findings l JOIN findings f ON f.id = l.finding_id \
         WHERE l.scan_id = $1 ORDER BY l.check_id",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

async fn pack_task_statuses(db: &TempDb, scan: Uuid) -> Vec<(String, String, i32)> {
    sqlx::query_as(
        "SELECT task_key, status, priority FROM scan_tasks WHERE scan_id = $1 \
           AND task_key LIKE 'pack:%' ORDER BY priority DESC, task_key",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_targeted_scan_runs_the_quick_part_and_the_express_checks() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    pack_hits(&h);
    // The fake Hunter answers two questions: one with the check's CWE (a finding), one with a
    // CWE the check does not ask about (dropped).
    script.pack_answers.lock().unwrap().extend([
        (
            "express.query-type-confusion".to_owned(),
            "CWE-843".to_owned(),
        ),
        (
            "express.async-error-propagation".to_owned(),
            "CWE-89".to_owned(),
        ),
    ]);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_targeted_scan(&db, project, None).await;

    assert!(drive(&db, &h, "w1", scan, None, &no_hook).await.is_none());

    let (status, error, phase) = scan_status(&db, scan).await;
    assert_eq!(
        (status.as_str(), error, phase.as_str()),
        ("completed", None, "done"),
        "phases: {:?}",
        phases(&db, scan).await
    );
    let ph = phases(&db, scan).await;
    for p in ["prepare", "mapping", "isotest"] {
        assert_eq!(
            ph.get(p).map(String::as_str),
            Some("skipped"),
            "{p}: {ph:?}"
        );
    }
    // No mapping, Planner or first pass: the Critic, the Reporter and the pack questions.
    let calls = script.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .all(|c| c == "critic" || c == "report" || c.starts_with("pack:")),
        "{calls:?}"
    );
    let asked = script.pack_hunts.lock().unwrap().clone();
    assert!(!asked.is_empty());
    assert!(
        asked
            .iter()
            .all(|(_, units)| !units.is_empty() && units.len() <= 8)
    );

    // The plan: the express pack with the profile computed at the start; the inactive pack hit
    // is gone, the active one is kept.
    let (packs_digest, computed, tm, not_covered): (String, bool, String, serde_json::Value) =
        sqlx::query_as(
            "SELECT packs_digest, profile_computed, threat_model, not_covered \
             FROM scan_target_plans WHERE scan_id = $1",
        )
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(packs_digest, app_core::packs::PackSet::embedded().digest());
    assert!(computed);
    assert_eq!(tm, "none");
    assert!(not_covered.is_array());
    let packs: Vec<(String, serde_json::Value)> =
        sqlx::query_as("SELECT pack_id, because FROM scan_packs WHERE scan_id = $1")
            .bind(scan)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert!(
        packs
            .iter()
            .any(|(id, b)| id == "express" && b[0]["signal"] == "tech:express"),
        "{packs:?}"
    );
    let hit_rules: Vec<String> = sqlx::query_scalar(
        "SELECT rule_id FROM analyser_hits WHERE scan_id = $1 AND tool = 'semgrep' ORDER BY rule_id",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        hit_rules,
        vec![
            "css.js.sql-injection-template".to_owned(),
            "css.pack.express.trust-proxy-any".to_owned()
        ]
    );

    let c = checks(&db, scan).await;
    // Every express check has a row, none is left pending.
    let express = app_core::packs::PackSet::embedded()
        .pack("express")
        .unwrap()
        .checks
        .len();
    assert_eq!(
        c.keys().filter(|k| k.starts_with("express.")).count(),
        express
    );
    assert!(
        c.values()
            .all(|x| !matches!(x.state.as_str(), "pending" | "running")),
        "{c:#?}"
    );
    // The rule check with a hit: the Critic verified it, linked to its finding.
    let tp = &c["express.trust-proxy-any"];
    assert_eq!(
        (tp.state.as_str(), tp.rule_hits),
        ("finding", Some(1)),
        "{tp:?}"
    );
    // A rule check without hits passed.
    let helmet = &c["express.helmet-protections-off"];
    assert_eq!(
        (helmet.state.as_str(), helmet.rule_hits),
        ("passed", Some(0))
    );
    // A check whose own condition fails (no Mongoose, no MongoDB driver).
    let nosql = &c["express.nosql-operator-injection"];
    assert_eq!(
        (nosql.state.as_str(), nosql.reason.as_deref()),
        ("not_applicable", Some("condition_not_met"))
    );
    // No sign-in route: nothing selected.
    let rl = &c["express.rate-limit"];
    assert_eq!(
        (rl.state.as_str(), rl.reason.as_deref()),
        ("not_applicable", Some("nothing_selected"))
    );
    // The question answered with the check's CWE: a finding; every selected unit checked.
    let q = &c["express.query-type-confusion"];
    assert_eq!(q.state, "finding", "{q:?}");
    assert!(q.units_selected.unwrap() > 0);
    assert_eq!(q.units_checked, q.units_selected);
    // The answer with another CWE was dropped: the check passed.
    let a = &c["express.async-error-propagation"];
    assert_eq!(a.state, "passed", "{a:?}");
    // Questions that ran have distinct places in the order (no threat model: severity, then
    // pack and manifest order), and their tasks run in that order.
    let asked_checks: Vec<&CheckOut> = c
        .values()
        .filter(|x| x.units_selected.unwrap_or(0) > 0)
        .collect();
    let prios: std::collections::BTreeSet<i32> = asked_checks.iter().map(|x| x.priority).collect();
    assert_eq!(prios.len(), asked_checks.len(), "{c:#?}");
    let tasks = pack_task_statuses(&db, scan).await;
    let check_order: Vec<i32> = tasks
        .iter()
        .map(|(k, _, _)| c[k.trim_start_matches("pack:").rsplit_once(':').unwrap().0].priority)
        .collect();
    assert!(check_order.is_sorted(), "{tasks:?}");
    assert!(tasks.iter().all(|(_, s, _)| s == "done"), "{tasks:?}");

    // Findings are linked through the candidates' check id.
    let l = linked(&db, scan).await;
    assert!(
        l.contains(&("express.trust-proxy-any".into(), "CWE-348".into())),
        "{l:?}"
    );
    assert!(
        l.contains(&("express.query-type-confusion".into(), "CWE-843".into())),
        "{l:?}"
    );
    assert!(
        !l.iter()
            .any(|(k, _)| k == "express.async-error-propagation")
    );
    let tagged: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT check_id, task_id FROM candidates WHERE scan_id = $1 AND check_id IS NOT NULL \
         ORDER BY check_id",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let tagged: Vec<&(String, Option<Uuid>)> = tagged
        .iter()
        .filter(|(k, _)| k.starts_with("express."))
        .collect();
    assert_eq!(tagged.len(), 2, "{tagged:?}");
    // The rule candidate comes from the plan, the question candidate from its task.
    assert!(tagged[0].1.is_some() && tagged[1].1.is_none(), "{tagged:?}");

    // D25: never marked; the quick part judged against no threat model.
    let (unapproved, summary, kind): (bool, serde_json::Value, String) =
        sqlx::query_as("SELECT threat_model_unapproved, summary, kind FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!unapproved);
    assert_eq!(kind, "targeted");
    assert!(summary["quick"]["statement"].is_string(), "{summary}");
    let t = &summary["targeted"];
    // Other packs may apply to the fixture too (they are written in parallel); the express
    // checks are asserted above.
    assert!(
        t["packs"].as_array().unwrap().contains(&json!("express")),
        "{summary}"
    );
    assert!(t["totals"]["finding"].as_i64().unwrap() >= 2, "{summary}");
    assert_eq!(t["totals"]["pending"], 0, "{summary}");
    assert!(t["statement"].as_str().unwrap().contains("does not prove"));
    // The profile is stored after the scan (the layer was computed at its start).
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'profile.build'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(jobs, 1);
    // Masking holds.
    let leaks = tables_containing(&db, SECRET).await;
    assert!(leaks.is_empty(), "the secret was stored in {leaks:?}");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// Creates the continuation of `earlier` the way `scans.continue` does (same commit and kind,
/// current settings, a fresh ceiling of the kind).
async fn continue_scan(db: &TempDb, earlier: Uuid) -> Uuid {
    let row = scans::get(&db.pool, earlier).await.unwrap().unwrap();
    let s = settings(db, row.project_id).await;
    let new = NewScan::continuation(&row, None, &s);
    let mut c = db.pool.acquire().await.unwrap();
    scans::create(&mut c, &new).await.unwrap().id
}

/// § 36.9.4 and ADR 0046: with a short ceiling the Critic's quick-scan work runs first, then the
/// questions in priority order until the budget stops them; the scan is partial and every
/// question not asked is `not_run`, `budget`. Its continuation asks only the batches left open,
/// keeps the findings of the first link and ends with every check decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_budget_orders_the_questions_and_the_continuation_finishes_them() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    pack_hits(&h);
    script.pack_answers.lock().unwrap().extend([(
        "express.query-type-confusion".to_owned(),
        "CWE-843".to_owned(),
    )]);
    let project = seed_project(&db, "app", "public").await;
    // Four Critic calls of the quick part (60,000 micros) and room for a few questions only.
    let first = start_targeted_scan(&db, project, Some(140_000)).await;
    drive(&db, &h, "w1", first, None, &no_hook).await;

    let (status, _, _) = scan_status(&db, first).await;
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT unnest(partial_reasons) FROM scans WHERE id = $1")
            .bind(first)
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        status,
        "partial",
        "{:?}",
        pack_task_statuses(&db, first).await
    );
    assert!(
        reasons.contains(&"budget_exhausted".to_owned()),
        "{reasons:?}"
    );
    // The quick part ran in full: every Critic task of the analyser hits is done.
    let critic_open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks t JOIN candidates c ON t.task_key = 'critic:' || c.fingerprint \
           AND c.scan_id = t.scan_id WHERE t.scan_id = $1 AND c.task_id IS NULL AND t.status <> 'done'",
    )
    .bind(first)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(critic_open, 0);
    // Questions are dispatched in priority order, and the dispatcher stops at the first one that
    // does not fit: every task that was started outranks every task skipped without a start.
    // (A started task can still end `skipped_budget` inside its own LLM call when the room it
    // needed is taken by calls running at the same time; whether that happens depends on timing,
    // so it is not part of the order guarantee. Such a task is `started`, with a short error.)
    let tasks = pack_task_statuses(&db, first).await;
    let started: Vec<(String, String, i32, bool)> = sqlx::query_as(
        "SELECT task_key, status, priority, started_at IS NOT NULL FROM scan_tasks \
          WHERE scan_id = $1 AND task_key LIKE 'pack:%'",
    )
    .bind(first)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let done: Vec<i32> = tasks
        .iter()
        .filter(|t| t.1 == "done")
        .map(|t| t.2)
        .collect();
    let not_started: Vec<i32> = started
        .iter()
        .filter(|t| t.1 == "skipped_budget" && !t.3)
        .map(|t| t.2)
        .collect();
    let ran: Vec<i32> = started.iter().filter(|t| t.3).map(|t| t.2).collect();
    assert!(!done.is_empty() && !not_started.is_empty(), "{started:?}");
    assert!(
        ran.iter().min().unwrap() > not_started.iter().max().unwrap(),
        "{started:?}"
    );
    let c1 = checks(&db, first).await;
    let skipped_checks: BTreeSet<String> = tasks
        .iter()
        .filter(|t| t.1 == "skipped_budget")
        .map(|t| {
            t.0.trim_start_matches("pack:")
                .rsplit_once(':')
                .unwrap()
                .0
                .to_owned()
        })
        .collect();
    for k in &skipped_checks {
        let x = &c1[k];
        assert!(
            (x.state == "not_run" && x.reason.as_deref() == Some("budget"))
                || (x.state == "finding" && x.incomplete),
            "{k}: {x:?}"
        );
    }
    // The rule check verified in the quick part keeps its finding.
    assert_eq!(c1["express.trust-proxy-any"].state, "finding");
    let s1: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(first)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(
        s1["targeted"]["totals"]["not_run"].as_i64().unwrap() > 0,
        "{s1}"
    );
    assert!(
        s1["targeted"]["statement"]
            .as_str()
            .unwrap()
            .contains("continuing")
    );

    // The continuation: a fresh (default) ceiling.
    let asked_first: Vec<String> = script
        .pack_hunts
        .lock()
        .unwrap()
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    script.pack_hunts.lock().unwrap().clear();
    let cont = continue_scan(&db, first).await;
    drive(&db, &h, "w1", cont, None, &no_hook).await;
    let (status, error, _) = scan_status(&db, cont).await;
    assert_eq!(
        (status.as_str(), error),
        ("completed", None),
        "{:?}",
        pack_task_statuses(&db, cont).await
    );
    // Batches done in the first link were not asked again.
    let done_keys: BTreeSet<String> = tasks
        .iter()
        .filter(|t| t.1 == "done")
        .map(|t| t.0.clone())
        .collect();
    let cont_keys: BTreeSet<String> = pack_task_statuses(&db, cont)
        .await
        .into_iter()
        .map(|t| t.0)
        .collect();
    assert!(
        done_keys.is_disjoint(&cont_keys),
        "{done_keys:?} {cont_keys:?}"
    );
    assert!(!cont_keys.is_empty());
    let asked_now: Vec<String> = script
        .pack_hunts
        .lock()
        .unwrap()
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(asked_now.len(), cont_keys.len());
    assert_eq!(asked_first.len() + asked_now.len(), tasks.len());
    // Every check is decided; the continuation holds the chain's state.
    let c2 = checks(&db, cont).await;
    assert!(
        c2.values()
            .all(|x| matches!(x.state.as_str(), "passed" | "finding" | "not_applicable")),
        "{c2:#?}"
    );
    assert!(c2.values().all(|x| !x.incomplete));
    for (k, x) in &c2 {
        if x.units_selected.is_some() && x.state != "not_applicable" {
            assert_eq!(x.units_checked, x.units_selected, "{k}: {x:?}");
        }
    }
    assert_eq!(c2["express.query-type-confusion"].state, "finding");
    assert_eq!(c2["express.trust-proxy-any"].state, "finding");
    let l = linked(&db, cont).await;
    assert!(
        l.contains(&("express.query-type-confusion".into(), "CWE-843".into())),
        "{l:?}"
    );
    // One finding per identity across the chain.
    let dup: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT fingerprint FROM findings WHERE project_id = $1 \
           GROUP BY fingerprint HAVING count(*) > 1) d",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(dup, 0);
    // D25 holds for the continuation too.
    let unapproved: bool =
        sqlx::query_scalar("SELECT threat_model_unapproved FROM scans WHERE id = $1")
            .bind(cont)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(!unapproved);

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 34: the primary refuses for credit, backup 1 answers the questions and the Critic; the
/// targeted scan completes with every check decided, as other kinds do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_questions_fail_over_to_a_backup_model() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::new().with_backup(false));
    register_models(&db, &models).await;
    models
        .behaviour
        .refuse_after_task_calls
        .store(0, Ordering::SeqCst);
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, models.clone(), script.clone());
    pack_hits(&h);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;

    let (status, error, _) = scan_status(&db, scan).await;
    assert_eq!((status.as_str(), error), ("completed", None));
    assert!(models.backups[0].calls.load(Ordering::SeqCst) > 0);
    let pack_calls_by_backup: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM llm_calls l JOIN scan_tasks t ON t.id = l.task_id \
         WHERE l.scan_id = $1 AND t.task_key LIKE 'pack:%' AND l.model_id = $2 AND l.outcome = 'ok'",
    )
    .bind(scan)
    .bind(models.backups[0].model.id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(pack_calls_by_backup > 0);
    let c = checks(&db, scan).await;
    assert!(
        c.values()
            .all(|x| matches!(x.state.as_str(), "passed" | "finding" | "not_applicable")),
        "{c:#?}"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 36.9: pack rules run in every scan (they ship with the base rules), but only a targeted
/// scan keeps their hits; a quick scan stores none and has no check rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quick_scan_never_keeps_a_pack_hit() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    pack_hits(&h);
    let project = seed_project(&db, "app", "public").await;
    let scan = start_quick_scan(&db, project).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    assert_eq!(scan_status(&db, scan).await.0, "completed");
    let pack: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM analyser_hits WHERE scan_id = $1 AND rule_id LIKE 'css.pack.%'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(pack, 0);
    let rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM scan_checks WHERE scan_id = $1) \
              + (SELECT count(*) FROM scan_target_plans WHERE scan_id = $1)",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);
    let summary: serde_json::Value = sqlx::query_scalar("SELECT summary FROM scans WHERE id = $1")
        .bind(scan)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(summary.get("targeted").is_none());
    assert!(script.pack_hunts.lock().unwrap().is_empty());

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 36.5: a preliminary draft (origin `profile`) only orders the questions: a check sharing a
/// CWE with its top threat runs first and names the threat, while the scan judges against no
/// threat model and is never marked `threat_model_unapproved`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preliminary_threat_model_orders_the_questions_only() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let draft: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, threats, preliminary_fill) \
         VALUES ($1, 1, 'draft', 'profile', '{}', repeat('0', 64), $2, 'rules') RETURNING id",
    )
    .bind(project)
    .bind(json!([
        {"id": "t-hpp", "title": "Duplicate parameters", "cwe": ["CWE-235"], "rank": 1,
         "tech": ["express"], "origin": "rule"},
        {"id": "t-other", "title": "Unrelated", "cwe": ["CWE-1"], "rank": 2, "tech": [],
         "origin": "rule"}
    ]))
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    let (tm, tm_id): (String, Option<Uuid>) = sqlx::query_as(
        "SELECT threat_model, threat_model_version_id FROM scan_target_plans WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((tm.as_str(), tm_id), ("preliminary", Some(draft)));
    let hpp: (i32, Vec<String>) = sqlx::query_as(
        "SELECT priority, threat_ids FROM scan_checks WHERE scan_id = $1 \
           AND check_id = 'express.hpp-duplicate-params'",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(hpp, (0, vec!["t-hpp".to_owned()]));
    let first: String = sqlx::query_scalar(
        "SELECT task_key FROM scan_tasks WHERE scan_id = $1 AND task_key LIKE 'pack:%' \
         ORDER BY priority DESC LIMIT 1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(first, "pack:express.hpp-duplicate-params:0");
    // The draft never became the scan's threat model.
    let (scan_tm, unapproved): (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT threat_model_version_id, threat_model_unapproved FROM scans WHERE id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((scan_tm, unapproved), (None, false));

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// An approved threat model made by Mapping carries no threat list yet: the questions are then
/// ordered by the newest preliminary list (`repo::threat_models::ordering_threats`, the one lookup
/// the API preview uses too), not left unordered under the approved label.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_model_without_threats_orders_by_the_preliminary_list() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    let project = seed_project(&db, "app", "public").await;
    let prelim: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, threats, preliminary_fill) \
         VALUES ($1, 1, 'superseded', 'profile', '{}', repeat('0', 64), $2, 'rules') RETURNING id",
    )
    .bind(project)
    .bind(json!([
        {"id": "t-hpp", "title": "Duplicate parameters", "cwe": ["CWE-235"], "rank": 1,
         "tech": ["express"], "origin": "rule"}
    ]))
    .fetch_one(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash) VALUES ($1, 2, 'approved', 'mapping', '{}', repeat('1', 64))",
    )
    .bind(project)
    .execute(&db.pool)
    .await
    .unwrap();
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    let (tm, tm_id): (String, Option<Uuid>) = sqlx::query_as(
        "SELECT threat_model, threat_model_version_id FROM scan_target_plans WHERE scan_id = $1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((tm.as_str(), tm_id), ("preliminary", Some(prelim)));
    let first: String = sqlx::query_scalar(
        "SELECT task_key FROM scan_tasks WHERE scan_id = $1 AND task_key LIKE 'pack:%' \
         ORDER BY priority DESC LIMIT 1",
    )
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(first, "pack:express.hpp-duplicate-params:0");

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// A question that reports the flaw a base rule already reported at the same place gets a
/// candidate merged into the rule's candidate (same fingerprint, no finding id of its own). The
/// check must still show the finding, never "passed".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_that_repeats_a_rule_hit_shows_the_finding() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    // A base rule (no check) reports CWE-843 where the fake Hunter answers the question.
    h.sandbox.semgrep_extra.lock().unwrap().push(semgrep_hit(
        "css.js.type-confusion-from-query",
        "src/controllers/users.ts",
        10,
        "CWE-843: Type Confusion",
    ));
    script.pack_answers.lock().unwrap().insert(
        "express.query-type-confusion".to_owned(),
        "CWE-843".to_owned(),
    );
    let project = seed_project(&db, "app", "public").await;
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    // The question's candidate was merged into the rule's (the case under test).
    let statuses: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT status, check_id FROM candidates WHERE scan_id = $1 AND cwe = 'CWE-843' \
         ORDER BY created_at",
    )
    .bind(scan)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(
        statuses
            .iter()
            .any(|(s, c)| s == "merged" && c.as_deref() == Some("express.query-type-confusion")),
        "{statuses:?}"
    );
    let c = checks(&db, scan).await;
    let q = &c["express.query-type-confusion"];
    assert_eq!(q.state, "finding", "{q:?}");
    let l = linked(&db, scan).await;
    assert!(
        l.contains(&("express.query-type-confusion".into(), "CWE-843".into())),
        "{l:?}"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// Two checks whose rules report the same flaw at the same place share one candidate (the hits
/// are grouped by fingerprint, and the candidate carries one check id). Both checks must show
/// the finding: neither may pass while its own rule hit was verified. The same holds for a base
/// rule two packs both reference (`css.go.request-url-fetched`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_sharing_a_rule_hit_both_show_the_finding() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let script = Arc::new(Script::default());
    let h = harness(&db, &fixture, Arc::new(FakeModels::new()), script.clone());
    {
        let mut extra = h.sandbox.semgrep_extra.lock().unwrap();
        extra.push(semgrep_hit(
            "css.pack.express.body-parser-limit-huge",
            "src/server.ts",
            6,
            "CWE-770: Allocation of Resources Without Limits",
        ));
        extra.push(semgrep_hit(
            "css.pack.express.multer-without-limits",
            "src/server.ts",
            6,
            "CWE-770: Allocation of Resources Without Limits",
        ));
    }
    let project = seed_project(&db, "app", "public").await;
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;
    assert_eq!(scan_status(&db, scan).await.0, "completed");

    let c = checks(&db, scan).await;
    for id in [
        "express.body-parser-limits",
        "express.multer-without-limits",
    ] {
        let x = &c[id];
        assert_eq!(
            (x.state.as_str(), x.rule_hits),
            ("finding", Some(1)),
            "{id}: {x:?}"
        );
    }
    let l = linked(&db, scan).await;
    for id in [
        "express.body-parser-limits",
        "express.multer-without-limits",
    ] {
        assert!(l.contains(&(id.into(), "CWE-770".into())), "{id}: {l:?}");
    }

    drop(h);
    drop(fixture);
    db.drop_db().await;
}

/// § 34.8: when no model of the Hunters group is left, the queued questions fail without a call
/// and their checks are `not_run`, `models_out_of_rotation`; the scan ends partial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn questions_without_a_model_are_not_run_for_models_out_of_rotation() {
    let db = db_or_skip!();
    let fixture = Fixture::new();
    let models = Arc::new(FakeModels::unreachable());
    register_models(&db, &models).await;
    let h = harness(&db, &fixture, models, Arc::default());
    let project = seed_project(&db, "app", "public").await;
    let scan = start_targeted_scan(&db, project, None).await;
    drive(&db, &h, "w1", scan, None, &no_hook).await;

    let (status, _, _) = scan_status(&db, scan).await;
    assert_eq!(status, "partial");
    let c = checks(&db, scan).await;
    let asked: Vec<&CheckOut> = c
        .values()
        .filter(|x| x.units_selected.unwrap_or(0) > 0)
        .collect();
    assert!(!asked.is_empty());
    assert!(
        asked.iter().all(|x| x.state == "not_run"
            && matches!(
                x.reason.as_deref(),
                Some("models_out_of_rotation" | "task_failed")
            )),
        "{c:#?}"
    );
    assert!(
        asked
            .iter()
            .any(|x| x.reason.as_deref() == Some("models_out_of_rotation")),
        "{c:#?}"
    );

    drop(h);
    drop(fixture);
    db.drop_db().await;
}
