//! `scans.targeted_preview`, `scans.checks` and `scans.start` / `projects.schedules.put` with
//! `kind: "targeted"` (`docs/design/stage2.md` § 36.4, § 36.9, ADR 0048) against a real database,
//! served as `scanner_app`: non-members get `not_found`, readers cannot start or preview, the
//! preview names the packs that apply and why, the availability reasons come in the order of
//! `scans.start`, a targeted scan shares the daily cap, has its own cost ceiling, and
//! `no_pack_applies` is refused on `kind`. `scans.checks` shows the stored states to every member.
//!
//! No worker runs: profiles, scans and check rows are seeded directly. Needs PostgreSQL
//! (`TEST_DATABASE_URL`).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const ALL_GROUPS: &[&str] = &[
    "mapping",
    "planner",
    "first_pass",
    "hunters",
    "critic",
    "reporter",
    "test_writer",
];
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn opts() -> Options {
    Options {
        ws: app_core::config::WsLimits {
            rate_per_sec: 10_000,
            rate_burst: 10_000,
            ..Default::default()
        },
        app_role: true,
        ..Default::default()
    }
}

fn field_reason(r: &Resp) -> (String, String) {
    let f = &r.json()["error"]["fields"][0];
    (
        f["field"].as_str().unwrap_or_default().to_owned(),
        f["reason"].as_str().unwrap_or_default().to_owned(),
    )
}

async fn make_public(app: &TestApp, project: Uuid) {
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() \
         WHERE id = $1",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
}

async fn configure_models(admin: &mut Client, groups: &[&str]) {
    let r = admin
        .call(
            "llm_connectors.create",
            json!({"name": "main", "kind": "openai_compat", "base_url": "https://llm.example.com/v1",
                   "key": "sk-test-0123456789", "enabled": true}),
        )
        .await;
    r.expect(200);
    let connector = r.json()["id"].as_str().unwrap().to_owned();
    let r = admin
        .call(
            "llm_models.create",
            json!({"connector_id": connector, "model_name": "model-a", "context_tokens": 100000,
                   "max_output_tokens": 8000, "supports_tools": true, "supports_json_schema": true,
                   "supports_sampling_params": true, "supports_seed": true, "price_input": 1000000,
                   "price_output": 2000000, "enabled": true}),
        )
        .await;
    r.expect(200);
    let model = r.json()["id"].as_str().unwrap().to_owned();
    for g in groups {
        admin
            .call(
                "agent_configs.put",
                json!({"agent_group": g, "primary_model_id": model}),
            )
            .await
            .expect(200);
    }
}

struct World {
    app: TestApp,
    admin: Actor,
    resolver: Actor,
    reader: Actor,
    outsider: Actor,
    project: Uuid,
}

async fn world(models: bool) -> Option<World> {
    let app = TestApp::with(opts()).await?;
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Targeted").await;
    let mut ids = Vec::new();
    for (name, level) in [
        ("resolver", Some("resolver")),
        ("reader", Some("reader")),
        ("outsider", None),
    ] {
        let id = create_user(&mut admin.client, name, "user").await;
        if let Some(l) = level {
            set_member(&mut admin.client, project, id, l).await;
        }
        ids.push(id);
    }
    let resolver = login_user_full(&app, "resolver", ids[0]).await;
    let reader = login_user_full(&app, "reader", ids[1]).await;
    let outsider = login_user_full(&app, "outsider", ids[2]).await;
    make_public(&app, project).await;
    if models {
        configure_models(&mut admin.client, ALL_GROUPS).await;
    }
    Some(World {
        app,
        admin,
        resolver,
        reader,
        outsider,
        project,
    })
}

/// A model-free profile layer: Express (or another technology) and `entries` HTTP routes.
async fn seed_profile(app: &TestApp, project: Uuid, tech: Value, entries: i32) -> Uuid {
    let kinds = if entries > 0 {
        json!([{"kind": "http_route", "count": entries}])
    } else {
        json!([])
    };
    sqlx::query_scalar(
        "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
           detector_version, technologies, stats, architecture_map, model_status) \
         VALUES ($1, 1, $2, $3, 1, $4, $5, $6, 'complete') RETURNING id",
    )
    .bind(project)
    .bind(SHA)
    .bind(H64)
    .bind(tech)
    .bind(json!({"files": 3, "units": 12, "lines": 300,
        "languages": [{"language": "typescript", "files": 3, "lines": 300}],
        "entry_points": entries, "entry_points_by_kind": kinds,
        "sinks_by_kind": [], "test_files": 0, "vendored_files": 0, "generated_files": 0,
        "library_mode": false, "manifests_missing": false}))
    .bind(
        json!({"version": 1, "collapsed": false, "nodes": [], "edges": [], "routes": [],
        "omitted": {"nodes": 0, "edges": 0, "routes": 0}}),
    )
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

fn express() -> Value {
    json!([{"id": "express", "name": "Express", "category": "web_framework",
            "confidence": "strong", "version": "4.21.2",
            "evidence": [{"kind": "manifest_dependency", "path": "package.json", "detail": "express"}]}])
}

fn vue() -> Value {
    json!([{"id": "vue", "name": "Vue", "category": "frontend_framework",
            "confidence": "strong", "version": "3.4.0",
            "evidence": [{"kind": "manifest_dependency", "path": "package.json", "detail": "vue"}]}])
}

async fn finish_scans(app: &TestApp, project: Uuid) {
    sqlx::query(
        "UPDATE scans SET status = 'cancelled', finished_at = now() \
         WHERE project_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
}

fn preview(project: Uuid) -> Value {
    json!({ "project_id": project })
}

#[tokio::test]
async fn the_preview_and_the_check_states_follow_the_roles() {
    let Some(mut w) = world(true).await else {
        return;
    };
    // The preview needs a resolver: non-members do not learn the project exists, readers are
    // refused, resolvers and admins may ask.
    w.outsider
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await
        .expect_code(404, "not_found");
    w.reader
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await
        .expect_code(403, "forbidden");
    w.resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await
        .expect(200);
    w.admin
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await
        .expect(200);
    w.resolver
        .client
        .call("scans.targeted_preview", preview(Uuid::new_v4()))
        .await
        .expect_code(404, "not_found");
    // Starting a targeted scan has the rules of any start.
    let start = json!({"project_id": w.project, "kind": "targeted"});
    w.outsider
        .client
        .call("scans.start", start.clone())
        .await
        .expect_code(404, "not_found");
    w.reader
        .client
        .call("scans.start", start)
        .await
        .expect_code(403, "forbidden");
    assert_eq!(w.app.count("SELECT count(*) FROM scans").await, 0);
    // The check states are readable by every member and by nobody else.
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros) VALUES ($1, 'targeted', 'manual', 'main', $2, 'completed', 1000) \
         RETURNING id",
    )
    .bind(w.project)
    .bind(SHA)
    .fetch_one(&w.app.pool)
    .await
    .unwrap();
    let q = json!({ "scan_id": scan });
    w.outsider
        .client
        .call("scans.checks", q.clone())
        .await
        .expect_code(404, "not_found");
    w.resolver
        .client
        .call("scans.checks", json!({"scan_id": Uuid::new_v4()}))
        .await
        .expect_code(404, "not_found");
    for c in [
        &mut w.reader.client,
        &mut w.resolver.client,
        &mut w.admin.client,
    ] {
        c.call("scans.checks", q.clone()).await.expect(200);
    }
    w.app.finish().await;
}

#[tokio::test]
async fn the_preview_says_why_packs_apply_and_what_the_scan_would_cost() {
    let Some(mut w) = world(true).await else {
        return;
    };
    // No profile yet: nothing is listed, no estimate; the packs are chosen at the start.
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    r.expect(200);
    let p = r.json();
    assert_eq!(p["profile"]["state"], "missing", "{p}");
    assert_eq!(p["profile"]["version_id"], Value::Null);
    assert_eq!(p["available"], true, "{p}");
    assert_eq!(p["reason"], Value::Null);
    assert_eq!(p["packs"], json!([]));
    assert_eq!(p["estimate"], Value::Null);
    assert_eq!(p["threat_model"], "none");
    // Half of the full-scan ceiling until the admin sets one.
    let full: i64 =
        sqlx::query_scalar("SELECT cost_ceiling_micros FROM scan_settings WHERE id = 1")
            .fetch_one(&w.app.pool)
            .await
            .unwrap();
    assert_eq!(p["ceiling_micros"], full / 2);

    let jobs_before = w.app.count("SELECT count(*) FROM jobs").await;
    let profile = seed_profile(&w.app, w.project, express(), 4).await;
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    r.expect(200);
    let p = r.json();
    assert_eq!(p["profile"]["state"], "ready");
    assert_eq!(p["profile"]["version_id"], profile.to_string());
    assert_eq!(p["available"], true, "{p}");
    let packs = p["packs"].as_array().unwrap();
    let express = packs
        .iter()
        .find(|x| x["id"] == "express")
        .unwrap_or_else(|| panic!("the express pack applies: {p}"));
    assert_eq!(express["because"][0]["signal"], "tech:express");
    assert_eq!(express["because"][0]["label"], "Express");
    assert_eq!(express["because"][0]["evidence"], "package.json");
    assert!(
        express["title"]["cs"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    assert!(express["checks"].as_i64().unwrap() >= 19, "{express}");
    assert!(express["question_checks"].as_i64().unwrap() > 0);
    // Express is named by the pack: not in the not-covered list.
    assert!(
        p["not_covered"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["id"] != "express"),
        "{p}"
    );
    assert!(p["checks_total"].as_i64().unwrap() >= 19);
    assert!(p["rule_checks"].as_i64().unwrap() > 0);
    let tasks = p["question_tasks"].as_i64().unwrap();
    assert!(tasks > 0);
    // Units are bounded by what the profile holds: 4 entry points for entry-point selections.
    assert!(express["units_selected"].as_i64().unwrap() <= 12 * tasks);
    let (low, high) = (
        p["estimate"]["low_micros"].as_i64().unwrap(),
        p["estimate"]["high_micros"].as_i64().unwrap(),
    );
    assert!(0 < low && low < high, "{p}");
    // The preview changes nothing.
    assert_eq!(w.app.count("SELECT count(*) FROM scans").await, 0);
    assert_eq!(w.app.count("SELECT count(*) FROM jobs").await, jobs_before);

    // The admin's ceiling shows up.
    sqlx::query("UPDATE scan_settings SET targeted_cost_ceiling_micros = 1234 WHERE id = 1")
        .execute(&w.app.pool)
        .await
        .unwrap();
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    assert_eq!(r.json()["ceiling_micros"], 1234);
    w.app.finish().await;
}

#[tokio::test]
async fn no_pack_applies_is_reported_last_and_refused_on_kind() {
    let Some(mut w) = world(true).await else {
        return;
    };
    seed_profile(&w.app, w.project, vue(), 0).await;
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    r.expect(200);
    let p = r.json();
    assert_eq!(p["available"], false, "{p}");
    assert_eq!(p["reason"], "no_pack_applies");
    assert_eq!(p["packs"], json!([]));
    assert_eq!(p["checks_total"], 0);
    assert_eq!(p["not_covered"][0]["id"], "vue");
    assert_eq!(p["not_covered"][0]["name"], "Vue");
    let r = w
        .resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r), ("kind".into(), "no_pack_applies".into()));
    assert_eq!(w.app.count("SELECT count(*) FROM scans").await, 0);
    // Another kind of the same project still starts.
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "quick"}),
        )
        .await
        .expect(200);
    w.app.finish().await;
}

#[tokio::test]
async fn model_reasons_come_before_no_pack_applies() {
    let Some(mut w) = world(false).await else {
        return;
    };
    seed_profile(&w.app, w.project, vue(), 0).await;
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    assert_eq!(r.json()["reason"], "no_connector", "{}", r.json());
    assert_eq!(r.json()["available"], false);
    let r = w
        .resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r), ("models".into(), "no_connector".into()));
    // A connector with models for the quick scan's groups but none for the hunters: the group
    // is named, in the preview and in the refusal.
    configure_models(&mut w.admin.client, &["critic", "reporter"]).await;
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    let p = r.json();
    assert_eq!(p["reason"], "no_usable_models", "{p}");
    assert_eq!(p["group"], "hunters", "{p}");
    let r = w
        .resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("models".into(), "no_usable_models".into())
    );
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("hunters")
    );
    // The same project can still start a quick scan.
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "quick"}),
        )
        .await
        .expect(200);
    w.app.finish().await;
}

#[tokio::test]
async fn a_targeted_scan_starts_with_its_own_ceiling_and_shares_the_daily_cap() {
    let Some(mut w) = world(true).await else {
        return;
    };
    seed_profile(&w.app, w.project, express(), 4).await;
    sqlx::query("UPDATE scan_settings SET targeted_cost_ceiling_micros = 4321 WHERE id = 1")
        .execute(&w.app.pool)
        .await
        .unwrap();
    let r = w
        .resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await;
    r.expect(200);
    let s = r.json();
    assert_eq!(s["kind"], "targeted");
    assert_eq!(s["trigger"], "manual");
    assert_eq!(s["status"], "queued");
    assert_eq!(s["requested_by"]["username"], "resolver");
    assert_eq!(s["budget"]["cost_ceiling_micros"], 4321);
    assert_eq!(
        w.app
            .count("SELECT count(*) FROM jobs WHERE kind = 'scan.source'")
            .await,
        1
    );
    let summary: Value =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'scan.start'")
            .fetch_one(&w.app.pool)
            .await
            .unwrap();
    assert_eq!(summary["kind"], "targeted");
    // A scan of the branch is active: the preview says so and a second start is refused.
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    assert_eq!(r.json()["reason"], "scan_active", "{}", r.json());
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await
        .expect_code(409, "conflict");
    finish_scans(&w.app, w.project).await;

    // The cap is the manual-scan cap, shared with the other kinds; admins are not limited.
    w.admin
        .client
        .call("scan_settings.put", json!({"manual_scans_per_day": 1}))
        .await
        .expect(200);
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    let p = r.json();
    assert_eq!(p["reason"], "cap_reached", "{p}");
    assert!(p["retry_after_seconds"].as_u64().unwrap() > 0);
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await
        .expect_code(429, "too_many_requests");
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "quick"}),
        )
        .await
        .expect_code(429, "too_many_requests");
    let r = w
        .admin
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    assert_eq!(r.json()["available"], true, "{}", r.json());
    w.admin
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await
        .expect(200);
    w.app.finish().await;
}

#[tokio::test]
async fn a_targeted_scan_starts_without_a_profile_and_can_be_scheduled() {
    let Some(mut w) = world(true).await else {
        return;
    };
    // The packs are chosen when the scan plans: a missing profile does not block the start.
    w.resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await
        .expect(200);
    // Only the project admin schedules it; the schedule keeps the kind.
    let put =
        json!({"project_id": w.project, "cron": "0 4 * * 1", "enabled": true, "kind": "targeted"});
    w.resolver
        .client
        .call("projects.schedules.put", put.clone())
        .await
        .expect_code(403, "forbidden");
    let r = w.admin.client.call("projects.schedules.put", put).await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "targeted");
    w.app.finish().await;
}

#[tokio::test]
async fn the_targeted_ceiling_is_an_admin_setting() {
    let Some(mut w) = world(true).await else {
        return;
    };
    w.resolver
        .client
        .call(
            "scan_settings.put",
            json!({"targeted_cost_ceiling_micros": 5}),
        )
        .await
        .expect_code(403, "forbidden");
    let r = w
        .admin
        .client
        .call(
            "scan_settings.put",
            json!({"targeted_cost_ceiling_micros": -1}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("targeted_cost_ceiling_micros".into(), "out_of_range".into())
    );
    let r = w
        .admin
        .client
        .call(
            "scan_settings.put",
            json!({"targeted_cost_ceiling_micros": 2_500_000}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["targeted_cost_ceiling_micros"], 2_500_000);
    // Back to the default (half of the full ceiling) with an explicit null.
    let r = w
        .admin
        .client
        .call(
            "scan_settings.put",
            json!({"targeted_cost_ceiling_micros": null}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["targeted_cost_ceiling_micros"], Value::Null);
    w.app.finish().await;
}

#[tokio::test]
async fn the_project_targeted_ceiling_is_set_by_an_admin_and_enforced_on_the_scan() {
    let Some(mut w) = world(true).await else {
        return;
    };
    seed_profile(&w.app, w.project, express(), 4).await;
    let put =
        |v: Value| json!({"project_id": w.project, "patch": {"targeted_cost_ceiling_micros": v}});
    // Only an administrator sets it: a resolver and a reader are refused, an outsider gets 404.
    w.resolver
        .client
        .call("projects.scan_config.put", put(json!(777)))
        .await
        .expect_code(403, "forbidden");
    w.reader
        .client
        .call("projects.scan_config.put", put(json!(777)))
        .await
        .expect_code(403, "forbidden");
    w.outsider
        .client
        .call("projects.scan_config.put", put(json!(777)))
        .await
        .expect_code(404, "not_found");
    let r = w
        .admin
        .client
        .call("projects.scan_config.put", put(json!(-1)))
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("targeted_cost_ceiling_micros".into(), "out_of_range".into())
    );
    // Nothing was stored by the refused calls.
    let r = w
        .resolver
        .client
        .call("projects.scan_config.get", json!({"project_id": w.project}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["targeted_cost_ceiling_micros"], Value::Null);

    let r = w
        .admin
        .client
        .call("projects.scan_config.put", put(json!(777)))
        .await;
    r.expect(200);
    assert_eq!(r.json()["targeted_cost_ceiling_micros"], 777);
    assert_eq!(r.json()["effective"]["targeted_cost_ceiling_micros"], 777);
    // Members read it; the preview and the scan use it (the backend enforces it, not the screen).
    let r = w
        .resolver
        .client
        .call("projects.scan_config.get", json!({"project_id": w.project}))
        .await;
    assert_eq!(r.json()["effective"]["targeted_cost_ceiling_micros"], 777);
    let r = w
        .resolver
        .client
        .call("scans.targeted_preview", preview(w.project))
        .await;
    assert_eq!(r.json()["ceiling_micros"], 777);
    let r = w
        .resolver
        .client
        .call(
            "scans.start",
            json!({"project_id": w.project, "kind": "targeted"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["budget"]["cost_ceiling_micros"], 777);
    let stored: i64 = w
        .app
        .count("SELECT cost_ceiling_micros FROM scans WHERE kind = 'targeted'")
        .await;
    assert_eq!(stored, 777);
    // `null` goes back to the inherited value.
    w.admin
        .client
        .call("projects.scan_config.put", put(Value::Null))
        .await
        .expect(200);
    let r = w
        .resolver
        .client
        .call("projects.scan_config.get", json!({"project_id": w.project}))
        .await;
    assert_eq!(r.json()["targeted_cost_ceiling_micros"], Value::Null);
    w.app.finish().await;
}

#[tokio::test]
async fn scans_checks_shows_the_stored_packs_checks_and_linked_findings() {
    let Some(mut w) = world(true).await else {
        return;
    };
    let pool = w.app.pool.clone();
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros) VALUES ($1, 'targeted', 'manual', 'main', $2, 'completed', 1000) \
         RETURNING id",
    )
    .bind(w.project)
    .bind(SHA)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Before the plan is stored: no packs and a sentence that says so.
    let r = w
        .reader
        .client
        .call("scans.checks", json!({"scan_id": scan}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["packs"], json!([]));
    assert!(r.json()["statement"].as_str().unwrap().contains("chosen"));

    sqlx::query(
        "INSERT INTO scan_target_plans (scan_id, threat_model, packs_digest, not_covered) \
         VALUES ($1, 'preliminary', $2, $3)",
    )
    .bind(scan)
    .bind(H64)
    .bind(json!([{"id": "koa", "name": "Koa", "category": "web_framework"}]))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scan_packs (scan_id, pack_id, pack_version, position, title, because) \
         VALUES ($1, 'express', 1, 0, $2, $3)",
    )
    .bind(scan)
    .bind(json!({"en": "Express", "cs": "Express"}))
    .bind(
        json!([{"signal": "tech:express", "kind": "tech", "label": "Express",
                  "evidence": "package.json"}]),
    )
    .execute(&pool)
    .await
    .unwrap();
    let finding: Uuid = sqlx::query_scalar(
        "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, \
           file_path, start_line, context_unit_refs, outcome, needs_review_reason, level, \
           severity, computed_severity, severity_rule_version, code_context_fingerprint, title, \
           first_seen_scan_id, last_seen_scan_id) \
         VALUES ($1, 7, '0123456789abcdef0123456789abcdef', 'injection', 'CWE-22', 'path_traversal', \
           'src/files.ts', 41, '{}', 'needs_review', 'critic_undecided', 'critic', 'high', 'high', \
           1, $2, 'A request value chooses the file to send', $3, $3) RETURNING id",
    )
    .bind(w.project)
    .bind(H64)
    .bind(scan)
    .fetch_one(&pool)
    .await
    .unwrap();
    // (check id, kind, state, reason, superseded_by, units_selected, units_checked, rule_hits)
    #[allow(clippy::type_complexity)]
    let checks: [(
        &str,
        &str,
        &str,
        Option<&str>,
        Option<&str>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
    ); 4] = [
        (
            "express.send-file-path",
            "both",
            "finding",
            None,
            None,
            Some(9),
            Some(9),
            Some(1),
        ),
        (
            "express.trust-proxy-any",
            "rule",
            "passed",
            None,
            None,
            None,
            None,
            Some(0),
        ),
        (
            "express.rate-limit",
            "question",
            "not_run",
            Some("budget"),
            None,
            Some(8),
            Some(0),
            None,
        ),
        (
            "express.security-headers",
            "question",
            "not_applicable",
            Some("superseded"),
            Some("web-api.security-headers"),
            None,
            None,
            None,
        ),
    ];
    for (i, (id, kind, state, reason, by, sel, done, hits)) in checks.into_iter().enumerate() {
        let rules: Vec<String> = if kind == "question" {
            vec![]
        } else {
            vec!["css.js.file-path-from-request".into()]
        };
        sqlx::query(
            "INSERT INTO scan_checks (scan_id, pack_id, check_id, position, kind, title, cwe, \
               agent_class, severity_hint, rule_ids, state, reason, superseded_by, \
               units_selected, units_checked, rule_hits, threat_ids, priority) \
             VALUES ($1, 'express', $2, $3, $4, $5, ARRAY['CWE-22'], 'injection', 'high', $6, $7, \
               $8, $9, $10, $11, $12, ARRAY['t-path'], $3)",
        )
        .bind(scan)
        .bind(id)
        .bind(i as i16)
        .bind(kind)
        .bind(json!({"en": format!("title {id}"), "cs": format!("nazev {id}")}))
        .bind(rules)
        .bind(state)
        .bind(reason)
        .bind(by)
        .bind(sel)
        .bind(done)
        .bind(hits)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO scan_check_findings (scan_id, check_id, finding_id) \
         VALUES ($1, 'express.send-file-path', $2)",
    )
    .bind(scan)
    .bind(finding)
    .execute(&pool)
    .await
    .unwrap();

    let r = w
        .reader
        .client
        .call("scans.checks", json!({"scan_id": scan}))
        .await;
    r.expect(200);
    let c = r.json();
    assert_eq!(c["threat_model"], "preliminary");
    assert_eq!(c["not_covered"][0]["id"], "koa");
    assert_eq!(
        c["totals"],
        json!({"passed": 1, "finding": 1, "not_applicable": 1, "not_run": 1, "pending": 0})
    );
    assert!(
        c["statement"]
            .as_str()
            .unwrap()
            .contains("does not prove the code is safe")
    );
    let pack = &c["packs"][0];
    assert_eq!(pack["id"], "express");
    assert_eq!(pack["title"]["cs"], "Express");
    assert_eq!(pack["because"][0]["evidence"], "package.json");
    assert_eq!(pack["totals"], c["totals"]);
    let checks = pack["checks"].as_array().unwrap();
    // Manifest order is kept.
    let ids: Vec<&str> = checks.iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "express.send-file-path",
            "express.trust-proxy-any",
            "express.rate-limit",
            "express.security-headers"
        ]
    );
    let f = &checks[0];
    assert_eq!(f["state"], "finding");
    assert_eq!(f["units_selected"], 9);
    assert_eq!(f["threat_ids"], json!(["t-path"]));
    assert_eq!(f["findings"][0]["number"], 7);
    assert_eq!(f["findings"][0]["severity"], "high");
    assert_eq!(f["findings"][0]["outcome"], "needs_review");
    assert_eq!(f["findings"][0]["file"], "src/files.ts");
    assert_eq!(f["findings"][0]["line"], 41);
    assert_eq!(checks[2]["reason"], "budget");
    assert_eq!(checks[3]["reason"], "superseded");
    assert_eq!(checks[3]["superseded_by"], "web-api.security-headers");

    // Other kinds have no packs.
    let quick: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros) VALUES ($1, 'quick', 'manual', 'main', $2, 'completed', 1000) \
         RETURNING id",
    )
    .bind(w.project)
    .bind(SHA)
    .fetch_one(&pool)
    .await
    .unwrap();
    let r = w
        .reader
        .client
        .call("scans.checks", json!({"scan_id": quick}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["packs"], json!([]));
    assert_eq!(r.json()["totals"]["passed"], 0);
    assert_eq!(r.json()["statement"], "This scan has no check packs.");
    w.app.finish().await;
}
