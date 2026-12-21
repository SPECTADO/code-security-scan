//! Project profile operations (`docs/design/stage2.md` § 31.11, ADR 0045) against a real
//! database, served as `scanner_app`: every member reads the profile, a non-member gets
//! `not_found`, only a project admin refreshes, cancels or changes the profile ceiling; the
//! profile view (stored layers, last run, effective ceiling, daily window), `waiting_for`, and the
//! readiness hook of `projects.create`.
//!
//! No worker runs: profiles and runs are seeded directly (the worker writes them in production)
//! and `profile.build` is only enqueued.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

async fn app() -> Option<TestApp> {
    TestApp::with(Options {
        app_role: true,
        ..Options::default()
    })
    .await
}

fn map() -> Value {
    json!({"version": 1, "collapsed": false,
           "nodes": [{"id": "m:src", "kind": "module", "label": "src", "path": "src", "parent": null,
                      "language": "typescript", "files": 3, "units": 12, "entry_points": 2,
                      "sinks": 1, "tech": ["express"]}],
           "edges": [], "routes": [], "omitted": {"nodes": 0, "edges": 0, "routes": 0}})
}

fn stats() -> Value {
    json!({"files": 3, "units": 12, "lines": 300,
           "languages": [{"language": "typescript", "files": 3, "lines": 300}],
           "entry_points": 2, "entry_points_by_kind": [{"kind": "http_route", "count": 2}],
           "sinks_by_kind": [], "test_files": 0, "vendored_files": 0, "generated_files": 0,
           "library_mode": false, "manifests_missing": false})
}

fn technologies() -> Value {
    json!([{"id": "express", "name": "Express", "category": "web_framework",
            "confidence": "strong", "version": "4.21.2",
            "evidence": [{"kind": "manifest_dependency", "path": "package.json", "detail": "express"}]}])
}

/// A stored profile version with a model layer written by a model (hostile text included: it
/// is data the UI renders as text).
async fn seed_profile(app: &TestApp, project: Uuid, version: i32) -> Uuid {
    let layer = json!({"summary": "<img src=x onerror=alert(1)> An Express API.",
                       "modules": [{"node_id": "m:src", "name": "API", "description": "Routes."}],
                       "focus_areas": [], "model_name": "scripted",
                       "generated_at": "2026-12-20T10:00:00Z", "stale": false, "partial": false});
    sqlx::query_scalar(
        "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
           detector_version, technologies, stats, architecture_map, model_status, model_layer) \
         VALUES ($1, $2, $3, $4, 1, $5, $6, $7, 'complete', $8) RETURNING id",
    )
    .bind(project)
    .bind(version)
    .bind(COMMIT)
    .bind(format!("{version:064}"))
    .bind(technologies())
    .bind(stats())
    .bind(map())
    .bind(layer)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

async fn seed_run(app: &TestApp, project: Uuid, profile: Uuid, status: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO project_profile_runs (project_id, profile_id, trigger, status, model_name, \
           cost_ceiling_micros, cost_spent_micros, tokens_in, tokens_out, started_at) \
         VALUES ($1, $2, 'auto', $3, 'scripted', 2000000, 1234, 100, 50, now()) RETURNING id",
    )
    .bind(project)
    .bind(profile)
    .bind(status)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn members_read_non_members_get_not_found_and_only_admins_change_anything() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Shop").await;
    let reader_id = create_user(&mut admin.client, "rita", "user").await;
    let stranger_id = create_user(&mut admin.client, "sam", "user").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    let resolver_id = create_user(&mut admin.client, "roy", "user").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut reader = login_user_full(&app, "rita", reader_id).await;
    let mut resolver = login_user_full(&app, "roy", resolver_id).await;
    let mut stranger = login_user_full(&app, "sam", stranger_id).await;
    let p = json!({"project_id": project});

    // No profile yet and the repository is not verified public: waiting for readiness.
    let r = reader.client.call("projects.profile.get", p.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["profile"], Value::Null);
    assert_eq!(r.json()["waiting_for"], "project_not_ready");
    reader
        .client
        .call("projects.profile.versions", p.clone())
        .await
        .expect(200);

    for c in [&mut reader.client, &mut resolver.client] {
        c.call("projects.profile.refresh", p.clone())
            .await
            .expect_code(403, "forbidden");
        c.call("projects.profile.cancel", p.clone())
            .await
            .expect_code(403, "forbidden");
        c.call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"profile_ceiling_micros": 0}}),
        )
        .await
        .expect_code(403, "forbidden");
    }
    for m in [
        "projects.profile.get",
        "projects.profile.versions",
        "projects.profile.refresh",
        "projects.profile.cancel",
    ] {
        stranger
            .client
            .call(m, p.clone())
            .await
            .expect_code(404, "not_found");
    }
    stranger
        .client
        .call(
            "scan_settings.put",
            json!({"profile_ceiling_micros": 0, "auto_first_scan": false}),
        )
        .await
        .expect_code(403, "forbidden");

    // The admin refreshes: one build job per project (a second request returns it).
    let r = admin
        .client
        .call(
            "projects.profile.refresh",
            json!({"project_id": project, "model_layer": false}),
        )
        .await;
    r.expect(200);
    let job = r.json()["job_id"].as_str().unwrap().to_owned();
    let r = admin
        .client
        .call("projects.profile.refresh", p.clone())
        .await;
    r.expect(200);
    assert_eq!(r.json()["job_id"], job.as_str());
    let (kind, trigger, layer): (String, String, bool) = sqlx::query_as(
        "SELECT kind, payload->>'trigger', (payload->>'model_layer')::boolean FROM jobs \
         WHERE id = $1::uuid",
    )
    .bind(&job)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), trigger.as_str(), layer),
        ("profile.build", "manual", false)
    );
    assert_eq!(app.audit_count("project.profile_refresh").await, 2);

    // Nothing to cancel: a conflict, not a missing project.
    admin
        .client
        .call("projects.profile.cancel", p.clone())
        .await
        .expect_code(409, "conflict");

    // The admin sets the ceiling override; the profile view shows the effective value.
    admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"profile_ceiling_micros": 500000}}),
        )
        .await
        .expect(200);
    seed_profile(&app, project, 1).await;
    let r = reader.client.call("projects.profile.get", p.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["profile"]["effective_ceiling_micros"], 500000);
    app.finish().await;
}

#[tokio::test]
async fn the_profile_view_shows_versions_runs_and_the_daily_window() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Shop").await;
    let other = create_project(&mut admin.client, "Other").await;
    let v1 = seed_profile(&app, project, 1).await;
    let v2 = seed_profile(&app, project, 2).await;
    let foreign = seed_profile(&app, other, 1).await;
    let run = seed_run(&app, project, v2, "running").await;
    let p = json!({"project_id": project});

    let r = admin.client.call("projects.profile.get", p.clone()).await;
    r.expect(200);
    let prof = &r.json()["profile"];
    assert_eq!(prof["id"], v2.to_string());
    assert_eq!(prof["version_no"], 2);
    assert_eq!(prof["technologies"][0]["id"], "express");
    assert_eq!(prof["architecture_map"]["nodes"][0]["id"], "m:src");
    assert_eq!(
        prof["model_layer"]["summary"], "<img src=x onerror=alert(1)> An Express API.",
        "model text is returned as stored, for text rendering"
    );
    assert_eq!(prof["last_run"]["id"], run.to_string());
    assert_eq!(prof["last_run"]["status"], "running");
    assert_eq!(prof["last_run"]["cost_spent_micros"], 1234);
    assert!(prof["next_model_run_after"].is_string(), "{prof}");
    assert_eq!(prof["effective_ceiling_micros"], 2_000_000);
    assert_eq!(r.json()["waiting_for"], Value::Null);

    // An older version by id; another project's version is not found on this project.
    let r = admin
        .client
        .call(
            "projects.profile.get",
            json!({"project_id": project, "version_id": v1}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["profile"]["version_no"], 1);
    admin
        .client
        .call(
            "projects.profile.get",
            json!({"project_id": project, "version_id": foreign}),
        )
        .await
        .expect_code(400, "validation_failed");

    let r = admin
        .client
        .call("projects.profile.versions", p.clone())
        .await;
    r.expect(200);
    let list = r.json();
    let nos: Vec<i64> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version_no"].as_i64().unwrap())
        .collect();
    assert_eq!(nos, vec![2, 1]);
    assert_eq!(list[0]["technologies"], 1);

    // Cancel the running run: the request is recorded once, the worker ends the run.
    admin
        .client
        .call("projects.profile.cancel", p.clone())
        .await
        .expect(200);
    let (requested, by): (bool, Option<Uuid>) = sqlx::query_as(
        "SELECT cancel_requested_at IS NOT NULL, cancel_requested_by FROM project_profile_runs \
         WHERE id = $1",
    )
    .bind(run)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert!(requested);
    assert_eq!(by, Some(admin.user_id));
    assert_eq!(app.audit_count("project.profile_cancel").await, 1);
    app.finish().await;
}

#[tokio::test]
async fn waiting_for_follows_readiness_and_the_automatic_scan() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    // Created without a credential: not ready, so no automatic scan is queued.
    let project = create_project(&mut admin.client, "Shop").await;
    let p = json!({"project_id": project});
    assert_eq!(
        app.count("SELECT count(*) FROM jobs WHERE kind = 'project.auto_scan'")
            .await,
        0
    );
    let seq: i32 = sqlx::query_scalar("SELECT readiness_seq FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(seq, 0);

    // Verified public, readiness recorded but the automatic scan not decided yet: first scan.
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now(), \
           readiness_seq = 1 WHERE id = $1",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
    let r = admin.client.call("projects.profile.get", p.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["waiting_for"], "first_scan");

    // Decided (switched off) and no scan: nothing will come by itself.
    sqlx::query(
        "INSERT INTO project_auto_scans (project_id, readiness_seq, outcome) \
         VALUES ($1, 1, 'skipped_disabled')",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
    let r = admin.client.call("projects.profile.get", p.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["waiting_for"], "no_scan");
    app.finish().await;
}
