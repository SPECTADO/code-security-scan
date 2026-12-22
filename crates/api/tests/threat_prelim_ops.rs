//! The preliminary threat model over the WebSocket API (`docs/design/stage2.md` § 36.5, ADR 0050)
//! against a real database, served as `scanner_app`: a member sees the draft made from the
//! profile as the project's threat model (labelled by `origin = profile`, `preliminary_fill`
//! and its `threats`), non-members get `not_found`, only a project admin approves or rejects it,
//! and an approved draft keeps its threats. Needs PostgreSQL (`TEST_DATABASE_URL`).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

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

fn content() -> Value {
    json!({
        "application": {"type": "web application or API", "purpose": "Preliminary description."},
        "assets": [], "trust_boundaries": [], "entry_surfaces": [], "roles": [],
        "attacker_profiles": [], "security_controls": [], "not_a_vulnerability": [],
        "assumptions": [{"id": "as-preliminary", "statement": "Made from the profile."}]
    })
}

/// A rule-made draft, as the worker stores it.
async fn seed_draft(app: &TestApp, project: Uuid) -> Uuid {
    let c = content();
    let hash = app_core::repo::threat_models::content_hash(&c);
    let profile: Uuid = sqlx::query_scalar(
        "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
           detector_version, technologies, stats, architecture_map) \
         VALUES ($1, 1, $2, $3, 2, '[]', '{}', '{}') RETURNING id",
    )
    .bind(project)
    .bind("a".repeat(40))
    .bind("b".repeat(64))
    .fetch_one(&app.pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, threats, profile_version_id, preliminary_fill) \
         VALUES ($1, 1, 'draft', 'profile', $2, $3, $4, $5, 'rules') RETURNING id",
    )
    .bind(project)
    .bind(&c)
    .bind(hash)
    .bind(json!([
        {"id": "t-authz", "title": "Missing or wrong permission checks on requests",
         "cwe": ["CWE-862", "CWE-639"], "rank": 1, "tech": [], "origin": "rule"},
        {"id": "t-m1", "title": "Price manipulation <script>alert(1)</script>",
         "cwe": ["CWE-840"], "rank": 2, "tech": ["express"], "origin": "model"}
    ]))
    .bind(profile)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

struct World {
    app: TestApp,
    admin: Actor,
    resolver: Actor,
    outsider: Actor,
    project: Uuid,
}

async fn world() -> Option<World> {
    let app = TestApp::with(opts()).await?;
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Prelim").await;
    let r = create_user(&mut admin.client, "resolver", "user").await;
    set_member(&mut admin.client, project, r, "resolver").await;
    let o = create_user(&mut admin.client, "outsider", "user").await;
    let resolver = login_user_full(&app, "resolver", r).await;
    let outsider = login_user_full(&app, "outsider", o).await;
    Some(World {
        app,
        admin,
        resolver,
        outsider,
        project,
    })
}

#[tokio::test]
async fn a_member_sees_the_preliminary_draft_and_a_stranger_does_not() {
    let Some(mut w) = world().await else {
        return;
    };
    // No model at all yet.
    w.resolver
        .client
        .call("threat_models.get", json!({"project_id": w.project}))
        .await
        .expect_code(404, "not_found");
    let id = seed_draft(&w.app, w.project).await;
    let r = w
        .resolver
        .client
        .call("threat_models.get", json!({"project_id": w.project}))
        .await;
    r.expect(200);
    let v = r.json();
    assert_eq!(v["id"], id.to_string());
    assert_eq!(v["status"], "draft");
    assert_eq!(v["origin"], "profile");
    assert_eq!(v["preliminary_fill"], "rules");
    assert!(v["profile_version_id"].is_string());
    assert_eq!(v["generated_by_scan_id"], Value::Null);
    assert_eq!(v["threats"].as_array().unwrap().len(), 2);
    assert_eq!(v["threats"][0]["origin"], "rule");
    // Model text is returned as plain data; the API does not interpret it.
    assert_eq!(
        v["threats"][1]["title"],
        "Price manipulation <script>alert(1)</script>"
    );
    let r = w
        .resolver
        .client
        .call("threat_models.versions", json!({"project_id": w.project}))
        .await;
    assert_eq!(r.json()[0]["origin"], "profile");
    assert_eq!(r.json()[0]["status"], "draft");
    // The version can be fetched by id too.
    w.resolver
        .client
        .call(
            "threat_models.get",
            json!({"project_id": w.project, "version_id": id}),
        )
        .await
        .expect(200);
    // A non-member learns nothing.
    for (m, p) in [
        ("threat_models.get", json!({"project_id": w.project})),
        ("threat_models.versions", json!({"project_id": w.project})),
        ("threat_models.approve", json!({"id": id})),
        ("threat_models.reject", json!({"id": id, "note": "no"})),
    ] {
        w.outsider
            .client
            .call(m, p)
            .await
            .expect_code(404, "not_found");
    }
    w.app.finish().await;
}

#[tokio::test]
async fn only_a_project_admin_decides_the_draft_and_an_approved_draft_keeps_its_threats() {
    let Some(mut w) = world().await else {
        return;
    };
    let id = seed_draft(&w.app, w.project).await;
    w.resolver
        .client
        .call("threat_models.approve", json!({"id": id}))
        .await
        .expect_code(403, "forbidden");
    w.resolver
        .client
        .call("threat_models.reject", json!({"id": id, "note": "no"}))
        .await
        .expect_code(403, "forbidden");
    // The draft alone never makes a scan count as judged against a model.
    assert_eq!(
        w.app
            .count("SELECT count(*) FROM threat_model_versions WHERE status = 'approved'")
            .await,
        0
    );
    let r = w
        .admin
        .client
        .call(
            "threat_models.approve",
            json!({"id": id, "note": "good starting point"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "approved");
    assert_eq!(r.json()["origin"], "profile");
    assert_eq!(r.json()["threats"].as_array().unwrap().len(), 2);
    let r = w
        .resolver
        .client
        .call("threat_models.get", json!({"project_id": w.project}))
        .await;
    assert_eq!(r.json()["id"], id.to_string());
    assert_eq!(r.json()["status"], "approved");
    assert_eq!(w.app.audit_count("threat_model.approve").await, 1);
    w.app.finish().await;
}

#[tokio::test]
async fn rejecting_the_draft_needs_a_note_and_leaves_the_project_without_a_model() {
    let Some(mut w) = world().await else {
        return;
    };
    let id = seed_draft(&w.app, w.project).await;
    w.admin
        .client
        .call("threat_models.reject", json!({"id": id, "note": "  "}))
        .await
        .expect_code(400, "validation_failed");
    let r = w
        .admin
        .client
        .call(
            "threat_models.reject",
            json!({"id": id, "note": "not useful"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "rejected");
    w.resolver
        .client
        .call("threat_models.get", json!({"project_id": w.project}))
        .await
        .expect_code(404, "not_found");
    w.app.finish().await;
}
