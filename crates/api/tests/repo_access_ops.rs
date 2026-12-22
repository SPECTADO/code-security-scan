//! Repository access check with the assigned token (`docs/design/stage2.md` § 35.1, ADR 0052)
//! against a real database, served as `scanner_app`: who may start a manual check, its limits
//! counted in the database, who sees which details, readiness and the typed refusal of
//! `scans.start` / `scans.availability`, the resets when the repository, credential or token
//! change, and that the token appears in no answer.
//!
//! No worker runs: the stored result is written directly (the worker writes it in production)
//! and the jobs are only enqueued.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const TOKEN: &str = "github_pat_11APITESTONLY000secretvalue7777";

async fn app() -> Option<TestApp> {
    TestApp::with(Options {
        app_role: true,
        ..Options::default()
    })
    .await
}

fn field_reason(r: &Resp) -> (String, String) {
    let f = &r.json()["error"]["fields"][0];
    (
        f["field"].as_str().unwrap_or_default().to_owned(),
        f["reason"].as_str().unwrap_or_default().to_owned(),
    )
}

async fn create_credential(admin: &mut Client, name: &str) -> Uuid {
    let r = admin
        .call(
            "github_credentials.create",
            json!({"name": name, "token": TOKEN}),
        )
        .await;
    r.expect(200);
    assert!(!r.text().contains(TOKEN));
    r.json()["id"].as_str().unwrap().parse().unwrap()
}

async fn assign(admin: &mut Client, project: Uuid, credential: Option<Uuid>) {
    admin
        .call(
            "projects.update",
            json!({"id": project, "patch": {"github_credential_id": credential}}),
        )
        .await
        .expect(200);
}

/// What the worker stores after a check (`checked_secs_ago` before now).
async fn store_state(
    app: &TestApp,
    project: Uuid,
    state: &str,
    reason: Option<&str>,
    status: Option<i16>,
    checked_secs_ago: i64,
) {
    sqlx::query(
        "UPDATE projects SET repo_access_state = $2, repo_access_reason = $3, \
           repo_access_http_status = $4, \
           repo_access_checked_at = now() - make_interval(secs => $5), \
           repo_access_changed_at = now() WHERE id = $1",
    )
    .bind(project)
    .bind(state)
    .bind(reason)
    .bind(status)
    .bind(checked_secs_ago as f64)
    .execute(&app.pool)
    .await
    .unwrap();
}

async fn jobs(app: &TestApp, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = $1 AND status = 'queued'")
        .bind(kind)
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

async fn clear_jobs(app: &TestApp) {
    sqlx::query("DELETE FROM jobs")
        .execute(&app.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn manual_check_guards_and_limits_are_enforced_in_the_database() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Shop").await;
    let reader_id = create_user(&mut admin.client, "rita", "user").await;
    let resolver_id = create_user(&mut admin.client, "roy", "user").await;
    let stranger_id = create_user(&mut admin.client, "sam", "user").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut reader = login_user_full(&app, "rita", reader_id).await;
    let mut resolver = login_user_full(&app, "roy", resolver_id).await;
    let mut stranger = login_user_full(&app, "sam", stranger_id).await;
    let p = json!({"project_id": project});

    // Without a credential there is nothing to check with.
    let r = resolver
        .client
        .call("projects.repo_access.check", p.clone())
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("github_credential".into(), "required".into())
    );

    let credential = create_credential(&mut admin.client, "ci").await;
    assign(&mut admin.client, project, Some(credential)).await;
    clear_jobs(&app).await;

    // A reader may not start a check; a non-member does not learn the project exists.
    reader
        .client
        .call("projects.repo_access.check", p.clone())
        .await
        .expect_code(403, "forbidden");
    stranger
        .client
        .call("projects.repo_access.check", p.clone())
        .await
        .expect_code(404, "not_found");
    let missing = json!({"project_id": Uuid::new_v4()});
    resolver
        .client
        .call("projects.repo_access.check", missing)
        .await
        .expect_code(404, "not_found");

    // Accepted: a job, a counted row, an audit entry.
    let r = resolver
        .client
        .call("projects.repo_access.check", p.clone())
        .await;
    r.expect(200);
    let body = r.json();
    assert_eq!(body["project_id"], project.to_string());
    assert!(body["job_id"].is_string(), "{body}");
    assert!(body["next_manual_check_at"].is_string());
    assert_eq!(jobs(&app, "github.repo_access").await, 1);
    assert_eq!(app.audit_count("project.repo_access_check").await, 1);

    // A second request within the minute: too_many_requests with the wait; not counted.
    for who in [&mut resolver, &mut admin] {
        let r = who
            .client
            .call("projects.repo_access.check", p.clone())
            .await;
        r.expect_code(429, "too_many_requests");
        let secs = r.json()["error"]["retry_after_seconds"].as_u64().unwrap();
        assert!((1..=60).contains(&secs), "{secs}");
    }
    assert_eq!(
        app.count("SELECT count(*) FROM repo_access_manual_checks")
            .await,
        1,
        "refused requests do not count"
    );

    // The minute passed, but ten accepted checks within the hour: the eleventh is refused
    // until the oldest is an hour old.
    sqlx::query("DELETE FROM repo_access_manual_checks")
        .execute(&app.pool)
        .await
        .unwrap();
    for i in 0..10 {
        sqlx::query(
            "INSERT INTO repo_access_manual_checks (project_id, requested_at) \
             VALUES ($1, now() - make_interval(mins => $2))",
        )
        .bind(project)
        .bind(50 - i * 5)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    let r = resolver
        .client
        .call("projects.repo_access.check", p.clone())
        .await;
    r.expect_code(429, "too_many_requests");
    let secs = r.json()["error"]["retry_after_seconds"].as_u64().unwrap();
    assert!((540..=600).contains(&secs), "{secs}");
    // The project view tells members when the next check is admitted.
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert!(r.json()["repo_access"]["next_manual_check_at"].is_string());
    assert_eq!(r.json()["repo_access"]["may_check"], false);

    // Nine within the hour: admitted again; a check already queued gives job_id null.
    sqlx::query(
        "DELETE FROM repo_access_manual_checks WHERE requested_at = \
           (SELECT min(requested_at) FROM repo_access_manual_checks)",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let r = resolver
        .client
        .call("projects.repo_access.check", p.clone())
        .await;
    r.expect(200);
    assert_eq!(r.json()["job_id"], Value::Null);
    assert_eq!(jobs(&app, "github.repo_access").await, 1);
    app.finish().await;
}

#[tokio::test]
async fn members_see_the_state_only_admins_see_the_credential_and_no_one_the_token() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Shop").await;
    let reader_id = create_user(&mut admin.client, "rita", "user").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    let mut reader = login_user_full(&app, "rita", reader_id).await;

    // No credential: no access block in the view.
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert_eq!(r.json()["repo_access"], Value::Null);

    clear_jobs(&app).await;
    let credential = create_credential(&mut admin.client, "ci").await;
    assert_eq!(
        jobs(&app, "github.credential_check").await,
        1,
        "token checked on create"
    );
    assign(&mut admin.client, project, Some(credential)).await;
    assert_eq!(
        jobs(&app, "github.repo_access").await,
        1,
        "access checked on assign"
    );

    // Unchecked: ready (the worker checks before the clone), nothing failing yet.
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    let v = r.json();
    assert_eq!(v["scan_ready"], true);
    assert_eq!(v["repo_access"]["state"], "unchecked");
    assert_eq!(v["repo_access"]["admin"], Value::Null);

    // Waiting for the organisation's approval.
    store_state(
        &app,
        project,
        "repo_not_visible",
        Some("missing_permission_or_approval"),
        Some(404),
        30,
    )
    .await;
    sqlx::query("UPDATE github_credentials SET reported_expires_at = now() + interval '3 days'")
        .execute(&app.pool)
        .await
        .unwrap();
    let mut answers = String::new();
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    answers.push_str(&r.text());
    let v = r.json();
    assert_eq!(v["scan_ready"], false);
    assert_eq!(v["github_credential"], Value::Null);
    assert_eq!(v["repo_access"]["state"], "repo_not_visible");
    assert_eq!(v["repo_access"]["reason"], "missing_permission_or_approval");
    assert!(v["repo_access"]["checked_at"].is_string());
    assert_eq!(
        v["repo_access"]["admin"],
        Value::Null,
        "members never see token details"
    );
    assert!(
        !r.text().contains("\"ci\""),
        "members never see the credential name"
    );
    let r = reader.client.call("projects.list", json!({})).await;
    answers.push_str(&r.text());
    assert_eq!(r.json()["items"][0]["repo_access"]["admin"], Value::Null);

    let r = admin
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    answers.push_str(&r.text());
    let a = &r.json()["repo_access"]["admin"];
    assert_eq!(a["credential"]["name"], "ci");
    assert_eq!(a["http_status"], 404);
    assert!(a["token_expires_at"].is_string());
    assert_eq!(a["expiry_warning"], true);
    assert_eq!(r.json()["repo_access"]["may_check"], true);

    let r = admin
        .client
        .call("github_credentials.get", json!({"id": credential}))
        .await;
    answers.push_str(&r.text());
    let c = r.json();
    assert!(c["reported_expires_at"].is_string());
    assert_eq!(c["expiry_warning"], true);
    assert_eq!(c["failing_projects"][0]["project_id"], project.to_string());
    assert_eq!(c["failing_projects"][0]["state"], "repo_not_visible");
    let r = admin
        .client
        .call("github_credentials.list", json!({}))
        .await;
    answers.push_str(&r.text());
    assert_eq!(r.json()[0]["failing_projects"].as_array().unwrap().len(), 1);
    reader
        .client
        .call("github_credentials.get", json!({"id": credential}))
        .await
        .expect_code(403, "forbidden");
    assert!(!answers.contains(TOKEN) && !answers.contains("secretvalue"));

    // A new token: every project of the credential goes back to unchecked, the reported expiry
    // is forgotten and the token is checked again.
    clear_jobs(&app).await;
    let r = admin
        .client
        .call(
            "github_credentials.update",
            json!({"id": credential, "patch": {"token": "github_pat_11APITESTONLY000secretvalue8888"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["reported_expires_at"], Value::Null);
    assert_eq!(r.json()["failing_projects"], json!([]));
    assert_eq!(jobs(&app, "github.credential_check").await, 1);
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert_eq!(r.json()["repo_access"]["state"], "unchecked");
    assert_eq!(r.json()["scan_ready"], true);

    // A changed repository resets the result too and queues a check.
    store_state(&app, project, "token_invalid", None, Some(401), 30).await;
    clear_jobs(&app).await;
    admin
        .client
        .call(
            "projects.update",
            json!({"id": project, "patch": {"repo_url": "https://github.com/acme/renamed"}}),
        )
        .await
        .expect(200);
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert_eq!(r.json()["repo_access"]["state"], "unchecked");
    assert_eq!(jobs(&app, "github.repo_access").await, 1);

    // Unassigning the credential: no access result at all.
    assign(&mut admin.client, project, None).await;
    let r = reader
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert_eq!(r.json()["repo_access"], Value::Null);
    app.finish().await;
}

#[tokio::test]
async fn a_failing_access_check_refuses_scans_with_its_typed_reason() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Shop").await;
    let resolver_id = create_user(&mut admin.client, "roy", "user").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut resolver = login_user_full(&app, "roy", resolver_id).await;
    let credential = create_credential(&mut admin.client, "ci").await;
    assign(&mut admin.client, project, Some(credential)).await;
    let p = json!({"project_id": project});

    // Recently found not visible: refused, no re-check yet.
    store_state(
        &app,
        project,
        "repo_not_visible",
        Some("sso_required"),
        Some(404),
        30,
    )
    .await;
    clear_jobs(&app).await;
    let r = resolver.client.call("scans.start", p.clone()).await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "repository_not_accessible".into())
    );
    assert_eq!(jobs(&app, "github.repo_access").await, 0);
    let r = resolver.client.call("scans.availability", p.clone()).await;
    r.expect(200);
    for k in r.json()["kinds"].as_array().unwrap() {
        assert_eq!(k["available"], false);
        assert_eq!(k["reason"], "repository_not_accessible", "{k}");
    }

    // The failure is older than REPO_ACCESS_RECHECK_SECS: still refused, and a fresh check is
    // queued (committed although the start is refused).
    store_state(
        &app,
        project,
        "token_invalid",
        Some("token_expired"),
        Some(401),
        700,
    )
    .await;
    let r = resolver.client.call("scans.start", p.clone()).await;
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "repository_not_accessible".into())
    );
    assert_eq!(jobs(&app, "github.repo_access").await, 1);

    // Rate limited or unreachable do not block: the start passes the repository check (it then
    // stops at the models, none being configured here).
    for state in ["rate_limited", "unreachable", "ok"] {
        store_state(&app, project, state, None, None, 30).await;
        let r = resolver.client.call("scans.start", p.clone()).await;
        let (field, _) = field_reason(&r);
        assert_ne!(field, "repository", "{state}: {}", r.text());
    }
    app.finish().await;
}

#[tokio::test]
async fn a_public_repository_without_a_token_stays_ready() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Open").await;
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() \
         WHERE id = $1",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
    let r = admin
        .client
        .call("projects.get", json!({"id": project}))
        .await;
    assert_eq!(r.json()["scan_ready"], true);
    assert_eq!(r.json()["repo_access"], Value::Null);
    let r = admin
        .client
        .call("scans.availability", json!({"project_id": project}))
        .await;
    for k in r.json()["kinds"].as_array().unwrap() {
        assert_ne!(k["reason"], "repository_not_accessible", "{k}");
        assert_ne!(k["reason"], "project_not_ready", "{k}");
    }
    app.finish().await;
}
