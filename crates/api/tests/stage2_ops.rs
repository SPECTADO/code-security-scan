//! Behaviour of the stage-2 operations (`docs/design/stage2.md` § 21, § 29 WP8): the LISTEN
//! bridge (worker events reach browsers, malformed payloads are dropped, own events are
//! delivered once, a lost connection sends `events.lagged`), the repository-access refusal and
//! the visibility re-check of `scans.start` / `findings.reverify`, the D10 daily caps (admins not
//! capped), connector key clearing, registry token rules, schedule validation and withdrawing a
//! severity proposal by its author only. Needs PostgreSQL (`TEST_DATABASE_URL`).

mod support;

use std::time::Duration;

use futures_util::SinkExt;
use serde_json::{Value, json};
use support::*;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// --- raw sockets for events ---

async fn open(app: &TestApp, client: &Client) -> Ws {
    let mut ws = ws_connect(
        app.addr,
        client.cookie.as_deref(),
        Some(ORIGIN),
        Some("css.v1"),
        None,
    )
    .await
    .expect("handshake");
    let hello = ws_next(&mut ws).await.unwrap();
    assert_eq!(hello["type"], "hello", "{hello}");
    ws
}

async fn request(ws: &mut Ws, id: &str, method: &str, params: Value) -> Value {
    let frame = json!({"type":"request","id":id,"method":method,"params":params});
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    loop {
        let m = ws_next(ws).await.expect("socket open");
        if m["type"] == "response" && m["id"] == id {
            return m;
        }
    }
}

async fn subscribe(ws: &mut Ws, topic: &str) {
    let r = request(
        ws,
        &format!("sub-{}", topic.replace(':', "-")),
        "events.subscribe",
        json!({"topic": topic}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
}

/// Next `event` frame (responses are skipped).
async fn next_event(ws: &mut Ws) -> Value {
    loop {
        let m = ws_next(ws).await.expect("socket open");
        if m["type"] == "event" {
            return m;
        }
    }
}

/// Asserts that no event is queued: a ping is answered first.
async fn nothing_pending(ws: &mut Ws, nonce: &str) {
    let frame =
        json!({"type":"request","id":nonce,"method":"system.ping","params":{"nonce":nonce}});
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    let m = ws_next(ws).await.unwrap();
    assert_eq!(
        m["type"], "response",
        "unexpected message before the pong: {m}"
    );
}

async fn wait_listening(app: &TestApp) {
    for _ in 0..100 {
        if app.state.listener_ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the LISTEN bridge did not connect");
}

/// A `pg_notify` from outside this replica (as the worker sends it).
async fn notify_raw(app: &TestApp, payload: &str) {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(app_core::events::CHANNEL)
        .bind(payload)
        .execute(&app.pool)
        .await
        .unwrap();
}

async fn worker_publish(app: &TestApp, name: &str, project: Option<Uuid>, data: Value) {
    let mut conn = app.pool.acquire().await.unwrap();
    app_core::events::publish(&mut conn, name, project, data)
        .await
        .unwrap();
}

// --- fixtures ---

async fn insert_finding(app: &TestApp, project: Uuid, number: i32) -> Uuid {
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status) \
         VALUES ($1, 'manual', 'main', 1000000, 'completed') RETURNING id",
    )
    .bind(project)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, file_path, \
           context_unit_refs, outcome, level, severity, computed_severity, severity_rule_version, \
           code_context_fingerprint, title, first_seen_scan_id, last_seen_scan_id) \
         VALUES ($1, $2, md5(random()::text), 'injection', 'CWE-89', 'sql_injection', \
           'src/db.ts', '{}', 'exploitable', 'critic', 'high', 'high', 1, $3, 'SQL injection', $4, $4) \
         RETURNING id",
    )
    .bind(project)
    .bind(number)
    .bind(H64)
    .bind(scan)
    .fetch_one(&app.pool)
    .await
    .unwrap()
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

async fn finish_scans(app: &TestApp, project: Uuid) {
    sqlx::query(
        "UPDATE scans SET status = 'completed', finished_at = now() \
         WHERE project_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
}

/// A priced, tool-capable model configured for every group but `decision`.
async fn configure_models(admin: &mut Client) {
    configure_groups(
        admin,
        &[
            "mapping",
            "planner",
            "first_pass",
            "hunters",
            "critic",
            "reporter",
            "test_writer",
        ],
    )
    .await;
}

/// The same model configured for `groups` only.
async fn configure_groups(admin: &mut Client, groups: &[&str]) {
    // One connector per call (names are unique); "main" for the full set.
    let name = if groups.len() == 7 {
        "main".to_owned()
    } else {
        format!("only-{}", groups.join("-"))
    };
    let r = admin
        .call(
            "llm_connectors.create",
            json!({"name": name, "kind": "openai_compat", "base_url": "https://llm.example.com/v1",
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

fn opts() -> Options {
    Options {
        ws: app_core::config::WsLimits {
            rate_per_sec: 10_000,
            rate_burst: 10_000,
            ..Default::default()
        },
        // Every stage-2 operation runs with the production grants (§ 3.9).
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

// --- tests ---

#[tokio::test]
async fn scans_start_checks_repository_access_models_and_the_daily_cap() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let project = create_project(&mut admin.client, "Capped").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;

    // ADR 0039: no credential and visibility unknown -> refused, and a fresh check is queued.
    sqlx::query("DELETE FROM jobs WHERE kind = 'github.repo_visibility'")
        .execute(&app.pool)
        .await
        .unwrap();
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "credential_required".into())
    );
    assert_eq!(
        app.count("SELECT count(*) FROM jobs WHERE kind = 'github.repo_visibility'")
            .await,
        1,
        "the refusal must not roll the visibility check back"
    );
    // Verified private: refused too, without another check.
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'private_or_missing', \
           repo_visibility_checked_at = now() WHERE id = $1",
    )
    .bind(project)
    .execute(&app.pool)
    .await
    .unwrap();
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "credential_required".into())
    );
    assert_eq!(
        app.count("SELECT count(*) FROM jobs WHERE kind = 'github.repo_visibility'")
            .await,
        1
    );

    // Public, but no LLM provider configured at all (ADR 0043).
    make_public(&app, project).await;
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r), ("models".into(), "no_connector".into()));

    configure_models(&mut admin.client).await;
    admin
        .client
        .call("scan_settings.put", json!({"manual_scans_per_day": 2}))
        .await
        .expect(200);
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect(200);
    let scan = r.json();
    assert_eq!(scan["status"], "queued");
    assert_eq!(scan["trigger"], "manual");
    assert_eq!(scan["requested_by"]["username"], "resolver");
    assert!(
        scan["config_snapshot"]["settings"]
            .get("install_command")
            .is_none(),
        "admin-only settings are not shown to a resolver"
    );
    assert_eq!(app.audit_count("scan.start").await, 1);
    assert_eq!(
        app.count("SELECT count(*) FROM jobs WHERE kind = 'scan.source'")
            .await,
        1
    );
    // One active scan per project.
    resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await
        .expect_code(409, "conflict");
    finish_scans(&app, project).await;
    resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await
        .expect(200);
    finish_scans(&app, project).await;
    // D10: the third manual scan of the day is refused for a resolver ...
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect_code(429, "too_many_requests");
    // ... but admins are not capped.
    let r = admin
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect(200);
    let admin_scan = r.json()["id"].as_str().unwrap().to_owned();

    // A resolver may cancel; an ended scan cannot be cancelled again.
    let r = resolver
        .client
        .call("scans.cancel", json!({"id": admin_scan}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["cancel_requested_by"]["username"], "resolver");
    assert_eq!(app.audit_count("scan.cancel").await, 1);
    finish_scans(&app, project).await;
    resolver
        .client
        .call("scans.cancel", json!({"id": admin_scan}))
        .await
        .expect_code(409, "conflict");
    // The list shows both scans, newest first.
    let r = resolver
        .client
        .call("scans.list", json!({"project_id": project}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 3);
    assert_eq!(r.json()["items"][0]["id"], admin_scan.as_str());
    app.finish().await;
}

/// ADR 0040: `scans.start {kind}` and schedules take the scan type; a quick scan needs only the
/// critic and reporter models, counts toward the manual-scan cap and cannot run beside a full
/// scan; `reverify` is refused as a type.
#[tokio::test]
async fn quick_scans_take_the_type_check_their_models_and_share_the_cap() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let project = create_project(&mut admin.client, "Quick").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    make_public(&app, project).await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let start = |kind: &'static str| json!({"project_id": project, "kind": kind});

    let r = resolver.client.call("scans.start", start("reverify")).await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r), ("kind".into(), "not_allowed".into()));
    // An unknown type is a malformed request.
    let r = resolver.client.call("scans.start", start("thorough")).await;
    r.expect_code(400, "bad_request");

    // Only the critic: a quick scan still needs the reporter, named in the message.
    configure_groups(&mut admin.client, &["critic"]).await;
    let r = resolver.client.call("scans.start", start("quick")).await;
    r.expect_code(400, "validation_failed");
    assert_eq!(
        field_reason(&r),
        ("models".into(), "no_usable_models".into())
    );
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("reporter"),
        "{}",
        r.json()
    );
    // Critic and reporter: enough for a quick scan, not for a full one (no hunters).
    configure_groups(&mut admin.client, &["reporter"]).await;
    let r = resolver.client.call("scans.start", start("full")).await;
    assert_eq!(
        field_reason(&r),
        ("models".into(), "no_usable_models".into())
    );
    let r = resolver
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    assert_eq!(
        field_reason(&r),
        ("models".into(), "no_usable_models".into())
    );
    admin
        .client
        .call("scan_settings.put", json!({"manual_scans_per_day": 2}))
        .await
        .expect(200);
    let r = resolver.client.call("scans.start", start("quick")).await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "quick");
    assert_eq!(r.json()["trigger"], "manual");
    let audit: String = sqlx::query_scalar(
        "SELECT summary->>'kind' FROM audit_log WHERE action = 'scan.start' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(audit, "quick");
    // One active full or quick scan per project.
    resolver
        .client
        .call("scans.start", start("quick"))
        .await
        .expect_code(409, "conflict");
    configure_models(&mut admin.client).await;
    resolver
        .client
        .call("scans.start", start("full"))
        .await
        .expect_code(409, "conflict");
    finish_scans(&app, project).await;
    // The full scan is the second manual scan of the day; a third of either type is refused.
    resolver
        .client
        .call("scans.start", start("full"))
        .await
        .expect(200);
    finish_scans(&app, project).await;
    resolver
        .client
        .call("scans.start", start("quick"))
        .await
        .expect_code(429, "too_many_requests");

    // Schedules choose the type; an update without it keeps the type.
    let c = &mut admin.client;
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 3 * * *", "enabled": true, "kind": "quick"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "quick");
    let id = r.json()["id"].as_str().unwrap().to_owned();
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "id": id, "cron": "0 4 * * *", "enabled": true}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "quick");
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 5 * * *", "enabled": true, "kind": "reverify"}),
        )
        .await;
    assert_eq!(field_reason(&r), ("kind".into(), "not_allowed".into()));
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 5 * * *", "enabled": true}),
        )
        .await;
    assert_eq!(r.json()["kind"], "full");
    app.finish().await;
}

#[tokio::test]
async fn reverify_is_capped_per_day_and_records_the_request() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let project = create_project(&mut admin.client, "Reverify").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let finding = insert_finding(&app, project, 1).await;

    // Same repository-access rule as scans.start.
    let r = resolver
        .client
        .call("findings.reverify", json!({"id": finding}))
        .await;
    assert_eq!(
        field_reason(&r),
        ("repository".into(), "credential_required".into())
    );

    make_public(&app, project).await;
    configure_models(&mut admin.client).await;
    admin
        .client
        .call(
            "scan_settings.put",
            json!({"reverify_per_day": 2, "reverify_ceiling_micros": 500000}),
        )
        .await
        .expect(200);
    let r = resolver
        .client
        .call(
            "findings.reverify",
            json!({"id": finding, "note": "fixed in a1b2c3"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "reverify");
    assert_eq!(r.json()["target_finding_id"], finding.to_string());
    assert_eq!(r.json()["budget"]["cost_ceiling_micros"], 500000);
    assert_eq!(app.audit_count("finding.reverify").await, 1);
    assert_eq!(
        app.count("SELECT count(*) FROM finding_events WHERE kind = 'reverify_requested'")
            .await,
        1
    );
    resolver
        .client
        .call("findings.reverify", json!({"id": finding}))
        .await
        .expect_code(409, "conflict");
    finish_scans(&app, project).await;
    resolver
        .client
        .call("findings.reverify", json!({"id": finding}))
        .await
        .expect(200);
    finish_scans(&app, project).await;
    resolver
        .client
        .call("findings.reverify", json!({"id": finding}))
        .await
        .expect_code(429, "too_many_requests");
    admin
        .client
        .call("findings.reverify", json!({"id": finding}))
        .await
        .expect(200);
    app.finish().await;
}

/// D10 (§ 21.1): the daily cap is counted and the scan inserted under one per-project lock, so
/// concurrent re-verifications of different findings never pass the cap together.
#[tokio::test]
async fn concurrent_reverifications_never_exceed_the_daily_cap() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "racer", "user").await;
    let project = create_project(&mut admin.client, "Race").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let first = login_user_full(&app, "racer", resolver_id).await;
    make_public(&app, project).await;
    configure_models(&mut admin.client).await;
    admin
        .client
        .call("scan_settings.put", json!({"reverify_per_day": 2}))
        .await
        .expect(200);
    const N: i32 = 6;
    let mut clients = vec![first.client];
    for _ in 1..N {
        let mut c = app.client();
        let r = c
            .post(
                "/auth/login",
                json!({ "username": "racer", "password": PASSWORD }),
            )
            .await;
        r.expect(200);
        assert_eq!(r.json()["status"], "full");
        clients.push(c);
    }
    let mut findings = Vec::new();
    for n in 1..=N {
        findings.push(insert_finding(&app, project, n).await);
    }
    // Open every socket first, so the calls below really overlap.
    for c in &mut clients {
        c.call("scans.list", json!({"project_id": project}))
            .await
            .expect(200);
    }
    let calls = clients
        .into_iter()
        .zip(findings)
        .map(
            |(mut c, f)| async move { c.call("findings.reverify", json!({"id": f})).await.status },
        );
    let statuses = futures_util::future::join_all(calls).await;
    let ok = statuses.iter().filter(|s| **s == 200).count();
    let capped = statuses.iter().filter(|s| **s == 429).count();
    assert_eq!((ok, capped), (2, 4), "{statuses:?}");
    assert_eq!(
        app.count("SELECT count(*) FROM scans WHERE kind = 'reverify'")
            .await,
        2
    );
    app.finish().await;
}

#[tokio::test]
async fn a_connector_base_url_change_clears_the_key() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let c = &mut admin.client;
    let r = c
        .call(
            "llm_connectors.create",
            json!({"name": "main", "kind": "openai_compat", "base_url": "https://llm.example.com/v1",
                   "key": "sk-secret-abcdWXYZ", "enabled": true}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["key_hint"], "WXYZ");
    assert!(!r.text().contains("sk-secret"), "the key is never returned");
    let id = r.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        app.count("SELECT count(*) FROM secrets WHERE purpose = 'llm_api_key'")
            .await,
        1
    );
    // A rename keeps the key.
    let r = c
        .call(
            "llm_connectors.update",
            json!({"id": id, "patch": {"name": "renamed"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["key_hint"], "WXYZ");
    // A new endpoint never receives the stored key.
    let r = c
        .call(
            "llm_connectors.update",
            json!({"id": id, "patch": {"base_url": "https://other.example.com/v1"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["key_hint"], Value::Null);
    assert_eq!(
        app.count("SELECT count(*) FROM secrets WHERE purpose = 'llm_api_key'")
            .await,
        0
    );
    // A new endpoint with a new key in the same call keeps the new key.
    let r = c
        .call(
            "llm_connectors.update",
            json!({"id": id, "patch": {"base_url": "https://third.example.com/v1", "key": "sk-new-0000ABCD"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["key_hint"], "ABCD");
    // Private addresses need the switch; SSRF validation applies to updates too.
    let r = c
        .call(
            "llm_connectors.update",
            json!({"id": id, "patch": {"base_url": "http://10.0.0.5:11434"}}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    // No key text in audit entries.
    assert_eq!(
        app.count("SELECT count(*) FROM audit_log WHERE summary::text LIKE '%sk-%'")
            .await,
        0
    );
    assert_eq!(app.audit_count("llm_connector.update").await, 3);
    app.finish().await;
}

#[tokio::test]
async fn registry_tokens_are_write_only_and_never_follow_a_changed_address() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Registries").await;
    let c = &mut admin.client;
    let r = c
        .call(
            "projects.registries.put",
            json!({"project_id": project, "kind": "npm", "url": "https://npm.acme.example/",
                   "scope": "@acme", "token": "npm_secrettoken1234"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["token_hint"], "1234");
    assert_eq!(r.json()["url"], "https://npm.acme.example");
    assert!(!r.text().contains("secrettoken"));
    let id = r.json()["id"].as_str().unwrap().to_owned();
    // Same address, token absent: kept.
    let r = c
        .call(
            "projects.registries.put",
            json!({"project_id": project, "id": id, "kind": "npm", "url": "https://npm.acme.example",
                   "scope": "@acme"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["token_hint"], "1234");
    // Changed address: the token is cleared.
    let r = c
        .call(
            "projects.registries.put",
            json!({"project_id": project, "id": id, "kind": "npm", "url": "https://npm.other.example",
                   "scope": "@acme"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["token_hint"], Value::Null);
    assert_eq!(
        app.count("SELECT count(*) FROM secrets WHERE purpose = 'registry_token'")
            .await,
        0
    );
    // Private hosts and plain http are refused; go_proxy needs a module pattern.
    for (url, kind, scope) in [
        ("http://npm.acme.example", "npm", json!(null)),
        ("https://10.1.2.3", "npm", json!(null)),
        ("https://proxy.acme.example", "go_proxy", json!(null)),
    ] {
        c.call(
            "projects.registries.put",
            json!({"project_id": project, "kind": kind, "url": url, "scope": scope}),
        )
        .await
        .expect_code(400, "validation_failed");
    }
    let r = c
        .call("projects.registries.list", json!({"project_id": project}))
        .await;
    r.expect(200);
    assert_eq!(r.json().as_array().unwrap().len(), 1);
    c.call("projects.registries.delete", json!({"id": id}))
        .await
        .expect(200);
    assert_eq!(app.audit_count("project.registry.create").await, 1);
    assert_eq!(app.audit_count("project.registry.update").await, 2);
    assert_eq!(app.audit_count("project.registry.delete").await, 1);
    assert_eq!(
        app.count("SELECT count(*) FROM audit_log WHERE summary::text LIKE '%secrettoken%'")
            .await,
        0
    );
    app.finish().await;
}

#[tokio::test]
async fn schedules_are_validated_and_preview_their_next_runs() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Scheduled").await;
    let c = &mut admin.client;
    for (cron, tz, field, reason) in [
        ("*/5 * * * *", "UTC", "cron", "too_frequent"),
        ("0 0 3 * * *", "UTC", "cron", "invalid_format"),
        ("@daily", "UTC", "cron", "invalid_format"),
        ("0 3 * * *", "Mars/Olympus", "time_zone", "invalid_format"),
    ] {
        let r = c
            .call(
                "projects.schedules.put",
                json!({"project_id": project, "cron": cron, "time_zone": tz, "enabled": true}),
            )
            .await;
        r.expect_code(400, "validation_failed");
        assert_eq!(
            field_reason(&r),
            (field.into(), reason.into()),
            "{cron} {tz}"
        );
    }
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 3 * * 1-5", "time_zone": "Europe/Prague", "enabled": true}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["next_runs"].as_array().unwrap().len(), 5);
    assert!(r.json()["next_run_at"].is_string());
    assert_eq!(app.audit_count("scan_schedule.create").await, 1);
    for i in 1..20 {
        c.call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": format!("{i} 4 * * *"), "enabled": false}),
        )
        .await
        .expect(200);
    }
    let r = c
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 5 * * *", "enabled": true}),
        )
        .await;
    assert_eq!(field_reason(&r), ("schedules".into(), "too_many".into()));
    app.finish().await;
}

#[tokio::test]
async fn only_the_author_withdraws_a_severity_proposal() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let a_id = create_user(&mut admin.client, "alice", "user").await;
    let b_id = create_user(&mut admin.client, "bob", "user").await;
    let project = create_project(&mut admin.client, "Severity").await;
    set_member(&mut admin.client, project, a_id, "resolver").await;
    set_member(&mut admin.client, project, b_id, "resolver").await;
    let mut alice = login_user_full(&app, "alice", a_id).await;
    let mut bob = login_user_full(&app, "bob", b_id).await;
    let finding = insert_finding(&app, project, 1).await;
    let r = alice
        .client
        .call(
            "findings.severity.propose",
            json!({"id": finding, "severity": "low", "reason": "internal admin tool only"}),
        )
        .await;
    r.expect(200);
    let request = r.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["requested_by"]["username"], "alice");
    bob.client
        .call("findings.severity.withdraw", json!({"id": request}))
        .await
        .expect_code(403, "forbidden");
    admin
        .client
        .call("findings.severity.withdraw", json!({"id": request}))
        .await
        .expect_code(403, "forbidden");
    let r = alice
        .client
        .call("findings.severity.withdraw", json!({"id": request}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "withdrawn");
    assert_eq!(app.audit_count("finding.severity_withdraw").await, 1);
    // A decided request cannot be withdrawn or decided again.
    alice
        .client
        .call("findings.severity.withdraw", json!({"id": request}))
        .await
        .expect_code(409, "conflict");
    admin
        .client
        .call(
            "findings.severity.decide",
            json!({"request_id": request, "approve": true}),
        )
        .await
        .expect_code(409, "conflict");
    app.finish().await;
}

#[tokio::test]
async fn worker_events_reach_the_subscribed_members_only() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let project = create_project(&mut admin.client, "Events").await;
    let other = create_project(&mut admin.client, "Elsewhere").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    let reader = login_user_full(&app, "reader", reader_id).await;
    let mut ws_reader = open(&app, &reader.client).await;
    subscribe(&mut ws_reader, &format!("project:{project}")).await;
    let mut ws_admin = open(&app, &admin.client).await;
    subscribe(&mut ws_admin, "admin").await;
    wait_listening(&app).await;

    // Dropped: not JSON, an unknown event, an extra key, an audience smuggled in the payload.
    let id = Uuid::new_v4();
    notify_raw(&app, "not json").await;
    notify_raw(
        &app,
        &json!({"event": "user.deleted", "event_id": id, "project_id": project}).to_string(),
    )
    .await;
    notify_raw(
        &app,
        &json!({"event": "project.repo_visibility.updated", "event_id": id, "project_id": project,
                "audience": "everyone"})
        .to_string(),
    )
    .await;
    // An event of another project and an admin event: not for the reader.
    worker_publish(
        &app,
        "project.repo_visibility.updated",
        Some(other),
        json!({}),
    )
    .await;
    let connector = Uuid::new_v4();
    worker_publish(
        &app,
        "llm_connector.tested",
        None,
        json!({"connector_id": connector}),
    )
    .await;
    // ADR 0036: the worker's visibility result reaches the browser.
    worker_publish(
        &app,
        "project.repo_visibility.updated",
        Some(project),
        json!({}),
    )
    .await;

    let ev = next_event(&mut ws_reader).await;
    assert_eq!(ev["event"], "project.repo_visibility.updated", "{ev}");
    assert_eq!(ev["topic"], format!("project:{project}"));
    assert_eq!(ev["data"], json!({"project_id": project.to_string()}));
    nothing_pending(&mut ws_reader, "after-visibility").await;

    let ev = next_event(&mut ws_admin).await;
    assert_eq!(ev["event"], "llm_connector.tested", "{ev}");
    assert_eq!(ev["topic"], "admin");
    assert_eq!(ev["data"]["connector_id"], connector.to_string());
    app.finish().await;
}

#[tokio::test]
async fn own_events_are_delivered_once() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let project = create_project(&mut admin.client, "Once").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    let reader = login_user_full(&app, "reader", reader_id).await;
    let mut ws = open(&app, &reader.client).await;
    subscribe(&mut ws, &format!("project:{project}")).await;
    wait_listening(&app).await;
    let r = admin
        .client
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 3 * * *", "enabled": true}),
        )
        .await;
    r.expect(200);
    let ev = next_event(&mut ws).await;
    assert_eq!(ev["event"], "project.schedule.updated", "{ev}");
    assert_eq!(ev["data"]["schedule_id"], r.json()["id"]);
    // The pg_notify echo arrives at this replica's listener too; it must be dropped.
    tokio::time::sleep(Duration::from_millis(500)).await;
    nothing_pending(&mut ws, "after-echo").await;
    app.finish().await;
}

#[tokio::test]
async fn a_lost_listen_connection_sends_events_lagged() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let admin = setup_admin(&app).await;
    let mut ws = open(&app, &admin.client).await;
    wait_listening(&app).await;
    let killed: i64 = sqlx::query_scalar(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity \
         WHERE datname = current_database() AND query ILIKE 'LISTEN%'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(killed, 1, "exactly one LISTEN connection per replica");
    let ev = next_event(&mut ws).await;
    assert_eq!(ev["event"], "events.lagged", "{ev}");
    assert!(ev.get("topic").is_none_or(Value::is_null), "{ev}");
    // Delivery works again after the reconnect.
    wait_listening(&app).await;
    subscribe(&mut ws, "admin").await;
    worker_publish(&app, "scan_settings.updated", None, json!({})).await;
    let ev = next_event(&mut ws).await;
    assert_eq!(ev["event"], "scan_settings.updated", "{ev}");
    app.finish().await;
}

#[tokio::test]
async fn finding_lifecycle_assignment_and_review() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let project = create_project(&mut admin.client, "Lifecycle").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let finding = insert_finding(&app, project, 1).await;
    let c = &mut resolver.client;

    // `fixed` is never set by hand; a false positive needs a reason.
    c.call(
        "findings.set_state",
        json!({"id": finding, "state": "fixed"}),
    )
    .await
    .expect_code(400, "validation_failed");
    let r = c
        .call(
            "findings.set_state",
            json!({"id": finding, "state": "false_positive"}),
        )
        .await;
    assert!(r.status >= 400, "{}", r.text());
    let r = c
        .call(
            "findings.set_state",
            json!({"id": finding, "state": "accepted_risk", "reason": "internal network only",
                   "review_date": "2027-06-30"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["state"], "accepted_risk");
    assert_eq!(r.json()["review_date"], "2027-06-30");
    assert_eq!(r.json()["state_changed_by"]["username"], "resolver");
    assert_eq!(app.audit_count("finding.state_change").await, 1);

    // Assignee: a member or an admin, never an outsider.
    c.call(
        "findings.assign",
        json!({"id": finding, "assignee_id": outsider_id}),
    )
    .await
    .expect_code(400, "validation_failed");
    let r = c
        .call(
            "findings.assign",
            json!({"id": finding, "assignee_id": resolver_id}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["assignee"]["username"], "resolver");
    assert_eq!(
        app.count("SELECT count(*) FROM finding_events WHERE kind = 'assigned' AND actor_user_id IS NOT NULL")
            .await,
        1
    );
    let r = c
        .call(
            "findings.list",
            json!({"project_id": project, "assignee_id": resolver_id}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["total"], 1);
    let r = c.call("findings.history", json!({"id": finding})).await;
    r.expect(200);
    assert!(r.json()["items"].as_array().unwrap().len() >= 2);
    c.call(
        "findings.comments.create",
        json!({"id": finding, "body": "looked at it"}),
    )
    .await
    .expect(200);
    let r = c
        .call("findings.comments.list", json!({"id": finding}))
        .await;
    assert_eq!(r.json()[0]["author"]["username"], "resolver");

    // Review resolution only on a finding that needs review.
    c.call(
        "findings.resolve_review",
        json!({"id": finding, "action": "confirm"}),
    )
    .await
    .expect_code(409, "conflict");
    let review = insert_finding(&app, project, 2).await;
    sqlx::query(
        "UPDATE findings SET outcome = 'needs_review', needs_review_reason = 'critic_undecided' \
         WHERE id = $1",
    )
    .bind(review)
    .execute(&app.pool)
    .await
    .unwrap();
    let r = c
        .call(
            "findings.resolve_review",
            json!({"id": review, "action": "confirm", "note": "reproduced"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["outcome"], "exploitable");
    assert_eq!(r.json()["state"], "confirmed");
    assert_eq!(app.audit_count("finding.resolve_review").await, 1);
    app.finish().await;
}

#[tokio::test]
async fn threat_model_edit_and_change_requests() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let project = create_project(&mut admin.client, "Threats").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let finding = insert_finding(&app, project, 1).await;
    let content = json!({
        "application": {"type": "web api", "purpose": "orders"},
        "assets": [], "trust_boundaries": [], "entry_surfaces": [], "roles": [],
        "attacker_profiles": [], "security_controls": [], "not_a_vulnerability": [],
        "assumptions": [{"id": "a-1", "statement": "TLS terminates at the proxy"}]
    });
    // Nothing approved yet: a change request has no base.
    let patch = json!([{"op": "add", "section": "not_a_vulnerability",
                        "item": {"id": "nav-1", "statement": "health is public", "scope": "/health"}}]);
    resolver
        .client
        .call(
            "threat_models.change_requests.create",
            json!({"project_id": project, "finding_id": finding, "patch": patch, "reason": "the endpoint is public by design"}),
        )
        .await
        .expect_code(409, "conflict");
    let r = admin
        .client
        .call(
            "threat_models.edit",
            json!({"project_id": project, "content": content}),
        )
        .await;
    r.expect(200);
    let v1 = r.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["status"], "approved");
    assert_eq!(r.json()["origin"], "admin_edit");
    // Invalid content is refused (duplicate ids).
    let mut dup = content.clone();
    dup["assumptions"] = json!([{"id": "a-1", "statement": "x"}, {"id": "a-1", "statement": "y"}]);
    admin
        .client
        .call(
            "threat_models.edit",
            json!({"project_id": project, "content": dup}),
        )
        .await
        .expect_code(400, "validation_failed");
    // Only patchable sections.
    resolver
        .client
        .call(
            "threat_models.change_requests.create",
            json!({"project_id": project, "patch": [{"op": "remove", "section": "roles", "item_id": "r"}],
                   "reason": "roles are wrong here"}),
        )
        .await
        .expect_code(400, "validation_failed");
    let r = resolver
        .client
        .call(
            "threat_models.change_requests.create",
            json!({"project_id": project, "finding_id": finding, "patch": patch, "reason": "the endpoint is public by design"}),
        )
        .await;
    r.expect(200);
    let cr = r.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(r.json()["base_version_id"], v1.as_str());
    let r = admin
        .client
        .call(
            "threat_models.change_requests.decide",
            json!({"id": cr, "approve": true, "note": "ok"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "approved");
    let v2 = r.json()["result_version_id"].as_str().unwrap().to_owned();
    let r = resolver
        .client
        .call("threat_models.get", json!({"project_id": project}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["id"], v2.as_str());
    assert_eq!(r.json()["content"]["not_a_vulnerability"][0]["id"], "nav-1");
    let r = resolver
        .client
        .call(
            "threat_models.diff",
            json!({"project_id": project, "from": v1, "to": v2}),
        )
        .await;
    r.expect(200);
    let changes = r.json()["changes"].as_array().unwrap().clone();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["change"], "added");
    let r = resolver
        .client
        .call("threat_models.versions", json!({"project_id": project}))
        .await;
    assert_eq!(r.json().as_array().unwrap().len(), 2);
    // A stale base edit is refused.
    admin
        .client
        .call(
            "threat_models.edit",
            json!({"project_id": project, "base_version_id": v1, "content": content}),
        )
        .await
        .expect_code(409, "conflict");
    assert_eq!(
        app.audit_count("threat_model.change_request.decide").await,
        1
    );
    let r = admin
        .client
        .call("verdict_cache.invalidate", json!({"project_id": project}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["deleted"], 0);
    assert_eq!(app.audit_count("verdict_cache.invalidate").await, 1);
    app.finish().await;
}

/// `scans.start` and `findings.reverify` run as `scanner_app` in production, which may only
/// read `scan_phases` (§ 3.9): the scan, its first job and `scan.created` must be written
/// without it (the worker creates the phase rows). Runs the real `scans.start` through the API
/// served as `scanner_app` (WP8 finding, record 23; fixed by WP5, record 25).
#[tokio::test]
async fn the_app_role_can_create_a_scan() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Approle").await;
    make_public(&app, project).await;
    configure_models(&mut admin.client).await;
    let r = admin
        .client
        .call("scans.start", json!({"project_id": project}))
        .await;
    r.expect(200);
    let scan: Uuid = r.json()["id"].as_str().unwrap().parse().unwrap();
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'scan.source' AND payload->>'scan_id' = $1",
    )
    .bind(scan.to_string())
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(jobs, 1, "the first phase job is queued with the scan");
    let phases: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_phases WHERE scan_id = $1")
        .bind(scan)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(phases, 0, "phase rows are the worker's");
    app.finish().await;
}

/// ADR 0042/0043: a tools-only scan needs no model and has its own daily cap; it shares the
/// one-active-scan rule. `scans.availability` answers per type with the reason `scans.start`
/// would refuse with, for members only.
#[tokio::test]
async fn tools_only_scans_need_no_model_and_availability_mirrors_the_refusals() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let project = create_project(&mut admin.client, "Tools").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let mut reader = login_user_full(&app, "reader", reader_id).await;
    let mut outsider = login_user_full(&app, "outsider", outsider_id).await;
    let start = |kind: &'static str| json!({"project_id": project, "kind": kind});
    let q = json!({"project_id": project});
    let by_kind = |v: &Value, kind: &str| -> Value {
        v["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kind"] == kind)
            .cloned()
            .unwrap()
    };

    // Non-member: not found. Reader: not allowed for every type.
    outsider
        .client
        .call("scans.availability", q.clone())
        .await
        .expect_code(404, "not_found");
    let r = reader.client.call("scans.availability", q.clone()).await;
    r.expect(200);
    for k in r.json()["kinds"].as_array().unwrap() {
        assert_eq!(k["available"], false);
        assert_eq!(k["reason"], "not_allowed");
    }
    // Repository not verified: every type, the same order as scans.start.
    let r = resolver.client.call("scans.availability", q.clone()).await;
    r.expect(200);
    assert_eq!(
        by_kind(&r.json(), "tools_only")["reason"],
        "project_not_ready"
    );
    make_public(&app, project).await;

    // No LLM provider: full and quick are unavailable, tools-only is available.
    let r = resolver.client.call("scans.availability", q.clone()).await;
    r.expect(200);
    let v = r.json();
    assert_eq!(v["kinds"].as_array().unwrap().len(), 3);
    for kind in ["full", "quick"] {
        let k = by_kind(&v, kind);
        assert_eq!(
            (&k["available"], &k["reason"], &k["needs_model"]),
            (&json!(false), &json!("no_connector"), &json!(true)),
            "{kind}"
        );
    }
    let t = by_kind(&v, "tools_only");
    assert_eq!(
        (&t["available"], &t["needs_model"], &t["daily_cap"]),
        (&json!(true), &json!(false), &json!(24))
    );
    assert!(t.get("reason").is_none_or(Value::is_null), "{t}");
    // The scan needs no model, but the role rules still hold: a reader may not start it, a
    // non-member gets not-found, and nothing is queued.
    reader
        .client
        .call("scans.start", start("tools_only"))
        .await
        .expect_code(403, "forbidden");
    outsider
        .client
        .call("scans.start", start("tools_only"))
        .await
        .expect_code(404, "not_found");
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM scans WHERE project_id = $1")
        .bind(project)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(queued, 0);
    for kind in ["full", "quick"] {
        let r = resolver.client.call("scans.start", start(kind)).await;
        assert_eq!(field_reason(&r), ("models".into(), "no_connector".into()));
    }
    // A connector with the critic only: quick names the missing group.
    configure_groups(&mut admin.client, &["critic"]).await;
    let r = resolver.client.call("scans.availability", q.clone()).await;
    let k = by_kind(&r.json(), "quick");
    assert_eq!(
        (&k["reason"], &k["group"]),
        (&json!("no_usable_models"), &json!("reporter"))
    );

    // The tools-only scan starts without any usable model.
    admin
        .client
        .call(
            "scan_settings.put",
            json!({"manual_scans_per_day": 1, "tools_only_scans_per_day": 2}),
        )
        .await
        .expect(200);
    let r = resolver
        .client
        .call("scans.start", start("tools_only"))
        .await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "tools_only");
    let ceiling: i64 =
        sqlx::query_scalar("SELECT cost_ceiling_micros FROM scans WHERE kind = 'tools_only'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(ceiling, 0, "a tools-only scan has no model budget");
    // One active scan of any of the three types.
    let r = resolver.client.call("scans.availability", q.clone()).await;
    assert_eq!(by_kind(&r.json(), "tools_only")["reason"], "scan_active");
    resolver
        .client
        .call("scans.start", start("tools_only"))
        .await
        .expect_code(409, "conflict");
    configure_models(&mut admin.client).await;
    resolver
        .client
        .call("scans.start", start("quick"))
        .await
        .expect_code(409, "conflict");
    finish_scans(&app, project).await;

    // D10: tools-only scans have their own cap and do not use the manual one.
    resolver
        .client
        .call("scans.start", start("tools_only"))
        .await
        .expect(200);
    finish_scans(&app, project).await;
    let r = resolver.client.call("scans.availability", q.clone()).await;
    let v = r.json();
    let t = by_kind(&v, "tools_only");
    assert_eq!(
        (
            &t["available"],
            &t["reason"],
            &t["used_today"],
            &t["daily_cap"]
        ),
        (&json!(false), &json!("cap_reached"), &json!(2), &json!(2))
    );
    assert!(t["retry_after_seconds"].as_u64().unwrap() > 0);
    assert_eq!(by_kind(&v, "full")["available"], true, "{v}");
    assert_eq!(by_kind(&v, "full")["used_today"], 0);
    resolver
        .client
        .call("scans.start", start("tools_only"))
        .await
        .expect_code(429, "too_many_requests");
    resolver
        .client
        .call("scans.start", start("full"))
        .await
        .expect(200);
    finish_scans(&app, project).await;
    // Admins are never capped and see no cap.
    let r = admin.client.call("scans.availability", q.clone()).await;
    let t = by_kind(&r.json(), "tools_only");
    assert_eq!(
        (&t["available"], &t["daily_cap"]),
        (&json!(true), &Value::Null)
    );

    // The per-project override of the cap is validated and wins.
    let r = admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"tools_only_scans_per_day": 1001}}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    let r = admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"tools_only_scans_per_day": 5}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["effective"]["tools_only_scans_per_day"], 5);

    // The profile model-layer ceiling (§ 31.8): global default USD 2, 0 allowed (off), bounded;
    // the project override wins, `null` inherits.
    let r = admin.client.call("scan_settings.get", json!({})).await;
    r.expect(200);
    assert_eq!(r.json()["profile_ceiling_micros"], 2_000_000);
    assert_eq!(r.json()["auto_first_scan"], true);
    admin
        .client
        .call(
            "scan_settings.put",
            json!({"profile_ceiling_micros": 100_000_001}),
        )
        .await
        .expect_code(400, "validation_failed");
    admin
        .client
        .call(
            "scan_settings.put",
            json!({"profile_ceiling_micros": 0, "auto_first_scan": false}),
        )
        .await
        .expect(200);
    let r = admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"profile_ceiling_micros": -1}}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    let r = admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"profile_ceiling_micros": 500_000}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["effective"]["profile_ceiling_micros"], 500_000);
    let r = admin
        .client
        .call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": {"profile_ceiling_micros": null}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["effective"]["profile_ceiling_micros"], 0);
    let r = resolver.client.call("scans.availability", q.clone()).await;
    assert_eq!(by_kind(&r.json(), "tools_only")["available"], true);

    // Schedules accept the type.
    let r = admin
        .client
        .call(
            "projects.schedules.put",
            json!({"project_id": project, "cron": "0 3 * * *", "enabled": true, "kind": "tools_only"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["kind"], "tools_only");
    app.finish().await;
}

/// ADR 0043: unverified findings stay out of the main counts and list (except leaked secrets and
/// vulnerable dependencies, marked as not verified by a model), have their own filter and
/// counter, and have no rule severity to override.
#[tokio::test]
async fn unverified_findings_are_counted_apart() {
    let Some(app) = TestApp::with(opts()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let project = create_project(&mut admin.client, "Counts").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let mut reader = login_user_full(&app, "reader", reader_id).await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let mut outsider = login_user_full(&app, "outsider", outsider_id).await;
    // A verified finding (exploitable, high) and three unverified ones.
    let verified = insert_finding(&app, project, 1).await;
    let mut unverified = Vec::new();
    for (n, class, sev) in [
        (2, "sql_injection", "medium"),
        (3, "hardcoded_secret", "high"),
        (4, "vulnerable_dependency", "critical"),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "UPDATE findings SET outcome = 'unverified', level = 'code_only', \
               severity_source = 'tool', severity = $2, computed_severity = $2, cwe_class = $3, \
               severity_estimate = '{\"tool\": \"semgrep\", \"rule_id\": \"r\", \"label\": \"WARNING\"}' \
             WHERE id = $1 RETURNING id",
        )
        .bind(insert_finding(&app, project, n).await)
        .bind(sev)
        .bind(class)
        .fetch_one(&app.pool)
        .await
        .unwrap();
        unverified.push(id);
    }

    outsider
        .client
        .call("findings.counts", json!({"project_id": project}))
        .await
        .expect_code(404, "not_found");
    let r = reader
        .client
        .call("findings.counts", json!({"project_id": project}))
        .await;
    r.expect(200);
    let c = r.json();
    assert_eq!(c["open"]["total"], 3, "{c}");
    assert_eq!(
        (
            &c["open"]["high"],
            &c["open"]["critical"],
            &c["open"]["medium"]
        ),
        (&json!(2), &json!(1), &json!(0))
    );
    assert_eq!(c["not_model_verified"], 2);
    assert_eq!(c["unverified"]["total"], 3);
    assert_eq!(c["unverified"]["medium"], 1);

    let list = |scope: Option<&str>| {
        let mut p = json!({"project_id": project});
        if let Some(s) = scope {
            p["scope"] = json!(s);
        }
        p
    };
    let r = reader.client.call("findings.list", list(None)).await;
    r.expect(200);
    assert_eq!(
        r.json()["total"],
        3,
        "the unverified injection is not listed"
    );
    let items = r.json()["items"].as_array().unwrap().clone();
    assert!(items.iter().all(|i| i["counted"] == true));
    let secret = items.iter().find(|i| i["number"] == 3).unwrap();
    assert_eq!(
        (&secret["outcome"], &secret["severity_source"]),
        (&json!("unverified"), &json!("tool"))
    );
    let r = reader
        .client
        .call("findings.list", list(Some("unverified")))
        .await;
    assert_eq!(r.json()["total"], 3);
    let r = reader.client.call("findings.list", list(Some("all"))).await;
    assert_eq!(r.json()["total"], 4);
    let r = reader
        .client
        .call("findings.get", json!({"id": unverified[0]}))
        .await;
    r.expect(200);
    let f = r.json();
    assert_eq!(
        (
            &f["counted"],
            &f["severity_source"],
            &f["severity_estimate"]["tool"]
        ),
        (&json!(false), &json!("tool"), &json!("semgrep"))
    );
    let r = reader
        .client
        .call("findings.get", json!({"id": verified}))
        .await;
    assert_eq!(r.json()["severity_source"], "rule");
    assert!(r.json().get("severity_estimate").is_none_or(Value::is_null));

    // No rule severity to override on an unverified finding.
    resolver
        .client
        .call(
            "findings.severity.propose",
            json!({"id": unverified[0], "severity": "low", "reason": "test only"}),
        )
        .await
        .expect_code(409, "conflict");
    app.finish().await;
}
