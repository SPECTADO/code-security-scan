//! Regression tests for the stage-1 security review: step-up for voluntary TOTP enrolment,
//! bootstrap-admin protection on resets, NUL input, client request ids, timeouts and body
//! limits in the envelope, strict project URLs, HTTP-level throttling headers, health
//! degradation and the audit-log filters. Operations that moved to the WebSocket are driven
//! through [`Client::call`]. Run with `TEST_DATABASE_URL=postgres://… cargo test -p
//! api`.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn same_origin() -> Vec<(String, String)> {
    vec![
        ("Origin".into(), ORIGIN.into()),
        (CLIENT_HEADER.into(), CLIENT_HEADER_VALUE.into()),
        ("Content-Type".into(), "application/json".into()),
    ]
}

/// authz-01: a stale `full` session of a user without TOTP cannot enrol an authenticator (and
/// then use it as a step-up proof); a re-authenticated one can.
#[tokio::test]
async fn voluntary_totp_enrolment_needs_step_up() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "carol", "user").await;
    let mut carol = login_user_full(&app, "carol", uid).await;
    let c = &mut carol.client;

    app.make_reauth_stale(uid).await;
    c.post_empty("/me/totp/enrol")
        .await
        .expect_code(403, "reauthentication_required");
    c.post("/me/totp/verify", json!({"code":"000000"}))
        .await
        .expect_code(403, "reauthentication_required");
    assert_eq!(
        app.count(&format!(
            "SELECT count(*) FROM totp_credentials WHERE user_id = '{uid}'"
        ))
        .await,
        0,
        "nothing was enrolled"
    );

    // Re-authenticated: the enrolment starts; the verify step needs the window too.
    c.post(
        "/auth/reauth",
        json!({"method":"password","password":PASSWORD}),
    )
    .await
    .expect(200);
    let start = c.post_empty("/me/totp/enrol").await;
    start.expect(200);
    let seed = seed_from_base32(start.json()["secret_base32"].as_str().unwrap());
    app.make_reauth_stale(uid).await;
    c.post("/me/totp/verify", json!({"code": totp_now(&seed)}))
        .await
        .expect_code(403, "reauthentication_required");
    assert_eq!(c.get("/me").await.json()["user"]["totp_enabled"], false);
    c.post(
        "/auth/reauth",
        json!({"method":"password","password":PASSWORD}),
    )
    .await
    .expect(200);
    let v = c
        .post("/me/totp/verify", json!({"code": totp_now(&seed)}))
        .await;
    v.expect(200);
    assert_eq!(v.json()["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(c.get("/me").await.json()["user"]["totp_enabled"], true);
    app.finish().await;
}

/// authz-05: another admin cannot take over the bootstrap admin with reset-password /
/// reset-mfa; the bootstrap admin can still reset other admins.
#[tokio::test]
async fn bootstrap_admin_cannot_be_reset_over_websocket() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut root = setup_admin(&app).await;
    let admin2_id = create_user(&mut root.client, "admin2", "admin").await;
    let mut a2 = login_pending(&app, "admin2").await;
    let r = a2
        .post(
            "/me/password",
            json!({"current_password":INITIAL_PASSWORD,"new_password":PASSWORD}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "pending_totp_enrolment");
    enrol_totp(&mut a2).await;

    a2.call(
        "users.reset_password",
        json!({"id": root.user_id, "new_password":"attacker known password 1"}),
    )
    .await
    .expect_code(409, "bootstrap_admin_protected");
    a2.call("users.reset_mfa", json!({"id": root.user_id}))
        .await
        .expect_code(409, "bootstrap_admin_protected");
    // Nothing changed: the bootstrap admin's session and TOTP survive.
    root.client.get("/me").await.expect(200);
    assert_eq!(
        root.client.get("/me").await.json()["user"]["totp_enabled"],
        true
    );
    assert_eq!(app.audit_count("user.password.reset").await, 0);
    assert_eq!(app.audit_count("user.mfa.reset").await, 0);

    // The other direction is allowed.
    root.client
        .call("users.reset_mfa", json!({"id": admin2_id}))
        .await
        .expect(200);
    app.finish().await;
}

/// authz-02: U+0000 in any JSON string (REST body or WebSocket params) is a `400 bad_request`,
/// never a `500`.
#[tokio::test]
async fn nul_characters_are_rejected_with_400() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut anon = app.client();
    anon.post(
        "/auth/login",
        json!({"username":"adm\u{0}in","password":"x"}),
    )
    .await
    .expect_code(400, "bad_request");
    let mut admin = setup_admin(&app).await;
    let c = &mut admin.client;
    c.call(
        "projects.create",
        json!({"name":"P","repo_url":"https://github.com/acme/p","description":"x\u{0}y"}),
    )
    .await
    .expect_code(400, "bad_request");
    c.call(
        "users.create",
        json!({"username":"bob","display_name":"Bob","email":"b\u{0}@x","role":"user",
               "initial_password":INITIAL_PASSWORD}),
    )
    .await
    .expect_code(400, "bad_request");
    c.call("projects.list", json!({"q": "\u{0}"}))
        .await
        .expect_code(400, "bad_request");
    c.call("users.list", json!({"q": "a\u{0}b"}))
        .await
        .expect_code(400, "bad_request");
    // Ordinary values still work.
    c.call("projects.list", json!({"q": "abc"}))
        .await
        .expect(200);
    app.finish().await;
}

/// authz-04: only short, plain client request ids are kept; anything else is replaced by a
/// generated UUID, also in the audit log.
#[tokio::test]
async fn client_request_ids_are_bounded() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let body = serde_json::to_vec(&json!({"username":"ghost","password":"wrong"})).unwrap();
    let long = "R".repeat(60_000);
    for bad in [long.as_str(), "has space", "semi;colon", &"x".repeat(65)] {
        let mut headers = same_origin();
        headers.push(("x-request-id".into(), bad.into()));
        let r = raw_request(
            app.addr,
            "POST",
            "/api/v1/auth/login",
            &headers,
            Some(&body),
        )
        .await;
        r.expect_code(401, "invalid_credentials");
        let id = r.header("x-request-id").unwrap().to_owned();
        assert_ne!(id, bad);
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "generated: {id}");
        assert_eq!(r.json()["error"]["request_id"], id.as_str());
    }
    let max_len: i64 = app
        .count("SELECT COALESCE(max(length(request_id)), 0)::bigint FROM audit_log")
        .await;
    assert!(max_len <= 64, "audit request ids are bounded: {max_len}");
    // A plain id is still propagated.
    let mut headers = same_origin();
    headers.push(("x-request-id".into(), "proxy-req-42.a_b".into()));
    let r = raw_request(
        app.addr,
        "POST",
        "/api/v1/auth/login",
        &headers,
        Some(&body),
    )
    .await;
    assert_eq!(r.header("x-request-id"), Some("proxy-req-42.a_b"));
    app.finish().await;
}

/// authz-07 / quality-timeout-413: a request timeout and an oversized body are answered with
/// the error envelope and the security headers (`cache-control: no-store`).
#[tokio::test]
async fn timeouts_and_oversized_bodies_use_the_envelope() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        request_timeout: Duration::from_secs(1),
        body_limit_bytes: 1024,
        ..Options::default()
    })
    .await
    .unwrap();

    // Declared body over the limit.
    let big = vec![b' '; 2048];
    let r = raw_request(
        app.addr,
        "POST",
        "/api/v1/auth/login",
        &same_origin(),
        Some(&big),
    )
    .await;
    r.expect_code(413, "payload_too_large");
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(r.json()["error"]["request_id"].is_string());

    // A body that never arrives: the timeout answers with the envelope.
    let mut s = TcpStream::connect(app.addr).await.unwrap();
    let head = format!(
        "POST /api/v1/auth/login HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nOrigin: {ORIGIN}\r\n\
         {CLIENT_HEADER}: {CLIENT_HEADER_VALUE}\r\nContent-Type: application/json\r\n\
         Content-Length: 100\r\n\r\n{{",
        app.addr
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
        .await
        .expect("answer within 10 s")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("cache-control: no-store"), "{text}");
    assert!(lower.contains("x-content-type-options: nosniff"), "{text}");
    assert!(text.contains("\"request_timeout\""), "{text}");
    app.finish().await;
}

/// authz-03 / authz-06: stage URLs are validated as stored (no CR/LF/TAB, length cap,
/// canonical form); repo URLs follow GitHub naming (no `.`/`..`).
#[tokio::test]
async fn project_urls_are_strict() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let c = &mut admin.client;
    let long = format!("https://stage.example.com/{}", "a".repeat(3000));
    for stage in [
        "https://stage.example.com/\r\nX-Injected: 1\t",
        "https://stage.example.com/\tx",
        long.as_str(),
        "https://stage.example.com\\@evil.test/",
    ] {
        let r = c
            .call(
                "projects.create",
                json!({"name":"S","repo_url":"https://github.com/acme/s","stage_url":stage}),
            )
            .await;
        r.expect_code(400, "validation_failed");
        assert_eq!(r.json()["error"]["fields"][0]["field"], "stage_url");
    }
    for repo in [
        "https://github.com/../..",
        "https://github.com/./x",
        "https://github.com/acme/..",
    ] {
        let r = c
            .call("projects.create", json!({"name":"R","repo_url":repo}))
            .await;
        r.expect_code(400, "validation_failed");
        assert_eq!(r.json()["error"]["fields"][0]["field"], "repo_url");
    }
    let r = c
        .call(
            "projects.create",
            json!({"name":"Ok","repo_url":"https://github.com/acme/.github",
                   "stage_url":"HTTPS://Stage.Acme.TEST/App"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["stage_url"], "https://stage.acme.test/App");
    let pid = r.json()["id"].as_str().unwrap().to_owned();
    c.call(
        "projects.update",
        json!({"id": pid, "patch": {"stage_url":"https://stage.acme.test/\r\n"}}),
    )
    .await
    .expect_code(400, "validation_failed");
    let r = c
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"stage_url":"https://Stage2.acme.test"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["stage_url"], "https://stage2.acme.test");
    app.finish().await;
}

/// quality-tests-missing-behaviours (1, 2, 6, 9) and authn-4: `429` / `423` carry
/// `Retry-After` over HTTP; `locked_until` is visible to admins; passwordless starts are capped.
#[tokio::test]
async fn throttling_over_http() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        max_failures: 3,
        ip_max_failures: 8,
        ip_max_passkey_starts: 2,
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "dora", "user").await;
    login_user_full(&app, "dora", uid).await;
    let mut anon = app.client();
    for _ in 0..3 {
        anon.post(
            "/auth/login",
            json!({"username":"dora","password":"wrong password"}),
        )
        .await
        .expect_code(401, "invalid_credentials");
    }
    let r = anon
        .post(
            "/auth/login",
            json!({"username":"dora","password":PASSWORD}),
        )
        .await;
    r.expect_code(423, "account_locked");
    let secs: u64 = r.header("retry-after").unwrap().parse().unwrap();
    assert!(secs > 0 && secs <= 60);
    assert_eq!(r.json()["error"]["retry_after_seconds"], secs);
    let u = admin.client.call("users.get", json!({"id": uid})).await;
    assert!(u.json()["locked_until"].is_string(), "{}", u.text());
    admin
        .client
        .call("users.unlock", json!({"id": uid}))
        .await
        .expect(200);
    assert_eq!(
        admin
            .client
            .call("users.get", json!({"id": uid}))
            .await
            .json()["locked_until"],
        Value::Null
    );

    // Passwordless challenges are capped per IP.
    anon.post_empty("/auth/passkey/start").await.expect(200);
    anon.post_empty("/auth/passkey/start").await.expect(200);
    let r = anon.post_empty("/auth/passkey/start").await;
    r.expect_code(429, "too_many_requests");
    assert!(r.header("retry-after").is_some());

    // Per-IP failure limit (4 failures so far, the 423 counts too).
    for _ in 0..4 {
        anon.post("/auth/login", json!({"username":"ghost","password":"x"}))
            .await;
    }
    let r = anon
        .post("/auth/login", json!({"username":"ghost","password":"x"}))
        .await;
    r.expect_code(429, "too_many_requests");
    assert!(r.header("retry-after").unwrap().parse::<u64>().unwrap() > 0);
    app.finish().await;
}

/// quality-tests-missing-behaviours (5): the audit-log filters `actor_id`, `from` and `to`
/// over the WebSocket (`audit_log.list`).
#[tokio::test]
async fn audit_log_filters_over_websocket() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "erin", "user").await;
    let mut erin = login_user_full(&app, "erin", uid).await;
    erin.client
        .call("me.update", json!({"display_name":"Erin E."}))
        .await
        .expect(200);
    let c = &mut admin.client;
    let r = c.call("audit_log.list", json!({"actor_id": uid})).await;
    r.expect(200);
    let items = r.json()["items"].as_array().unwrap().clone();
    assert!(!items.is_empty());
    assert!(
        items
            .iter()
            .all(|e| e["actor"]["user_id"] == uid.to_string()),
        "{items:?}"
    );
    let future = (time::OffsetDateTime::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let past = (time::OffsetDateTime::now_utc() - time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let r = c.call("audit_log.list", json!({"from": future})).await;
    r.expect(200);
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 0);
    let r = c.call("audit_log.list", json!({"to": past})).await;
    r.expect(200);
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 0);
    let r = c
        .call("audit_log.list", json!({"from": past, "to": future}))
        .await;
    r.expect(200);
    assert!(!r.json()["items"].as_array().unwrap().is_empty());
    app.finish().await;
}

/// quality-tests-missing-behaviours (3): health reports `degraded` without the database.
#[tokio::test]
async fn health_degrades_without_database() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut c = app.client();
    assert_eq!(c.get("/health").await.json()["status"], "ok");
    app.pool.close().await;
    let h = c.get("/health").await;
    h.expect(200);
    assert_eq!(h.json()["status"], "degraded");
    assert_eq!(h.json()["database"], false);
    app.finish().await;
}
