//! TLS enforcement (ADR 0025, `docs/api/ws-protocol.md` § 9). With `ALLOW_UNSECURE_WEB=false`
//! every request except `/health` and `/config` — the WebSocket upgrade included — needs exactly
//! one `X-Forwarded-Proto: https` from the TLS proxy (`403 tls_required` otherwise); with
//! `true` plain HTTP works and `GET /config` says so. Run with
//! `TEST_DATABASE_URL=postgres://… cargo test -p api`.

mod support;

use serde_json::json;
use support::*;

fn headers(protos: &[&str]) -> Vec<(String, String)> {
    protos
        .iter()
        .map(|p| ("X-Forwarded-Proto".to_owned(), (*p).to_owned()))
        .collect()
}

#[tokio::test]
async fn tls_is_required_unless_allow_unsecure_web() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        allow_unsecure_web: false,
        ..Options::default()
    })
    .await
    .unwrap();

    // Exempt: health and the public configuration (which tells the UI TLS is enforced).
    let mut plain = app.client();
    plain.get("/health").await.expect(200);
    let cfg = plain.get("/config").await;
    cfg.expect(200);
    assert_eq!(
        cfg.json(),
        json!({"insecure_transport_allowed": false, "supported_locales": ["en","cs"],
               "ws_path": "/api/v1/ws", "ws_protocol": "css.v1", "reauth_window_secs": 600,
               "llm_localhost_is_docker_host": false})
    );
    assert_eq!(cfg.header("cache-control"), Some("no-store"));

    // Everything else needs the proxy's assertion, also unknown paths and the upgrade.
    for (method, path) in [
        ("GET", "/api/v1/setup/status"),
        ("GET", "/api/v1/me"),
        ("POST", "/api/v1/auth/login"),
        ("GET", "/api/v1/nope"),
        ("GET", "/api/v1/ws"),
    ] {
        for protos in [&[][..], &["http"], &["https", "https"], &["https, http"]] {
            let r = raw_request(app.addr, method, path, &headers(protos), None).await;
            r.expect_code(403, "tls_required");
            assert_eq!(r.header("cache-control"), Some("no-store"));
        }
    }
    let Err(refused) = ws_connect(app.addr, None, Some(ORIGIN), Some("css.v1"), None).await else {
        panic!("the upgrade without TLS must be refused");
    };
    handshake_resp(refused).expect_code(403, "tls_required");

    // Through the proxy (X-Forwarded-Proto: https) the API works normally, WebSocket included.
    let mut c = app.client();
    c.forwarded_proto = Some("https");
    c.get("/setup/status").await.expect(200);
    let r = raw_request(
        app.addr,
        "GET",
        "/api/v1/setup/status",
        &headers(&["HTTPS"]),
        None,
    )
    .await;
    r.expect(200);
    let mut admin = {
        let token = app.setup_token().await;
        c.post(
            "/setup",
            json!({"setup_token": token, "username": "admin", "display_name": "Main Admin",
                   "password": PASSWORD, "locale": "en"}),
        )
        .await
        .expect(200);
        enrol_totp(&mut c).await;
        c
    };
    admin.call("me.get", json!({})).await.expect(200);
    // The same session without the header is refused at the upgrade.
    let mut stripped = admin.clone();
    stripped.forwarded_proto = None;
    stripped
        .call("me.get", json!({}))
        .await
        .expect_code(403, "tls_required");
    app.finish().await;
}

#[tokio::test]
async fn allow_unsecure_web_accepts_plain_http_and_says_so() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut c = app.client();
    let cfg = c.get("/config").await;
    cfg.expect(200);
    assert_eq!(cfg.json()["insecure_transport_allowed"], true);
    c.get("/setup/status").await.expect(200);
    let admin = setup_admin(&app).await;
    let mut admin_client = admin.client;
    admin_client.call("me.get", json!({})).await.expect(200);
    app.finish().await;
}

/// ADR 0056: the public configuration tells the UI whether loopback LLM addresses are routed to
/// the machine that runs Docker (the connector form shows a note); off by default.
#[tokio::test]
async fn public_config_says_whether_loopback_llm_addresses_go_to_the_docker_host() {
    for on in [false, true] {
        let Some(app) = TestApp::with(Options {
            llm_localhost_is_docker_host: on,
            ..Options::default()
        })
        .await
        else {
            return;
        };
        let cfg = app.client().get("/config").await;
        cfg.expect(200);
        assert_eq!(cfg.json()["llm_localhost_is_docker_host"], on);
        app.finish().await;
    }
}
