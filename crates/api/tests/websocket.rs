//! `GET /api/v1/ws` (protocol `css.v1`): handshake refusals, `hello`, envelopes and protocol
//! errors, limits (message size, rate, flooding, sockets per user), subscriptions and
//! per-event visibility, `session.reauthenticated` only to the own session, and the session
//! lifecycle — `4001` on logout, revocation, disabling, idle timeout and role change, with
//! per-request re-checks. Run with `TEST_DATABASE_URL=postgres://… cargo test -p api`.

mod support;

use std::time::Duration;

use app_core::config::WsLimits;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use support::*;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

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

async fn send_text(ws: &mut Ws, text: String) {
    ws.send(Message::Text(text.into())).await.unwrap();
}

async fn request(ws: &mut Ws, id: &str, method: &str, params: Value) {
    send_text(
        ws,
        json!({"type":"request","id":id,"method":method,"params":params}).to_string(),
    )
    .await;
}

/// Next response with this id (events before it are skipped and returned).
async fn response(ws: &mut Ws, id: &str) -> (Value, Vec<Value>) {
    let mut skipped = Vec::new();
    loop {
        let m = ws_next(ws)
            .await
            .unwrap_or_else(|| panic!("socket closed before {id}"));
        if m["type"] == "response" && m["id"] == id {
            return (m, skipped);
        }
        skipped.push(m);
    }
}

async fn call(ws: &mut Ws, id: &str, method: &str, params: Value) -> Value {
    request(ws, id, method, params).await;
    response(ws, id).await.0
}

async fn subscribe(ws: &mut Ws, topic: &str) -> String {
    let id = format!("sub-{}", topic.replace(':', "-"));
    let r = call(ws, &id, "events.subscribe", json!({"topic": topic})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["result"]["topic"], topic);
    r["result"]["subscription_id"].as_str().unwrap().to_owned()
}

/// Asserts that no event is queued for this socket: a ping is answered first.
async fn assert_nothing_pending(ws: &mut Ws, nonce: &str) {
    request(ws, nonce, "system.ping", json!({"nonce": nonce})).await;
    let m = ws_next(ws).await.unwrap();
    assert_eq!(
        m["type"], "response",
        "unexpected message before the pong: {m}"
    );
    assert_eq!(m["result"]["nonce"], nonce);
}

/// Next `event` frame with this name (other events are a failure, responses are skipped).
async fn expect_event(ws: &mut Ws, name: &str) -> Value {
    loop {
        let m = ws_next(ws).await.expect("socket open");
        if m["type"] == "event" {
            assert_eq!(m["event"], name, "unexpected event {m}");
            return m;
        }
    }
}

/// Reads until the close frame and returns its code (text frames are collected).
async fn close_code(ws: &mut Ws) -> (u16, Vec<Value>) {
    let mut seen = Vec::new();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a close frame within 10 s");
        match msg {
            Some(Ok(Message::Close(Some(f)))) => return (f.code.into(), seen),
            Some(Ok(Message::Text(t))) => seen.push(serde_json::from_str(t.as_str()).unwrap()),
            Some(Ok(_)) => {}
            other => panic!("socket ended without a close frame: {other:?}"),
        }
    }
}

/// `session.ended` with this reason, then close `4001`.
async fn expect_session_ended(ws: &mut Ws, reason: &str) {
    let (code, seen) = close_code(ws).await;
    assert_eq!(code, 4001, "{seen:?}");
    let ended = seen
        .iter()
        .find(|m| m["event"] == "session.ended")
        .unwrap_or_else(|| panic!("session.ended before the close: {seen:?}"));
    assert_eq!(ended["data"]["reason"], reason, "{ended}");
}

#[tokio::test]
async fn handshake_hello_and_envelopes() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        ws: WsLimits {
            max_sockets_per_user: 2,
            ..WsLimits::default()
        },
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let alice_id = create_user(&mut admin.client, "alice", "user").await;
    let alice = login_user_full(&app, "alice", alice_id).await;
    create_user(&mut admin.client, "pat", "user").await;
    let pending = login_pending(&app, "pat").await;
    let cookie = alice.client.cookie.as_deref();

    // Handshake refusals, in protocol order.
    let refused = |r| {
        handshake_resp(match r {
            Err(e) => e,
            Ok(_) => panic!("the handshake should fail"),
        })
    };
    let r = refused(ws_connect(app.addr, None, Some(ORIGIN), Some("css.v1"), None).await);
    r.expect_code(401, "unauthenticated");
    let r = refused(
        ws_connect(
            app.addr,
            pending.cookie.as_deref(),
            Some(ORIGIN),
            Some("css.v1"),
            None,
        )
        .await,
    );
    r.expect_code(403, "password_change_required");
    let r = refused(ws_connect(app.addr, cookie, None, Some("css.v1"), None).await);
    r.expect_code(403, "csrf_rejected");
    let r = refused(
        ws_connect(
            app.addr,
            cookie,
            Some("https://evil.example"),
            Some("css.v1"),
            None,
        )
        .await,
    );
    r.expect_code(403, "csrf_rejected");
    let r = refused(ws_connect(app.addr, cookie, Some(ORIGIN), None, None).await);
    r.expect_code(400, "bad_request");
    let r = refused(ws_connect(app.addr, cookie, Some(ORIGIN), Some("other.v9"), None).await);
    r.expect_code(400, "bad_request");

    // hello.
    let mut ws = ws_connect(app.addr, cookie, Some(ORIGIN), Some("css.v1"), None)
        .await
        .unwrap();
    let hello = ws_next(&mut ws).await.unwrap();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["protocol"], "css.v1");
    assert_eq!(hello["user_id"], alice_id.to_string());
    assert!(hello["session_id"].is_string());
    assert!(hello["server_time"].is_string());
    assert!(
        hello["reauthenticated_until"].is_string(),
        "fresh full session: {hello}"
    );
    assert_eq!(hello["heartbeat_secs"], 25);
    assert_eq!(hello["limits"]["max_message_bytes"], 65536);
    assert_eq!(hello["limits"]["max_in_flight"], 16);
    assert_eq!(hello["limits"]["max_subscriptions"], 64);

    // Sockets per user: the second fits, the third is refused, a freed slot is reusable.
    let second = open(&app, &alice.client).await;
    let r = refused(ws_connect(app.addr, cookie, Some(ORIGIN), Some("css.v1"), None).await);
    r.expect_code(429, "too_many_requests");
    drop(second);
    let mut reopened = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(ws) = ws_connect(app.addr, cookie, Some(ORIGIN), Some("css.v1"), None).await {
            reopened = Some(ws);
            break;
        }
    }
    assert!(reopened.is_some(), "the freed slot is reusable");
    drop(reopened);

    // system.ping.
    let pong = call(&mut ws, "p1", "system.ping", json!({"nonce":"n1"})).await;
    assert_eq!(pong["ok"], true);
    assert_eq!(pong["result"]["nonce"], "n1");
    assert!(pong["result"]["server_time"].is_string());
    // Params may be omitted for methods without params.
    send_text(
        &mut ws,
        json!({"type":"request","id":"p2","method":"me.get"}).to_string(),
    )
    .await;
    let (me, _) = response(&mut ws, "p2").await;
    assert_eq!(me["result"]["user"]["username"], "alice");

    // Errors with an id are responses carrying the REST error body and a request id.
    let r = call(&mut ws, "u1", "nope.nothing", json!({})).await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"]["code"], "unknown_method");
    assert!(r["error"]["request_id"].is_string());
    let r = call(&mut ws, "b1", "projects.get", json!({"id":"not-a-uuid"})).await;
    assert_eq!(r["error"]["code"], "bad_request");
    let r = call(
        &mut ws,
        "b2",
        "projects.get",
        json!(["not", "an", "object"]),
    )
    .await;
    assert_eq!(r["error"]["code"], "bad_request");
    let r = call(
        &mut ws,
        "b3",
        "me.update",
        json!({"display_name":"a\u{0}b"}),
    )
    .await;
    assert_eq!(r["error"]["code"], "bad_request");
    send_text(&mut ws, json!({"type":"request","id":"b4"}).to_string()).await;
    let (r, _) = response(&mut ws, "b4").await;
    assert_eq!(r["error"]["code"], "bad_request");
    let r = call(&mut ws, "f1", "users.list", json!({})).await;
    assert_eq!(r["error"]["code"], "forbidden");
    let r = call(&mut ws, "n1", "projects.get", json!({"id": Uuid::new_v4()})).await;
    assert_eq!(r["error"]["code"], "not_found");

    // Frames that cannot be attributed to a request: protocol errors without an id.
    for bad in [
        "not json".to_owned(),
        json!({"type":"subscribe"}).to_string(),
        json!({"type":"request","method":"system.ping"}).to_string(),
        json!({"type":"request","id":"has space","method":"system.ping"}).to_string(),
        json!({"type":"request","id":"x".repeat(65),"method":"system.ping"}).to_string(),
    ] {
        send_text(&mut ws, bad).await;
        let m = ws_next(&mut ws).await.unwrap();
        assert_eq!(m["type"], "error", "{m}");
        assert_eq!(m["error"]["code"], "bad_request");
        assert!(m.get("id").is_none());
    }
    ws.send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    let m = ws_next(&mut ws).await.unwrap();
    assert_eq!(m["type"], "error");
    // Six protocol errors so far; the tenth within a minute closes with 1008.
    for _ in 0..4 {
        send_text(&mut ws, "{".into()).await;
    }
    let (code, _) = close_code(&mut ws).await;
    assert_eq!(code, 1008);

    // An oversized message closes with 1009.
    let mut ws = open(&app, &alice.client).await;
    let big = json!({"type":"request","id":"big","method":"me.update",
                     "params":{"display_name":"x".repeat(70 * 1024)}});
    send_text(&mut ws, big.to_string()).await;
    let (code, seen) = close_code(&mut ws).await;
    assert_eq!(code, 1009, "{seen:?}");
    app.finish().await;
}

#[tokio::test]
async fn rate_limits_and_flooding() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        ws: WsLimits {
            rate_per_sec: 1,
            rate_burst: 3,
            ..WsLimits::default()
        },
        ..Options::default()
    })
    .await
    .unwrap();
    let admin = setup_admin(&app).await;
    let mut ws = open(&app, &admin.client).await;
    for i in 0..5 {
        request(&mut ws, &format!("r{i}"), "system.ping", json!({})).await;
    }
    let mut limited = 0;
    for i in 0..5 {
        let (r, _) = response(&mut ws, &format!("r{i}")).await;
        if r["ok"] == false {
            assert_eq!(r["error"]["code"], "too_many_requests");
            assert_eq!(r["error"]["retry_after_seconds"], 1);
            limited += 1;
        }
    }
    assert!(limited >= 2, "burst 3, then limited");
    // Sustained flooding after too_many_requests answers closes with 4008.
    for i in 0..220 {
        request(&mut ws, &format!("f{i}"), "system.ping", json!({})).await;
    }
    let (code, _) = close_code(&mut ws).await;
    assert_eq!(code, 4008);
    app.finish().await;
}

#[tokio::test]
async fn subscriptions_and_event_visibility() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let alice_id = create_user(&mut admin.client, "alice", "user").await;
    let carol_id = create_user(&mut admin.client, "carol", "user").await;
    let alice = login_user_full(&app, "alice", alice_id).await;
    let carol = login_user_full(&app, "carol", carol_id).await;
    let project = create_project(&mut admin.client, "Realtime").await;

    let mut ws_admin = open(&app, &admin.client).await;
    let mut ws_alice = open(&app, &alice.client).await;
    let mut ws_carol = open(&app, &carol.client).await;

    // Topic access is checked at subscribe time.
    let admin_sub = subscribe(&mut ws_admin, "admin").await;
    let r = call(
        &mut ws_alice,
        "s1",
        "events.subscribe",
        json!({"topic":"admin"}),
    )
    .await;
    assert_eq!(r["error"]["code"], "forbidden");
    let topic = format!("project:{project}");
    let r = call(
        &mut ws_alice,
        "s2",
        "events.subscribe",
        json!({"topic": topic}),
    )
    .await;
    assert_eq!(r["error"]["code"], "not_found", "not a member yet");
    let r = call(
        &mut ws_alice,
        "s3",
        "events.subscribe",
        json!({"topic":"everything"}),
    )
    .await;
    assert_eq!(r["error"]["code"], "validation_failed");
    let carol_projects = subscribe(&mut ws_carol, "projects").await;
    assert!(!carol_projects.is_empty());

    // Admin topic: only the subscribed admin socket gets it.
    create_user(&mut admin.client, "dave", "user").await;
    let ev = expect_event(&mut ws_admin, "user.created").await;
    assert_eq!(ev["topic"], "admin");
    assert_eq!(ev["subscription_id"], admin_sub.as_str());
    assert!(ev["data"]["user_id"].is_string());
    assert!(ev["occurred_at"].is_string());
    assert_nothing_pending(&mut ws_alice, "n2").await;
    assert_nothing_pending(&mut ws_carol, "n3").await;

    // User topic (implicit): alice learns about her new access, carol does not.
    set_member(&mut admin.client, project, alice_id, "reader").await;
    let ev = expect_event(&mut ws_alice, "project.access.changed").await;
    assert_eq!(ev["topic"], "user");
    assert!(ev.get("subscription_id").is_none());
    assert_eq!(ev["data"]["project_id"], project.to_string());
    assert_eq!(ev["data"]["level"], "reader");
    let ev = expect_event(&mut ws_admin, "project.member.set").await;
    assert_eq!(ev["topic"], "admin");
    assert_nothing_pending(&mut ws_carol, "n4").await;

    // Now a member: alice may subscribe to the project; events carry the changed fields only.
    let alice_sub = subscribe(&mut ws_alice, &format!("project:{project}")).await;
    let again = subscribe(&mut ws_alice, &format!("project:{project}")).await;
    assert_eq!(
        alice_sub, again,
        "subscribing twice returns the same subscription"
    );
    admin
        .client
        .call(
            "projects.update",
            json!({"id": project, "patch": {"name":"Realtime 2"}}),
        )
        .await
        .expect(200);
    let ev = expect_event(&mut ws_alice, "project.updated").await;
    assert_eq!(ev["topic"], format!("project:{project}"));
    assert_eq!(ev["subscription_id"], alice_sub.as_str());
    assert_eq!(ev["data"]["changed"], json!(["name"]));
    assert!(ev["data"].get("name").is_none(), "no field values: {ev}");
    // Carol subscribed to `projects` but cannot see this project.
    assert_nothing_pending(&mut ws_carol, "n5").await;
    // The admin did not subscribe to `projects` or the project.
    assert_nothing_pending(&mut ws_admin, "n6").await;

    // Unsubscribing stops delivery.
    let r = call(
        &mut ws_alice,
        "u1",
        "events.unsubscribe",
        json!({"subscription_id": alice_sub}),
    )
    .await;
    assert_eq!(r["result"]["ok"], true);
    admin
        .client
        .call(
            "projects.update",
            json!({"id": project, "patch": {"name":"Realtime 3"}}),
        )
        .await
        .expect(200);
    assert_nothing_pending(&mut ws_alice, "n7").await;

    // Losing the membership ends the subscription (and its events) at once.
    let alice_sub = subscribe(&mut ws_alice, &format!("project:{project}")).await;
    admin
        .client
        .call(
            "projects.members.remove",
            json!({"project_id": project, "user_id": alice_id}),
        )
        .await
        .expect(200);
    let ev = expect_event(&mut ws_alice, "project.access.changed").await;
    assert_eq!(ev["data"]["level"], Value::Null);
    let ev = expect_event(&mut ws_alice, "subscription.ended").await;
    assert_eq!(ev["subscription_id"], alice_sub.as_str());
    assert_eq!(ev["data"]["reason"], "not_found");
    admin
        .client
        .call(
            "projects.update",
            json!({"id": project, "patch": {"name":"Realtime 4"}}),
        )
        .await
        .expect(200);
    assert_nothing_pending(&mut ws_alice, "n8").await;
    // ... and every request is re-authorised: the project is gone for her.
    let r = call(&mut ws_alice, "g1", "projects.get", json!({"id": project})).await;
    assert_eq!(r["error"]["code"], "not_found");

    // Archiving: members (and subscribed admins) get project.archived, then the subscription
    // ends.
    set_member(&mut admin.client, project, carol_id, "reader").await;
    expect_event(&mut ws_carol, "project.access.changed").await;
    let carol_sub = subscribe(&mut ws_carol, &format!("project:{project}")).await;
    admin
        .client
        .call("projects.archive", json!({"id": project}))
        .await
        .expect(200);
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let m = ws_next(&mut ws_carol).await.unwrap();
        if m["type"] == "event" {
            seen.push(m);
        }
    }
    let names: Vec<(&str, &str)> = seen
        .iter()
        .map(|m| {
            (
                m["event"].as_str().unwrap(),
                m["subscription_id"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        names,
        vec![
            ("project.archived", carol_projects.as_str()),
            ("project.archived", carol_sub.as_str()),
            ("subscription.ended", carol_sub.as_str()),
        ]
    );
    app.finish().await;
}

#[tokio::test]
async fn reauthentication_event_reaches_only_the_own_session() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "rita", "user").await;
    let mut first = login_user_full(&app, "rita", uid).await;
    // A second session of the same user.
    let mut second = app.client();
    second
        .post(
            "/auth/login",
            json!({"username":"rita","password":PASSWORD}),
        )
        .await
        .expect(200);
    let mut ws_first = open(&app, &first.client).await;
    let mut ws_second = open(&app, &second).await;
    app.make_reauth_stale(uid).await;

    // Outside the window: refused, nothing changes; the socket survives the cookie rotation.
    let key = json!({"name":"Key"});
    let r = call(
        &mut ws_first,
        "r1",
        "me.passkeys.register_start",
        key.clone(),
    )
    .await;
    assert_eq!(r["error"]["code"], "reauthentication_required");
    let r = first
        .client
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await;
    r.expect(200);
    let ev = expect_event(&mut ws_first, "session.reauthenticated").await;
    assert_eq!(ev["topic"], "user");
    assert_eq!(
        ev["data"]["reauthenticated_until"],
        r.json()["reauthenticated_until"]
    );
    assert_nothing_pending(&mut ws_second, "n1").await;
    // The window is read from the database per request: the retry succeeds on the old socket.
    let r = call(
        &mut ws_first,
        "r2",
        "me.passkeys.register_start",
        key.clone(),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let r = call(&mut ws_second, "r3", "me.passkeys.register_start", key).await;
    assert_eq!(r["error"]["code"], "reauthentication_required");
    app.finish().await;
}

#[tokio::test]
async fn sockets_close_when_the_session_ends() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        ws_revalidate: Duration::from_secs(1),
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let alice_id = create_user(&mut admin.client, "alice", "user").await;
    let carol_id = create_user(&mut admin.client, "carol", "user").await;
    let bob_id = create_user(&mut admin.client, "bob", "user").await;
    let mut alice = login_user_full(&app, "alice", alice_id).await;
    let carol = login_user_full(&app, "carol", carol_id).await;
    let bob = login_user_full(&app, "bob", bob_id).await;

    // A cookie rotation (step-up) does not end the socket; re-validation is by session id.
    let mut ws_alice = open(&app, &alice.client).await;
    alice
        .client
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await
        .expect(200);
    expect_event(&mut ws_alice, "session.reauthenticated").await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_nothing_pending(&mut ws_alice, "n1").await;

    // Logout ends the socket at once: session.ended (logout), then 4001.
    alice.client.post_empty("/auth/logout").await.expect(200);
    expect_session_ended(&mut ws_alice, "logout").await;

    // Disabling a user (an admin revokes the sessions mid-connection) ends their socket.
    let mut ws_carol = open(&app, &carol.client).await;
    admin
        .client
        .call(
            "users.update",
            json!({"id": carol_id, "patch": {"disabled":true}}),
        )
        .await
        .expect(200);
    expect_session_ended(&mut ws_carol, "account_disabled").await;

    // Revoking the own current session: the response arrives, then 4001.
    let mut ws_bob = open(&app, &bob.client).await;
    let me = call(&mut ws_bob, "m1", "me.get", json!({})).await;
    let sid = me["result"]["session"]["id"].as_str().unwrap().to_owned();
    let r = call(&mut ws_bob, "rv", "me.sessions.revoke", json!({"id": sid})).await;
    assert_eq!(r["ok"], true, "{r}");
    expect_session_ended(&mut ws_bob, "revoked").await;

    // Revoked behind the socket's back (no event, no tick in time): the per-request session
    // check answers unauthenticated, then 4001.
    let dan_id = create_user(&mut admin.client, "dan", "user").await;
    let dan = login_user_full(&app, "dan", dan_id).await;
    let mut ws_dan = open(&app, &dan.client).await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1")
        .bind(dan_id)
        .execute(&app.pool)
        .await
        .unwrap();
    request(&mut ws_dan, "x1", "projects.list", json!({})).await;
    let (code, seen) = close_code(&mut ws_dan).await;
    assert_eq!(code, 4001);
    let resp = seen
        .iter()
        .find(|m| m["id"] == "x1")
        .expect("a response first");
    assert_eq!(resp["error"]["code"], "unauthenticated");
    assert!(
        seen.iter()
            .any(|m| m["event"] == "session.ended" && m["data"]["reason"] == "revoked")
    );

    // A role change revokes the user's sessions: their socket closes; the admin's does not.
    let eve_id = create_user(&mut admin.client, "eve", "user").await;
    let eve = login_user_full(&app, "eve", eve_id).await;
    let mut ws_eve = open(&app, &eve.client).await;
    let mut ws_admin = open(&app, &admin.client).await;
    admin
        .client
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await
        .expect(200);
    admin
        .client
        .call(
            "users.update",
            json!({"id": eve_id, "patch": {"role":"admin"}}),
        )
        .await
        .expect(200);
    expect_session_ended(&mut ws_eve, "revoked").await;
    expect_event(&mut ws_admin, "session.reauthenticated").await;
    assert_nothing_pending(&mut ws_admin, "n2").await;
    app.finish().await;
}

/// Requests count as activity, heartbeats and subscription management do not: an open but
/// unused tab reaches the idle timeout and is signed out.
#[tokio::test]
async fn idle_timeout_counts_requests_not_pings() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let app = TestApp::with(Options {
        idle_timeout: Duration::from_secs(3),
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "ivy", "user").await;
    let ivy = login_user_full(&app, "ivy", uid).await;
    let mut ws = open(&app, &ivy.client).await;
    // Requests every second keep the session alive past the idle timeout.
    for i in 0..5 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let r = call(&mut ws, &format!("a{i}"), "projects.list", json!({})).await;
        assert_eq!(r["ok"], true, "{r}");
    }
    // Pings only: the session goes idle.
    for i in 0..5 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        request(&mut ws, &format!("p{i}"), "system.ping", json!({})).await;
        let m = ws_next(&mut ws).await;
        match m {
            Some(m) if m["ok"] == true => continue,
            Some(m) => {
                assert_eq!(m["error"]["code"], "unauthenticated", "{m}");
                expect_session_ended(&mut ws, "idle").await;
                app.finish().await;
                return;
            }
            None => panic!("closed without an answer"),
        }
    }
    panic!("pings kept the session alive");
}

/// Audit entries written through a socket carry a fresh request id per request and the client
/// address captured at the upgrade.
#[tokio::test]
async fn audit_entries_written_over_the_socket_carry_request_ids() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    create_user(&mut admin.client, "una", "user").await;
    create_user(&mut admin.client, "uli", "user").await;
    let rows: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT request_id, host(ip) FROM audit_log WHERE action = 'user.created' ORDER BY id",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    for (request_id, ip) in &rows {
        let id = request_id.as_deref().expect("request id");
        assert!(Uuid::parse_str(id).is_ok(), "{id}");
        assert_eq!(ip.as_deref(), Some("127.0.0.1"));
    }
    assert_ne!(rows[0].0, rows[1].0, "one request id per request");
    app.finish().await;
}
