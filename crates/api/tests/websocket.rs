//! `GET /api/v1/ws`: handshake guards, hello, ping/pong, events filtered by visibility, and the
//! periodic session re-check (shortened to 1 s here). Run with
//! `TEST_DATABASE_URL=postgres://… cargo test -p api`.

mod support;

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use support::*;
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

type Ws = WebSocketStream<TcpStream>;

async fn connect(app: &TestApp, client: &Client, origin: Option<&str>) -> Result<Ws, WsError> {
    let mut req = format!("ws://{}/api/v1/ws", app.addr)
        .into_client_request()
        .unwrap();
    if let Some(c) = &client.cookie {
        req.headers_mut().insert(
            "cookie",
            HeaderValue::from_str(&format!("css_session={c}")).unwrap(),
        );
    }
    if let Some(o) = origin {
        req.headers_mut()
            .insert("origin", HeaderValue::from_str(o).unwrap());
    }
    let tcp = TcpStream::connect(app.addr).await.unwrap();
    tokio_tungstenite::client_async(req, tcp)
        .await
        .map(|(ws, _)| ws)
}

fn handshake_status(r: Result<Ws, WsError>) -> u16 {
    match r {
        Err(WsError::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("unexpected handshake error: {e}"),
        Ok(_) => 101,
    }
}

/// Next JSON text frame, or `None` when the socket closes. Panics after 5 s.
async fn next_json(ws: &mut Ws) -> Option<Value> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("a WebSocket message within 5 s");
        match msg {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return None,
            Some(Ok(Message::Text(t))) => return Some(serde_json::from_str(t.as_str()).unwrap()),
            Some(Ok(_)) => continue,
        }
    }
}

async fn ping(ws: &mut Ws, nonce: &str) {
    ws.send(Message::Text(
        json!({"type":"ping","nonce":nonce}).to_string().into(),
    ))
    .await
    .unwrap();
}

/// Asserts that no event is queued for this socket: a ping is answered by its pong first.
async fn assert_nothing_pending(ws: &mut Ws, nonce: &str) {
    ping(ws, nonce).await;
    let m = next_json(ws).await.unwrap();
    assert_eq!(m["type"], "pong", "unexpected message before pong: {m}");
    assert_eq!(m["nonce"], nonce);
}

/// Next `event` frame with this name (pongs are skipped).
async fn expect_event(ws: &mut Ws, name: &str) -> Value {
    loop {
        let m = next_json(ws).await.expect("socket open");
        if m["type"] == "event" {
            assert_eq!(m["name"], name, "unexpected event {m}");
            assert_eq!(m["topic"], "system");
            return m;
        }
    }
}

#[tokio::test]
async fn websocket_protocol_visibility_and_revalidation() {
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
    let mut alice = login_user_full(&app, "alice", alice_id).await;
    let carol = login_user_full(&app, "carol", carol_id).await;
    let pending = {
        create_user(&mut admin.client, "pat", "user").await;
        login_pending(&app, "pat").await
    };
    let project = create_project(&mut admin.client, "Realtime").await;

    // Handshake guards.
    assert_eq!(
        handshake_status(connect(&app, &app.client(), Some(ORIGIN)).await),
        401
    );
    assert_eq!(
        handshake_status(connect(&app, &pending, Some(ORIGIN)).await),
        403
    );
    assert_eq!(
        handshake_status(connect(&app, &alice.client, None).await),
        403
    );
    assert_eq!(
        handshake_status(connect(&app, &alice.client, Some("https://evil.example")).await),
        403
    );

    let mut ws_admin = connect(&app, &admin.client, Some(ORIGIN)).await.unwrap();
    let mut ws_alice = connect(&app, &alice.client, Some(ORIGIN)).await.unwrap();
    let mut ws_carol = connect(&app, &carol.client, Some(ORIGIN)).await.unwrap();
    for (ws, uid) in [
        (&mut ws_admin, admin.user_id),
        (&mut ws_alice, alice_id),
        (&mut ws_carol, carol_id),
    ] {
        let hello = next_json(ws).await.unwrap();
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["user_id"], uid.to_string());
        assert!(hello["server_time"].is_string());
    }

    // Ping/pong and protocol errors.
    ping(&mut ws_alice, "n1").await;
    let pong = next_json(&mut ws_alice).await.unwrap();
    assert_eq!(pong["type"], "pong");
    assert_eq!(pong["nonce"], "n1");
    ws_alice
        .send(Message::Text(r#"{"type":"subscribe"}"#.into()))
        .await
        .unwrap();
    let err = next_json(&mut ws_alice).await.unwrap();
    assert_eq!(err["type"], "error");
    assert_eq!(err["code"], "bad_request");

    // Admin-only event: only the admin socket gets it.
    create_user(&mut admin.client, "dave", "user").await;
    let ev = expect_event(&mut ws_admin, "user.created").await;
    assert!(ev["payload"]["user_id"].is_string());
    assert_nothing_pending(&mut ws_alice, "n2").await;
    assert_nothing_pending(&mut ws_carol, "n3").await;

    // Own event: alice learns about her new access, carol does not.
    set_member(&mut admin.client, project, alice_id, "reader").await;
    let ev = expect_event(&mut ws_alice, "project.access.changed").await;
    assert_eq!(ev["payload"]["project_id"], project.to_string());
    assert_eq!(ev["payload"]["level"], "reader");
    expect_event(&mut ws_admin, "project.member.set").await;
    assert_nothing_pending(&mut ws_carol, "n4").await;

    // Project event: members and admins, not other users.
    admin
        .client
        .patch(
            &format!("/projects/{project}"),
            json!({"name":"Realtime 2"}),
        )
        .await
        .expect(200);
    expect_event(&mut ws_alice, "project.updated").await;
    expect_event(&mut ws_admin, "project.updated").await;
    assert_nothing_pending(&mut ws_carol, "n5").await;

    // A cookie rotation (step-up) does not end the socket; re-validation is by session id.
    alice
        .client
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await
        .expect(200);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_nothing_pending(&mut ws_alice, "n6").await;

    // Logout ends the socket at the next re-validation, with an error frame first.
    alice.client.post_empty("/auth/logout").await.expect(200);
    let err = next_json(&mut ws_alice).await.expect("error frame");
    assert_eq!(err["type"], "error");
    assert_eq!(err["code"], "unauthenticated");
    assert!(next_json(&mut ws_alice).await.is_none(), "socket closed");

    // Disabling a user ends their socket too.
    admin
        .client
        .patch(&format!("/users/{carol_id}"), json!({"disabled":true}))
        .await
        .expect(200);
    loop {
        let m = next_json(&mut ws_carol).await.expect("error frame");
        if m["type"] == "error" {
            assert_eq!(m["code"], "unauthenticated");
            break;
        }
    }
    assert!(next_json(&mut ws_carol).await.is_none(), "socket closed");

    // The admin socket is still alive and saw the change.
    expect_event(&mut ws_admin, "user.updated").await;
    assert_nothing_pending(&mut ws_admin, "n7").await;
    let _ = ws_admin.close(None).await;
    app.finish().await;
}

/// authz-08: a member removed from a project stops receiving its events at once (not only at
/// the next periodic re-validation, here 60 s).
#[tokio::test]
async fn removed_member_stops_receiving_project_events_at_once() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "mia", "user").await;
    let mia = login_user_full(&app, "mia", uid).await;
    let project = create_project(&mut admin.client, "Private").await;
    set_member(&mut admin.client, project, uid, "reader").await;

    let mut ws = connect(&app, &mia.client, Some(ORIGIN)).await.unwrap();
    assert_eq!(next_json(&mut ws).await.unwrap()["type"], "hello");
    // Membership is cached as visible.
    admin
        .client
        .patch(&format!("/projects/{project}"), json!({"name":"Private 2"}))
        .await
        .expect(200);
    expect_event(&mut ws, "project.updated").await;

    admin
        .client
        .delete(&format!("/projects/{project}/members/{uid}"))
        .await
        .expect(200);
    let ev = expect_event(&mut ws, "project.access.changed").await;
    assert_eq!(ev["payload"]["level"], Value::Null);
    admin
        .client
        .patch(&format!("/projects/{project}"), json!({"name":"Private 3"}))
        .await
        .expect(200);
    assert_nothing_pending(&mut ws, "after-removal").await;
    let _ = ws.close(None).await;
    app.finish().await;
}
