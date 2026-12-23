//! Authorisation matrix: every remaining REST endpoint and every WebSocket method x {anonymous,
//! pending session, reader, resolver, non-member user, admin}, asserting the status (for WS
//! methods the HTTP equivalent of the error code, or the HTTP answer of the refused handshake:
//! anonymous -> `401`, pending -> `403 password_change_required`) and the error code where the
//! guard decides. Also: every state-changing REST request without the same-origin `Origin` and
//! the `x-requested-with` header is rejected, every removed REST route answers `404`, and no
//! response ever contains a secret.
//!
//! Admin probes on destructive methods use unknown ids (`404` proves the request passed every
//! guard) so the matrix can run in one database; the real effects are covered in
//! `http_flows.rs`. Run with `TEST_DATABASE_URL=postgres://… cargo test -p api`.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const ACTORS: [&str; 6] = [
    "anonymous",
    "pending",
    "reader",
    "resolver",
    "non-member",
    "admin",
];

enum Req {
    Rest {
        method: &'static str,
        path: String,
        body: Option<Value>,
    },
    Ws {
        method: &'static str,
        params: Value,
    },
}

struct Row {
    req: Req,
    /// Expected status per actor, in [`ACTORS`] order.
    expect: [u16; 6],
    /// Behind a session guard (anonymous -> `unauthenticated`, the pending session ->
    /// `password_change_required` when 401/403 is expected, members -> `forbidden` on 403).
    guarded: bool,
}

impl Row {
    fn label(&self) -> String {
        match &self.req {
            Req::Rest { method, path, .. } => format!("{method} {path}"),
            Req::Ws { method, .. } => format!("ws {method}"),
        }
    }
}

fn rest(
    method: &'static str,
    path: impl Into<String>,
    body: Option<Value>,
    expect: [u16; 6],
) -> Row {
    Row {
        req: Req::Rest {
            method,
            path: path.into(),
            body,
        },
        expect,
        guarded: true,
    }
}

fn public(
    method: &'static str,
    path: impl Into<String>,
    body: Option<Value>,
    expect: [u16; 6],
) -> Row {
    Row {
        guarded: false,
        ..rest(method, path, body, expect)
    }
}

fn ws(method: &'static str, params: Value, expect: [u16; 6]) -> Row {
    Row {
        req: Req::Ws { method, params },
        expect,
        guarded: true,
    }
}

const ADMIN_ONLY: [u16; 6] = [401, 403, 403, 403, 403, 200];

fn admin_only(status_for_admin: u16) -> [u16; 6] {
    let mut e = ADMIN_ONLY;
    e[5] = status_for_admin;
    e
}

fn full(status: u16) -> [u16; 6] {
    [401, 403, status, status, status, status]
}

async fn run(client: &mut Client, req: &Req, csrf: Csrf) -> Resp {
    match req {
        Req::Rest { method, path, body } => client.send(method, path, body.clone(), csrf).await,
        Req::Ws { method, params } => client.call(method, params.clone()).await,
    }
}

#[tokio::test]
async fn authorisation_matrix() {
    let Some(app) = TestApp::start().await else {
        return;
    };

    // --- fixtures ----------------------------------------------------------------------
    let mut admin = setup_admin(&app).await;
    let seed_b32 = auth::totp::seed_base32(admin.seed.as_ref().unwrap());
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    create_user(&mut admin.client, "pending", "user").await;
    let reader = login_user_full(&app, "reader", reader_id).await;
    let resolver = login_user_full(&app, "resolver", resolver_id).await;
    let outsider = login_user_full(&app, "outsider", outsider_id).await;
    let pending = login_pending(&app, "pending").await;

    let p = create_project(&mut admin.client, "Primary").await;
    let d = create_project(&mut admin.client, "Disposable").await;
    for project in [p, d] {
        set_member(&mut admin.client, project, reader_id, "reader").await;
        set_member(&mut admin.client, project, resolver_id, "resolver").await;
    }
    let token = format!("github_pat_{}", "Mtx0Tok3".repeat(5));
    admin
        .client
        .call(
            "github_credentials.create",
            json!({"name":"matrix","token":token}),
        )
        .await
        .expect(200);
    let repo_url = admin
        .client
        .call("projects.get", json!({"id": p}))
        .await
        .json()["repo_url"]
        .clone();

    let mut clients: Vec<Client> = vec![
        app.client(),
        pending,
        reader.client,
        resolver.client,
        outsider.client,
        admin.client,
    ];

    let r = Uuid::new_v4();
    let bad_user = json!({"username":"!bad","display_name":"X","role":"user","initial_password":INITIAL_PASSWORD});
    let bad_admin = json!({"username":"!bad","display_name":"X","role":"admin","initial_password":INITIAL_PASSWORD});
    let finish = json!({"challenge_id": Uuid::new_v4(), "credential": {}});
    let second_factor = [401, 403, 403, 403, 403, 403];
    let member_read = [401, 403, 200, 200, 404, 200];
    let project_admin = [401, 403, 403, 403, 404, 200];

    let rows: Vec<Row> = vec![
        // --- REST: public
        public("GET", "/health", None, [200; 6]),
        public("GET", "/config", None, [200; 6]),
        public("GET", "/setup/status", None, [200; 6]),
        public(
            "POST",
            "/setup",
            Some(
                json!({"setup_token":"x","username":"y","display_name":"Y","password":PASSWORD,"locale":"en"}),
            ),
            [409; 6],
        ),
        public(
            "POST",
            "/auth/login",
            Some(json!({"username":"ghost","password":"no such account"})),
            [401; 6],
        ),
        public("POST", "/auth/passkey/start", None, [200; 6]),
        public(
            "POST",
            "/auth/passkey/finish",
            Some(finish.clone()),
            [401; 6],
        ),
        // --- REST: pending-2fa only
        rest(
            "POST",
            "/auth/login/totp",
            Some(json!({"code":"000000"})),
            second_factor,
        ),
        rest(
            "POST",
            "/auth/login/recovery-code",
            Some(json!({"code":"AAAA-BBBB-CCCC-DDDD"})),
            second_factor,
        ),
        rest("POST", "/auth/login/passkey/start", None, second_factor),
        rest(
            "POST",
            "/auth/login/passkey/finish",
            Some(finish.clone()),
            second_factor,
        ),
        // --- REST: any session (the session bootstrap)
        rest("GET", "/me", None, [401, 200, 200, 200, 200, 200]),
        // --- REST: pwchange (pending password change or full): wrong current password
        rest(
            "POST",
            "/me/password",
            Some(json!({"current_password":"definitely wrong","new_password":PASSWORD})),
            [401; 6],
        ),
        // --- REST: enrol (pending TOTP enrolment or full); the admin's TOTP is confirmed
        rest(
            "POST",
            "/me/totp/enrol",
            None,
            [401, 403, 200, 200, 200, 409],
        ),
        rest(
            "POST",
            "/me/totp/verify",
            Some(json!({"code":"000000"})),
            [401, 403, 401, 401, 401, 409],
        ),
        // --- WS: user (full)
        ws("system.ping", json!({"nonce":"n"}), full(200)),
        ws("me.get", json!({}), full(200)),
        ws("me.update", json!({"locale":"en"}), full(200)),
        ws("me.recovery_codes.status", json!({}), full(200)),
        ws("me.sessions.list", json!({}), full(200)),
        ws("me.sessions.revoke", json!({"id": r}), full(404)),
        ws("me.passkeys.list", json!({}), full(200)),
        ws("me.passkeys.register_finish", finish.clone(), full(401)),
        ws("events.subscribe", json!({"topic":"projects"}), full(200)),
        ws("events.subscribe", json!({"topic":"admin"}), ADMIN_ONLY),
        ws(
            "events.subscribe",
            json!({"topic": format!("project:{p}")}),
            member_read,
        ),
        ws(
            "events.subscribe",
            json!({"topic": format!("project:{r}")}),
            full(404),
        ),
        ws(
            "events.unsubscribe",
            json!({"subscription_id":"s-999"}),
            full(404),
        ),
        // --- REST: step-up (user)
        rest(
            "POST",
            "/auth/reauth",
            Some(json!({"method":"password","password":PASSWORD})),
            full(200),
        ),
        rest("POST", "/auth/reauth/passkey/start", None, full(400)),
        rest(
            "POST",
            "/auth/reauth/passkey/finish",
            Some(finish.clone()),
            full(401),
        ),
        // --- WS: user+reauth (everyone re-authenticated just above)
        ws("me.totp.disable", json!({}), [401, 403, 409, 409, 409, 403]),
        ws(
            "me.recovery_codes.regenerate",
            json!({}),
            [401, 403, 409, 409, 409, 200],
        ),
        ws(
            "me.passkeys.register_start",
            json!({"name":"Key"}),
            full(200),
        ),
        ws(
            "me.passkeys.rename",
            json!({"id": r, "name":"Key"}),
            full(404),
        ),
        ws("me.passkeys.delete", json!({"id": r}), full(404)),
        // --- WS: users (admin)
        ws("users.list", json!({}), ADMIN_ONLY),
        ws("users.create", bad_user, admin_only(400)),
        ws("users.create", bad_admin, admin_only(400)),
        ws("users.get", json!({"id": reader_id}), ADMIN_ONLY),
        ws(
            "users.update",
            json!({"id": reader_id, "patch": {"role":"user"}}),
            ADMIN_ONLY,
        ),
        ws(
            "users.update",
            json!({"id": r, "patch": {"display_name":"X"}}),
            admin_only(404),
        ),
        ws(
            "users.update",
            json!({"id": r, "patch": {"role":"admin"}}),
            admin_only(404),
        ),
        ws("users.delete", json!({"id": r}), admin_only(404)),
        ws(
            "users.reset_password",
            json!({"id": r, "new_password":PASSWORD}),
            admin_only(404),
        ),
        ws("users.reset_mfa", json!({"id": r}), admin_only(404)),
        ws("users.unlock", json!({"id": r}), admin_only(404)),
        // --- WS: audit (admin)
        ws("audit_log.list", json!({}), ADMIN_ONLY),
        // --- WS: GitHub credentials (admin)
        ws("github_credentials.list", json!({}), ADMIN_ONLY),
        ws(
            "github_credentials.create",
            json!({"name":"x","token":"short"}),
            admin_only(400),
        ),
        ws("github_credentials.get", json!({"id": r}), admin_only(404)),
        ws(
            "github_credentials.update",
            json!({"id": r, "patch": {"name":"x"}}),
            admin_only(404),
        ),
        ws(
            "github_credentials.update",
            json!({"id": r, "patch": {"token":token}}),
            admin_only(404),
        ),
        ws(
            "github_credentials.delete",
            json!({"id": r}),
            admin_only(404),
        ),
        // --- WS: projects: members read, admins write, non-members see nothing
        ws("projects.list", json!({}), full(200)),
        ws("llm_activity.get", json!({}), full(200)),
        ws(
            "projects.create",
            json!({"name":"Q","repo_url":"nope"}),
            admin_only(400),
        ),
        ws("projects.get", json!({"id": p}), member_read),
        ws("projects.get", json!({"id": r}), full(404)),
        ws(
            "projects.update",
            json!({"id": p, "patch": {"repo_url": repo_url}}),
            project_admin,
        ),
        ws(
            "projects.update",
            json!({"id": p, "patch": {"stage_url":"https://stage.example.test"}}),
            project_admin,
        ),
        ws(
            "projects.update",
            json!({"id": p, "patch": {"github_credential_id":null}}),
            project_admin,
        ),
        ws(
            "projects.update",
            json!({"id": r, "patch": {"name":"x"}}),
            full(404),
        ),
        ws(
            "projects.members.list",
            json!({"project_id": p}),
            member_read,
        ),
        ws(
            "projects.members.put",
            json!({"project_id": p, "user_id": reader_id, "level":"reader"}),
            project_admin,
        ),
        ws(
            "projects.members.remove",
            json!({"project_id": p, "user_id": r}),
            [401, 403, 403, 403, 404, 404],
        ),
        ws("projects.archive", json!({"id": d}), project_admin),
        // The admin adds the outsider (as the last actor), so in the next row the outsider is a
        // resolver member (403), and that row in turn removes the reader.
        ws(
            "projects.members.put",
            json!({"project_id": p, "user_id": outsider_id, "level":"resolver"}),
            project_admin,
        ),
        ws(
            "projects.members.remove",
            json!({"project_id": p, "user_id": reader_id}),
            [401, 403, 403, 403, 403, 200],
        ),
    ];

    // Every stage-1 catalogue method appears in the matrix (stage-2 methods: stage2_skeleton.rs
    // until WP8 adds them here).
    for m in api::ws::methods::all().filter(|m| m.stage == 1) {
        assert!(
            rows.iter()
                .any(|r| matches!(&r.req, Req::Ws { method, .. } if *method == m.name)),
            "{} is missing from the matrix",
            m.name
        );
    }

    // --- CSRF: every REST write is rejected without both headers (before any guard) --------
    let mut csrf_checked = 0;
    for row in &rows {
        let Req::Rest { method, path, body } = &row.req else {
            continue;
        };
        if *method == "GET" {
            continue;
        }
        for (i, client) in clients.iter_mut().enumerate() {
            for csrf in [
                Csrf::Missing,
                Csrf::NoClientHeader,
                Csrf::NoOrigin,
                Csrf::ForeignOrigin,
            ] {
                let res = client.send(method, path, body.clone(), csrf).await;
                assert_eq!(
                    (res.status, res.code().as_deref()),
                    (403, Some("csrf_rejected")),
                    "{method} {path} as {} with {csrf:?}: {}",
                    ACTORS[i],
                    res.text()
                );
                csrf_checked += 1;
            }
        }
    }
    assert!(csrf_checked > 300);
    // Reads need no CSRF headers.
    clients[5]
        .send("GET", "/me", None, Csrf::Missing)
        .await
        .expect(200);

    // --- the matrix ------------------------------------------------------------------------
    let secrets = [
        token.as_str(),
        seed_b32.as_str(),
        PASSWORD,
        INITIAL_PASSWORD,
        "$argon2",
    ];
    let mut failures = Vec::new();
    for row in &rows {
        for (i, client) in clients.iter_mut().enumerate() {
            let res = run(client, &row.req, Csrf::Ok).await;
            let expected = row.expect[i];
            let code = res.code();
            let mut ok = res.status == expected;
            if ok && row.guarded {
                ok = match (i, expected) {
                    (0, 401) => code.as_deref() == Some("unauthenticated"),
                    (1, 403) => code.as_deref() == Some("password_change_required"),
                    (2..=5, 403) => code.as_deref() == Some("forbidden"),
                    _ => true,
                };
            }
            if !ok {
                failures.push(format!(
                    "{} as {}: expected {expected}, got {} {}",
                    row.label(),
                    ACTORS[i],
                    res.status,
                    res.text()
                ));
            }
            let body = res.text();
            for s in secrets {
                assert!(
                    !body.contains(s),
                    "{} as {} leaked a secret: {body}",
                    row.label(),
                    ACTORS[i]
                );
            }
        }
    }
    assert!(
        failures.is_empty(),
        "matrix failures:\n{}",
        failures.join("\n")
    );

    // Admin-only fields: members never see the GitHub credential reference.
    assert_eq!(
        clients[2]
            .call("projects.get", json!({"id": p}))
            .await
            .json()["github_credential"],
        Value::Null
    );
    app.finish().await;
}

/// Non-members cannot learn whether a project exists: an archived project, an unknown id and a
/// foreign project all look the same.
#[tokio::test]
async fn non_members_cannot_probe_projects() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "probe", "user").await;
    let mut user = login_user_full(&app, "probe", uid).await;
    let live = create_project(&mut admin.client, "Live").await;
    let archived = create_project(&mut admin.client, "Gone").await;
    admin
        .client
        .call("projects.archive", json!({"id": archived}))
        .await
        .expect(200);
    let unknown = Uuid::new_v4();
    let mut bodies = Vec::new();
    for pid in [live, archived, unknown] {
        for (m, params) in [
            ("projects.get", json!({"id": pid})),
            ("projects.members.list", json!({"project_id": pid})),
            ("projects.update", json!({"id": pid, "patch": {"name":"x"}})),
            ("projects.archive", json!({"id": pid})),
            (
                "projects.members.put",
                json!({"project_id": pid, "user_id": uid, "level":"resolver"}),
            ),
            (
                "projects.members.remove",
                json!({"project_id": pid, "user_id": uid}),
            ),
            (
                "events.subscribe",
                json!({"topic": format!("project:{pid}")}),
            ),
        ] {
            let r = user.client.call(m, params).await;
            r.expect_code(404, "not_found");
            let mut j = r.json();
            j["error"]["request_id"] = Value::Null;
            bodies.push(j);
        }
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:?}");
    // Archived projects are also invisible to admins.
    admin
        .client
        .call("projects.get", json!({"id": archived}))
        .await
        .expect_code(404, "not_found");
    app.finish().await;
}

/// The REST routes replaced by WebSocket methods are gone: `404 not_found` for every actor,
/// with valid CSRF headers (ADR 0024).
#[tokio::test]
async fn removed_rest_routes_answer_404() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let admin = setup_admin(&app).await;
    let id = Uuid::new_v4();
    let removed: Vec<(&str, String)> = vec![
        ("PATCH", "/me".into()),
        ("POST", "/me/totp/disable".into()),
        ("GET", "/me/recovery-codes".into()),
        ("POST", "/me/recovery-codes/regenerate".into()),
        ("GET", "/me/sessions".into()),
        ("DELETE", format!("/me/sessions/{id}")),
        ("GET", "/me/passkeys".into()),
        ("POST", "/me/passkeys/register/start".into()),
        ("POST", "/me/passkeys/register/finish".into()),
        ("PATCH", format!("/me/passkeys/{id}")),
        ("DELETE", format!("/me/passkeys/{id}")),
        ("GET", "/users".into()),
        ("POST", "/users".into()),
        ("GET", format!("/users/{id}")),
        ("PATCH", format!("/users/{id}")),
        ("DELETE", format!("/users/{id}")),
        ("POST", format!("/users/{id}/reset-password")),
        ("POST", format!("/users/{id}/reset-mfa")),
        ("POST", format!("/users/{id}/unlock")),
        ("GET", "/projects".into()),
        ("POST", "/projects".into()),
        ("GET", format!("/projects/{id}")),
        ("PATCH", format!("/projects/{id}")),
        ("DELETE", format!("/projects/{id}")),
        ("GET", format!("/projects/{id}/members")),
        ("PUT", format!("/projects/{id}/members/{id}")),
        ("DELETE", format!("/projects/{id}/members/{id}")),
        ("GET", "/github-credentials".into()),
        ("POST", "/github-credentials".into()),
        ("GET", format!("/github-credentials/{id}")),
        ("PATCH", format!("/github-credentials/{id}")),
        ("DELETE", format!("/github-credentials/{id}")),
        ("GET", "/audit-log".into()),
        // Kept paths answer 404 for other methods too.
        ("DELETE", "/me".into()),
        ("GET", "/auth/login".into()),
        ("POST", "/ws".into()),
    ];
    for mut client in [app.client(), admin.client.clone()] {
        for (method, path) in &removed {
            let body = (*method != "GET" && *method != "DELETE").then(|| json!({}));
            let r = client.send(method, path, body, Csrf::Ok).await;
            assert_eq!(
                (r.status, r.code().as_deref()),
                (404, Some("not_found")),
                "{method} {path}: {}",
                r.text()
            );
        }
    }
    app.finish().await;
}
