//! Authorisation matrix: every stage-1 endpoint x {anonymous, pending session, reader,
//! resolver, non-member user, admin}, asserting the HTTP status (and the error code where the
//! guard decides). Also: every state-changing request without the same-origin `Origin` and the
//! `x-requested-with` header is rejected, and no response ever contains a secret.
//!
//! Admin probes on destructive endpoints use unknown ids (`404` proves the request passed every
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

struct Row {
    method: &'static str,
    path: String,
    body: Option<Value>,
    /// Expected status per actor, in [`ACTORS`] order.
    expect: [u16; 6],
    /// The endpoint sits behind a session guard (anonymous -> `unauthenticated`, the pending
    /// session -> `password_change_required` when 401/403 is expected).
    guarded: bool,
}

fn row(
    method: &'static str,
    path: impl Into<String>,
    body: Option<Value>,
    expect: [u16; 6],
) -> Row {
    Row {
        method,
        path: path.into(),
        body,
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
        ..row(method, path, body, expect)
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
        .post(
            "/github-credentials",
            json!({"name":"matrix","token":token}),
        )
        .await
        .expect(200);
    let repo_url = admin.client.get(&format!("/projects/{p}")).await.json()["repo_url"].clone();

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

    let rows: Vec<Row> = vec![
        // public
        public("GET", "/health", None, [200; 6]),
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
        // pending-2fa only
        row(
            "POST",
            "/auth/login/totp",
            Some(json!({"code":"000000"})),
            second_factor,
        ),
        row(
            "POST",
            "/auth/login/recovery-code",
            Some(json!({"code":"AAAA-BBBB-CCCC-DDDD"})),
            second_factor,
        ),
        row("POST", "/auth/login/passkey/start", None, second_factor),
        row(
            "POST",
            "/auth/login/passkey/finish",
            Some(finish.clone()),
            second_factor,
        ),
        // any session
        row("GET", "/me", None, [401, 200, 200, 200, 200, 200]),
        // pwchange (pending password change or full): wrong current password everywhere
        row(
            "POST",
            "/me/password",
            Some(json!({"current_password":"definitely wrong","new_password":PASSWORD})),
            [401; 6],
        ),
        // enrol (pending TOTP enrolment or full); the admin's TOTP is confirmed
        row(
            "POST",
            "/me/totp/enrol",
            None,
            [401, 403, 200, 200, 200, 409],
        ),
        row(
            "POST",
            "/me/totp/verify",
            Some(json!({"code":"000000"})),
            [401, 403, 401, 401, 401, 409],
        ),
        // user (full)
        row("PATCH", "/me", Some(json!({"locale":"en"})), full(200)),
        row("GET", "/me/recovery-codes", None, full(200)),
        row("GET", "/me/sessions", None, full(200)),
        row("DELETE", format!("/me/sessions/{r}"), None, full(404)),
        row("GET", "/me/passkeys", None, full(200)),
        row(
            "POST",
            "/me/passkeys/register/finish",
            Some(finish.clone()),
            full(401),
        ),
        row(
            "POST",
            "/auth/reauth",
            Some(json!({"method":"password","password":PASSWORD})),
            full(200),
        ),
        row("POST", "/auth/reauth/passkey/start", None, full(400)),
        row(
            "POST",
            "/auth/reauth/passkey/finish",
            Some(finish.clone()),
            full(401),
        ),
        // user+reauth (everyone re-authenticated just above)
        row(
            "POST",
            "/me/totp/disable",
            None,
            [401, 403, 409, 409, 409, 403],
        ),
        row(
            "POST",
            "/me/recovery-codes/regenerate",
            None,
            [401, 403, 409, 409, 409, 200],
        ),
        row(
            "POST",
            "/me/passkeys/register/start",
            Some(json!({"name":"Key"})),
            full(200),
        ),
        row(
            "PATCH",
            format!("/me/passkeys/{r}"),
            Some(json!({"name":"Key"})),
            full(404),
        ),
        row("DELETE", format!("/me/passkeys/{r}"), None, full(404)),
        // users (admin)
        row("GET", "/users", None, ADMIN_ONLY),
        row("POST", "/users", Some(bad_user), admin_only(400)),
        row("POST", "/users", Some(bad_admin), admin_only(400)),
        row("GET", format!("/users/{reader_id}"), None, ADMIN_ONLY),
        row(
            "PATCH",
            format!("/users/{reader_id}"),
            Some(json!({"role":"user"})),
            ADMIN_ONLY,
        ),
        row(
            "PATCH",
            format!("/users/{r}"),
            Some(json!({"display_name":"X"})),
            admin_only(404),
        ),
        row(
            "PATCH",
            format!("/users/{r}"),
            Some(json!({"role":"admin"})),
            admin_only(404),
        ),
        row("DELETE", format!("/users/{r}"), None, admin_only(404)),
        row(
            "POST",
            format!("/users/{r}/reset-password"),
            Some(json!({"new_password":PASSWORD})),
            admin_only(404),
        ),
        row(
            "POST",
            format!("/users/{r}/reset-mfa"),
            None,
            admin_only(404),
        ),
        row("POST", format!("/users/{r}/unlock"), None, admin_only(404)),
        // audit (admin)
        row("GET", "/audit-log", None, ADMIN_ONLY),
        // GitHub credentials (admin)
        row("GET", "/github-credentials", None, ADMIN_ONLY),
        row(
            "POST",
            "/github-credentials",
            Some(json!({"name":"x","token":"short"})),
            admin_only(400),
        ),
        row(
            "GET",
            format!("/github-credentials/{r}"),
            None,
            admin_only(404),
        ),
        row(
            "PATCH",
            format!("/github-credentials/{r}"),
            Some(json!({"name":"x"})),
            admin_only(404),
        ),
        row(
            "PATCH",
            format!("/github-credentials/{r}"),
            Some(json!({"token":token})),
            admin_only(404),
        ),
        row(
            "DELETE",
            format!("/github-credentials/{r}"),
            None,
            admin_only(404),
        ),
        // projects: members read, admins write, non-members see nothing
        row("GET", "/projects", None, full(200)),
        row(
            "POST",
            "/projects",
            Some(json!({"name":"Q","repo_url":"nope"})),
            admin_only(400),
        ),
        row(
            "GET",
            format!("/projects/{p}"),
            None,
            [401, 403, 200, 200, 404, 200],
        ),
        row("GET", format!("/projects/{r}"), None, full(404)),
        row(
            "PATCH",
            format!("/projects/{p}"),
            Some(json!({"repo_url": repo_url})),
            [401, 403, 403, 403, 404, 200],
        ),
        row(
            "PATCH",
            format!("/projects/{p}"),
            Some(json!({"stage_url":"https://stage.example.test"})),
            [401, 403, 403, 403, 404, 200],
        ),
        row(
            "PATCH",
            format!("/projects/{p}"),
            Some(json!({"github_credential_id":null})),
            [401, 403, 403, 403, 404, 200],
        ),
        row(
            "PATCH",
            format!("/projects/{r}"),
            Some(json!({"name":"x"})),
            full(404),
        ),
        row(
            "GET",
            format!("/projects/{p}/members"),
            None,
            [401, 403, 200, 200, 404, 200],
        ),
        row(
            "PUT",
            format!("/projects/{p}/members/{reader_id}"),
            Some(json!({"level":"reader"})),
            [401, 403, 403, 403, 404, 200],
        ),
        row(
            "DELETE",
            format!("/projects/{p}/members/{r}"),
            None,
            [401, 403, 403, 403, 404, 404],
        ),
        row(
            "DELETE",
            format!("/projects/{d}"),
            None,
            [401, 403, 403, 403, 404, 200],
        ),
        // The admin adds the outsider (as the last actor), so in the next row the outsider is a
        // resolver member (403), and that row in turn removes the reader.
        row(
            "PUT",
            format!("/projects/{p}/members/{outsider_id}"),
            Some(json!({"level":"resolver"})),
            [401, 403, 403, 403, 404, 200],
        ),
        row(
            "DELETE",
            format!("/projects/{p}/members/{reader_id}"),
            None,
            [401, 403, 403, 403, 403, 200],
        ),
    ];

    // --- CSRF: every write is rejected without both headers (before any guard) -------------
    let mut csrf_checked = 0;
    for row in rows.iter().filter(|r| r.method != "GET") {
        for (i, client) in clients.iter_mut().enumerate() {
            for csrf in [
                Csrf::Missing,
                Csrf::NoClientHeader,
                Csrf::NoOrigin,
                Csrf::ForeignOrigin,
            ] {
                let res = client
                    .send(row.method, &row.path, row.body.clone(), csrf)
                    .await;
                assert_eq!(
                    (res.status, res.code().as_deref()),
                    (403, Some("csrf_rejected")),
                    "{} {} as {} with {csrf:?}: {}",
                    row.method,
                    row.path,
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
            let res = client
                .send(row.method, &row.path, row.body.clone(), Csrf::Ok)
                .await;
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
                    "{} {} as {}: expected {expected}, got {} {}",
                    row.method,
                    row.path,
                    ACTORS[i],
                    res.status,
                    res.text()
                ));
            }
            let body = res.text();
            for s in secrets {
                assert!(
                    !body.contains(s),
                    "{} {} as {} leaked a secret: {body}",
                    row.method,
                    row.path,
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
        clients[2].get(&format!("/projects/{p}")).await.json()["github_credential"],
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
        .delete(&format!("/projects/{archived}"))
        .await
        .expect(200);
    let unknown = Uuid::new_v4();
    let mut bodies = Vec::new();
    for pid in [live, archived, unknown] {
        for (m, path, body) in [
            ("GET", format!("/projects/{pid}"), None),
            ("GET", format!("/projects/{pid}/members"), None),
            (
                "PATCH",
                format!("/projects/{pid}"),
                Some(json!({"name":"x"})),
            ),
            ("DELETE", format!("/projects/{pid}"), None),
            (
                "PUT",
                format!("/projects/{pid}/members/{uid}"),
                Some(json!({"level":"resolver"})),
            ),
            ("DELETE", format!("/projects/{pid}/members/{uid}"), None),
        ] {
            let r = user.client.send(m, &path, body, Csrf::Ok).await;
            r.expect_code(404, "not_found");
            let mut j = r.json();
            j["error"]["request_id"] = Value::Null;
            bodies.push(j);
        }
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
    // Archived projects are also invisible to admins.
    admin
        .client
        .get(&format!("/projects/{archived}"))
        .await
        .expect_code(404, "not_found");
    app.finish().await;
}
