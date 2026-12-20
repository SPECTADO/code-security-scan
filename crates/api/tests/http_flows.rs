//! End-to-end flows against a real server and database: setup with TOTP enrolment and the login
//! steps (REST), user administration with the forced password change, project CRUD, membership
//! levels, step-up re-authentication, GitHub credentials (write-only token, optional live
//! check) — the operations over the WebSocket ([`Client::call`]) — and the error envelope.
//!
//! Run with `TEST_DATABASE_URL=postgres://… cargo test -p api`.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test]
async fn setup_login_and_second_factor() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut anon = app.client();
    let s = anon.get("/setup/status").await;
    s.expect(200);
    assert_eq!(s.json()["initialized"], false);
    assert_eq!(s.json()["supported_locales"], json!(["en", "cs"]));

    // Wrong setup token.
    anon.post(
        "/setup",
        json!({"setup_token":"nope","username":"admin","display_name":"A","password":PASSWORD,"locale":"en"}),
    )
    .await
    .expect_code(401, "invalid_setup_token");

    let mut admin = setup_admin(&app).await;
    let seed = admin.seed.clone().unwrap();
    let me = admin.client.get("/me").await.json();
    assert_eq!(me["user"]["role"], "admin");
    assert_eq!(me["user"]["is_bootstrap_admin"], true);
    assert_eq!(me["user"]["totp_enabled"], true);
    assert_eq!(me["user"]["recovery_codes_remaining"], 10);
    assert_eq!(me["session"]["state"], "full");
    assert_eq!(
        me["session"]["auth_methods"],
        json!(["setup_token", "password", "totp"])
    );
    assert!(me.to_string().find("secret").is_none());

    // Setup is closed now.
    assert_eq!(anon.get("/setup/status").await.json()["initialized"], true);
    // (`scanctl setup-token` refuses to issue a token now; any token gets the same answer.)
    anon.post(
        "/setup",
        json!({"setup_token":"any","username":"x2","display_name":"X","password":PASSWORD,"locale":"en"}),
    )
    .await
    .expect_code(409, "setup_already_completed");

    // Logout clears the cookie and revokes the session.
    let old_cookie = admin.client.cookie.clone();
    admin.client.post_empty("/auth/logout").await.expect(200);
    assert!(admin.client.cookie.is_none());
    let mut stale = app.client();
    stale.cookie = old_cookie;
    stale.get("/me").await.expect_code(401, "unauthenticated");

    // Password login of an admin always needs TOTP (row 6).
    let mut c = app.client();
    c.post(
        "/auth/login",
        json!({"username":"admin","password":"wrong password here"}),
    )
    .await
    .expect_code(401, "invalid_credentials");
    c.post(
        "/auth/login",
        json!({"username":"nobody","password":"wrong password here"}),
    )
    .await
    .expect_code(401, "invalid_credentials");
    let r = c
        .post(
            "/auth/login",
            json!({"username":"admin","password":PASSWORD}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "pending_second_factor");
    assert_eq!(
        r.json()["second_factor_methods"],
        json!(["totp", "recovery_code"])
    );
    assert!(r.json().get("me").is_none());
    let pending_cookie = c.cookie.clone();
    c.call("projects.list", json!({}))
        .await
        .expect_code(403, "second_factor_required");
    assert_eq!(
        c.get("/me").await.json()["session"]["state"],
        "pending_second_factor"
    );
    c.post_empty("/auth/login/passkey/start")
        .await
        .expect_code(403, "forbidden");
    c.post("/auth/login/totp", json!({"code":"000000"}))
        .await
        .expect_code(401, "invalid_totp");
    app.forget_totp_step(admin.user_id).await;
    let code = totp_now(&seed);
    let r = c.post("/auth/login/totp", json!({ "code": code })).await;
    r.expect(200);
    assert_eq!(r.json()["status"], "full");
    assert_eq!(r.json()["me"]["user"]["username"], "admin");
    assert_ne!(
        c.cookie, pending_cookie,
        "every login step rotates the cookie"
    );
    c.call("projects.list", json!({})).await.expect(200);

    // The same code again is a replay, then a recovery code works once.
    let mut c2 = app.client();
    c2.post(
        "/auth/login",
        json!({"username":"admin","password":PASSWORD}),
    )
    .await
    .expect(200);
    c2.post("/auth/login/totp", json!({ "code": code }))
        .await
        .expect_code(401, "invalid_totp");
    let (_, codes) = {
        // Fresh recovery codes for the test (regenerate needs a recent step-up; `c` is fresh).
        let r = c.call("me.recovery_codes.regenerate", json!({})).await;
        r.expect(200);
        let codes: Vec<String> = r.json()["codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(codes.len(), 10);
        ((), codes)
    };
    let r = c2
        .post("/auth/login/recovery-code", json!({ "code": codes[0] }))
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "full");
    assert_eq!(
        c2.call("me.recovery_codes.status", json!({})).await.json()["remaining"],
        9
    );
    let mut c3 = app.client();
    c3.post(
        "/auth/login",
        json!({"username":"admin","password":PASSWORD}),
    )
    .await
    .expect(200);
    c3.post("/auth/login/recovery-code", json!({ "code": codes[0] }))
        .await
        .expect_code(401, "invalid_recovery_code");

    // Sessions: the list marks the current one; revoking another one ends it.
    let list = c.call("me.sessions.list", json!({})).await.json();
    let arr = list.as_array().unwrap();
    assert!(arr.iter().filter(|s| s["current"] == true).count() == 1);
    let me2 = c2.get("/me").await.json();
    let sid = me2["session"]["id"].as_str().unwrap().to_owned();
    c.call("me.sessions.revoke", json!({"id": sid}))
        .await
        .expect(200);
    c2.get("/me").await.expect_code(401, "unauthenticated");
    c.call("me.sessions.revoke", json!({"id": sid}))
        .await
        .expect_code(404, "not_found");

    // Profile preferences.
    let r = c
        .call("me.update", json!({"display_name":"Boss","locale":"cs"}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["user"]["display_name"], "Boss");
    assert_eq!(r.json()["user"]["locale"], "cs");
    c.call("me.update", json!({"display_name":"   "}))
        .await
        .expect_code(400, "validation_failed");
    assert_eq!(app.audit_count("user.preferences.updated").await, 1);

    // Admins cannot disable their TOTP.
    c.call("me.totp.disable", json!({}))
        .await
        .expect_code(403, "forbidden");
    // TOTP already confirmed.
    c.post_empty("/me/totp/enrol")
        .await
        .expect_code(409, "conflict");

    app.finish().await;
}

#[tokio::test]
async fn users_forced_password_change_and_admin_rules() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;

    // Validation and policy.
    let r = admin
        .client
        .call("users.create", json!({"username":"!bad","display_name":"","email":"nope","role":"user","initial_password":INITIAL_PASSWORD}))
        .await;
    r.expect_code(400, "validation_failed");
    let body = r.json();
    let fields: Vec<&str> = body["error"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["field"].as_str().unwrap())
        .collect();
    assert_eq!(fields, vec!["username", "display_name", "email"]);
    admin
        .client
        .call("users.create", json!({"username":"alice","display_name":"Alice","role":"user","initial_password":"short"}))
        .await
        .expect_code(400, "password_policy");

    let alice = create_user(&mut admin.client, "alice", "user").await;
    // Duplicate username (case-insensitive) and e-mail.
    let r = admin
        .client
        .call("users.create", json!({"username":"ALICE","display_name":"A","email":"alice@example.com","role":"user","initial_password":INITIAL_PASSWORD}))
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"][0]["reason"], "taken");

    // Forced password change (row 10 -> 1).
    let mut pending = login_pending(&app, "alice").await;
    pending
        .call("projects.list", json!({}))
        .await
        .expect_code(403, "password_change_required");
    assert_eq!(
        pending.get("/me").await.json()["user"]["password_change_required"],
        true
    );
    pending
        .post(
            "/me/password",
            json!({"current_password":"wrong password!!","new_password":PASSWORD}),
        )
        .await
        .expect_code(401, "invalid_credentials");
    pending
        .post(
            "/me/password",
            json!({"current_password":INITIAL_PASSWORD,"new_password":"aaaaaaaaaaaaaaa"}),
        )
        .await
        .expect_code(400, "password_policy");
    let r = pending
        .post(
            "/me/password",
            json!({"current_password":INITIAL_PASSWORD,"new_password":PASSWORD}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "full");
    assert_eq!(r.json()["me"]["user"]["password_change_required"], false);
    let mut alice_c = pending;
    alice_c.call("projects.list", json!({})).await.expect(200);
    // Users cannot reach admin endpoints.
    alice_c
        .call("users.list", json!({}))
        .await
        .expect_code(403, "forbidden");

    // A new admin: password change, then TOTP enrolment (rows 8 + 10).
    let second = create_user(&mut admin.client, "second", "admin").await;
    let mut sc = login_pending(&app, "second").await;
    let r = sc
        .post(
            "/me/password",
            json!({"current_password":INITIAL_PASSWORD,"new_password":PASSWORD}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["status"], "pending_totp_enrolment");
    sc.call("projects.list", json!({}))
        .await
        .expect_code(403, "totp_enrolment_required");
    enrol_totp(&mut sc).await;
    sc.call("users.list", json!({})).await.expect(200);

    // Bootstrap admin protection, self rules.
    sc.call(
        "users.update",
        json!({"id": admin.user_id, "patch": {"role":"user"}}),
    )
    .await
    .expect_code(409, "bootstrap_admin_protected");
    sc.call(
        "users.update",
        json!({"id": admin.user_id, "patch": {"disabled":true}}),
    )
    .await
    .expect_code(409, "bootstrap_admin_protected");
    sc.call("users.delete", json!({"id": admin.user_id}))
        .await
        .expect_code(409, "bootstrap_admin_protected");
    sc.call(
        "users.update",
        json!({"id": second, "patch": {"role":"user"}}),
    )
    .await
    .expect_code(403, "forbidden");
    sc.call(
        "users.update",
        json!({"id": second, "patch": {"disabled":true}}),
    )
    .await
    .expect_code(403, "forbidden");
    sc.call("users.delete", json!({"id": second}))
        .await
        .expect_code(403, "forbidden");
    sc.call(
        "users.reset_password",
        json!({"id": second, "new_password":PASSWORD}),
    )
    .await
    .expect_code(403, "forbidden");
    sc.call("users.reset_mfa", json!({"id": second}))
        .await
        .expect_code(403, "forbidden");
    // Self profile edits through /users are fine.
    sc.call(
        "users.update",
        json!({"id": second, "patch": {"display_name":"Second Admin"}}),
    )
    .await
    .expect(200);

    // Promotion removes memberships and revokes sessions; demotion back.
    let project = create_project(&mut admin.client, "Payments").await;
    set_member(&mut admin.client, project, alice, "resolver").await;
    let r = admin
        .client
        .call(
            "users.update",
            json!({"id": alice, "patch": {"role":"admin"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["role"], "admin");
    alice_c.get("/me").await.expect_code(401, "unauthenticated");
    assert_eq!(
        app.count("SELECT count(*) FROM project_members").await,
        0,
        "promotion removes memberships"
    );
    assert_eq!(app.audit_count("project.member.removed").await, 1);
    assert_eq!(app.audit_count("user.role.changed").await, 1);
    // A promoted user has no TOTP, so the admin login rules apply at once (row 8).
    let mut ac = app.client();
    let r = ac
        .post(
            "/auth/login",
            json!({"username":"alice","password":PASSWORD}),
        )
        .await;
    assert_eq!(r.json()["status"], "pending_totp_enrolment");
    admin
        .client
        .call(
            "users.update",
            json!({"id": alice, "patch": {"role":"user"}}),
        )
        .await
        .expect(200);
    ac.get("/me").await.expect_code(401, "unauthenticated");
    // Admin targets are never members.
    admin
        .client
        .call(
            "projects.members.put",
            json!({"project_id": project, "user_id": second, "level":"reader"}),
        )
        .await
        .expect_code(400, "validation_failed");

    // Disable / enable.
    let mut alice_c = app.client();
    alice_c
        .post(
            "/auth/login",
            json!({"username":"alice","password":PASSWORD}),
        )
        .await
        .expect(200);
    alice_c.call("projects.list", json!({})).await.expect(200);
    let r = admin
        .client
        .call(
            "users.update",
            json!({"id": alice, "patch": {"disabled":true}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["disabled"], true);
    alice_c.get("/me").await.expect_code(401, "unauthenticated");
    app.client()
        .post(
            "/auth/login",
            json!({"username":"alice","password":PASSWORD}),
        )
        .await
        .expect_code(401, "invalid_credentials");
    let list = admin.client.call("users.list", json!({})).await.json();
    assert!(
        !list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "alice"),
        "disabled users are hidden by default"
    );
    let list = admin
        .client
        .call("users.list", json!({"include_disabled": true, "q": "ali"}))
        .await
        .json();
    assert_eq!(list["total"], 1);
    admin
        .client
        .call(
            "users.update",
            json!({"id": alice, "patch": {"disabled":false}}),
        )
        .await
        .expect(200);
    assert_eq!(app.audit_count("user.disabled").await, 1);
    assert_eq!(app.audit_count("user.enabled").await, 1);

    // Admin password reset forces another change.
    admin
        .client
        .call(
            "users.reset_password",
            json!({"id": alice, "new_password":INITIAL_PASSWORD}),
        )
        .await
        .expect(200);
    login_pending(&app, "alice").await;

    // Unlock and reset-mfa on an unknown id.
    let unknown = Uuid::new_v4();
    admin
        .client
        .call("users.unlock", json!({"id": unknown}))
        .await
        .expect_code(404, "not_found");
    admin
        .client
        .call("users.unlock", json!({"id": alice}))
        .await
        .expect(200);

    // Delete: the account disappears and its username is free again.
    admin
        .client
        .call("users.delete", json!({"id": alice}))
        .await
        .expect(200);
    admin
        .client
        .call("users.get", json!({"id": alice}))
        .await
        .expect_code(404, "not_found");
    app.client()
        .post(
            "/auth/login",
            json!({"username":"alice","password":PASSWORD}),
        )
        .await
        .expect_code(401, "invalid_credentials");
    create_user(&mut admin.client, "alice", "user").await;
    // Deleting an admin (step-up is fresh): allowed, the bootstrap admin stays active.
    admin
        .client
        .call("users.delete", json!({"id": second}))
        .await
        .expect(200);
    assert_eq!(
        app.count("SELECT count(*) FROM secrets").await,
        1,
        "only the bootstrap admin's TOTP seed remains"
    );

    app.finish().await;
}

#[tokio::test]
async fn projects_crud_and_membership_levels() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let mut reader = login_user_full(&app, "reader", reader_id).await;
    let mut resolver = login_user_full(&app, "resolver", resolver_id).await;
    let mut outsider = login_user_full(&app, "outsider", outsider_id).await;

    // Create: slug from the name, repo URL normalised, defaults.
    let r = admin
        .client
        .call(
            "projects.create",
            json!({"name":"Payments API","repo_url":"https://github.com/acme/payments-api.git/"}),
        )
        .await;
    r.expect(200);
    let p = r.json();
    let pid = id(&p);
    assert_eq!(p["slug"], "payments-api");
    assert_eq!(p["repo_url"], "https://github.com/acme/payments-api");
    assert_eq!(p["default_branch"], "main");
    assert_eq!(p["output_language"], "en");
    assert_eq!(p["my_access"], "admin");
    admin
        .client
        .call(
            "projects.create",
            json!({"name":"Payments API","repo_url":"https://github.com/acme/other"}),
        )
        .await
        .expect_code(400, "validation_failed");
    let r = admin
        .client
        .call("projects.create", json!({"name":"X","repo_url":"https://gitlab.com/a/b","stage_url":"ftp://x","output_language":"english"}))
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"].as_array().unwrap().len(), 3);
    admin
        .client
        .call("projects.create", json!({"name":"Y","repo_url":"https://github.com/a/y","github_credential_id":Uuid::new_v4()}))
        .await
        .expect_code(400, "validation_failed");

    // Membership levels.
    set_member(&mut admin.client, pid, reader_id, "reader").await;
    set_member(&mut admin.client, pid, resolver_id, "resolver").await;
    // Idempotent upsert: no second audit entry.
    set_member(&mut admin.client, pid, reader_id, "reader").await;
    assert_eq!(app.audit_count("project.member.set").await, 2);
    admin
        .client
        .call(
            "projects.members.put",
            json!({"project_id": pid, "user_id": Uuid::new_v4(), "level":"reader"}),
        )
        .await
        .expect_code(404, "not_found");
    let r = admin
        .client
        .call(
            "projects.members.put",
            json!({"project_id": pid, "user_id": admin.user_id, "level":"reader"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"][0]["field"], "user_id");
    assert_eq!(r.json()["error"]["fields"][0]["reason"], "admin_has_access");

    let lr = reader.client.call("projects.list", json!({})).await.json();
    assert_eq!(lr["total"], 1);
    assert_eq!(lr["items"][0]["my_access"], "reader");
    assert_eq!(lr["items"][0]["github_credential"], Value::Null);
    let lr = resolver
        .client
        .call("projects.list", json!({}))
        .await
        .json();
    assert_eq!(lr["items"][0]["my_access"], "resolver");
    assert_eq!(
        outsider
            .client
            .call("projects.list", json!({}))
            .await
            .json()["total"],
        0
    );
    let g = reader.client.call("projects.get", json!({"id": pid})).await;
    g.expect(200);
    assert_eq!(g.json()["my_access"], "reader");
    outsider
        .client
        .call("projects.get", json!({"id": pid}))
        .await
        .expect_code(404, "not_found");
    let members = reader
        .client
        .call("projects.members.list", json!({"project_id": pid}))
        .await;
    members.expect(200);
    let m = members.json();
    assert_eq!(m.as_array().unwrap().len(), 2);
    assert_eq!(m[0]["user"]["username"], "reader");
    assert_eq!(m[0]["added_by"]["username"], "admin");
    outsider
        .client
        .call("projects.members.list", json!({"project_id": pid}))
        .await
        .expect_code(404, "not_found");

    // Members cannot change configuration or membership; outsiders do not see the project.
    for c in [&mut reader.client, &mut resolver.client] {
        c.call(
            "projects.update",
            json!({"id": pid, "patch": {"repo_url":"https://github.com/evil/repo"}}),
        )
        .await
        .expect_code(403, "forbidden");
        c.call(
            "projects.members.put",
            json!({"project_id": pid, "user_id": outsider_id, "level":"resolver"}),
        )
        .await
        .expect_code(403, "forbidden");
    }
    outsider
        .client
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"stage_url":null}}),
        )
        .await
        .expect_code(404, "not_found");

    // Update: audit holds before/after of the changed fields only.
    let r = admin
        .client
        .call("projects.update", json!({"id": pid, "patch": {"name":"Payments","stage_url":"https://stage.acme.test","slug":"ignored"}}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["name"], "Payments");
    assert_eq!(r.json()["slug"], "payments-api");
    assert_eq!(r.json()["stage_url"], "https://stage.acme.test");
    let audit = admin
        .client
        .call("audit_log.list", json!({"action": "project.updated"}))
        .await
        .json();
    let summary = &audit["items"][0]["summary"];
    assert_eq!(summary["before"]["name"], "Payments API");
    assert_eq!(summary["after"]["stage_url"], "https://stage.acme.test");
    assert!(summary["after"].get("repo_url").is_none());
    let r = admin
        .client
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"stage_url":null}}),
        )
        .await;
    assert_eq!(r.json()["stage_url"], Value::Null);

    // Level change and removal.
    set_member(&mut admin.client, pid, reader_id, "resolver").await;
    assert_eq!(
        reader
            .client
            .call("projects.get", json!({"id": pid}))
            .await
            .json()["my_access"],
        "resolver"
    );
    admin
        .client
        .call(
            "projects.members.remove",
            json!({"project_id": pid, "user_id": reader_id}),
        )
        .await
        .expect(200);
    reader
        .client
        .call("projects.get", json!({"id": pid}))
        .await
        .expect_code(404, "not_found");
    admin
        .client
        .call(
            "projects.members.remove",
            json!({"project_id": pid, "user_id": reader_id}),
        )
        .await
        .expect_code(404, "not_found");

    // Archive: gone for everyone.
    admin
        .client
        .call("projects.archive", json!({"id": pid}))
        .await
        .expect(200);
    admin
        .client
        .call("projects.get", json!({"id": pid}))
        .await
        .expect_code(404, "not_found");
    resolver
        .client
        .call("projects.get", json!({"id": pid}))
        .await
        .expect_code(404, "not_found");
    assert_eq!(
        admin.client.call("projects.list", json!({})).await.json()["total"],
        0
    );
    admin
        .client
        .call("projects.archive", json!({"id": pid}))
        .await
        .expect_code(404, "not_found");
    assert_eq!(app.audit_count("project.created").await, 1);
    assert_eq!(app.audit_count("project.archived").await, 1);

    app.finish().await;
}

/// ADR 0039: a project is ready to scan with a credential or a verified public repository; the
/// anonymous check is a worker job the API enqueues when the repository or credential changes.
#[tokio::test]
async fn repository_visibility_check_is_enqueued_and_drives_readiness() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let jobs = |pool: sqlx::PgPool, pid: Uuid| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM jobs WHERE kind = 'github.repo_visibility' AND status = 'queued' \
             AND payload = jsonb_build_object('project_id', $1::text) \
             AND dedupe_key = 'github.repo_visibility:' || $1::text AND max_attempts = 6",
        )
        .bind(pid)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let finish_jobs = |pool: sqlx::PgPool| async move {
        sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE kind = 'github.repo_visibility'")
            .execute(&pool)
            .await
            .unwrap();
    };

    // Created without a credential: unknown, not ready, one check queued.
    let r = admin
        .client
        .call(
            "projects.create",
            json!({"name":"Open","repo_url":"https://github.com/acme/open"}),
        )
        .await;
    r.expect(200);
    let p = r.json();
    let pid = id(&p);
    assert_eq!(p["repo_visibility"], "unknown");
    assert_eq!(p["repo_visibility_checked_at"], Value::Null);
    assert_eq!(p["scan_ready"], false);
    assert_eq!(jobs(app.pool.clone(), pid).await, 1);

    // The worker found it public: ready without a token.
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() \
         WHERE id = $1",
    )
    .bind(pid)
    .execute(&app.pool)
    .await
    .unwrap();
    finish_jobs(app.pool.clone()).await;
    let g = admin
        .client
        .call("projects.get", json!({"id": pid}))
        .await
        .json();
    assert_eq!(g["repo_visibility"], "public");
    assert!(g["repo_visibility_checked_at"].is_string());
    assert_eq!(g["scan_ready"], true);

    // A change that touches neither the repository nor the credential queues nothing.
    admin
        .client
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"name":"Open source"}}),
        )
        .await
        .expect(200);
    assert_eq!(jobs(app.pool.clone(), pid).await, 0);

    // A new repository URL forgets the old answer and queues a check.
    let r = admin
        .client
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"repo_url":"https://github.com/acme/closed"}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["repo_visibility"], "unknown");
    assert_eq!(r.json()["scan_ready"], false);
    assert_eq!(jobs(app.pool.clone(), pid).await, 1);
    finish_jobs(app.pool.clone()).await;

    // A credential makes it ready whatever the visibility, and queues a re-check.
    let token = format!("github_pat_{}", "A1b2C3d4".repeat(5));
    let cred = admin
        .client
        .call(
            "github_credentials.create",
            json!({"name":"ci","token":token}),
        )
        .await;
    cred.expect(200);
    let cid = id(&cred.json());
    let r = admin
        .client
        .call(
            "projects.update",
            json!({"id": pid, "patch": {"github_credential_id": cid}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["scan_ready"], true);
    assert_eq!(jobs(app.pool.clone(), pid).await, 1);

    app.finish().await;
}

#[tokio::test]
async fn step_up_reauthentication() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let seed = admin.seed.clone().unwrap();
    let user_id = create_user(&mut admin.client, "user1", "user").await;
    let admin2_id = create_user(&mut admin.client, "admin2", "admin").await;
    let mut user = login_user_full(&app, "user1", user_id).await;
    let token = format!("github_pat_{}", "A1b2C3d4".repeat(5));
    let cred = admin
        .client
        .call(
            "github_credentials.create",
            json!({"name":"main","token":token,"expires_at":null}),
        )
        .await;
    cred.expect(200);
    let cred_id = id(&cred.json());

    app.make_reauth_stale(admin.user_id).await;
    let c = &mut admin.client;
    let pk = Uuid::new_v4();
    let blocked: Vec<(&str, Value)> = vec![
        (
            "users.create",
            json!({"username":"admin3","display_name":"A3","role":"admin","initial_password":INITIAL_PASSWORD}),
        ),
        (
            "users.update",
            json!({"id": user_id, "patch": {"role":"admin"}}),
        ),
        (
            "users.update",
            json!({"id": admin2_id, "patch": {"disabled":true}}),
        ),
        ("users.delete", json!({"id": admin2_id})),
        (
            "users.reset_password",
            json!({"id": user_id, "new_password":INITIAL_PASSWORD}),
        ),
        ("users.reset_mfa", json!({"id": user_id})),
        (
            "github_credentials.create",
            json!({"name":"other","token":token}),
        ),
        (
            "github_credentials.update",
            json!({"id": cred_id, "patch": {"token":token}}),
        ),
        ("github_credentials.delete", json!({"id": cred_id})),
        ("me.recovery_codes.regenerate", json!({})),
        ("me.totp.disable", json!({})),
        ("me.passkeys.register_start", json!({"name":"Key"})),
        ("me.passkeys.rename", json!({"id": pk, "name":"Key"})),
        ("me.passkeys.delete", json!({"id": pk})),
    ];
    for (method, params) in &blocked {
        let r = c.call(method, params.clone()).await;
        assert_eq!(
            (r.status, r.code().as_deref()),
            (403, Some("reauthentication_required")),
            "{method}: {}",
            r.text()
        );
    }
    // Nothing changed.
    let u = c.call("users.get", json!({"id": user_id})).await.json();
    assert_eq!(u["role"], "user");
    assert_eq!(
        c.call("users.get", json!({"id": admin2_id})).await.json()["disabled"],
        false
    );
    c.call("github_credentials.get", json!({"id": cred_id}))
        .await
        .expect(200);
    assert_eq!(app.audit_count("github_credential.token_replaced").await, 0);

    // Not sensitive: still allowed with a stale step-up.
    c.call(
        "users.update",
        json!({"id": user_id, "patch": {"display_name":"User One","role":"user"}}),
    )
    .await
    .expect(200);
    c.call(
        "github_credentials.update",
        json!({"id": cred_id, "patch": {"name":"main-renamed"}}),
    )
    .await
    .expect(200);
    create_user(c, "plainuser", "user").await;

    // Non-admins get `forbidden`, not `reauthentication_required` (role check first).
    app.make_reauth_stale(user_id).await;
    user.client
        .call("users.reset_mfa", json!({"id": admin2_id}))
        .await
        .expect_code(403, "forbidden");
    user.client
        .call("github_credentials.delete", json!({"id": cred_id}))
        .await
        .expect_code(403, "forbidden");
    user.client
        .call("me.recovery_codes.regenerate", json!({}))
        .await
        .expect_code(403, "reauthentication_required");

    // Re-authentication endpoints.
    c.post(
        "/auth/reauth",
        json!({"method":"password","password":"not the password"}),
    )
    .await
    .expect_code(401, "invalid_credentials");
    c.post("/auth/reauth", json!({"method":"totp","code":"000000"}))
        .await
        .expect_code(401, "invalid_totp");
    c.post(
        "/auth/reauth",
        json!({"method":"recovery_code","code":"AAAA-BBBB"}),
    )
    .await
    .expect_code(400, "bad_request");
    let before = c.cookie.clone();
    let r = c
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await;
    r.expect(200);
    let until = time::OffsetDateTime::parse(
        r.json()["reauthenticated_until"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let left = until - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::seconds(590) && left <= time::Duration::seconds(600));
    assert_ne!(c.cookie, before, "re-authentication rotates the cookie");
    let mut old = app.client();
    old.cookie = before;
    old.get("/me").await.expect_code(401, "unauthenticated");

    // The retried request now succeeds.
    let r = c
        .call(
            "github_credentials.update",
            json!({"id": cred_id, "patch": {"token":token}}),
        )
        .await;
    r.expect(200);
    assert_eq!(app.audit_count("github_credential.token_replaced").await, 1);
    c.call("users.reset_mfa", json!({"id": user_id}))
        .await
        .expect(200);
    // reset-mfa revoked the user's sessions.
    user.client
        .get("/me")
        .await
        .expect_code(401, "unauthenticated");
    let r = user
        .client
        .post(
            "/auth/login",
            json!({"username":"user1","password":PASSWORD}),
        )
        .await;
    assert_eq!(r.json()["status"], "full");

    // TOTP as the proof.
    app.make_reauth_stale(admin.user_id).await;
    c.call("me.recovery_codes.regenerate", json!({}))
        .await
        .expect_code(403, "reauthentication_required");
    app.forget_totp_step(admin.user_id).await;
    c.post(
        "/auth/reauth",
        json!({"method":"totp","code":totp_now(&seed)}),
    )
    .await
    .expect(200);
    c.call("me.recovery_codes.regenerate", json!({}))
        .await
        .expect(200);

    // Methods the user does not have.
    user.client
        .post("/auth/reauth", json!({"method":"totp","code":"123456"}))
        .await
        .expect_code(400, "validation_failed");
    user.client
        .post_empty("/auth/reauth/passkey/start")
        .await
        .expect_code(400, "validation_failed");
    user.client
        .post(
            "/auth/reauth",
            json!({"method":"password","password":PASSWORD}),
        )
        .await
        .expect(200);
    // TOTP not enabled: conflict once the step-up passes.
    user.client
        .call("me.recovery_codes.regenerate", json!({}))
        .await
        .expect_code(409, "conflict");
    let reg = user
        .client
        .call("me.passkeys.register_start", json!({"name":"Laptop"}))
        .await;
    reg.expect(200);
    assert!(reg.json()["options"]["publicKey"].is_object());
    // Another session cannot finish this session's ceremony.
    let mut other = app.client();
    other
        .post(
            "/auth/login",
            json!({"username":"user1","password":PASSWORD}),
        )
        .await
        .expect(200);
    other
        .call(
            "me.passkeys.register_finish",
            json!({"challenge_id": reg.json()["challenge_id"], "credential": {}}),
        )
        .await
        .expect_code(401, "passkey_failed");

    assert!(app.audit_count("auth.reauth").await >= 5);
    app.finish().await;
}

#[tokio::test]
async fn github_token_is_write_only_and_secrets_never_leak() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let c = &mut admin.client;
    let token = format!("github_pat_{}", "Zq9XwV7u".repeat(6));
    let token2 = format!("github_pat_{}", "Lm3Np5Qr".repeat(6));

    c.call(
        "github_credentials.create",
        json!({"name":"bad","token":"has spaces in it!!!!!!!"}),
    )
    .await
    .expect_code(400, "validation_failed");
    let r = c
        .call("github_credentials.create", json!({"name":"acme","description":"read only","token":token,"expires_at":"2027-06-01T00:00:00Z"}))
        .await;
    r.expect(200);
    let cred = r.json();
    let cid = id(&cred);
    assert_eq!(cred["token_hint"], token[token.len() - 4..]);
    assert_eq!(cred["check_status"], "unchecked");
    assert_eq!(cred["created_by"]["username"], "admin");
    assert!(cred.get("token").is_none());
    assert!(!r.text().contains(&token));
    c.call(
        "github_credentials.create",
        json!({"name":"ACME","token":token}),
    )
    .await
    .expect_code(400, "validation_failed");

    let list = c.call("github_credentials.list", json!({})).await;
    assert!(!list.text().contains(&token));
    assert_eq!(list.json().as_array().unwrap().len(), 1);
    let r = c
        .call(
            "github_credentials.update",
            json!({"id": cid, "patch": {"token":token2,"expires_at":null}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["token_hint"], token2[token2.len() - 4..]);
    assert_eq!(r.json()["expires_at"], Value::Null);
    assert!(!r.text().contains(&token2));
    // TOTP seed of the admin + one token: the replaced token's secret was deleted.
    assert_eq!(app.count("SELECT count(*) FROM secrets").await, 2);

    // In use by a project: 409; archived projects do not block.
    let p = c
        .call("projects.create", json!({"name":"Repo","repo_url":"https://github.com/acme/repo","github_credential_id":cid}))
        .await;
    p.expect(200);
    assert_eq!(p.json()["github_credential"]["name"], "acme");
    let pid = id(&p.json());
    assert_eq!(
        c.call("github_credentials.get", json!({"id": cid}))
            .await
            .json()["project_count"],
        1
    );
    c.call("github_credentials.delete", json!({"id": cid}))
        .await
        .expect_code(409, "conflict");
    c.call("projects.archive", json!({"id": pid}))
        .await
        .expect(200);
    c.call("github_credentials.delete", json!({"id": cid}))
        .await
        .expect(200);
    c.call("github_credentials.get", json!({"id": cid}))
        .await
        .expect_code(404, "not_found");
    c.call("github_credentials.delete", json!({"id": cid}))
        .await
        .expect_code(404, "not_found");
    assert_eq!(app.count("SELECT count(*) FROM secrets").await, 1);

    // Nothing secret anywhere in the audit log, /me or /users.
    let audit = c.call("audit_log.list", json!({"limit": 200})).await;
    audit.expect(200);
    let seed_b32 = auth::totp::seed_base32(&admin.seed.clone().unwrap());
    for body in [
        audit.text(),
        c.get("/me").await.text(),
        c.call("users.list", json!({})).await.text(),
    ] {
        for secret in [token.as_str(), token2.as_str(), PASSWORD, seed_b32.as_str()] {
            assert!(!body.contains(secret), "secret leaked: {body}");
        }
        assert!(!body.contains("$argon2"));
    }
    let actions: Vec<String> = audit.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap().to_owned())
        .collect();
    for a in [
        "setup.completed",
        "auth.totp.enrolled",
        "github_credential.created",
        "github_credential.updated",
        "github_credential.token_replaced",
        "github_credential.deleted",
        "project.created",
        "project.archived",
    ] {
        assert!(actions.iter().any(|x| x == a), "missing audit action {a}");
    }
    // Audit filters and keyset paging.
    let page = c
        .call(
            "audit_log.list",
            json!({"action": "github_credential.", "limit": 2}),
        )
        .await
        .json();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let next = page["next_before_id"].as_i64().unwrap();
    let page2 = c
        .call(
            "audit_log.list",
            json!({"action": "github_credential.", "before_id": next}),
        )
        .await
        .json();
    assert!(page2["items"].as_array().unwrap().len() >= 2);

    app.finish().await;
}

/// Spawns a stand-in for `GET /user` of the GitHub API on a random port.
async fn github_double(good_token: String) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use axum::http::{HeaderMap, StatusCode};
    let app = axum::Router::new().route(
        "/user",
        axum::routing::get(move |headers: HeaderMap| {
            let good = good_token.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                if auth.contains("Forbid") {
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(
                            json!({"message":"Resource not accessible by personal access token"}),
                        ),
                    )
                } else if auth == format!("Bearer {good}") {
                    (
                        StatusCode::OK,
                        axum::Json(json!({"login":"octocat","id":583231,"type":"User"})),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        axum::Json(json!({"message":"Bad credentials"})),
                    )
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, handle)
}

#[tokio::test]
async fn github_live_check_is_optional() {
    if app_core::db::test_database_url().is_none() {
        return;
    }
    let good = format!("github_pat_{}", "Good1234".repeat(5));
    let bad = format!("github_pat_{}", "Bad12345".repeat(5));
    let (addr, double) = github_double(good.clone()).await;
    let check = api::github_check::GithubCheckConfig::new(
        &format!("http://{addr}"),
        Duration::from_secs(5),
    )
    .unwrap();
    let app = TestApp::with(Options {
        github_check: Some(check),
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let c = &mut admin.client;
    let r = c
        .call(
            "github_credentials.create",
            json!({"name":"good","token":good}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "ok");
    assert!(r.json()["last_checked_at"].is_string());
    let r = c
        .call(
            "github_credentials.create",
            json!({"name":"bad","token":bad}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "invalid");
    // Replacing the token re-checks it.
    let bid = id(&r.json());
    let r = c
        .call(
            "github_credentials.update",
            json!({"id": bid, "patch": {"token":good}}),
        )
        .await;
    assert_eq!(r.json()["check_status"], "ok");
    // A replaced token that GitHub rejects, or that lacks permissions, is stored with that
    // status (and the token is still write-only).
    let r = c
        .call(
            "github_credentials.update",
            json!({"id": bid, "patch": {"token":bad}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "invalid");
    let forbidden = format!("github_pat_{}", "Forbid12".repeat(5));
    let r = c
        .call(
            "github_credentials.update",
            json!({"id": bid, "patch": {"token":forbidden}}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "insufficient_permissions");
    assert!(!r.text().contains(&forbidden));
    double.abort();
    app.finish().await;

    // Unreachable API: saved, stays unchecked.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let check = api::github_check::GithubCheckConfig::new(
        &format!("http://{closed}"),
        Duration::from_secs(2),
    )
    .unwrap();
    let app = TestApp::with(Options {
        github_check: Some(check),
        ..Options::default()
    })
    .await
    .unwrap();
    let mut admin = setup_admin(&app).await;
    let r = admin
        .client
        .call(
            "github_credentials.create",
            json!({"name":"x","token":good}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "unchecked");
    app.finish().await;
}

#[tokio::test]
async fn error_envelope_carries_request_id_and_headers() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let mut c = app.client();
    let r = c.get("/me").await;
    r.expect_code(401, "unauthenticated");
    let header = r.header("x-request-id").unwrap().to_owned();
    assert_eq!(r.json()["error"]["request_id"], header.as_str());
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));

    // A request id sent by the proxy is propagated into the envelope.
    let r = raw_request(
        app.addr,
        "GET",
        "/api/v1/nope",
        &[("x-request-id".into(), "proxy-req-42".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.header("x-request-id"), Some("proxy-req-42"));
    assert_eq!(r.json()["error"]["request_id"], "proxy-req-42");

    // CSRF rejections and malformed bodies are enveloped too.
    let r = c
        .send("POST", "/auth/login", Some(json!({})), Csrf::Missing)
        .await;
    r.expect_code(403, "csrf_rejected");
    assert!(r.json()["error"]["request_id"].is_string());
    let r = c
        .send("POST", "/auth/login", Some(json!({"username":1})), Csrf::Ok)
        .await;
    r.expect_code(400, "bad_request");
    // A malformed id fails params decoding (the WebSocket has no path to hide it in).
    let mut admin = setup_admin(&app).await;
    let r = admin
        .client
        .call("users.get", json!({"id":"not-a-uuid"}))
        .await;
    r.expect_code(400, "bad_request");
    assert!(r.json()["error"]["request_id"].is_string());
    // A well-formed id of a missing resource is not_found.
    admin
        .client
        .call("users.get", json!({"id": Uuid::new_v4()}))
        .await
        .expect_code(404, "not_found");
    // Health is public.
    let h = c.get("/health").await;
    h.expect(200);
    assert_eq!(h.json()["database"], true);
    app.finish().await;
}
