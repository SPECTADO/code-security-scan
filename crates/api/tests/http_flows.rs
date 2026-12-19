//! End-to-end HTTP flows against a real server and database: setup with TOTP enrolment, login
//! steps, user administration with the forced password change, project CRUD, membership
//! levels, step-up re-authentication, GitHub credentials (write-only token, optional live
//! check) and the error envelope.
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
    c.get("/projects")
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
    c.get("/projects").await.expect(200);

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
        let r = c.post_empty("/me/recovery-codes/regenerate").await;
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
    assert_eq!(c2.get("/me/recovery-codes").await.json()["remaining"], 9);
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
    let list = c.get("/me/sessions").await.json();
    let arr = list.as_array().unwrap();
    assert!(arr.iter().filter(|s| s["current"] == true).count() == 1);
    let me2 = c2.get("/me").await.json();
    let sid = me2["session"]["id"].as_str().unwrap().to_owned();
    c.delete(&format!("/me/sessions/{sid}")).await.expect(200);
    c2.get("/me").await.expect_code(401, "unauthenticated");
    c.delete(&format!("/me/sessions/{sid}"))
        .await
        .expect_code(404, "not_found");

    // Profile preferences.
    let r = c
        .patch("/me", json!({"display_name":"Boss","locale":"cs"}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["user"]["display_name"], "Boss");
    assert_eq!(r.json()["user"]["locale"], "cs");
    c.patch("/me", json!({"display_name":"   "}))
        .await
        .expect_code(400, "validation_failed");
    assert_eq!(app.audit_count("user.preferences.updated").await, 1);

    // Admins cannot disable their TOTP.
    c.post_empty("/me/totp/disable")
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
        .post(
            "/users",
            json!({"username":"!bad","display_name":"","email":"nope","role":"user","initial_password":INITIAL_PASSWORD}),
        )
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
        .post(
            "/users",
            json!({"username":"alice","display_name":"Alice","role":"user","initial_password":"short"}),
        )
        .await
        .expect_code(400, "password_policy");

    let alice = create_user(&mut admin.client, "alice", "user").await;
    // Duplicate username (case-insensitive) and e-mail.
    let r = admin
        .client
        .post(
            "/users",
            json!({"username":"ALICE","display_name":"A","email":"alice@example.com","role":"user","initial_password":INITIAL_PASSWORD}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"][0]["reason"], "taken");

    // Forced password change (row 10 -> 1).
    let mut pending = login_pending(&app, "alice").await;
    pending
        .get("/projects")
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
    alice_c.get("/projects").await.expect(200);
    // Users cannot reach admin endpoints.
    alice_c.get("/users").await.expect_code(403, "forbidden");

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
    sc.get("/projects")
        .await
        .expect_code(403, "totp_enrolment_required");
    enrol_totp(&mut sc).await;
    sc.get("/users").await.expect(200);

    // Bootstrap admin protection, self rules.
    sc.patch(&format!("/users/{}", admin.user_id), json!({"role":"user"}))
        .await
        .expect_code(409, "bootstrap_admin_protected");
    sc.patch(
        &format!("/users/{}", admin.user_id),
        json!({"disabled":true}),
    )
    .await
    .expect_code(409, "bootstrap_admin_protected");
    sc.delete(&format!("/users/{}", admin.user_id))
        .await
        .expect_code(409, "bootstrap_admin_protected");
    sc.patch(&format!("/users/{second}"), json!({"role":"user"}))
        .await
        .expect_code(403, "forbidden");
    sc.patch(&format!("/users/{second}"), json!({"disabled":true}))
        .await
        .expect_code(403, "forbidden");
    sc.delete(&format!("/users/{second}"))
        .await
        .expect_code(403, "forbidden");
    sc.post(
        &format!("/users/{second}/reset-password"),
        json!({"new_password":PASSWORD}),
    )
    .await
    .expect_code(403, "forbidden");
    sc.post_empty(&format!("/users/{second}/reset-mfa"))
        .await
        .expect_code(403, "forbidden");
    // Self profile edits through /users are fine.
    sc.patch(
        &format!("/users/{second}"),
        json!({"display_name":"Second Admin"}),
    )
    .await
    .expect(200);

    // Promotion removes memberships and revokes sessions; demotion back.
    let project = create_project(&mut admin.client, "Payments").await;
    set_member(&mut admin.client, project, alice, "resolver").await;
    let r = admin
        .client
        .patch(&format!("/users/{alice}"), json!({"role":"admin"}))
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
        .patch(&format!("/users/{alice}"), json!({"role":"user"}))
        .await
        .expect(200);
    ac.get("/me").await.expect_code(401, "unauthenticated");
    // Admin targets are never members.
    admin
        .client
        .put(
            &format!("/projects/{project}/members/{second}"),
            json!({"level":"reader"}),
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
    alice_c.get("/projects").await.expect(200);
    let r = admin
        .client
        .patch(&format!("/users/{alice}"), json!({"disabled":true}))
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
    let list = admin.client.get("/users").await.json();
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
        .get("/users?include_disabled=true&q=ali")
        .await
        .json();
    assert_eq!(list["total"], 1);
    admin
        .client
        .patch(&format!("/users/{alice}"), json!({"disabled":false}))
        .await
        .expect(200);
    assert_eq!(app.audit_count("user.disabled").await, 1);
    assert_eq!(app.audit_count("user.enabled").await, 1);

    // Admin password reset forces another change.
    admin
        .client
        .post(
            &format!("/users/{alice}/reset-password"),
            json!({"new_password":INITIAL_PASSWORD}),
        )
        .await
        .expect(200);
    login_pending(&app, "alice").await;

    // Unlock and reset-mfa on an unknown id.
    let unknown = Uuid::new_v4();
    admin
        .client
        .post_empty(&format!("/users/{unknown}/unlock"))
        .await
        .expect_code(404, "not_found");
    admin
        .client
        .post_empty(&format!("/users/{alice}/unlock"))
        .await
        .expect(200);

    // Delete: the account disappears and its username is free again.
    admin
        .client
        .delete(&format!("/users/{alice}"))
        .await
        .expect(200);
    admin
        .client
        .get(&format!("/users/{alice}"))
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
        .delete(&format!("/users/{second}"))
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
        .post(
            "/projects",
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
        .post(
            "/projects",
            json!({"name":"Payments API","repo_url":"https://github.com/acme/other"}),
        )
        .await
        .expect_code(400, "validation_failed");
    let r = admin
        .client
        .post(
            "/projects",
            json!({"name":"X","repo_url":"https://gitlab.com/a/b","stage_url":"ftp://x","output_language":"english"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"].as_array().unwrap().len(), 3);
    admin
        .client
        .post(
            "/projects",
            json!({"name":"Y","repo_url":"https://github.com/a/y","github_credential_id":Uuid::new_v4()}),
        )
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
        .put(
            &format!("/projects/{pid}/members/{}", Uuid::new_v4()),
            json!({"level":"reader"}),
        )
        .await
        .expect_code(404, "not_found");
    let r = admin
        .client
        .put(
            &format!("/projects/{pid}/members/{}", admin.user_id),
            json!({"level":"reader"}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(r.json()["error"]["fields"][0]["field"], "user_id");
    assert_eq!(r.json()["error"]["fields"][0]["reason"], "admin_has_access");

    let lr = reader.client.get("/projects").await.json();
    assert_eq!(lr["total"], 1);
    assert_eq!(lr["items"][0]["my_access"], "reader");
    assert_eq!(lr["items"][0]["github_credential"], Value::Null);
    let lr = resolver.client.get("/projects").await.json();
    assert_eq!(lr["items"][0]["my_access"], "resolver");
    assert_eq!(outsider.client.get("/projects").await.json()["total"], 0);
    let g = reader.client.get(&format!("/projects/{pid}")).await;
    g.expect(200);
    assert_eq!(g.json()["my_access"], "reader");
    outsider
        .client
        .get(&format!("/projects/{pid}"))
        .await
        .expect_code(404, "not_found");
    let members = reader.client.get(&format!("/projects/{pid}/members")).await;
    members.expect(200);
    let m = members.json();
    assert_eq!(m.as_array().unwrap().len(), 2);
    assert_eq!(m[0]["user"]["username"], "reader");
    assert_eq!(m[0]["added_by"]["username"], "admin");
    outsider
        .client
        .get(&format!("/projects/{pid}/members"))
        .await
        .expect_code(404, "not_found");

    // Members cannot change configuration or membership; outsiders do not see the project.
    for c in [&mut reader.client, &mut resolver.client] {
        c.patch(
            &format!("/projects/{pid}"),
            json!({"repo_url":"https://github.com/evil/repo"}),
        )
        .await
        .expect_code(403, "forbidden");
        c.put(
            &format!("/projects/{pid}/members/{outsider_id}"),
            json!({"level":"resolver"}),
        )
        .await
        .expect_code(403, "forbidden");
    }
    outsider
        .client
        .patch(&format!("/projects/{pid}"), json!({"stage_url":null}))
        .await
        .expect_code(404, "not_found");

    // Update: audit holds before/after of the changed fields only.
    let r = admin
        .client
        .patch(
            &format!("/projects/{pid}"),
            json!({"name":"Payments","stage_url":"https://stage.acme.test","slug":"ignored"}),
        )
        .await;
    r.expect(200);
    assert_eq!(r.json()["name"], "Payments");
    assert_eq!(r.json()["slug"], "payments-api");
    assert_eq!(r.json()["stage_url"], "https://stage.acme.test");
    let audit = admin
        .client
        .get("/audit-log?action=project.updated")
        .await
        .json();
    let summary = &audit["items"][0]["summary"];
    assert_eq!(summary["before"]["name"], "Payments API");
    assert_eq!(summary["after"]["stage_url"], "https://stage.acme.test");
    assert!(summary["after"].get("repo_url").is_none());
    let r = admin
        .client
        .patch(&format!("/projects/{pid}"), json!({"stage_url":null}))
        .await;
    assert_eq!(r.json()["stage_url"], Value::Null);

    // Level change and removal.
    set_member(&mut admin.client, pid, reader_id, "resolver").await;
    assert_eq!(
        reader.client.get(&format!("/projects/{pid}")).await.json()["my_access"],
        "resolver"
    );
    admin
        .client
        .delete(&format!("/projects/{pid}/members/{reader_id}"))
        .await
        .expect(200);
    reader
        .client
        .get(&format!("/projects/{pid}"))
        .await
        .expect_code(404, "not_found");
    admin
        .client
        .delete(&format!("/projects/{pid}/members/{reader_id}"))
        .await
        .expect_code(404, "not_found");

    // Archive: gone for everyone.
    admin
        .client
        .delete(&format!("/projects/{pid}"))
        .await
        .expect(200);
    admin
        .client
        .get(&format!("/projects/{pid}"))
        .await
        .expect_code(404, "not_found");
    resolver
        .client
        .get(&format!("/projects/{pid}"))
        .await
        .expect_code(404, "not_found");
    assert_eq!(admin.client.get("/projects").await.json()["total"], 0);
    admin
        .client
        .delete(&format!("/projects/{pid}"))
        .await
        .expect_code(404, "not_found");
    assert_eq!(app.audit_count("project.created").await, 1);
    assert_eq!(app.audit_count("project.archived").await, 1);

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
        .post(
            "/github-credentials",
            json!({"name":"main","token":token,"expires_at":null}),
        )
        .await;
    cred.expect(200);
    let cred_id = id(&cred.json());

    app.make_reauth_stale(admin.user_id).await;
    let c = &mut admin.client;
    let pk = Uuid::new_v4();
    let blocked: Vec<(&str, String, Option<Value>)> = vec![
        (
            "POST",
            "/users".into(),
            Some(
                json!({"username":"admin3","display_name":"A3","role":"admin","initial_password":INITIAL_PASSWORD}),
            ),
        ),
        (
            "PATCH",
            format!("/users/{user_id}"),
            Some(json!({"role":"admin"})),
        ),
        (
            "PATCH",
            format!("/users/{admin2_id}"),
            Some(json!({"disabled":true})),
        ),
        ("DELETE", format!("/users/{admin2_id}"), None),
        (
            "POST",
            format!("/users/{user_id}/reset-password"),
            Some(json!({"new_password":INITIAL_PASSWORD})),
        ),
        ("POST", format!("/users/{user_id}/reset-mfa"), None),
        (
            "POST",
            "/github-credentials".into(),
            Some(json!({"name":"other","token":token})),
        ),
        (
            "PATCH",
            format!("/github-credentials/{cred_id}"),
            Some(json!({"token":token})),
        ),
        ("DELETE", format!("/github-credentials/{cred_id}"), None),
        ("POST", "/me/recovery-codes/regenerate".into(), None),
        ("POST", "/me/totp/disable".into(), None),
        (
            "POST",
            "/me/passkeys/register/start".into(),
            Some(json!({"name":"Key"})),
        ),
        (
            "PATCH",
            format!("/me/passkeys/{pk}"),
            Some(json!({"name":"Key"})),
        ),
        ("DELETE", format!("/me/passkeys/{pk}"), None),
    ];
    for (method, path, body) in &blocked {
        let r = c.send(method, path, body.clone(), Csrf::Ok).await;
        assert_eq!(
            (r.status, r.code().as_deref()),
            (403, Some("reauthentication_required")),
            "{method} {path}: {}",
            r.text()
        );
    }
    // Nothing changed.
    let u = c.get(&format!("/users/{user_id}")).await.json();
    assert_eq!(u["role"], "user");
    assert_eq!(
        c.get(&format!("/users/{admin2_id}")).await.json()["disabled"],
        false
    );
    c.get(&format!("/github-credentials/{cred_id}"))
        .await
        .expect(200);
    assert_eq!(app.audit_count("github_credential.token_replaced").await, 0);

    // Not sensitive: still allowed with a stale step-up.
    c.patch(
        &format!("/users/{user_id}"),
        json!({"display_name":"User One","role":"user"}),
    )
    .await
    .expect(200);
    c.patch(
        &format!("/github-credentials/{cred_id}"),
        json!({"name":"main-renamed"}),
    )
    .await
    .expect(200);
    create_user(c, "plainuser", "user").await;

    // Non-admins get `forbidden`, not `reauthentication_required` (role check first).
    app.make_reauth_stale(user_id).await;
    user.client
        .post_empty(&format!("/users/{admin2_id}/reset-mfa"))
        .await
        .expect_code(403, "forbidden");
    user.client
        .delete(&format!("/github-credentials/{cred_id}"))
        .await
        .expect_code(403, "forbidden");
    user.client
        .post_empty("/me/recovery-codes/regenerate")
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
        .patch(
            &format!("/github-credentials/{cred_id}"),
            json!({"token":token}),
        )
        .await;
    r.expect(200);
    assert_eq!(app.audit_count("github_credential.token_replaced").await, 1);
    c.post_empty(&format!("/users/{user_id}/reset-mfa"))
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
    c.post_empty("/me/recovery-codes/regenerate")
        .await
        .expect_code(403, "reauthentication_required");
    app.forget_totp_step(admin.user_id).await;
    c.post(
        "/auth/reauth",
        json!({"method":"totp","code":totp_now(&seed)}),
    )
    .await
    .expect(200);
    c.post_empty("/me/recovery-codes/regenerate")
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
        .post_empty("/me/recovery-codes/regenerate")
        .await
        .expect_code(409, "conflict");
    let reg = user
        .client
        .post("/me/passkeys/register/start", json!({"name":"Laptop"}))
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
        .post(
            "/me/passkeys/register/finish",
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

    c.post(
        "/github-credentials",
        json!({"name":"bad","token":"has spaces in it!!!!!!!"}),
    )
    .await
    .expect_code(400, "validation_failed");
    let r = c
        .post(
            "/github-credentials",
            json!({"name":"acme","description":"read only","token":token,"expires_at":"2027-06-01T00:00:00Z"}),
        )
        .await;
    r.expect(200);
    let cred = r.json();
    let cid = id(&cred);
    assert_eq!(cred["token_hint"], token[token.len() - 4..]);
    assert_eq!(cred["check_status"], "unchecked");
    assert_eq!(cred["created_by"]["username"], "admin");
    assert!(cred.get("token").is_none());
    assert!(!r.text().contains(&token));
    c.post("/github-credentials", json!({"name":"ACME","token":token}))
        .await
        .expect_code(400, "validation_failed");

    let list = c.get("/github-credentials").await;
    assert!(!list.text().contains(&token));
    assert_eq!(list.json().as_array().unwrap().len(), 1);
    let r = c
        .patch(
            &format!("/github-credentials/{cid}"),
            json!({"token":token2,"expires_at":null}),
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
        .post(
            "/projects",
            json!({"name":"Repo","repo_url":"https://github.com/acme/repo","github_credential_id":cid}),
        )
        .await;
    p.expect(200);
    assert_eq!(p.json()["github_credential"]["name"], "acme");
    let pid = id(&p.json());
    assert_eq!(
        c.get(&format!("/github-credentials/{cid}")).await.json()["project_count"],
        1
    );
    c.delete(&format!("/github-credentials/{cid}"))
        .await
        .expect_code(409, "conflict");
    c.delete(&format!("/projects/{pid}")).await.expect(200);
    c.delete(&format!("/github-credentials/{cid}"))
        .await
        .expect(200);
    c.get(&format!("/github-credentials/{cid}"))
        .await
        .expect_code(404, "not_found");
    c.delete(&format!("/github-credentials/{cid}"))
        .await
        .expect_code(404, "not_found");
    assert_eq!(app.count("SELECT count(*) FROM secrets").await, 1);

    // Nothing secret anywhere in the audit log, /me or /users.
    let audit = c.get("/audit-log?limit=200").await;
    audit.expect(200);
    let seed_b32 = auth::totp::seed_base32(&admin.seed.clone().unwrap());
    for body in [
        audit.text(),
        c.get("/me").await.text(),
        c.get("/users").await.text(),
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
        .get("/audit-log?action=github_credential.&limit=2")
        .await
        .json();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let next = page["next_before_id"].as_i64().unwrap();
    let page2 = c
        .get(&format!(
            "/audit-log?action=github_credential.&before_id={next}"
        ))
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
        .post("/github-credentials", json!({"name":"good","token":good}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "ok");
    assert!(r.json()["last_checked_at"].is_string());
    let r = c
        .post("/github-credentials", json!({"name":"bad","token":bad}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "invalid");
    // Replacing the token re-checks it.
    let bid = id(&r.json());
    let r = c
        .patch(&format!("/github-credentials/{bid}"), json!({"token":good}))
        .await;
    assert_eq!(r.json()["check_status"], "ok");
    // A replaced token that GitHub rejects, or that lacks permissions, is stored with that
    // status (and the token is still write-only).
    let r = c
        .patch(&format!("/github-credentials/{bid}"), json!({"token":bad}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["check_status"], "invalid");
    let forbidden = format!("github_pat_{}", "Forbid12".repeat(5));
    let r = c
        .patch(
            &format!("/github-credentials/{bid}"),
            json!({"token":forbidden}),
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
        .post("/github-credentials", json!({"name":"x","token":good}))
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
    // Malformed ids are indistinguishable from missing resources.
    let mut admin = setup_admin(&app).await;
    admin
        .client
        .get("/users/not-a-uuid")
        .await
        .expect_code(404, "not_found");
    // Health is public.
    let h = c.get("/health").await;
    h.expect(200);
    assert_eq!(h.json()["database"], true);
    app.finish().await;
}
