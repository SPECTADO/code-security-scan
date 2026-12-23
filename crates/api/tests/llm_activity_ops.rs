//! `llm_activity.get` and the provider setting `max_models` (`docs/design/stage2.md` § 37,
//! ADR 0059), over the WebSocket with the production grants.
//!
//! Needs `TEST_DATABASE_URL`.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

async fn app() -> Option<TestApp> {
    TestApp::with(Options {
        app_role: true,
        ..Options::default()
    })
    .await
}

async fn connector(admin: &mut Client, kind: &str, max_models: Option<Value>) -> Value {
    let mut body = json!({"name": format!("{kind}-{}", Uuid::new_v4()), "kind": kind,
                          "base_url": "https://llm.example.com/v1", "enabled": true});
    if let Some(v) = max_models {
        body["max_models"] = v;
    }
    let r = admin.call("llm_connectors.create", body).await;
    r.expect(200);
    r.json()
}

#[tokio::test]
async fn ollama_starts_with_one_model_and_the_limit_can_be_lifted() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let a = &mut admin.client;
    assert_eq!(connector(a, "ollama", None).await["max_models"], 1);
    assert!(connector(a, "openai_compat", None).await["max_models"].is_null());
    // An explicit `null` is "no limit", not "take the default".
    let c = connector(a, "ollama", Some(Value::Null)).await;
    assert!(c["max_models"].is_null());

    let mut update = async |patch: Value| {
        a.call(
            "llm_connectors.update",
            json!({"id": c["id"], "patch": patch}),
        )
        .await
    };
    let r = update(json!({"max_models": 2})).await;
    r.expect(200);
    assert_eq!(r.json()["max_models"], 2);
    let r = update(json!({"max_concurrency": 3})).await;
    assert_eq!(r.json()["max_models"], 2, "a patch without it keeps it");
    for bad in [0, 65] {
        update(json!({"max_models": bad}))
            .await
            .expect_code(400, "validation_failed");
    }
    let r = update(json!({"max_models": null})).await;
    r.expect(200);
    assert!(r.json()["max_models"].is_null());
    app.finish().await;
}

#[tokio::test]
async fn activity_hides_scans_of_projects_the_caller_cannot_read() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let member_id = create_user(&mut admin.client, "member", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let project = create_project(&mut admin.client, "Secretshop").await;
    set_member(&mut admin.client, project, member_id, "reader").await;
    let mut member = login_user_full(&app, "member", member_id).await.client;
    let mut outsider = login_user_full(&app, "outsider", outsider_id).await.client;
    let c = connector(&mut admin.client, "ollama", None).await;
    let c: Uuid = c["id"].as_str().unwrap().parse().unwrap();

    let r = outsider.call("llm_activity.get", json!({})).await;
    r.expect(200);
    assert_eq!(r.json(), json!({"models": [], "queue": []}));

    let model: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed) \
         VALUES ($1, 'local-m', 'Local', 8000, 1000, true, false, true, true) RETURNING id",
    )
    .bind(c)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let mut scans = Vec::new();
    for status in ["running", "queued"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, \
               started_at) \
             VALUES ($1, 'manual', 'b-' || $2, 1000000, $2, \
               CASE WHEN $2 = 'running' THEN now() END) RETURNING id",
        )
        .bind(project)
        .bind(status)
        .fetch_one(&app.pool)
        .await
        .unwrap();
        scans.push(id);
    }
    sqlx::query(
        "INSERT INTO llm_call_leases (id, connector_id, model_id, scan_id, purpose, agent_group, \
           state, started_at, expires_at) \
         VALUES (gen_random_uuid(), $1, $2, $3, 'scan', 'critic', 'active', now(), \
           now() + interval '10 minutes')",
    )
    .bind(c)
    .bind(model)
    .bind(scans[0])
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scan_llm_waits (scan_id, connector_ids, blocked_by_scan_id) \
         VALUES ($1, ARRAY[$2], $3)",
    )
    .bind(scans[1])
    .bind(c)
    .bind(scans[0])
    .execute(&app.pool)
    .await
    .unwrap();

    for client in [&mut admin.client, &mut member] {
        let v = client.call("llm_activity.get", json!({})).await.json();
        assert_eq!(v["models"][0]["project_name"], "Secretshop", "{v}");
        assert_eq!(v["models"][0]["scan_id"], json!(scans[0]));
        assert_eq!(v["models"][0]["provider_max_models"], 1);
        assert_eq!(v["models"][0]["active_calls"], 1);
        assert_eq!(v["queue"][0]["scan_id"], json!(scans[1]));
        assert_eq!(v["queue"][0]["waits_for"], "scan");
    }
    // The outsider learns that a model works, not for whom.
    let r = outsider.call("llm_activity.get", json!({})).await;
    let v = r.json();
    assert_eq!(v["models"][0]["model_name"], "local-m");
    for part in ["models", "queue"] {
        for field in ["scan_id", "scan_kind", "project_id", "project_name"] {
            assert!(v[part][0][field].is_null(), "{part}.{field}: {v}");
        }
    }
    assert!(!r.text().contains("Secretshop"));

    // The waiting scan says what it waits for.
    let r = member.call("scans.get", json!({"id": scans[1]})).await;
    r.expect(200);
    assert_eq!(r.json()["llm_wait"]["waits_for"], "scan");
    assert_eq!(r.json()["llm_wait"]["project_id"], json!(project));
    app.finish().await;
}
