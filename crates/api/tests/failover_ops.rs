//! Model failover as the API shows it (`docs/design/stage2.md` § 34.3, § 34.5, § 34.16,
//! § 34.17; ADR 0049 D26) against a real database, served as `scanner_app`:
//!
//! - `llm_connectors.put_back` / `llm_models.put_back`: admin only; `conflict` when nothing is
//!   out; a model out because of its connector is refused with reason `connector_out`; a put
//!   back returns the new health, writes one audit entry and leaves the models' own rows;
//! - `llm_connectors.get` / `llm_models.list` show the health rows (admins: with the provider's
//!   sanitised text);
//! - `scans.get.model_switches` / `.llm_refusals` from the scan's model events, visible to a
//!   project member without any provider text; `scans.usage` rows with the model's place in the
//!   chain and the tasks it answered.
//!
//! Health rows and events are seeded through the repository (the worker writes them in
//! production).

mod support;

use api_types::llm::{AgentGroup, HealthCause, LlmErrorClass, ModelRole};
use api_types::scans::ModelSwitchKind;
use app_core::llm_health::{Kind, Reason, Signal};
use app_core::repo::llm_health as health;
use app_core::repo::scans::{self as scan_repo, NewModelEvent};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const KEY: &str = "sk-test-NOT-A-REAL-KEY-failover-ops-34";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const MESSAGE: &str = "Insufficient credits. Add more using https://openrouter.ai";

async fn app() -> Option<TestApp> {
    TestApp::with(Options {
        app_role: true,
        ..Options::default()
    })
    .await
}

fn uuid_of(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

async fn connector_and_model(admin: &mut Client, model_name: &str) -> (Uuid, Uuid) {
    let r = admin
        .call(
            "llm_connectors.create",
            json!({"name": format!("c-{model_name}"), "kind": "openai_compat",
                   "base_url": "https://llm.example.com/v1", "key": KEY, "enabled": true}),
        )
        .await;
    r.expect(200);
    let c = uuid_of(&r.json());
    let r = admin
        .call(
            "llm_models.create",
            json!({"connector_id": c, "model_name": model_name, "context_tokens": 100000,
                   "max_output_tokens": 8000, "supports_tools": true, "supports_json_schema": true,
                   "supports_sampling_params": true, "supports_seed": false,
                   "price_input": 1000000, "price_output": 2000000, "enabled": true}),
        )
        .await;
    r.expect(200);
    (c, uuid_of(&r.json()))
}

fn credit() -> Reason {
    Reason {
        class: LlmErrorClass::InsufficientCredit,
        http_status: Some(402),
        message: Some(MESSAGE.into()),
    }
}

#[tokio::test]
async fn put_back_is_admin_only_refuses_what_is_not_out_and_resets_the_row() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let (c, m) = connector_and_model(&mut admin.client, "model-a").await;
    let user_id = create_user(&mut admin.client, "dev", "user").await;
    let mut user = login_user_full(&app, "dev", user_id).await;

    // Nothing is out: conflict.
    admin
        .client
        .call("llm_connectors.put_back", json!({"id": c}))
        .await
        .expect_code(409, "conflict");
    admin
        .client
        .call("llm_models.put_back", json!({"id": m}))
        .await
        .expect_code(409, "conflict");

    // The connector is out for a credit refusal (what a worker records).
    health::record(
        &app.pool,
        Kind::Connector,
        c,
        Signal::HardConnector,
        Some(&credit()),
        None,
    )
    .await
    .unwrap()
    .expect("out");
    // Not an admin: forbidden, nothing changes.
    user.client
        .call("llm_connectors.put_back", json!({"id": c}))
        .await
        .expect_code(403, "forbidden");
    user.client
        .call("llm_models.put_back", json!({"id": m}))
        .await
        .expect_code(403, "forbidden");
    // Admins see the health with the provider's sanitised text.
    let r = admin
        .client
        .call("llm_connectors.get", json!({"id": c}))
        .await;
    r.expect(200);
    let h = &r.json()["health"];
    assert_eq!(h["state"], "out_hard", "{h}");
    assert_eq!(h["reason_class"], "insufficient_credit");
    assert_eq!(h["reason_message"], MESSAGE);
    let r = admin
        .client
        .call("llm_models.list", json!({"connector_id": c}))
        .await;
    r.expect(200);
    let mh = &r.json()[0]["health"];
    assert_eq!(mh["state"], "out_hard", "{mh}");
    assert_eq!(mh["cause"], "connector");
    // The model is out because of its connector: refused with `connector_out`.
    let r = admin
        .client
        .call("llm_models.put_back", json!({"id": m}))
        .await;
    r.expect_code(409, "conflict");
    assert!(r.text().contains("connector_out"), "{}", r.text());

    // A model of its own out (soft) under the out connector.
    for _ in 0..3 {
        health::record(
            &app.pool,
            Kind::Model,
            m,
            Signal::Soft,
            Some(&Reason {
                class: LlmErrorClass::Timeout,
                http_status: None,
                message: None,
            }),
            None,
        )
        .await
        .unwrap();
    }
    let r = admin
        .client
        .call("llm_connectors.put_back", json!({"id": c}))
        .await;
    r.expect(200);
    let v = r.json();
    assert_eq!(v["state"], "healthy", "{v}");
    assert_eq!(v["back_via"], "admin");
    assert_eq!(v["back_by"]["id"], admin.user_id.to_string());
    assert_eq!(app.audit_count("llm_connector.put_back").await, 1);
    // § 34.6: the model's own row is untouched.
    let r = admin
        .client
        .call("llm_models.list", json!({"connector_id": c}))
        .await;
    assert_eq!(r.json()[0]["health"]["state"], "out_soft");
    let r = admin
        .client
        .call("llm_models.put_back", json!({"id": m}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["state"], "healthy");
    assert_eq!(app.audit_count("llm_model.put_back").await, 1);
    let row = health::get(&app.pool, Kind::Model, m).await.unwrap();
    assert_eq!((row.soft_failures, row.out_count), (0, 0));
    app.finish().await;
}

/// § 34.12: the evaluation job ends while only models of an out connector are queued; an admin's
/// put back of that connector must start it again.
#[tokio::test]
async fn putting_a_connector_back_resumes_the_evaluation_queue() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    // Created with the automation on: priced, so queued for evaluation.
    let (c, m) = connector_and_model(&mut admin.client, "model-q").await;
    let status = app
        .count(&format!(
            "SELECT count(*) FROM llm_models WHERE id = '{m}' AND evaluation_status = 'queued'"
        ))
        .await;
    assert_eq!(status, 1);
    health::record(
        &app.pool,
        Kind::Connector,
        c,
        Signal::HardConnector,
        Some(&credit()),
        None,
    )
    .await
    .unwrap()
    .expect("out");
    // The job ran, found only models of the out connector and ended.
    sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE kind = 'llm.evaluate'")
        .execute(&app.pool)
        .await
        .unwrap();
    let queued_jobs = "SELECT count(*) FROM jobs WHERE kind = 'llm.evaluate' AND status = 'queued'";
    assert_eq!(app.count(queued_jobs).await, 0);
    admin
        .client
        .call("llm_connectors.put_back", json!({"id": c}))
        .await
        .expect(200);
    assert_eq!(
        app.count(queued_jobs).await,
        1,
        "the evaluation queue was not resumed"
    );
    app.finish().await;
}

#[tokio::test]
async fn members_see_model_switches_and_usage_roles_without_provider_text() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let (c, m) = connector_and_model(&mut admin.client, "model-a").await;
    let (c2, m2) = connector_and_model(&mut admin.client, "model-b").await;
    let project = create_project(&mut admin.client, "failover").await;
    let member_id = create_user(&mut admin.client, "dev", "user").await;
    set_member(&mut admin.client, project, member_id, "reader").await;
    let mut member = login_user_full(&app, "dev", member_id).await;
    let outsider_id = create_user(&mut admin.client, "out", "user").await;
    let mut outsider = login_user_full(&app, "out", outsider_id).await;

    let snapshot = json!({
        "models": {"groups": [{"group": "hunters", "max_iterations": 3, "max_output_tokens": null,
            "ensemble": [],
            "fallback": [
                {"id": m, "connector_id": c, "model_name": "model-a", "role": "primary"},
                {"id": m2, "connector_id": c2, "model_name": "model-b", "role": "backup_1"}]}]}
    });
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, \
           partial_reasons, config_snapshot, started_at, finished_at) \
         VALUES ($1, 'manual', 'main', 1000000, 'partial', '{llm_refused}', $2, \
           now() - interval '5 minutes', now()) RETURNING id",
    )
    .bind(project)
    .bind(&snapshot)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let episode = time::OffsetDateTime::now_utc();
    let event = |kind, to: Option<(Uuid, &str, ModelRole)>| NewModelEvent {
        agent_group: AgentGroup::Hunters,
        kind,
        from_model_id: Some(m),
        from_model_name: Some("model-a".into()),
        from_role: Some(ModelRole::Primary),
        to_model_id: to.map(|t| t.0),
        to_model_name: to.map(|t| t.1.to_owned()),
        to_role: to.map(|t| t.2),
        error_class: Some(LlmErrorClass::InsufficientCredit),
        http_status: Some(402),
        cause: Some(HealthCause::Connector),
        out_until: Some(episode + time::Duration::minutes(10)),
        episode,
    };
    assert!(
        scan_repo::insert_model_event(
            &app.pool,
            scan,
            &event(
                ModelSwitchKind::Switched,
                Some((m2, "model-b", ModelRole::Backup1))
            )
        )
        .await
        .unwrap()
    );
    assert!(
        scan_repo::insert_model_event(
            &app.pool,
            scan,
            &event(ModelSwitchKind::GroupExhausted, None)
        )
        .await
        .unwrap()
    );
    // One task answered by the backup after the primary's refusal.
    let task: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_tasks (scan_id, kind, task_key, agent_class, priority, tier, status, input) \
         VALUES ($1, 'hunt', 'hunt:injection:x', 'injection', 1, 0, 'done', '{}') RETURNING id",
    )
    .bind(scan)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    for (model, connector, name, pos, outcome, class, status, msg) in [
        (
            m,
            c,
            "model-a",
            0i16,
            "error",
            Some("insufficient_credit"),
            Some(402i16),
            Some(MESSAGE),
        ),
        (m2, c2, "model-b", 1, "ok", None, None, None),
    ] {
        sqlx::query(
            "INSERT INTO llm_calls (scan_id, task_id, purpose, connector_id, model_id, agent_group, \
               model_name, prompt_id, prompt_version, prompt_hash, attempt, outcome, cost_source, \
               temperature_applied, seed_applied, latency_ms, error_class, http_status, \
               error_message, chain_position) \
             VALUES ($1, $2, 'scan', $3, $4, 'hunters', $5, 'hunt.task', '1.0', $6, 1, $7, \
               'computed', true, false, 10, $8, $9, $10, $11)",
        )
        .bind(scan)
        .bind(task)
        .bind(connector)
        .bind(model)
        .bind(name)
        .bind(H64)
        .bind(outcome)
        .bind(class)
        .bind(status)
        .bind(msg)
        .bind(pos)
        .execute(&app.pool)
        .await
        .unwrap();
    }

    let r = member.client.call("scans.get", json!({"id": scan})).await;
    r.expect(200);
    let text = r.text();
    assert!(
        !text.contains("Insufficient credits"),
        "provider text: {text}"
    );
    let v = r.json();
    let sw = v["model_switches"].as_array().unwrap();
    assert_eq!(sw.len(), 2, "{v}");
    assert_eq!(sw[0]["kind"], "switched");
    assert_eq!(sw[0]["from_role"], "primary");
    assert_eq!(sw[0]["to_role"], "backup_1");
    assert_eq!(sw[0]["to_model_name"], "model-b");
    assert_eq!(sw[0]["error_class"], "insufficient_credit");
    assert_eq!(sw[0]["http_status"], 402);
    assert_eq!(sw[0]["cause"], "connector");
    assert_eq!(sw[1]["kind"], "group_exhausted");
    // § 34.8: the refusal is derived from the `group_exhausted` event.
    assert_eq!(
        v["llm_refusals"],
        json!([{"connector_id": c, "model_id": null, "model_name": null,
                "error_class": "insufficient_credit"}])
    );

    let r = member.client.call("scans.usage", json!({"id": scan})).await;
    r.expect(200);
    let rows = r.json()["rows"].as_array().unwrap().clone();
    let by_name = |n: &str| rows.iter().find(|r| r["model_name"] == n).cloned().unwrap();
    let a = by_name("model-a");
    let b = by_name("model-b");
    assert_eq!(
        (a["role"].clone(), a["tasks"].clone()),
        (json!("primary"), json!(0))
    );
    assert_eq!(
        (b["role"].clone(), b["tasks"].clone()),
        (json!("backup_1"), json!(1))
    );
    // The member sees the failure class, not the provider's words.
    assert!(!r.text().contains("Insufficient credits"), "{}", r.text());

    outsider
        .client
        .call("scans.get", json!({"id": scan}))
        .await
        .expect_code(404, "not_found");
    app.finish().await;
}
