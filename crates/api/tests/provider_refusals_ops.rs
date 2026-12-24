//! Provider refusals as the API shows them (`docs/design/stage2.md` § 33.5–33.8, ADR 0047)
//! against a real database, served as `scanner_app`:
//!
//! - `scans.usage.failures`: failed calls by group, model, class and status, visible to a project
//!   member without the provider's text and to a global administrator with it; non-members get
//!   not-found;
//! - `scans.get.llm_refusals`: the connector or model the scan stopped calling, with its class;
//! - `llm_connectors.get` / `.list`: the connector's last classified failure;
//! - `llm_probe.get.models`: per model the state, counts and class of a refused probe, and a model
//!   whose every task was skipped for budget shown as `skipped_budget`, never as done.
//!
//! Rows are seeded directly (the worker writes them in production).

mod support;

use api_types::llm::{AgentGroup, LlmErrorClass};
use api_types::llm_setup::ProbeOutcome;
use app_core::repo::llm_setup::{self as repo, NewProbeRun, ProbeResultRow};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const KEY: &str = "sk-test-NOT-A-REAL-KEY-refusal-ops-31";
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
                   "supports_tools": true, "supports_json_schema": true,
                   "supports_sampling_params": true, "supports_seed": false,
                   "price_input": 1000000, "price_output": 2000000, "enabled": true}),
        )
        .await;
    r.expect(200);
    (c, uuid_of(&r.json()))
}

/// One failed call. `scan` or a probe `run`.
#[allow(clippy::too_many_arguments)]
async fn failed_call(
    app: &TestApp,
    scan: Option<Uuid>,
    run: Option<Uuid>,
    connector: Uuid,
    model: Uuid,
    model_name: &str,
    group: &str,
    class: &str,
    status: Option<i16>,
    message: Option<&str>,
) {
    sqlx::query(
        "INSERT INTO llm_calls (scan_id, purpose, run_id, connector_id, model_id, agent_group, \
           model_name, prompt_id, prompt_version, prompt_hash, attempt, outcome, cost_source, \
           temperature_applied, seed_applied, latency_ms, error_class, http_status, error_message) \
         VALUES ($1, CASE WHEN $2::uuid IS NULL THEN 'scan' ELSE 'probe' END, $2, $3, $4, $5, $6, \
           'hunt.task', '1.0', $7, 1, 'error', 'computed', true, false, 10, $8, $9, $10)",
    )
    .bind(scan)
    .bind(run)
    .bind(connector)
    .bind(model)
    .bind(group)
    .bind(model_name)
    .bind(H64)
    .bind(class)
    .bind(status)
    .bind(message)
    .execute(&app.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn scan_failures_refusals_and_connector_last_failure() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let (c, m) = connector_and_model(&mut admin.client, "model-a").await;
    let (c2, m2) = connector_and_model(&mut admin.client, "model-gone").await;
    let project = create_project(&mut admin.client, "refused").await;
    let member_id = create_user(&mut admin.client, "dev", "user").await;
    set_member(&mut admin.client, project, member_id, "reader").await;
    let mut member = login_user_full(&app, "dev", member_id).await;
    let outsider_id = create_user(&mut admin.client, "out", "user").await;
    let mut outsider = login_user_full(&app, "out", outsider_id).await;

    let snapshot = json!({
        "models": {"groups": [{"group": "hunters", "max_iterations": 3,
            "ensemble": [],
            "fallback": [
                {"id": m, "connector_id": c, "connector_name": "c-model-a", "model_name": "model-a",
                 "display_name": "model-a", "usable": true},
                {"id": m2, "connector_id": c2, "connector_name": "c-model-gone",
                 "model_name": "model-gone", "display_name": "model-gone", "usable": true}]}]},
        "llm_refused": [
            {"connector_id": c, "model_id": null, "error_class": "insufficient_credit"},
            {"connector_id": c2, "model_id": m2, "error_class": "model_not_found"}]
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
    for _ in 0..3 {
        failed_call(
            &app,
            Some(scan),
            None,
            c,
            m,
            "model-a",
            "hunters",
            "insufficient_credit",
            Some(402),
            Some(MESSAGE),
        )
        .await;
    }
    failed_call(
        &app,
        Some(scan),
        None,
        c2,
        m2,
        "model-gone",
        "critic",
        "model_not_found",
        Some(404),
        Some("No endpoints found for model-gone"),
    )
    .await;

    // A member sees the classes, statuses and counts, never the provider's words.
    let r = member.client.call("scans.usage", json!({"id": scan})).await;
    r.expect(200);
    let failures = r.json()["failures"].as_array().unwrap().clone();
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert_eq!(failures[0]["error_class"], "insufficient_credit");
    assert_eq!(failures[0]["http_status"], 402);
    assert_eq!(failures[0]["calls"], 3);
    assert_eq!(failures[0]["agent_group"], "hunters");
    assert_eq!(failures[0]["model_name"], "model-a");
    assert_eq!(failures[1]["error_class"], "model_not_found");
    assert!(
        failures.iter().all(|f| f["message"].is_null()),
        "{failures:?}"
    );
    assert!(!r.text().contains("Insufficient credits"));

    // A global administrator sees the sanitised message as well.
    let r = admin.client.call("scans.usage", json!({"id": scan})).await;
    r.expect(200);
    let failures = r.json()["failures"].as_array().unwrap().clone();
    assert_eq!(failures[0]["message"], MESSAGE);
    assert_eq!(failures[1]["message"], "No endpoints found for model-gone");

    // Non-members get not-found.
    outsider
        .client
        .call("scans.usage", json!({"id": scan}))
        .await
        .expect_code(404, "not_found");

    // The refusals of the scan: the whole connector, and one model by name.
    let r = member.client.call("scans.get", json!({"id": scan})).await;
    r.expect(200);
    let refusals = r.json()["llm_refusals"].clone();
    let expected = {
        let mut v = vec![
            json!({"connector_id": c, "model_id": null, "model_name": null,
                   "error_class": "insufficient_credit"}),
            json!({"connector_id": c2, "model_id": m2, "model_name": "model-gone",
                   "error_class": "model_not_found"}),
        ];
        v.sort_by_key(|e| e["connector_id"].as_str().unwrap().to_owned());
        Value::Array(v)
    };
    assert_eq!(refusals, expected);
    assert_eq!(r.json()["partial_reasons"], json!(["llm_refused"]));

    // The connector's last classified failure (admin-only methods: the message is shown).
    let r = admin
        .client
        .call("llm_connectors.get", json!({"id": c}))
        .await;
    r.expect(200);
    let lf = &r.json()["last_failure"];
    assert_eq!(lf["error_class"], "insufficient_credit", "{lf}");
    assert_eq!(lf["http_status"], 402);
    assert_eq!(lf["model_name"], "model-a");
    assert_eq!(lf["message"], MESSAGE);
    let r = admin.client.call("llm_connectors.list", json!({})).await;
    r.expect(200);
    let list = r.json();
    let by_id = |id: Uuid| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == json!(id))
            .unwrap()
            .clone()
    };
    assert_eq!(by_id(c2)["last_failure"]["error_class"], "model_not_found");
    assert_eq!(by_id(c2)["last_failure"]["http_status"], 404);
    // A connector without classified failures has none.
    let r = admin
        .client
        .call(
            "llm_connectors.create",
            json!({"name": "fresh", "kind": "openai_compat",
                   "base_url": "https://llm.example.com/v1", "key": KEY, "enabled": true}),
        )
        .await;
    r.expect(200);
    assert!(r.json()["last_failure"].is_null());
    member
        .client
        .call("llm_connectors.get", json!({"id": c}))
        .await
        .expect_code(403, "forbidden");

    let n = app
        .count(&format!(
            "SELECT count(*) FROM llm_calls x WHERE x::text LIKE '%{KEY}%'"
        ))
        .await;
    assert_eq!(n, 0);
    app.finish().await;
}

fn row(run: Uuid, model: Uuid, task: &str, outcome: ProbeOutcome) -> ProbeResultRow {
    ProbeResultRow {
        run_id: run,
        model_id: model,
        agent_group: AgentGroup::Reporter,
        task_id: task.into(),
        outcome,
        score: 0,
        error_class: (outcome == ProbeOutcome::NotRun).then_some(LlmErrorClass::InsufficientCredit),
        latency_ms: None,
        input_tokens: None,
        output_tokens: None,
        cost_micros: 0,
        checks: vec![],
        created_at: time::OffsetDateTime::now_utc(),
    }
}

#[tokio::test]
async fn probe_run_summary_names_the_class_and_never_shows_skipped_as_done() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let (c, refused) = connector_and_model(&mut admin.client, "model-broke").await;
    let (_, skipped) = connector_and_model(&mut admin.client, "model-skipped").await;
    let mut conn = app.pool.acquire().await.unwrap();
    let run = repo::insert_probe_run(
        &mut conn,
        &NewProbeRun {
            model_ids: vec![refused, skipped],
            groups: vec![AgentGroup::Reporter],
            probe_version: 1,
            decision_version: None,
            origin: api_types::llm_setup::ProbeOrigin::Manual,
            depth: api_types::llm::EvaluationDepth::Quick,
            cost_ceiling_micros: 1_000_000,
            requested_by: None,
        },
    )
    .await
    .unwrap();
    for t in ["schema", "report_cs"] {
        repo::insert_probe_result(&mut conn, &row(run.id, refused, t, ProbeOutcome::NotRun))
            .await
            .unwrap();
        repo::insert_probe_result(
            &mut conn,
            &row(run.id, skipped, t, ProbeOutcome::SkippedBudget),
        )
        .await
        .unwrap();
    }
    sqlx::query(
        "UPDATE llm_probe_runs SET status = 'partial', partial_reasons = '{llm_refused,budget_exhausted}', \
           started_at = now(), finished_at = now() WHERE id = $1",
    )
    .bind(run.id)
    .execute(&app.pool)
    .await
    .unwrap();
    drop(conn);
    failed_call(
        &app,
        None,
        Some(run.id),
        c,
        refused,
        "model-broke",
        "reporter",
        "insufficient_credit",
        Some(402),
        Some(MESSAGE),
    )
    .await;

    let r = admin
        .client
        .call("llm_probe.get", json!({"id": run.id}))
        .await;
    r.expect(200);
    let v = r.json();
    let models = v["models"].as_array().unwrap();
    assert_eq!(models.len(), 2, "{v}");
    let a = &models[0];
    assert_eq!(a["model_id"], json!(refused));
    assert_eq!(a["state"], "refused", "{a}");
    assert_eq!(a["planned_tasks"], 2);
    assert_eq!(a["ran_tasks"], 0);
    assert_eq!(a["not_run_tasks"], 2);
    assert_eq!(a["error_class"], "insufficient_credit");
    assert_eq!(a["http_status"], 402);
    assert_eq!(a["error_message"], MESSAGE);
    let b = &models[1];
    assert_eq!(b["state"], "skipped_budget", "{b}");
    assert_eq!(b["skipped_tasks"], 2);
    assert!(b["error_class"].is_null());
    // No aptitude for either: nothing ran.
    assert_eq!(v["aptitude"], json!([]));
    assert!(
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["outcome"] == "not_run")
            .all(|x| x["error_class"] == "insufficient_credit")
    );
    app.finish().await;
}
