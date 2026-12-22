//! Removals from the global assignment and the provider error reset (`docs/design/stage2.md`
//! § 34.29, ADR 0057) against a real database, served as `scanner_app`:
//!
//! - disabling a provider needs a recent step-up and takes its models out of every global place
//!   and the global decision model (remaining models move up, an emptied row is deleted), with
//!   one open removal per place, one `llm_assignment.remove` audit entry and `removed_places`
//!   in the connector's entry; its models leave `llm_models.list` until it is enabled again,
//!   and enabling it never returns them to their places;
//! - deleting a provider or a model is refused while a project override uses it
//!   (`used_by_project_override`), otherwise removes, then deletes; the notes keep the names;
//! - a hard refusal (credit, `model_not_found`) recorded in health removes, a soft out does not;
//! - global writes refuse a model out for good (`out_of_rotation`), project overrides do not;
//!   an apply and a hard refusal racing never leave an out model in place;
//! - removals are resolved by a person's write of the group (put, apply, decision set), not by
//!   putting the provider back; a ready proposal naming a removed model is superseded;
//! - "Reset error": hides the older failure, `connector_out` while out, quiet when nothing to
//!   clear; putting a provider back clears it too.

mod support;

use api_types::llm::LlmErrorClass;
use app_core::llm_health::{Kind, Reason, Signal};
use app_core::repo::llm_health as health;
use app_core::repo::llm_setup as setup_repo;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const KEY: &str = "sk-test-NOT-A-REAL-KEY-removals-34-29";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

async fn connector(admin: &mut Client, name: &str) -> Uuid {
    let r = admin
        .call(
            "llm_connectors.create",
            json!({"name": name, "kind": "openai_compat",
                   "base_url": "https://llm.example.com/v1", "key": KEY, "enabled": true}),
        )
        .await;
    r.expect(200);
    uuid_of(&r.json())
}

async fn model(admin: &mut Client, connector: Uuid, name: &str) -> Uuid {
    let r = admin
        .call(
            "llm_models.create",
            json!({"connector_id": connector, "model_name": name, "context_tokens": 100000,
                   "max_output_tokens": 8000, "supports_tools": true, "supports_json_schema": true,
                   "supports_sampling_params": true, "supports_seed": false,
                   "price_input": 1000000, "price_output": 2000000, "enabled": true}),
        )
        .await;
    r.expect(200);
    uuid_of(&r.json())
}

async fn put_global(admin: &mut Client, group: &str, primary: Uuid, backups: &[Uuid]) {
    admin
        .call(
            "agent_configs.put",
            json!({"agent_group": group, "primary_model_id": primary, "backup_model_ids": backups}),
        )
        .await
        .expect(200);
}

/// The global decision row, written directly (the decision model section checks the kind).
async fn seed_decision(app: &TestApp, model: Uuid) {
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id, decision_engine) \
         VALUES (NULL, 'decision', $1, 'systemone')",
    )
    .bind(model)
    .execute(&app.pool)
    .await
    .unwrap();
}

/// `(agent_group, chain)` of the global rows.
async fn global_chains(app: &TestApp) -> Vec<(String, Vec<Uuid>)> {
    let rows: Vec<(String, Uuid, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT agent_group, primary_model_id, backup1_model_id, backup2_model_id \
           FROM agent_group_configs WHERE project_id IS NULL ORDER BY agent_group",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(g, p, b1, b2)| (g, std::iter::once(p).chain(b1).chain(b2).collect()))
        .collect()
}

async fn removals(admin: &mut Client) -> Vec<Value> {
    let r = admin.call("llm_assignment.removals", json!({})).await;
    r.expect(200);
    r.json()["removals"].as_array().unwrap().clone()
}

async fn fresh_step_up(app: &TestApp, user: Uuid) {
    sqlx::query("UPDATE sessions SET reauthenticated_at = now() WHERE user_id = $1")
        .bind(user)
        .execute(&app.pool)
        .await
        .unwrap();
}

fn credit() -> Reason {
    Reason {
        class: LlmErrorClass::InsufficientCredit,
        http_status: Some(402),
        message: Some("Insufficient credits".into()),
    }
}

fn field_reason(v: &Value) -> Option<String> {
    v["error"]["fields"][0]["reason"]
        .as_str()
        .or_else(|| v["fields"][0]["reason"].as_str())
        .map(str::to_owned)
}

#[tokio::test]
async fn the_methods_are_admin_only() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let c = connector(&mut admin.client, "P").await;
    let user_id = create_user(&mut admin.client, "dev", "user").await;
    let mut user = login_user_full(&app, "dev", user_id).await;
    user.client
        .call("llm_assignment.removals", json!({}))
        .await
        .expect(403);
    user.client
        .call("llm_connectors.clear_failure", json!({"id": c}))
        .await
        .expect(403);
    let mut anon = app.client();
    anon.call("llm_assignment.removals", json!({}))
        .await
        .expect(401);
    admin
        .client
        .call(
            "llm_connectors.clear_failure",
            json!({"id": Uuid::new_v4()}),
        )
        .await
        .expect_code(404, "not_found");
    app.finish().await;
}

#[tokio::test]
async fn disabling_a_provider_needs_step_up_and_empties_its_places() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let q = connector(&mut admin.client, "Q").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let d = model(&mut admin.client, p, "model-d").await;
    let b = model(&mut admin.client, q, "model-b").await;
    put_global(&mut admin.client, "hunters", a, &[b]).await;
    put_global(&mut admin.client, "reporter", a, &[]).await;
    put_global(&mut admin.client, "mapping", b, &[]).await;
    seed_decision(&app, d).await;

    // § 34.29.4: `enabled: false` needs a recent step-up; nothing changes without it.
    app.make_reauth_stale(admin.user_id).await;
    admin
        .client
        .call(
            "llm_connectors.update",
            json!({"id": p, "patch": {"enabled": false}}),
        )
        .await
        .expect_code(403, "reauthentication_required");
    assert_eq!(app.audit_count("llm_assignment.remove").await, 0);
    // Other fields of the connector still need none.
    admin
        .client
        .call(
            "llm_connectors.update",
            json!({"id": p, "patch": {"timeout_secs": 120}}),
        )
        .await
        .expect(200);
    fresh_step_up(&app, admin.user_id).await;
    let r = admin
        .client
        .call(
            "llm_connectors.update",
            json!({"id": p, "patch": {"enabled": false}}),
        )
        .await;
    r.expect(200);

    // Hunters: backup 1 moved up; reporter and decision had no other model: rows deleted.
    assert_eq!(
        global_chains(&app).await,
        vec![("hunters".into(), vec![b]), ("mapping".into(), vec![b])]
    );
    let open = removals(&mut admin.client).await;
    let mut seen: Vec<(String, String, String, String)> = open
        .iter()
        .map(|r| {
            assert_eq!(r["reason"], "provider_disabled");
            assert_eq!(r["connector_name"], "P");
            assert_eq!(r["removed_by"]["id"], admin.user_id.to_string());
            (
                r["agent_group"].as_str().unwrap().into(),
                r["place"].as_str().unwrap().into(),
                r["model_name"].as_str().unwrap().into(),
                r["model_id"].as_str().unwrap().into(),
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            (
                "decision".into(),
                "primary".into(),
                "model-d".into(),
                d.to_string()
            ),
            (
                "hunters".into(),
                "primary".into(),
                "model-a".into(),
                a.to_string()
            ),
            (
                "reporter".into(),
                "primary".into(),
                "model-a".into(),
                a.to_string()
            ),
        ]
    );
    assert_eq!(app.audit_count("llm_assignment.remove").await, 1);
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'llm_connector.update' \
          ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(summary["removed_places"], 3);
    assert_eq!(summary["after"]["enabled"], false);
    let remove: Value =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'llm_assignment.remove'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(remove["reason"], "provider_disabled");
    assert_eq!(remove["connector_id"], p.to_string());
    assert_eq!(remove["deleted_groups"], json!(["decision", "reporter"]));

    // § 34.29.1: the models of a disabled provider are not listed.
    let r = admin
        .client
        .call("llm_models.list", json!({"connector_id": p}))
        .await;
    r.expect(200);
    assert_eq!(r.json(), json!([]));
    // Disabling again changes nothing and records nothing.
    admin
        .client
        .call(
            "llm_connectors.update",
            json!({"id": p, "patch": {"enabled": false}}),
        )
        .await
        .expect(200);
    assert_eq!(app.audit_count("llm_assignment.remove").await, 1);

    // Enabling again lists the models, never returns them to their places.
    admin
        .client
        .call(
            "llm_connectors.update",
            json!({"id": p, "patch": {"enabled": true}}),
        )
        .await
        .expect(200);
    let r = admin
        .client
        .call("llm_models.list", json!({"connector_id": p}))
        .await;
    assert_eq!(r.json().as_array().unwrap().len(), 2);
    assert_eq!(global_chains(&app).await.len(), 2);
    assert_eq!(removals(&mut admin.client).await.len(), 3);

    // § 34.29.2: a person's write of the group resolves its removals, only those.
    put_global(&mut admin.client, "hunters", b, &[a]).await;
    let open = removals(&mut admin.client).await;
    assert_eq!(open.len(), 2);
    assert!(open.iter().all(|r| r["agent_group"] != "hunters"));
    admin
        .client
        .call("llm_decision_model.set", json!({"model_id": null}))
        .await
        .expect(200);
    let open = removals(&mut admin.client).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["agent_group"], "reporter");
    let resolved: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT resolved_via, resolved_by FROM llm_assignment_removals \
          WHERE resolved_at IS NOT NULL ORDER BY agent_group",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        resolved,
        vec![
            ("decision_model_set".into(), Some(admin.user_id)),
            ("hand_edit".into(), Some(admin.user_id))
        ]
    );
    app.finish().await;
}

#[tokio::test]
async fn deleting_is_refused_by_a_project_override_and_otherwise_removes_then_deletes() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let q = connector(&mut admin.client, "Q").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let a2 = model(&mut admin.client, p, "model-a2").await;
    let b = model(&mut admin.client, q, "model-b").await;
    put_global(&mut admin.client, "critic", a, &[a2, b]).await;
    let project = create_project(&mut admin.client, "override").await;
    admin
        .client
        .call(
            "agent_configs.put",
            json!({"project_id": project, "agent_group": "hunters", "primary_model_id": b,
                   "ensemble_models": [a2]}),
        )
        .await
        .expect(200);

    // An ensemble member of an override blocks both deletes.
    for (method, id) in [("llm_models.delete", a2), ("llm_connectors.delete", p)] {
        let r = admin.client.call(method, json!({"id": id})).await;
        r.expect_code(409, "conflict");
        assert_eq!(
            field_reason(&r.json()).as_deref(),
            Some("used_by_project_override"),
            "{method}: {}",
            r.text()
        );
    }
    assert_eq!(app.audit_count("llm_assignment.remove").await, 0);
    assert_eq!(
        global_chains(&app).await,
        vec![("critic".into(), vec![a, a2, b])]
    );

    // A model nobody overrides is deleted; its global place goes first.
    admin
        .client
        .call("llm_models.delete", json!({"id": a}))
        .await
        .expect(200);
    assert_eq!(
        global_chains(&app).await,
        vec![("critic".into(), vec![a2, b])]
    );
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'llm_model.delete' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(summary["removed_places"], 1);

    admin
        .client
        .call(
            "agent_configs.delete_override",
            json!({"project_id": project, "agent_group": "hunters"}),
        )
        .await
        .expect(200);
    admin
        .client
        .call("llm_connectors.delete", json!({"id": p}))
        .await
        .expect(200);
    assert_eq!(global_chains(&app).await, vec![("critic".into(), vec![b])]);
    // The notes keep the names; the ids are gone with the rows.
    let open = removals(&mut admin.client).await;
    let mut notes: Vec<(String, String, String, bool, bool)> = open
        .iter()
        .map(|r| {
            (
                r["reason"].as_str().unwrap().into(),
                r["place"].as_str().unwrap().into(),
                r["model_name"].as_str().unwrap().into(),
                r["model_id"].is_null(),
                r["connector_id"].is_null(),
            )
        })
        .collect();
    notes.sort();
    assert_eq!(
        notes,
        vec![
            (
                "model_deleted".into(),
                "primary".into(),
                "model-a".into(),
                true,
                true
            ),
            (
                "provider_deleted".into(),
                "primary".into(),
                "model-a2".into(),
                true,
                true
            ),
        ]
    );
    assert!(open.iter().all(|r| r["connector_name"] == "P"));
    app.finish().await;
}

#[tokio::test]
async fn hard_refusals_remove_soft_outs_stay_and_global_writes_refuse_out_models() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let q = connector(&mut admin.client, "Q").await;
    let r = connector(&mut admin.client, "R").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let b = model(&mut admin.client, q, "model-b").await;
    let b2 = model(&mut admin.client, q, "model-b2").await;
    let c = model(&mut admin.client, r, "model-c").await;
    put_global(&mut admin.client, "hunters", a, &[b, c]).await;
    put_global(&mut admin.client, "critic", b2, &[c]).await;
    // A ready proposal naming `a`, another naming only `c`.
    let seat = |id: Uuid| json!({"role": "primary", "model_id": id, "headline": "best_score"});
    let content = |id: Uuid| {
        json!({"schema": "llm_setup_proposal.v2", "groups": [{"agent_group": "reporter",
            "seats": [seat(id)], "candidates": [], "warnings": [], "better": true}]})
    };
    let mut conn = app.pool.acquire().await.unwrap();
    let named = setup_repo::insert_auto_proposal(
        &mut conn,
        &[api_types::llm::AgentGroup::Reporter],
        &content(a),
        &[],
        2,
        "2026-12-20",
    )
    .await
    .unwrap();
    drop(conn);

    // A soft out (three soft failures) removes nothing.
    let soft = Reason {
        class: LlmErrorClass::ServerError,
        http_status: Some(503),
        message: None,
    };
    for _ in 0..3 {
        health::record(&app.pool, Kind::Model, c, Signal::Soft, Some(&soft), None)
            .await
            .unwrap();
    }
    assert_eq!(
        health::get(&app.pool, Kind::Model, c).await.unwrap().state,
        api_types::llm::HealthState::OutSoft
    );
    assert_eq!(app.audit_count("llm_assignment.remove").await, 0);
    // ... and a model out for a time may still be placed.
    put_global(&mut admin.client, "reporter", b2, &[c]).await;

    // A credit refusal takes P out: its model leaves, the proposal naming it is superseded.
    health::record(
        &app.pool,
        Kind::Connector,
        p,
        Signal::HardConnector,
        Some(&credit()),
        None,
    )
    .await
    .unwrap();
    let chains = global_chains(&app).await;
    assert!(
        chains.contains(&("hunters".into(), vec![b, c])),
        "{chains:?}"
    );
    let open = removals(&mut admin.client).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["reason"], "insufficient_credit");
    assert!(open[0]["removed_by"].is_null());
    let status: String = sqlx::query_scalar("SELECT status FROM llm_setup_proposals WHERE id = $1")
        .bind(named.id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(status, "superseded");
    let remove: Value =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'llm_assignment.remove'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(remove["superseded_proposals"], json!([named.id]));
    let actor: String = sqlx::query_scalar(
        "SELECT actor_kind FROM audit_log WHERE action = 'llm_assignment.remove'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(actor, "system");

    // `model_not_found` removes one model, not its connector's others.
    health::record(
        &app.pool,
        Kind::Model,
        b2,
        Signal::HardModel,
        Some(&Reason {
            class: LlmErrorClass::ModelNotFound,
            http_status: Some(404),
            message: None,
        }),
        None,
    )
    .await
    .unwrap();
    let chains = global_chains(&app).await;
    assert!(
        chains.contains(&("hunters".into(), vec![b, c])),
        "{chains:?}"
    );
    assert!(chains.contains(&("critic".into(), vec![c])), "{chains:?}");
    assert!(chains.contains(&("reporter".into(), vec![c])), "{chains:?}");

    // § 34.29.5: global writes refuse models out for good, project overrides do not.
    let r = admin
        .client
        .call(
            "agent_configs.put",
            json!({"agent_group": "planner", "primary_model_id": b, "backup_model_ids": [a]}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r.json()).as_deref(), Some("out_of_rotation"));
    assert_eq!(r.json()["error"]["fields"][0]["field"], "backup_model_ids");
    let project = create_project(&mut admin.client, "own-choice").await;
    admin
        .client
        .call(
            "agent_configs.put",
            json!({"project_id": project, "agent_group": "planner", "primary_model_id": a}),
        )
        .await
        .expect(200);

    // Putting the provider back resolves nothing and returns nothing to its place.
    admin
        .client
        .call("llm_connectors.put_back", json!({"id": p}))
        .await
        .expect(200);
    assert!(
        global_chains(&app)
            .await
            .contains(&("hunters".into(), vec![b, c]))
    );
    // hunters (credit), critic and reporter (`model_not_found`) stay open.
    assert_eq!(removals(&mut admin.client).await.len(), 3);
    app.finish().await;
}

#[tokio::test]
async fn an_apply_racing_a_hard_refusal_never_leaves_the_out_model_in_place() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let q = connector(&mut admin.client, "Q").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let b = model(&mut admin.client, q, "model-b").await;
    let proposal = |a: Uuid, b: Uuid| {
        let seat =
            |role: &str, id: Uuid| json!({"role": role, "model_id": id, "headline": "best_score"});
        json!({"schema": "llm_setup_proposal.v2", "groups": [{
            "agent_group": "reporter", "seats": [seat("primary", a), seat("backup_1", b)],
            "candidates": [], "warnings": [], "better": true}]})
    };
    // A proposal ranked before the refusal and stored after it (a race the supersede misses):
    // the apply itself refuses the model that is out.
    health::record(
        &app.pool,
        Kind::Connector,
        p,
        Signal::HardConnector,
        Some(&credit()),
        None,
    )
    .await
    .unwrap();
    let mut conn = app.pool.acquire().await.unwrap();
    let late = setup_repo::insert_auto_proposal(
        &mut conn,
        &[api_types::llm::AgentGroup::Reporter],
        &proposal(a, b),
        &[],
        2,
        "2026-12-20",
    )
    .await
    .unwrap();
    drop(conn);
    let r = admin
        .client
        .call(
            "llm_assignment.apply",
            json!({"proposal_id": late.id, "groups": [{"agent_group": "reporter",
                   "primary_model_id": a, "backup_model_ids": [b]}]}),
        )
        .await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r.json()).as_deref(), Some("out_of_rotation"));
    assert_eq!(r.json()["error"]["fields"][0]["field"], "primary_model_id");
    admin
        .client
        .call("llm_connectors.put_back", json!({"id": p}))
        .await
        .expect(200);
    for round in 0..6 {
        let content = proposal(a, b);
        let mut conn = app.pool.acquire().await.unwrap();
        let prop = setup_repo::insert_auto_proposal(
            &mut conn,
            &[api_types::llm::AgentGroup::Reporter],
            &content,
            &[],
            2,
            "2026-12-20",
        )
        .await
        .unwrap();
        drop(conn);
        let pool = app.pool.clone();
        let refusal = tokio::spawn(async move {
            health::record(
                &pool,
                Kind::Connector,
                p,
                Signal::HardConnector,
                Some(&credit()),
                None,
            )
            .await
            .unwrap();
        });
        let r = admin
            .client
            .call(
                "llm_assignment.apply",
                json!({"proposal_id": prop.id, "groups": [{"agent_group": "reporter",
                       "primary_model_id": a, "backup_model_ids": [b]}]}),
            )
            .await;
        refusal.await.unwrap();
        // Either the apply won (and the removal took `a` out after it), or the removal won (and
        // the apply was refused: out of rotation, or the proposal superseded).
        assert!(
            r.status == 200 || r.status == 409 || r.status == 400,
            "round {round}: {}",
            r.text()
        );
        let placed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agent_group_configs WHERE project_id IS NULL \
               AND $1 IN (primary_model_id, backup1_model_id, backup2_model_id)",
        )
        .bind(a)
        .fetch_one(&app.pool)
        .await
        .unwrap();
        assert_eq!(placed, 0, "round {round}: {}", r.text());
        admin
            .client
            .call("llm_connectors.put_back", json!({"id": p}))
            .await
            .expect(200);
    }
    app.finish().await;
}

/// A failed call of the connector `connector`, recorded the way a scan records it.
async fn seed_failure(app: &TestApp, connector: Uuid, model: Uuid, project: Uuid) {
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, \
           config_snapshot, started_at, finished_at) \
         VALUES ($1, 'manual', 'main', 1000000, 'completed', '{}', now(), now()) RETURNING id",
    )
    .bind(project)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_calls (scan_id, purpose, connector_id, model_id, agent_group, \
           model_name, prompt_id, prompt_version, prompt_hash, attempt, outcome, cost_source, \
           temperature_applied, seed_applied, latency_ms, error_class, http_status, \
           error_message, chain_position) \
         VALUES ($1, 'scan', $2, $3, 'hunters', 'model-a', 'hunt.task', '1.0', $4, 1, 'error', \
           'computed', true, false, 10, 'server_error', 500, 'upstream failed', 0)",
    )
    .bind(scan)
    .bind(connector)
    .bind(model)
    .bind(H64)
    .execute(&app.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_error_hides_the_older_failure_and_put_back_resets_too() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let project = create_project(&mut admin.client, "calls").await;

    // Nothing to clear: the connector comes back unchanged, quietly.
    let r = admin
        .client
        .call("llm_connectors.clear_failure", json!({"id": p}))
        .await;
    r.expect(200);
    assert!(r.json()["failure_cleared_at"].is_null());
    assert_eq!(app.audit_count("llm_connector.clear_failure").await, 0);

    seed_failure(&app, p, a, project).await;
    let r = admin
        .client
        .call("llm_connectors.get", json!({"id": p}))
        .await;
    assert_eq!(r.json()["last_failure"]["error_class"], "server_error");
    let r = admin
        .client
        .call("llm_connectors.clear_failure", json!({"id": p}))
        .await;
    r.expect(200);
    assert!(r.json()["last_failure"].is_null(), "{}", r.text());
    assert!(r.json()["failure_cleared_at"].is_string());
    assert_eq!(app.audit_count("llm_connector.clear_failure").await, 1);
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'llm_connector.clear_failure'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(summary["error_class"], "server_error");
    assert_eq!(summary["test_failed"], false);
    assert!(summary.get("message").is_none());
    // Listed the same way.
    let r = admin.client.call("llm_connectors.list", json!({})).await;
    assert!(r.json()[0]["last_failure"].is_null());
    // A newer failure shows again.
    seed_failure(&app, p, a, project).await;
    let r = admin
        .client
        .call("llm_connectors.get", json!({"id": p}))
        .await;
    assert_eq!(r.json()["last_failure"]["error_class"], "server_error");

    // While the connector is out: `connector_out`, use put back (which clears too).
    health::record(
        &app.pool,
        Kind::Connector,
        p,
        Signal::HardConnector,
        Some(&credit()),
        None,
    )
    .await
    .unwrap();
    let r = admin
        .client
        .call("llm_connectors.clear_failure", json!({"id": p}))
        .await;
    r.expect_code(409, "conflict");
    assert_eq!(field_reason(&r.json()).as_deref(), Some("connector_out"));
    let before: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT failure_cleared_at FROM llm_connectors WHERE id = $1")
            .bind(p)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    admin
        .client
        .call("llm_connectors.put_back", json!({"id": p}))
        .await
        .expect(200);
    let after: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT failure_cleared_at FROM llm_connectors WHERE id = $1")
            .bind(p)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(after > before);
    let r = admin
        .client
        .call("llm_connectors.get", json!({"id": p}))
        .await;
    assert!(r.json()["last_failure"].is_null());
    let summary: Value =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'llm_connector.put_back'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(summary["failure_cleared"], true);
    app.finish().await;
}

/// Waits until a backend waits for a lock (advisory or row), at most ~5 s; `false` when none did.
async fn someone_waits(app: &TestApp, locktype: &str) -> bool {
    for _ in 0..100 {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = $1")
                .bind(locktype)
                .fetch_one(&app.pool)
                .await
                .unwrap();
        if n > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// Gate (§ 34.29.5): a global write validates its models before it takes the assignment lock. A
/// provider disabled while the write waits for the lock must still refuse the write, or a model of
/// a disabled provider would sit in the global assignment until the next worker start.
#[tokio::test]
async fn a_global_write_waiting_for_the_lock_refuses_a_provider_disabled_meanwhile() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let a = model(&mut admin.client, p, "model-a").await;
    // Another transaction holds the assignment lock (as a disable does) and disables P in it.
    let mut holder = app.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('llm_assignment', 0))")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (r, ()) = tokio::join!(
        admin.client.call(
            "agent_configs.put",
            json!({"agent_group": "reporter", "primary_model_id": a, "backup_model_ids": []}),
        ),
        async {
            assert!(
                someone_waits(&app, "advisory").await,
                "the put never waited"
            );
            sqlx::query("UPDATE llm_connectors SET enabled = false WHERE id = $1")
                .bind(p)
                .execute(&mut *holder)
                .await
                .unwrap();
            holder.commit().await.unwrap();
        }
    );
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r.json()).as_deref(), Some("model_disabled"));
    assert!(global_chains(&app).await.is_empty(), "{:?}", r.text());
    app.finish().await;
}

/// Gate (§ 34.29.7): "Reset error" checks the connector's health in its own transaction, so a
/// refusal that takes the connector out while the reset runs is not hidden behind a reset.
#[tokio::test]
async fn reset_error_waits_for_a_health_change_in_flight_and_then_refuses() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let p = connector(&mut admin.client, "P").await;
    let a = model(&mut admin.client, p, "model-a").await;
    let project = create_project(&mut admin.client, "calls").await;
    seed_failure(&app, p, a, project).await;
    sqlx::query("INSERT INTO llm_connector_health (connector_id) VALUES ($1)")
        .bind(p)
        .execute(&app.pool)
        .await
        .unwrap();
    // The worker is taking the connector out (its health row is locked, not yet committed).
    let mut worker = app.pool.begin().await.unwrap();
    sqlx::query(
        "UPDATE llm_connector_health SET state = 'out_hard', out_count = 1, \
           reason_class = 'insufficient_credit', reason_http_status = 402, out_since = now(), \
           out_until = now() + interval '1 hour' WHERE connector_id = $1",
    )
    .bind(p)
    .execute(&mut *worker)
    .await
    .unwrap();
    let (r, ()) = tokio::join!(
        admin
            .client
            .call("llm_connectors.clear_failure", json!({"id": p})),
        async {
            // Without the share lock the reset does not wait at all and answers 200 first.
            let waited = someone_waits(&app, "transactionid").await;
            worker.commit().await.unwrap();
            assert!(waited, "the reset never waited for the health row");
        }
    );
    r.expect_code(409, "conflict");
    assert_eq!(field_reason(&r.json()).as_deref(), Some("connector_out"));
    let cleared: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT failure_cleared_at FROM llm_connectors WHERE id = $1")
            .bind(p)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(cleared, None);
    app.finish().await;
}
