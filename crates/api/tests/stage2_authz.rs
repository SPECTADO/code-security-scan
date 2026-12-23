//! Authorisation of every stage-2 method (`docs/design/stage2.md` § 21.1, § 29 WP8): for each
//! method an admin, a resolver, a reader and a non-member of the project call it with the wire
//! contract fixture's params (ids pointing at real rows); denied roles get exactly `forbidden`
//! (or `not_found` for a non-member), allowed roles get past every guard (no 401/403/404/500/501;
//! a skeleton (`api::ws::methods::is_pending`) answers exactly `501 not_implemented`).
//! A stale step-up refuses the methods that need one; an unauthenticated client never gets a
//! socket. Further guards owed from the WP1 gate: ids of another project are `not_found`, and
//! conditional step-up fires whenever a guarded field is sent. Needs PostgreSQL
//! (`TEST_DATABASE_URL`).

mod support;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../../web/tests/fixtures/wire-contract.json");
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Valid `threat_model.v1` content.
fn tm_content() -> Value {
    json!({
        "application": {"type": "web api", "purpose": "orders"},
        "assets": [], "trust_boundaries": [], "entry_surfaces": [], "roles": [],
        "attacker_profiles": [], "security_controls": [], "not_a_vulnerability": [],
        "assumptions": [{"id": "a-1", "statement": "TLS terminates at the proxy"}]
    })
}

/// Ids of the entities the methods address.
struct Ids {
    project: Uuid,
    scan: Uuid,
    finding: Uuid,
    schedule: Uuid,
    schedule_del: Uuid,
    registry: Uuid,
    registry_del: Uuid,
    version: Uuid,
    approved: Uuid,
    change_request: Uuid,
    override_request: Uuid,
    connector: Uuid,
    connector_del: Uuid,
    model: Uuid,
    model_del: Uuid,
    call: i64,
    probe_run: Uuid,
    proposal: Uuid,
    /// Archived projects (§ 35.2): one to restore, one to delete (named as the fixture's
    /// `DeleteProjectParams.confirm_name`, so a built `projects.delete` really deletes it).
    archived_restore: Uuid,
    archived_delete: Uuid,
}

async fn insert_entities(app: &TestApp, project: Uuid, resolver: Uuid) -> Ids {
    let pool = &app.pool;
    let one = |sql: &'static str| sqlx::query_scalar::<_, Uuid>(sql);
    let scan: Uuid = one(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros) \
         VALUES ($1, 'manual', 'main', 1000000) RETURNING id",
    )
    .bind(project)
    .fetch_one(pool)
    .await
    .unwrap();
    let finding: Uuid = one(
        "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, file_path, \
           context_unit_refs, outcome, needs_review_reason, level, severity, computed_severity, \
           severity_rule_version, code_context_fingerprint, title, first_seen_scan_id, last_seen_scan_id) \
         VALUES ($1, 1, '0123456789abcdef0123456789abcdef', 'injection', 'CWE-89', 'sql_injection', \
           'src/db.ts', '{}', 'needs_review', 'critic_undecided', 'critic', 'high', 'high', 1, $2, 'SQL injection', $3, $3) \
         RETURNING id",
    )
    .bind(project)
    .bind(H64)
    .bind(scan)
    .fetch_one(pool)
    .await
    .unwrap();
    let override_request: Uuid = one(
        "INSERT INTO severity_override_requests (finding_id, proposed_severity, reason, \
           basis_context_fingerprint, basis_facts_hash, requested_by) \
         VALUES ($1, 'low', 'internal tool only', $2, $2, $3) RETURNING id",
    )
    .bind(finding)
    .bind(H64)
    .bind(resolver)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut schedules = Vec::new();
    for _ in 0..2 {
        schedules.push(
            one("INSERT INTO scan_schedules (project_id, cron) VALUES ($1, '0 3 * * *') RETURNING id")
                .bind(project)
                .fetch_one(pool)
                .await
                .unwrap(),
        );
    }
    let mut registries = Vec::new();
    for scope in ["@acme", "@other"] {
        registries.push(
            one(
                "INSERT INTO project_registries (project_id, kind, url, scope) \
                 VALUES ($1, 'npm', 'https://npm.pkg.example.com', $2) RETURNING id",
            )
            .bind(project)
            .bind(scope)
            .fetch_one(pool)
            .await
            .unwrap(),
        );
    }
    let content = tm_content();
    let hash = app_core::repo::threat_models::content_hash(&content);
    let approved: Uuid = one(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash) \
         VALUES ($1, 1, 'approved', 'admin_edit', $2, $3) RETURNING id",
    )
    .bind(project)
    .bind(&content)
    .bind(&hash)
    .fetch_one(pool)
    .await
    .unwrap();
    let version: Uuid = one(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash, base_version_id) \
         VALUES ($1, 2, 'proposed', 'mapping', $2, $3, $4) RETURNING id",
    )
    .bind(project)
    .bind(&content)
    .bind(&hash)
    .bind(approved)
    .fetch_one(pool)
    .await
    .unwrap();
    let change_request: Uuid = one(
        "INSERT INTO threat_model_change_requests (project_id, base_version_id, patch, reason) \
         VALUES ($1, $2, '[]', 'this endpoint is internal only') RETURNING id",
    )
    .bind(project)
    .bind(approved)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut connectors = Vec::new();
    for name in ["main", "spare"] {
        connectors.push(
            one(
                "INSERT INTO llm_connectors (name, kind, base_url, enabled) \
                 VALUES ($1, 'openai_compat', 'https://llm.example.com/v1', true) RETURNING id",
            )
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap(),
        );
    }
    let mut models = Vec::new();
    for name in ["model-a", "model-b"] {
        models.push(
            one(
                "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
                   max_output_tokens, supports_tools, supports_json_schema, \
                   supports_sampling_params, supports_seed, enabled) \
                 VALUES ($1, $2, $2, 100000, 8000, true, true, true, true, true) RETURNING id",
            )
            .bind(connectors[0])
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap(),
        );
    }
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
         VALUES ($1, 'mapping', $2)",
    )
    .bind(project)
    .bind(models[0])
    .execute(pool)
    .await
    .unwrap();
    let call: i64 = sqlx::query_scalar(
        "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
           prompt_hash, attempt, outcome, cost_source, temperature_applied, seed_applied, latency_ms) \
         VALUES ($1, 'mapping', 'model-a', 'mapping.draft', '1.0', $2, 1, 'ok', 'computed', true, false, 10) \
         RETURNING id",
    )
    .bind(scan)
    .bind(H64)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, response, expires_at) \
         VALUES ($1, '{}', '{}', now() + interval '1 day')",
    )
    .bind(call)
    .execute(pool)
    .await
    .unwrap();
    // A finished probe run and a ready proposal with content (§ 30.7, § 30.10), so the admin
    // calls that address them get past the lookup.
    let probe_run: Uuid = one(
        "INSERT INTO llm_probe_runs (status, model_ids, groups, probe_version, cost_ceiling_micros, \
           finished_at) VALUES ('completed', ARRAY[$1]::uuid[], ARRAY['critic'], 1, 0, now()) RETURNING id",
    )
    .bind(models[0])
    .fetch_one(pool)
    .await
    .unwrap();
    let proposal_content = json!({
        "schema": "llm_setup_proposal.v1",
        "groups": [{"agent_group": "critic", "fallback_models": [models[0]], "candidates": [],
                    "warnings": []}]
    });
    let proposal: Uuid = one(
        "INSERT INTO llm_setup_proposals (status, method, probe_run_id, groups, rank_rule_version, \
           catalogue_version, content, finished_at) \
         VALUES ('ready', 'rule', $1, ARRAY['critic'], 1, '2026-12-20', $2, now()) RETURNING id",
    )
    .bind(probe_run)
    .bind(&proposal_content)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut archived = Vec::new();
    for (slug, name) in [("old-shop", "Old shop"), ("web-shop-old", "Web shop")] {
        archived.push(
            one("INSERT INTO projects (slug, name, repo_url, archived_at) \
                 VALUES ($1, $2, 'https://github.com/example/old-shop', now()) RETURNING id")
            .bind(slug)
            .bind(name)
            .fetch_one(pool)
            .await
            .unwrap(),
        );
    }
    Ids {
        project,
        scan,
        finding,
        schedule: schedules[0],
        schedule_del: schedules[1],
        registry: registries[0],
        registry_del: registries[1],
        version,
        approved,
        change_request,
        override_request,
        connector: connectors[0],
        connector_del: connectors[1],
        model: models[0],
        model_del: models[1],
        call,
        probe_run,
        proposal,
        archived_restore: archived[0],
        archived_delete: archived[1],
    }
}

/// The entity an operation's `id` names.
fn id_for(method: &str, ids: &Ids) -> Uuid {
    match method {
        "projects.schedules.put" => ids.schedule,
        "projects.schedules.delete" => ids.schedule_del,
        "projects.registries.put" => ids.registry,
        "projects.registries.delete" => ids.registry_del,
        "scans.get" | "scans.cancel" | "scans.usage" => ids.scan,
        "findings.severity.withdraw" => ids.override_request,
        m if m.starts_with("findings.") => ids.finding,
        "threat_models.approve" | "threat_models.reject" => ids.version,
        "threat_models.change_requests.decide" => ids.change_request,
        "llm_connectors.delete" => ids.connector_del,
        m if m.starts_with("llm_connectors.") => ids.connector,
        "llm_models.delete" => ids.model_del,
        m if m.starts_with("llm_models.") => ids.model,
        "llm_probe.get" => ids.probe_run,
        "projects.restore" => ids.archived_restore,
        "projects.delete" => ids.archived_delete,
        _ => Uuid::new_v4(),
    }
}

/// Params from the fixture's full example, with the ids pointing at real entities.
fn params_for(method: &str, fixture: &Value, ids: &Ids) -> Value {
    let ptype = fixture["methods"][method]["params"].as_str().unwrap();
    if ptype == "NoParams" {
        return json!({});
    }
    let mut p = fixture["types"][ptype]["full"].clone();
    let obj = p.as_object_mut().unwrap();
    for (k, v) in obj.iter_mut() {
        match k.as_str() {
            "project_id" => *v = json!(ids.project),
            "scan_id" => *v = json!(ids.scan),
            "request_id" => *v = json!(ids.override_request),
            "connector_id" => *v = json!(ids.connector),
            "finding_id" => *v = json!(ids.finding),
            "version_id" | "from" => *v = json!(ids.version),
            "to" | "base_version_id" => *v = json!(ids.approved),
            "call_id" => *v = json!(ids.call),
            "proposal_id" => *v = json!(ids.proposal),
            "probe_run_id" => *v = json!(ids.probe_run),
            "model_id" => *v = json!(ids.model),
            "model_ids" => *v = json!([ids.model]),
            "id" => *v = json!(id_for(method, ids)),
            _ => {}
        }
    }
    p
}

/// Who may call: `[reader, resolver, non-member, admin]`; `Ok` = past every guard, else the
/// exact refusal.
#[derive(Clone, Copy, Debug)]
enum Want {
    Pass,
    Deny(u16, &'static str),
}
use Want::*;

const FORBIDDEN: Want = Deny(403, "forbidden");
const NOT_FOUND: Want = Deny(404, "not_found");

fn expected(access: &str, method: &str) -> [Want; 4] {
    match method {
        // The fixture sends `project_id`: a project override (project-admin).
        "agent_configs.put" => return [FORBIDDEN, FORBIDDEN, NOT_FOUND, Pass],
        // Own request only: the resolver wrote it; even an admin may not withdraw it.
        "findings.severity.withdraw" => return [FORBIDDEN, Pass, NOT_FOUND, FORBIDDEN],
        _ => {}
    }
    match access.split([',', ' ']).next().unwrap() {
        "admin" | "admin+reauth" => [FORBIDDEN, FORBIDDEN, FORBIDDEN, Pass],
        "user" => [Pass, Pass, Pass, Pass],
        "member" => [Pass, Pass, NOT_FOUND, Pass],
        "resolver" => [FORBIDDEN, Pass, NOT_FOUND, Pass],
        "project-admin" | "project-admin+reauth" => [FORBIDDEN, FORBIDDEN, NOT_FOUND, Pass],
        other => panic!("{method}: unknown access label {other:?}"),
    }
}

/// Methods whose fixture params require a recent step-up (unconditional or conditional).
fn needs_reauth(method: &str) -> bool {
    matches!(
        method,
        "llm_connectors.create"
            | "llm_connectors.update"
            | "llm_connectors.delete"
            | "scans.llm_payload.get"
            | "verdict_cache.invalidate"
            | "projects.scan_config.put"
            | "projects.registries.put"
            | "projects.delete"
    )
}

fn passed(r: &Resp) -> bool {
    !matches!(r.status, 401 | 403 | 404 | 500 | 501)
}

fn many_calls() -> Options {
    Options {
        ws: app_core::config::WsLimits {
            rate_per_sec: 10_000,
            rate_burst: 10_000,
            ..Default::default()
        },
        // The matrix runs with the production grants (§ 3.9): an allowed call that hits a
        // missing grant fails as `internal`, not as the expected answer.
        app_role: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn every_stage2_method_enforces_its_access_rule() {
    let Some(app) = TestApp::with(many_calls()).await else {
        return;
    };
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut admin = setup_admin(&app).await;
    let reader_id = create_user(&mut admin.client, "reader", "user").await;
    let resolver_id = create_user(&mut admin.client, "resolver", "user").await;
    let outsider_id = create_user(&mut admin.client, "outsider", "user").await;
    let project = create_project(&mut admin.client, "Stagetwo").await;
    set_member(&mut admin.client, project, reader_id, "reader").await;
    set_member(&mut admin.client, project, resolver_id, "resolver").await;
    let reader = login_user_full(&app, "reader", reader_id).await;
    let resolver = login_user_full(&app, "resolver", resolver_id).await;
    let outsider = login_user_full(&app, "outsider", outsider_id).await;
    let ids = insert_entities(&app, project, resolver_id).await;

    let mut clients = [
        reader.client,
        resolver.client,
        outsider.client,
        admin.client,
    ];
    let stage2: Vec<_> = api::ws::methods::all().filter(|m| m.stage == 2).collect();
    assert_eq!(
        stage2.len(),
        89,
        "stage-2 method count changed: update this test and the design"
    );

    let mut failures = BTreeMap::new();
    for m in &stage2 {
        let params = params_for(m.name, &fixture, &ids);
        let want = expected(m.access, m.name);
        for (i, client) in clients.iter_mut().enumerate() {
            let r = client.call(m.name, params.clone()).await;
            let pending = api::ws::methods::is_pending(m.name);
            let ok = match want[i] {
                // A skeleton (§ 29.2): past every guard, then exactly `not_implemented`.
                Pass if pending => {
                    r.status == 501 && r.code().as_deref() == Some("not_implemented")
                }
                Pass => passed(&r),
                Deny(status, code) => r.status == status && r.code().as_deref() == Some(code),
            };
            if !ok {
                failures.insert(
                    format!("{} as #{i}", m.name),
                    format!("want {:?} got {} {}", want[i], r.status, r.text()),
                );
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");

    // The wizard's methods are gone (§ 34.15, § 34.16): renamed or replaced, never answered.
    for gone in [
        "llm_setup.get",
        "llm_setup.update",
        "llm_setup.propose",
        "llm_setup.proposal",
        "llm_setup.apply",
        "llm_probe.start",
        "llm_probe.cancel",
        "llm_probe.latest",
    ] {
        assert!(!api::ws::methods::is_known(gone), "{gone}");
        let r = clients[3].call(gone, json!({})).await;
        assert_eq!(
            r.code().as_deref(),
            Some("unknown_method"),
            "{gone}: {}",
            r.text()
        );
    }

    // A stale step-up: unconditional and triggered conditional re-auth fail first, everything
    // else still passes the guards.
    app.make_reauth_stale(admin.user_id).await;
    let admin_client = &mut clients[3];
    for m in &stage2 {
        let r = admin_client
            .call(m.name, params_for(m.name, &fixture, &ids))
            .await;
        if needs_reauth(m.name) {
            r.expect_code(403, "reauthentication_required");
        } else {
            assert!(
                r.code().as_deref() != Some("reauthentication_required") && r.status != 500,
                "{}: {} {}",
                m.name,
                r.status,
                r.text()
            );
        }
    }
    app.finish().await;
}

#[tokio::test]
async fn conditional_step_up_fires_whenever_a_guarded_field_is_sent() {
    let Some(app) = TestApp::with(many_calls()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let project = create_project(&mut admin.client, "Stepup").await;
    let c = &mut admin.client;
    let r = c
        .call(
            "llm_connectors.create",
            json!({"name": "main", "kind": "openai_compat", "base_url": "https://llm.example.com/v1",
                   "key": "sk-test-0123456789", "enabled": true}),
        )
        .await;
    r.expect(200);
    let connector = r.json()["id"].as_str().unwrap().to_owned();
    app.make_reauth_stale(admin.user_id).await;
    // Not guarded: a rename, turning private networks off, a plain branch change.
    c.call(
        "llm_connectors.update",
        json!({"id": connector, "patch": {"name": "renamed"}}),
    )
    .await
    .expect(200);
    c.call(
        "llm_connectors.update",
        json!({"id": connector, "patch": {"allow_private_network": false}}),
    )
    .await
    .expect(200);
    c.call(
        "projects.scan_config.put",
        json!({"project_id": project, "patch": {"branch": "dev"}}),
    )
    .await
    .expect(200);
    // Guarded whenever sent, even with the stored value or as a removal.
    for patch in [
        json!({"key": null}),
        json!({"key": "sk-other-0123456789"}),
        json!({"base_url": "https://llm.example.com/v1"}),
        json!({"kind": "openai_compat"}),
        json!({"allow_private_network": true}),
    ] {
        c.call(
            "llm_connectors.update",
            json!({"id": connector, "patch": patch}),
        )
        .await
        .expect_code(403, "reauthentication_required");
    }
    for patch in [
        json!({"install_command": null}),
        json!({"build_mode": "custom", "build_command": "make"}),
        json!({"install_mode": "custom"}),
    ] {
        c.call(
            "projects.scan_config.put",
            json!({"project_id": project, "patch": patch}),
        )
        .await
        .expect_code(403, "reauthentication_required");
    }
    c.call(
        "projects.registries.put",
        json!({"project_id": project, "kind": "npm", "url": "https://npm.acme.example"}),
    )
    .await
    .expect_code(403, "reauthentication_required");
    app.finish().await;
}

#[tokio::test]
async fn ids_of_another_project_are_not_found() {
    let Some(app) = TestApp::with(many_calls()).await else {
        return;
    };
    let mut admin = setup_admin(&app).await;
    let mine = create_project(&mut admin.client, "Mine").await;
    let theirs = create_project(&mut admin.client, "Theirs").await;
    let content = tm_content();
    let hash = app_core::repo::threat_models::content_hash(&content);
    let their_version: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash) \
         VALUES ($1, 1, 'approved', 'admin_edit', $2, $3) RETURNING id",
    )
    .bind(theirs)
    .bind(&content)
    .bind(&hash)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let my_version: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash) \
         VALUES ($1, 1, 'approved', 'admin_edit', $2, $3) RETURNING id",
    )
    .bind(mine)
    .bind(&content)
    .bind(&hash)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let their_schedule: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_schedules (project_id, cron) VALUES ($1, '0 3 * * *') RETURNING id",
    )
    .bind(theirs)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    let c = &mut admin.client;
    for (method, params) in [
        (
            "threat_models.get",
            json!({"project_id": mine, "version_id": their_version}),
        ),
        (
            "threat_models.diff",
            json!({"project_id": mine, "from": my_version, "to": their_version}),
        ),
        (
            "threat_models.diff",
            json!({"project_id": mine, "from": their_version, "to": my_version}),
        ),
        (
            "threat_models.edit",
            json!({"project_id": mine, "base_version_id": their_version, "content": content}),
        ),
        (
            "projects.schedules.put",
            json!({"project_id": mine, "id": their_schedule, "cron": "0 4 * * *", "enabled": true}),
        ),
        ("scans.get", json!({"id": Uuid::new_v4()})),
        ("findings.get", json!({"project_id": mine, "number": 999})),
        ("findings.get", json!({})),
        ("threat_models.approve", json!({"id": Uuid::new_v4()})),
        ("projects.registries.delete", json!({"id": Uuid::new_v4()})),
        (
            "findings.severity.decide",
            json!({"request_id": Uuid::new_v4(), "approve": true}),
        ),
    ] {
        let r = c.call(method, params).await;
        r.expect_code(404, "not_found");
    }
    // The other project's schedule is untouched.
    let cron: String = sqlx::query_scalar("SELECT cron FROM scan_schedules WHERE id = $1")
        .bind(their_schedule)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(cron, "0 3 * * *");
    app.finish().await;
}

#[tokio::test]
async fn an_unauthenticated_client_never_gets_a_socket() {
    let Some(app) = TestApp::start().await else {
        return;
    };
    let r = match ws_connect(app.addr, None, Some(ORIGIN), Some("css.v1"), None).await {
        Err(e) => handshake_resp(e),
        Ok(_) => panic!("the handshake should fail"),
    };
    r.expect_code(401, "unauthenticated");
    // So no stage-2 method can be reached without a session.
    let mut anon = app.client();
    anon.call("scan_settings.get", json!({}))
        .await
        .expect_code(401, "unauthenticated");
    app.finish().await;
}

/// The stage-2 method list of `docs/api/ws-protocol.md` § 8.1 equals the dispatcher's, with the
/// same access level (first word of the access column).
#[test]
fn the_documented_method_list_equals_the_dispatcher() {
    let doc = include_str!("../../../docs/api/ws-protocol.md");
    let section = doc
        .split("### 8.1 Stage-2 methods")
        .nth(1)
        .and_then(|s| s.split("\n### ").next())
        .expect("§ 8.1 in ws-protocol.md");
    let first = |s: &str| {
        s.split([',', ' '])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let documented: BTreeMap<String, String> = section
        .lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cols: Vec<&str> = l.split('|').map(str::trim).collect();
            (cols[1].trim_matches('`').to_owned(), first(cols[5]))
        })
        .collect();
    let registered: BTreeMap<String, String> = api::ws::methods::all()
        .filter(|m| m.stage == 2)
        .map(|m| (m.name.to_owned(), first(m.access)))
        .collect();
    assert_eq!(documented, registered);
}
