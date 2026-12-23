//! Archived projects (`docs/design/stage2.md` § 35.2, ADR 0051): the list, restore and the
//! permanent delete, end to end over the WebSocket with the production grants (`scanner_app`).
//!
//! - only an instance admin with a fresh re-authentication deletes, and only an archived, idle
//!   project whose name was typed;
//! - a delete leaves no row of the project in any table (the foreign keys are walked from the
//!   database catalog, so a table added later is either covered or fails the test), keeps the
//!   audit entries with the name and the instance spend totals, and frees the slug, name and
//!   repository link;
//! - a restore brings members, scans and findings back and leaves every schedule off;
//! - members and other users never see the archived list.
//!
//! Needs `TEST_DATABASE_URL`.

mod support;

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn app() -> Option<TestApp> {
    TestApp::with(Options {
        app_role: true,
        ..Default::default()
    })
    .await
}

async fn exec(app: &TestApp, sql: &str, binds: &[Uuid]) {
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
    for b in binds {
        q = q.bind(*b);
    }
    q.execute(&app.pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

async fn one(app: &TestApp, sql: &str, binds: &[Uuid]) -> Uuid {
    let mut q = sqlx::query_scalar::<_, Uuid>(sqlx::AssertSqlSafe(sql.to_owned()));
    for b in binds {
        q = q.bind(*b);
    }
    q.fetch_one(&app.pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The ids a seeded project has.
struct Seeded {
    recent_scan: Uuid,
    old_scan: Uuid,
    finding: Uuid,
    schedule: Uuid,
    registry_secret: Uuid,
}

/// Fills (almost) every table that belongs to a project, through the API where an operation
/// exists and with SQL otherwise. `tag` keeps fingerprints of two seeded projects apart.
async fn seed(app: &TestApp, admin: &mut Client, project: Uuid, member: Uuid) -> Seeded {
    set_member(admin, project, member, "resolver").await;
    let r = admin
        .call(
            "projects.registries.put",
            json!({"id": null, "project_id": project, "kind": "npm",
                   "url": "https://npm.pkg.example.com", "scope": "@acme",
                   "token": "npm-token-0123456789"}),
        )
        .await;
    r.expect(200);
    let registry: Uuid = r.json()["id"].as_str().unwrap().parse().unwrap();
    let registry_secret = one(
        app,
        "SELECT token_secret_id FROM project_registries WHERE id = $1",
        &[registry],
    )
    .await;
    exec(
        app,
        "INSERT INTO project_scan_configs (project_id) VALUES ($1)",
        &[project],
    )
    .await;
    let schedule = one(
        app,
        "INSERT INTO scan_schedules (project_id, cron, enabled, next_run_at) \
         VALUES ($1, '0 3 * * *', true, now() + interval '1 day') RETURNING id",
        &[project],
    )
    .await;
    let snapshot = one(
        app,
        "INSERT INTO index_snapshots (project_id, commit_sha, indexer_version, stats) \
         VALUES ($1, '0123456789abcdef0123456789abcdef01234567', '1', '{}') RETURNING id",
        &[project],
    )
    .await;
    exec(
        app,
        &format!(
            "INSERT INTO code_files (snapshot_id, id, path, language, tier, sha256, parse_status) \
             VALUES ($1, 1, 'src/db.ts', 'typescript', 'full', '{H64}', 'ok')"
        ),
        &[snapshot],
    )
    .await;
    let recent_scan = one(
        app,
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, \
           index_snapshot_id, started_at, finished_at) \
         VALUES ($1, 'manual', 'main', 1000000, 'completed', $2, now() - interval '2 hours', \
           now() - interval '1 hour') RETURNING id",
        &[project, snapshot],
    )
    .await;
    let old_scan = one(
        app,
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, \
           started_at, finished_at, schedule_id) \
         VALUES ($1, 'schedule', 'main', 1000000, 'failed', now() - interval '6 days', \
           now() - interval '5 days', $2) RETURNING id",
        &[project, schedule],
    )
    .await;
    // `scans_updated_at` stamps `updated_at`; the cleanup window reads `finished_at` first.
    exec(
        app,
        "UPDATE scan_schedules SET last_scan_id = $2 WHERE id = $1",
        &[schedule, old_scan],
    )
    .await;
    exec(
        app,
        "INSERT INTO scan_phases (scan_id, phase, status) VALUES ($1, 'plan', 'done')",
        &[recent_scan],
    )
    .await;
    exec(
        app,
        "INSERT INTO scan_tasks (scan_id, kind, task_key, agent_class, priority, tier, status, input) \
         VALUES ($1, 'hunt', 'hunt:injection:x', 'injection', 1, 0, 'done', '{}')",
        &[recent_scan],
    )
    .await;
    let finding = one(
        app,
        &format!(
            "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, \
               file_path, context_unit_refs, outcome, needs_review_reason, level, severity, \
               computed_severity, severity_rule_version, code_context_fingerprint, title, \
               first_seen_scan_id, last_seen_scan_id) \
             VALUES ($1, 1, '0123456789abcdef0123456789abcdef', 'injection', 'CWE-89', \
               'sql_injection', 'src/db.ts', '{{}}', 'needs_review', 'critic_undecided', 'critic', \
               'high', 'high', 1, '{H64}', 'SQL injection', $2, $2) RETURNING id"
        ),
        &[project, recent_scan],
    )
    .await;
    exec(
        app,
        "INSERT INTO finding_events (finding_id, kind, scan_id, actor_kind) \
         VALUES ($1, 'created', $2, 'system')",
        &[finding, recent_scan],
    )
    .await;
    exec(
        app,
        "INSERT INTO finding_comments (finding_id, author_id, body) VALUES ($1, $2, 'seen it')",
        &[finding, member],
    )
    .await;
    exec(
        app,
        &format!(
            "INSERT INTO severity_override_requests (finding_id, proposed_severity, reason, \
               basis_context_fingerprint, basis_facts_hash, requested_by) \
             VALUES ($1, 'low', 'internal tool only', '{H64}', '{H64}', $2)"
        ),
        &[finding, member],
    )
    .await;
    let content = json!({
        "application": {"type": "web api", "purpose": "orders"},
        "assets": [], "trust_boundaries": [], "entry_surfaces": [], "roles": [],
        "attacker_profiles": [], "security_controls": [], "not_a_vulnerability": [],
        "assumptions": [{"id": "a-1", "statement": "TLS terminates at the proxy"}]
    });
    let hash = app_core::repo::threat_models::content_hash(&content);
    let version: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash) VALUES ($1, 1, 'approved', 'admin_edit', $2, $3) RETURNING id",
    )
    .bind(project)
    .bind(&content)
    .bind(&hash)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    exec(
        app,
        "INSERT INTO threat_model_change_requests (project_id, base_version_id, patch, reason, \
           finding_id) VALUES ($1, $2, '[]', 'this endpoint is internal only', $3)",
        &[project, version, finding],
    )
    .await;
    let profile = one(
        app,
        &format!(
            "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
               detector_version, technologies, stats, architecture_map, source_scan_id, \
               index_snapshot_id) \
             VALUES ($1, 1, '{}', '{H64}', 1, '[]', '{{}}', '{{}}', $2, $3) RETURNING id",
            &H64[..40]
        ),
        &[project, recent_scan, snapshot],
    )
    .await;
    let run = one(
        app,
        "INSERT INTO project_profile_runs (project_id, profile_id, trigger, status, \
           cost_ceiling_micros) VALUES ($1, $2, 'auto', 'completed', 1000) RETURNING id",
        &[project, profile],
    )
    .await;
    exec(
        app,
        "INSERT INTO project_auto_scans (project_id, readiness_seq, outcome, scan_id) \
         VALUES ($1, 1, 'started', $2)",
        &[project, recent_scan],
    )
    .await;
    exec(
        app,
        "INSERT INTO repo_access_manual_checks (project_id, requested_by) VALUES ($1, $2)",
        &[project, member],
    )
    .await;
    // A project-level model assignment (the connector and the model are instance-wide).
    let connector = one(
        app,
        "INSERT INTO llm_connectors (name, kind, base_url, enabled) \
         VALUES ('conn-' || gen_random_uuid(), 'openai_compat', 'https://llm.example.com/v1', true) \
         RETURNING id",
        &[],
    )
    .await;
    let model = one(
        app,
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed, enabled) \
         VALUES ($1, 'model-a', 'model-a', 100000, 8000, true, true, true, true, true) RETURNING id",
        &[connector],
    )
    .await;
    exec(
        app,
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
         VALUES ($1, 'mapping', $2)",
        &[project, model],
    )
    .await;
    // Spend: one scan call (with a debug payload) and one profile call.
    let call: i64 = sqlx::query_scalar(
        "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
           prompt_hash, attempt, outcome, cost_micros, cost_source, temperature_applied, \
           seed_applied, latency_ms) \
         VALUES ($1, 'mapping', 'model-a', 'mapping.draft', '1.0', $2, 1, 'ok', 1500, 'computed', \
           true, false, 10) RETURNING id",
    )
    .bind(recent_scan)
    .bind(H64)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, response, expires_at) \
         VALUES ($1, '{\"source\": \"code\"}', '{}', now() + interval '1 day')",
    )
    .bind(call)
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_calls (purpose, project_id, run_id, agent_group, model_name, prompt_id, \
           prompt_version, prompt_hash, attempt, outcome, cost_micros, cost_source, \
           temperature_applied, seed_applied, latency_ms) \
         VALUES ('profile', $1, $2, 'mapping', 'model-a', 'profile.summary', '1.0', $3, 1, 'ok', \
           500, 'computed', true, false, 10)",
    )
    .bind(project)
    .bind(run)
    .bind(H64)
    .execute(&app.pool)
    .await
    .unwrap();
    // Jobs that name the project, a scan and a profile run.
    for payload in [
        json!({"project_id": project}),
        json!({"scan_id": recent_scan}),
        json!({"run_id": run}),
    ] {
        sqlx::query(
            "INSERT INTO jobs (kind, payload, status, finished_at) \
             VALUES ('test.seeded', $1, 'succeeded', now())",
        )
        .bind(payload)
        .execute(&app.pool)
        .await
        .unwrap();
    }
    Seeded {
        recent_scan,
        old_scan,
        finding,
        schedule,
        registry_secret,
    }
}

async fn archive(admin: &mut Client, project: Uuid) {
    admin
        .call("projects.archive", json!({"id": project}))
        .await
        .expect(200);
}

fn field_reason(r: &Resp) -> (String, String) {
    let f = &r.json()["error"]["fields"][0];
    (
        f["field"].as_str().unwrap_or_default().to_owned(),
        f["reason"].as_str().unwrap_or_default().to_owned(),
    )
}

/// One foreign key: `child.cols -> parent`, with its `ON DELETE` action (`c`, `n`, `a`, `r`).
#[derive(Debug, Clone)]
struct Fk {
    child: String,
    cols: Vec<String>,
    parent: String,
    parent_cols: Vec<String>,
    on_delete: String,
}

/// `child, child columns, parent, parent columns, ON DELETE` as the catalog query returns them.
type FkRow = (String, Vec<String>, String, Vec<String>, String);

async fn foreign_keys(app: &TestApp) -> Vec<Fk> {
    let rows: Vec<FkRow> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text,
                ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(n, i)
                        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n
                       ORDER BY k.i),
                c.confrelid::regclass::text,
                ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(n, i)
                        JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n
                       ORDER BY k.i),
                c.confdeltype::text
           FROM pg_constraint c
           JOIN pg_namespace ns ON ns.oid = c.connamespace
          WHERE c.contype = 'f' AND ns.nspname = 'public'",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(child, cols, parent, parent_cols, on_delete)| Fk {
            child,
            cols,
            parent,
            parent_cols,
            on_delete,
        })
        .collect()
}

/// Tables that hold data of a project: reachable from `projects` through foreign keys.
fn owned_tables(fks: &[Fk]) -> BTreeSet<String> {
    let mut owned = BTreeSet::from(["projects".to_owned()]);
    loop {
        let before = owned.len();
        for fk in fks {
            if owned.contains(&fk.parent) {
                owned.insert(fk.child.clone());
            }
        }
        if owned.len() == before {
            return owned;
        }
    }
}

/// `llm_calls` is the one table whose rows outlive the project (ADR 0051: instance spend).
const KEPT: &str = "llm_calls";
/// The debug payloads of the kept calls hold source code: `projects.delete` removes them with
/// an explicit statement before the cascade.
const DELETED_EXPLICITLY: &str = "llm_call_payloads";

/// Every table the permanent delete must empty of the project's rows. A new table that
/// references a project (directly or through one of these) fails
/// `the_catalog_has_no_table_the_delete_forgets` until it is added here, seeded in [`seed`] or
/// listed in [`NOT_SEEDED`], and its `ON DELETE` rule decided.
const OWNED: &[&str] = &[
    "agent_group_configs",
    "analyser_hits",
    "analyser_runs",
    "candidates",
    "code_edges",
    "code_files",
    "code_markers",
    "code_sinks",
    "code_units",
    "entry_points",
    "finding_comments",
    "finding_events",
    "finding_evidence",
    "finding_test_runs",
    "finding_tests",
    "findings",
    "index_snapshots",
    "llm_call_payloads",
    "llm_call_leases",
    "llm_calls",
    "llm_connector_holds",
    "project_auto_scans",
    "project_members",
    "project_profile_runs",
    "project_profiles",
    "project_registries",
    "project_scan_configs",
    "projects",
    "protecting_controls",
    "repo_access_manual_checks",
    "scan_check_findings",
    "scan_checks",
    "scan_llm_waits",
    "scan_model_events",
    "scan_packs",
    "scan_phases",
    "scan_schedules",
    "scan_submodules",
    "scan_target_plans",
    "scan_tasks",
    "scan_unit_coverage",
    "scans",
    "severity_override_requests",
    "threat_model_change_requests",
    "threat_model_versions",
    "verdict_cache",
];

/// Owned tables [`seed`] leaves empty; the catalog checks still cover their delete rule.
const NOT_SEEDED: &[&str] = &[
    "analyser_hits",
    "analyser_runs",
    "candidates",
    "code_edges",
    "code_markers",
    "code_sinks",
    "code_units",
    "entry_points",
    "finding_evidence",
    "finding_test_runs",
    "finding_tests",
    // § 37: who uses a provider now; removed with the scan, gone in minutes anyway.
    "llm_call_leases",
    "llm_connector_holds",
    "scan_llm_waits",
    "protecting_controls",
    // § 36.9.1: targeted-scan plans and check rows, removed with their scan.
    "scan_check_findings",
    "scan_checks",
    "scan_model_events",
    "scan_packs",
    "scan_submodules",
    "scan_target_plans",
    "scan_unit_coverage",
    "verdict_cache",
];

#[tokio::test]
async fn the_catalog_has_no_table_the_delete_forgets() {
    let Some(app) = app().await else { return };
    let fks = foreign_keys(&app).await;
    let owned = owned_tables(&fks);
    let want: BTreeSet<String> = OWNED.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(
        owned, want,
        "the tables that reference a project changed: decide how `projects.delete` treats the \
         new table (docs/design/stage2.md § 35.2), then update OWNED and the seed"
    );
    // Owned tables (except the kept one) are emptied by a cascade: each is reachable from
    // `projects` through `ON DELETE CASCADE` keys alone.
    let mut cascaded = BTreeSet::from(["projects".to_owned()]);
    loop {
        let before = cascaded.len();
        for fk in &fks {
            if fk.on_delete == "c" && cascaded.contains(&fk.parent) {
                cascaded.insert(fk.child.clone());
            }
        }
        if cascaded.len() == before {
            break;
        }
    }
    for t in &owned {
        if t != KEPT && t != DELETED_EXPLICITLY {
            assert!(cascaded.contains(t), "{t} is not removed by a cascade");
        }
    }
    // No key from an owned table blocks the delete or keeps a row alive: a key into an owned
    // parent cascades, or sets NULL in a table that is removed anyway (or is the kept one), or
    // is a key of a table onto itself checked at the end of the statement.
    for fk in fks.iter().filter(|f| owned.contains(&f.parent)) {
        let ok = match fk.on_delete.as_str() {
            "c" => true,
            "n" if fk.child == DELETED_EXPLICITLY => false,
            "n" => cascaded.contains(&fk.child) || fk.child == KEPT,
            "a" => fk.child == fk.parent && fk.cols.iter().any(|c| c == "project_id"),
            _ => false,
        };
        assert!(
            ok,
            "{}.{:?} -> {} ON DELETE {} would block or outlive a permanent delete",
            fk.child, fk.cols, fk.parent, fk.on_delete
        );
    }
    app.finish().await;
}

type Rows = BTreeMap<String, BTreeSet<String>>;

/// SQL text that identifies a row of `t`: its primary key, or the whole row for the index
/// tables without one (their rows are only ever deleted, never changed).
fn identity(pk: &[String]) -> String {
    if pk.is_empty() {
        return "to_jsonb(t)::text".into();
    }
    let parts = pk
        .iter()
        .map(|c| format!("'{c}', t.{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("jsonb_build_object({parts})::text")
}

/// Rows that belong to `project`, per table, as their primary-key JSON: a fixpoint walk over the
/// single-column foreign keys from `projects`.
async fn rows_of(app: &TestApp, fks: &[Fk], project: Uuid) -> Rows {
    let mut values: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut rows: Rows = BTreeMap::new();
    let owned = owned_tables(fks);
    // projects.id
    let mut frontier = vec![("projects".to_owned(), format!("id = '{project}'"))];
    while let Some((table, cond)) = frontier.pop() {
        let pk: Vec<String> = sqlx::query_scalar(
            "SELECT a.attname::text FROM pg_index i
               JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
              WHERE i.indrelid = $1::regclass AND i.indisprimary ORDER BY a.attnum",
        )
        .bind(&table)
        .fetch_all(&app.pool)
        .await
        .unwrap();
        let found: Vec<(String, Value)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {}, to_jsonb(t) FROM {table} t WHERE {cond}",
            identity(&pk)
        )))
        .fetch_all(&app.pool)
        .await
        .unwrap();
        let entry = rows.entry(table.clone()).or_default();
        let mut new_rows = Vec::new();
        for (key, row) in found {
            if entry.insert(key) {
                new_rows.push(row);
            }
        }
        if new_rows.is_empty() {
            continue;
        }
        for fk in fks
            .iter()
            .filter(|f| f.parent == table && f.cols.len() == 1)
        {
            if !owned.contains(&fk.child) {
                continue;
            }
            let set = values
                .entry((fk.child.clone(), fk.cols[0].clone()))
                .or_default();
            let mut added = Vec::new();
            for row in &new_rows {
                if let Some(v) = row.get(&fk.parent_cols[0]).filter(|v| !v.is_null()) {
                    let v = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                    if set.insert(v.clone()) {
                        added.push(format!("'{}'", v.replace('\'', "''")));
                    }
                }
            }
            if !added.is_empty() {
                frontier.push((
                    fk.child.clone(),
                    format!("t.{}::text IN ({})", fk.cols[0], added.join(", ")),
                ));
            }
        }
    }
    rows.retain(|_, v| !v.is_empty());
    rows
}

async fn still_there(app: &TestApp, table: &str, keys: &BTreeSet<String>) -> usize {
    let pk: Vec<String> = sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_index i
           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
          WHERE i.indrelid = $1::regclass AND i.indisprimary ORDER BY a.attnum",
    )
    .bind(table)
    .fetch_all(&app.pool)
    .await
    .unwrap();
    let keys: Vec<String> = keys.iter().cloned().collect();
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} t WHERE {} = ANY($1)",
        identity(&pk)
    )))
    .bind(&keys)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    usize::try_from(n).unwrap()
}

async fn spend(app: &TestApp) -> (i64, i64) {
    sqlx::query_as("SELECT count(*), coalesce(sum(cost_micros), 0)::bigint FROM llm_calls")
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_permanent_delete_leaves_no_row_but_the_audit_and_the_spend() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let member = create_user(&mut admin.client, "mia", "user").await;
    let doomed = create_project(&mut admin.client, "Doomed").await;
    let bystander = create_project(&mut admin.client, "Bystander").await;
    let s = seed(&app, &mut admin.client, doomed, member).await;
    seed(&app, &mut admin.client, bystander, member).await;
    archive(&mut admin.client, doomed).await;

    let fks = foreign_keys(&app).await;
    let before = rows_of(&app, &fks, doomed).await;
    let bystander_before = rows_of(&app, &fks, bystander).await;
    for t in OWNED {
        if !NOT_SEEDED.contains(t) {
            assert!(before.contains_key(*t), "the seed left {t} empty");
        }
    }
    let spend_before = spend(&app).await;

    let r = admin
        .client
        .call(
            "projects.delete",
            json!({"id": doomed, "confirm_name": "  Doomed "}),
        )
        .await;
    r.expect(200);
    assert_eq!(
        r.json(),
        json!({"project_id": doomed, "scans": 2, "findings": 1})
    );

    // Not one row of the project is left, in any table the foreign keys reach.
    for (table, keys) in &before {
        let left = still_there(&app, table, keys).await;
        if table == KEPT {
            assert_eq!(left, keys.len(), "the LLM calls stay");
        } else {
            assert_eq!(left, 0, "{table} still holds rows of the deleted project");
        }
    }
    let linked = app
        .count(&format!(
            "SELECT count(*) FROM llm_calls WHERE project_id = '{doomed}' OR scan_id IN ('{}', '{}')",
            s.recent_scan, s.old_scan
        ))
        .await;
    assert_eq!(linked, 0, "the kept calls no longer name the project");
    assert_eq!(
        spend(&app).await,
        spend_before,
        "instance spend is unchanged"
    );
    // The registry token went with its registry (ADR 0011).
    assert_eq!(
        app.count(&format!(
            "SELECT count(*) FROM secrets WHERE id = '{}'",
            s.registry_secret
        ))
        .await,
        0
    );
    // Jobs that named the project, its scans or its runs are gone; the cleanup job carries the
    // scan that ended within 48 hours only.
    assert_eq!(
        app.count("SELECT count(*) FROM jobs WHERE kind = 'test.seeded'")
            .await,
        3,
        "only the bystander's seeded jobs remain"
    );
    let cleanup: Value = sqlx::query_scalar(
        "SELECT payload FROM jobs WHERE kind = 'project.cleanup_sandboxes' AND status = 'queued'",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        cleanup,
        json!({"project_id": doomed, "scan_ids": [s.recent_scan]})
    );
    // The bystander keeps everything.
    assert_eq!(rows_of(&app, &fks, bystander).await, bystander_before);

    // The audit log keeps the project's history and the delete, with the name.
    let audit: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, summary FROM audit_log WHERE target_type = 'project' AND target_id = $1 \
         ORDER BY id",
    )
    .bind(doomed.to_string())
    .fetch_all(&app.pool)
    .await
    .unwrap();
    let actions: Vec<&str> = audit.iter().map(|(a, _)| a.as_str()).collect();
    assert!(actions.contains(&"project.created"), "{actions:?}");
    assert!(actions.contains(&"project.archived"), "{actions:?}");
    let (_, deleted) = audit
        .iter()
        .find(|(a, _)| a == "project.deleted")
        .expect("project.deleted");
    assert_eq!(deleted["name"], "Doomed");
    assert_eq!(deleted["slug"], "doomed");
    assert_eq!(deleted["repo_url"], "https://github.com/acme/doomed");
    assert_eq!(deleted["scans"], 2);
    assert_eq!(deleted["findings"], 1);

    // The name, slug and repository link are free again.
    let again = create_project(&mut admin.client, "Doomed").await;
    assert_ne!(again, doomed);
    let r = admin
        .client
        .call("projects.get", json!({"id": again}))
        .await;
    r.expect(200);
    assert_eq!(r.json()["slug"], "doomed");
    // A second delete of the same id finds nothing.
    admin
        .client
        .call(
            "projects.delete",
            json!({"id": doomed, "confirm_name": "Doomed"}),
        )
        .await
        .expect_code(404, "not_found");
    let _ = (s.finding, s.schedule);
    app.finish().await;
}

#[tokio::test]
async fn only_a_freshly_reauthenticated_admin_deletes_an_idle_archived_project_by_name() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "rob", "user").await;
    let project = create_project(&mut admin.client, "Shop").await;
    set_member(&mut admin.client, project, uid, "resolver").await;
    let mut rob = login_user_full(&app, "rob", uid).await;
    let del = json!({"id": project, "confirm_name": "Shop"});
    let exists = || async {
        app.count(&format!(
            "SELECT count(*) FROM projects WHERE id = '{project}'"
        ))
        .await
    };

    // A live project cannot be deleted.
    admin
        .client
        .call("projects.delete", del.clone())
        .await
        .expect_code(404, "not_found");
    archive(&mut admin.client, project).await;

    // Not an admin (even a member of the project): refused.
    rob.client
        .call("projects.delete", del.clone())
        .await
        .expect_code(403, "forbidden");
    // An admin without a fresh re-authentication: refused.
    app.make_reauth_stale(admin.user_id).await;
    admin
        .client
        .call("projects.delete", del.clone())
        .await
        .expect_code(403, "reauthentication_required");
    app.forget_totp_step(admin.user_id).await;
    admin
        .client
        .post(
            "/auth/reauth",
            json!({"method": "totp", "code": totp_now(admin.seed.as_ref().unwrap())}),
        )
        .await
        .expect(200);

    // A wrong name: refused, nothing happens.
    for wrong in ["shop", "Shop!", "", "Web shop"] {
        let r = admin
            .client
            .call(
                "projects.delete",
                json!({"id": project, "confirm_name": wrong}),
            )
            .await;
        r.expect_code(400, "validation_failed");
        assert_eq!(field_reason(&r), ("confirm_name".into(), "mismatch".into()));
    }

    // A queued or running scan, or an active profile run: refused.
    let scan = one(
        &app,
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status, started_at) \
         VALUES ($1, 'manual', 'main', 1000000, 'running', now()) RETURNING id",
        &[project],
    )
    .await;
    let r = admin.client.call("projects.delete", del.clone()).await;
    r.expect_code(400, "validation_failed");
    assert_eq!(field_reason(&r), ("project".into(), "scan_active".into()));
    exec(
        &app,
        "UPDATE scans SET status = 'queued' WHERE id = $1",
        &[scan],
    )
    .await;
    let r = admin.client.call("projects.delete", del.clone()).await;
    assert_eq!(field_reason(&r), ("project".into(), "scan_active".into()));
    exec(
        &app,
        "UPDATE scans SET status = 'cancelled', finished_at = now() WHERE id = $1",
        &[scan],
    )
    .await;
    let profile = one(
        &app,
        &format!(
            "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
               detector_version, technologies, stats, architecture_map) \
             VALUES ($1, 1, '{}', '{H64}', 1, '[]', '{{}}', '{{}}') RETURNING id",
            &H64[..40]
        ),
        &[project],
    )
    .await;
    exec(
        &app,
        "INSERT INTO project_profile_runs (project_id, profile_id, trigger, status, \
           cost_ceiling_micros) VALUES ($1, $2, 'auto', 'running', 1000)",
        &[project, profile],
    )
    .await;
    let r = admin.client.call("projects.delete", del.clone()).await;
    assert_eq!(
        field_reason(&r),
        ("project".into(), "profile_run_active".into())
    );
    assert_eq!(exists().await, 1);
    assert_eq!(app.audit_count("project.deleted").await, 0);
    exec(
        &app,
        "UPDATE project_profile_runs SET status = 'cancelled' WHERE project_id = $1",
        &[project],
    )
    .await;

    // Everything in order: deleted.
    let r = admin.client.call("projects.delete", del.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["scans"], 1);
    assert_eq!(exists().await, 0);
    assert_eq!(app.audit_count("project.deleted").await, 1);
    app.finish().await;
}

#[tokio::test]
async fn a_restore_brings_back_members_and_findings_and_leaves_schedules_off() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "rita", "user").await;
    let project = create_project(&mut admin.client, "Shop").await;
    let s = seed(&app, &mut admin.client, project, uid).await;
    let mut rita = login_user_full(&app, "rita", uid).await;
    let get = json!({"id": project});
    rita.client
        .call("projects.get", get.clone())
        .await
        .expect(200);
    archive(&mut admin.client, project).await;
    rita.client
        .call("projects.get", get.clone())
        .await
        .expect_code(404, "not_found");
    let auto_scans = app.count("SELECT count(*) FROM project_auto_scans").await;
    let scans = app.count("SELECT count(*) FROM scans").await;

    // Members (even resolvers) cannot restore; a live project is not restorable.
    rita.client
        .call("projects.restore", get.clone())
        .await
        .expect_code(403, "forbidden");
    admin
        .client
        .call("projects.restore", json!({"id": Uuid::new_v4()}))
        .await
        .expect_code(404, "not_found");

    let r = admin.client.call("projects.restore", get.clone()).await;
    r.expect(200);
    assert_eq!(r.json()["id"], project.to_string());
    assert_eq!(r.json()["name"], "Shop");
    admin
        .client
        .call("projects.restore", get.clone())
        .await
        .expect_code(404, "not_found");

    // Members, scans and findings are back for the member.
    rita.client
        .call("projects.get", get.clone())
        .await
        .expect(200);
    let r = rita
        .client
        .call("findings.get", json!({"id": s.finding}))
        .await;
    r.expect(200);
    let r = rita
        .client
        .call("scans.get", json!({"id": s.recent_scan}))
        .await;
    r.expect(200);
    // Every schedule is off and not due.
    let (enabled, next): (bool, Option<time::OffsetDateTime>) =
        sqlx::query_as("SELECT enabled, next_run_at FROM scan_schedules WHERE id = $1")
            .bind(s.schedule)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(!enabled);
    assert!(next.is_none());
    // The visibility is checked again; no automatic first scan, no new scan.
    assert!(
        app.count(&format!(
            "SELECT count(*) FROM jobs WHERE kind = 'github.repo_visibility' AND status = 'queued' \
               AND payload->>'project_id' = '{project}'"
        ))
        .await
            >= 1
    );
    assert_eq!(
        app.count("SELECT count(*) FROM project_auto_scans").await,
        auto_scans
    );
    assert_eq!(app.count("SELECT count(*) FROM scans").await, scans);
    let summary: Value = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'project.restored' AND target_id = $1",
    )
    .bind(project.to_string())
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(summary["name"], "Shop");
    assert_eq!(summary["schedules_disabled"], 1);
    app.finish().await;
}

#[tokio::test]
async fn only_admins_see_the_archived_list() {
    let Some(app) = app().await else { return };
    let mut admin = setup_admin(&app).await;
    let uid = create_user(&mut admin.client, "rita", "user").await;
    let a = create_project(&mut admin.client, "Alpha").await;
    let b = create_project(&mut admin.client, "Beta").await;
    let live = create_project(&mut admin.client, "Live").await;
    set_member(&mut admin.client, a, uid, "resolver").await;
    let s = seed(&app, &mut admin.client, b, uid).await;
    exec(
        &app,
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros, status) \
         VALUES ($1, 'manual', 'main', 1000000, 'queued')",
        &[b],
    )
    .await;
    archive(&mut admin.client, a).await;
    archive(&mut admin.client, b).await;
    // Alpha was archived first: Beta comes first.
    exec(
        &app,
        "UPDATE projects SET archived_at = now() - interval '1 day' WHERE id = $1",
        &[a],
    )
    .await;
    let mut rita = login_user_full(&app, "rita", uid).await;
    rita.client
        .call("projects.archived.list", json!({}))
        .await
        .expect_code(403, "forbidden");

    let r = admin.client.call("projects.archived.list", json!({})).await;
    r.expect(200);
    let body = r.json();
    assert_eq!(body["total"], 2);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items[0]["id"], b.to_string());
    assert_eq!(items[0]["scans"], 3);
    assert_eq!(items[0]["findings"], 1);
    assert_eq!(items[0]["active_scans"], 1);
    assert_eq!(items[0]["active_profile_runs"], 0);
    assert_eq!(items[1]["id"], a.to_string());
    assert_eq!(items[1]["scans"], 0);
    assert!(items.iter().all(|i| i["id"] != live.to_string()));
    // `q` matches name, slug and repository link, case-insensitively; `%` is literal.
    for (q, want) in [
        ("alp", 1),
        ("BETA", 1),
        ("acme/alpha", 1),
        ("acme", 2),
        ("%", 0),
    ] {
        let r = admin
            .client
            .call("projects.archived.list", json!({"q": q}))
            .await;
        r.expect(200);
        assert_eq!(r.json()["total"], want, "q={q}");
    }
    let r = admin
        .client
        .call("projects.archived.list", json!({"page": 2, "per_page": 1}))
        .await;
    assert_eq!(r.json()["items"][0]["id"], a.to_string());
    let _ = s;
    app.finish().await;
}
