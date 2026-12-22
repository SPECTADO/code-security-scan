//! The database half of model failover and the reworked LLM settings (`docs/design/stage2.md`
//! § 34, ADR 0049, migration `20261221000016`): the stored enums match their CHECKs, health rows
//! keep their state consistent, a group has a primary and at most two distinct backups (none for
//! `decision`), `llm_calls.chain_position` belongs to scan and profile calls, the settings
//! singleton starts with automatic evaluation on and a 0.50 USD ceiling, and the upgrade keeps
//! existing assignments (first model primary, second and third backups). Each test uses its own
//! database. Needs `TEST_DATABASE_URL`.

use std::collections::BTreeSet;

use api_types::llm::{EvaluationStatus, HealthState};
use api_types::llm_setup::RankMethod;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before this feature (`20261221000015`).
const BEFORE: i64 = 20261221000015;

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    /// A fresh database migrated up to `target` (all migrations when `None`).
    async fn create(target: Option<i64>) -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("mfo_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(url.as_str())
            .await
            .expect("connect");
        match target {
            Some(t) => app_core::db::MIGRATOR
                .run_to(t, &pool)
                .await
                .expect("migrate to target"),
            None => app_core::db::migrate(&pool).await.expect("migrate"),
        }
        Some(Self {
            admin_url,
            name,
            pool,
        })
    }

    async fn drop_db(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("connect");
        admin
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            )))
            .await
            .expect("drop database");
    }

    async fn one(&self, sql: &str) -> Uuid {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Runs `sql` with `ids` bound as `$1..`; `Err(constraint)` when the database refuses it.
    async fn try_exec(&self, sql: &str, ids: &[Uuid]) -> Result<(), String> {
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
        for id in ids {
            q = q.bind(*id);
        }
        q.execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| match e {
                sqlx::Error::Database(d) => d.constraint().unwrap_or(d.message()).to_owned(),
                other => other.to_string(),
            })
    }
}

macro_rules! db_or_skip {
    ($target:expr) => {
        match Db::create($target).await {
            Some(db) => db,
            None => return,
        }
    };
}

/// The strings of the single-column `IN (...)` CHECK of `table.column`.
async fn check_values(pool: &PgPool, table: &str, column: &str) -> BTreeSet<String> {
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = $1::regclass AND contype = 'c'",
    )
    .bind(format!("public.{table}"))
    .fetch_all(pool)
    .await
    .unwrap();
    let needle = format!("CHECK (({column} = ANY (ARRAY[");
    let d = defs
        .iter()
        .find(|d| d.starts_with(&needle))
        .unwrap_or_else(|| panic!("{table}.{column}: {defs:#?}"));
    let start = needle.len();
    let end = start + d[start..].find("])").unwrap();
    d[start..end]
        .split(", ")
        .map(|s| s.trim_end_matches("::text").trim_matches('\'').to_string())
        .collect()
}

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|s| s.to_string()).collect()
}

/// A connector and `n` models on it.
async fn models(db: &Db, n: usize) -> (Uuid, Vec<Uuid>) {
    let connector = db
        .one(
            "INSERT INTO llm_connectors (name, kind, base_url) \
             VALUES ('Test', 'openai_compat', 'https://llm.example.com/v1') RETURNING id",
        )
        .await;
    let mut out = Vec::new();
    for i in 0..n {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
               supports_seed, price_input, price_output) \
             VALUES ($1, $2, $2, 8000, 1000, true, true, false, false, 1, 1) RETURNING id",
        )
        .bind(connector)
        .bind(format!("m{i}"))
        .fetch_one(&db.pool)
        .await
        .unwrap();
        out.push(id);
    }
    (connector, out)
}

#[tokio::test]
async fn stored_enums_match_their_checks() {
    let db = db_or_skip!(None);
    let p = &db.pool;
    let stored: BTreeSet<String> = EvaluationStatus::STORED
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();
    assert!(
        !stored.contains("outdated"),
        "outdated is derived, not stored"
    );
    assert_eq!(
        check_values(p, "llm_models", "evaluation_status").await,
        stored
    );
    let connector_states: BTreeSet<String> = HealthState::ALL
        .iter()
        .filter(|s| **s != HealthState::OutSoft)
        .map(|s| s.as_str().to_owned())
        .collect();
    assert_eq!(
        check_values(p, "llm_connector_health", "state").await,
        connector_states,
        "a connector is never out_soft (§ 34.3)"
    );
    assert_eq!(
        check_values(p, "llm_model_health", "reason_class").await,
        set(&[
            "model_not_found",
            "server_error",
            "timeout",
            "connection",
            "malformed_response",
            // Migration 20261222000020 (ADR 0055).
            "rate_limited"
        ])
    );
    assert_eq!(
        check_values(p, "llm_connector_health", "reason_class").await,
        set(&["insufficient_credit", "auth"])
    );
    let methods: BTreeSet<String> = RankMethod::ALL
        .iter()
        .map(|m| m.as_str().to_owned())
        .collect();
    assert_eq!(
        check_values(p, "llm_setup_proposals", "method").await,
        methods
    );
    assert_eq!(
        check_values(p, "llm_setup_proposals", "method_applied").await,
        methods
    );
    db.drop_db().await;
}

#[tokio::test]
async fn health_rows_keep_their_state_consistent() {
    let db = db_or_skip!(None);
    let (c, m) = models(&db, 2).await;
    let model = |sql: &str| format!("INSERT INTO llm_model_health (model_id, {sql}");
    let conn = |sql: &str| format!("INSERT INTO llm_connector_health (connector_id, {sql}");
    let refused = [
        (
            model(
                "state, reason_class, out_since, out_until) VALUES ($1, 'out_hard', 'timeout', now(), now())",
            ),
            "llm_model_health_hard",
        ),
        (
            model(
                "state, reason_class, out_since, out_until) VALUES ($1, 'out_soft', 'model_not_found', now(), now())",
            ),
            "llm_model_health_soft",
        ),
        (
            model("state, reason_class, out_since) VALUES ($1, 'out_soft', 'timeout', now())"),
            "llm_model_health_out_until",
        ),
        (
            model(
                "state, reason_class, out_since, out_until) VALUES ($1, 'trial', 'timeout', now(), now())",
            ),
            "llm_model_health_trial",
        ),
        (
            model("reason_message) VALUES ($1, 'provider text')"),
            "llm_model_health_reason_details",
        ),
        (
            model(
                "state, reason_class, out_since, out_until) VALUES ($1, 'out_soft', 'bad_request', now(), now())",
            ),
            "llm_model_health_reason_class_check",
        ),
        (
            model("back_via) VALUES ($1, 'trial')"),
            "llm_model_health_back",
        ),
        (
            conn(
                "state, reason_class, out_since, out_until) VALUES ($1, 'out_soft', 'auth', now(), now())",
            ),
            "llm_connector_health_state_check",
        ),
        (
            conn(
                "state, reason_class, out_since, out_until) VALUES ($1, 'out_hard', 'timeout', now(), now())",
            ),
            "llm_connector_health_reason_class_check",
        ),
    ];
    for (sql, constraint) in &refused {
        let id = if sql.contains("llm_model_health") {
            m[0]
        } else {
            c
        };
        assert_eq!(
            db.try_exec(sql, &[id]).await,
            Err((*constraint).to_owned()),
            "{sql}"
        );
    }
    // What the failover writes: a soft model out, a model on trial, a hard connector out.
    db.try_exec(
        &model("state, soft_failures, out_count, reason_class, reason_http_status, reason_message, \
                out_since, out_until) VALUES ($1, 'out_soft', 3, 1, 'server_error', 503, 'busy', now(), now() + interval '15 minutes')"),
        &[m[0]],
    )
    .await
    .unwrap();
    db.try_exec(
        "UPDATE llm_model_health SET state = 'trial', trial_token = gen_random_uuid(), \
           trial_lease_until = now() + interval '2 minutes' WHERE model_id = $1",
        &[m[0]],
    )
    .await
    .unwrap();
    db.try_exec(
        "UPDATE llm_model_health SET state = 'healthy', reason_class = NULL, reason_http_status = NULL, \
           reason_message = NULL, out_since = NULL, out_until = NULL, trial_token = NULL, \
           trial_lease_until = NULL, soft_failures = 0, back_via = 'trial', back_at = now() \
         WHERE model_id = $1",
        &[m[0]],
    )
    .await
    .unwrap();
    db.try_exec(
        &conn("state, out_count, reason_class, reason_http_status, out_since, out_until) \
               VALUES ($1, 'out_hard', 1, 'insufficient_credit', 402, now(), now() + interval '1 hour')"),
        &[c],
    )
    .await
    .unwrap();
    // A rate limit that never lifts takes a model out soft (migration `20261222000020`, ADR
    // 0055), never hard.
    db.try_exec(
        &model("state, soft_failures, out_count, reason_class, reason_http_status, reason_message, \
                out_since, out_until) VALUES ($1, 'out_soft', 3, 1, 'rate_limited', 429, 'slow down', now(), now() + interval '10 minutes')"),
        &[m[1]],
    )
    .await
    .unwrap();
    assert_eq!(
        db.try_exec(
            "UPDATE llm_model_health SET state = 'out_hard' WHERE model_id = $1",
            &[m[1]],
        )
        .await,
        Err("llm_model_health_hard".to_owned())
    );
    db.drop_db().await;
}

#[tokio::test]
async fn a_group_has_a_primary_and_at_most_two_distinct_backups() {
    let db = db_or_skip!(None);
    let (_, m) = models(&db, 3).await;
    let ins = "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id, \
               backup1_model_id, backup2_model_id) VALUES (NULL, $1::text, $2, $3, $4)";
    let try_row = |group: &'static str, p: Option<Uuid>, b1: Option<Uuid>, b2: Option<Uuid>| {
        let pool = db.pool.clone();
        async move {
            sqlx::query(ins)
                .bind(group)
                .bind(p)
                .bind(b1)
                .bind(b2)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    sqlx::Error::Database(d) => d.constraint().unwrap_or(d.message()).to_owned(),
                    other => other.to_string(),
                })
        }
    };
    assert!(
        try_row("critic", None, Some(m[0]), None)
            .await
            .unwrap_err()
            .contains("null value"),
        "a group needs a primary"
    );
    assert_eq!(
        try_row("critic", Some(m[0]), None, Some(m[1])).await,
        Err("agent_group_configs_backup_order".into())
    );
    assert_eq!(
        try_row("critic", Some(m[0]), Some(m[0]), None).await,
        Err("agent_group_configs_distinct".into())
    );
    assert_eq!(
        try_row("critic", Some(m[0]), Some(m[1]), Some(m[1])).await,
        Err("agent_group_configs_distinct".into())
    );
    assert_eq!(
        try_row("decision", Some(m[0]), Some(m[1]), None).await,
        Err("agent_group_configs_decision_no_backups".into())
    );
    try_row("critic", Some(m[0]), Some(m[1]), Some(m[2]))
        .await
        .unwrap();
    try_row("decision", Some(m[0]), None, None).await.unwrap();
    // An assigned model cannot be deleted (the operation refuses first; the key backs it up).
    assert_eq!(
        db.try_exec("DELETE FROM llm_models WHERE id = $1", &[m[2]])
            .await,
        Err("agent_group_configs_backup2_model_id_fkey".into())
    );
    db.drop_db().await;
}

#[tokio::test]
async fn chain_position_belongs_to_scan_and_profile_calls() {
    let db = db_or_skip!(None);
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
          WHERE conrelid = 'llm_calls'::regclass AND conname = 'llm_calls_chain_position_purpose'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(defs.len(), 1);
    assert!(
        defs[0].contains("'scan'") && defs[0].contains("'profile'") && !defs[0].contains("'probe'"),
        "{defs:?}"
    );
    let project = db
        .one(
            "INSERT INTO projects (slug, name, repo_url) VALUES ('p', 'p', 'https://github.com/acme/p') \
             RETURNING id",
        )
        .await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'full', 'manual', 'main', 'completed', 1000) RETURNING id",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let call = |pos: i16| {
        format!(
            "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
               prompt_hash, attempt, outcome, cost_source, temperature_applied, seed_applied, \
               latency_ms, chain_position, trial) \
             VALUES ($1, 'critic', 'm', 'critic.verify', '1.0', repeat('0', 64), 1, 'ok', \
               'computed', true, false, 10, {pos}, true)"
        )
    };
    assert_eq!(
        db.try_exec(&call(3), &[scan]).await,
        Err("llm_calls_chain_position_check".into())
    );
    db.try_exec(&call(2), &[scan]).await.unwrap();
    db.drop_db().await;
}

#[tokio::test]
async fn settings_start_with_auto_evaluation_and_the_default_ceiling() {
    let db = db_or_skip!(None);
    let (auto, ceiling): (bool, i64) = sqlx::query_as(
        "SELECT auto_evaluate, evaluation_ceiling_micros FROM llm_settings WHERE id = 1",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert!(auto);
    assert_eq!(ceiling, 500_000, "0.50 USD (§ 34.12)");
    assert_eq!(
        db.try_exec("INSERT INTO llm_settings (id) VALUES (2)", &[])
            .await,
        Err("llm_settings_id_check".into())
    );
    for bad in [49_999, 5_000_001] {
        assert_eq!(
            db.try_exec(
                &format!("UPDATE llm_settings SET evaluation_ceiling_micros = {bad}"),
                &[]
            )
            .await,
            Err("llm_settings_evaluation_ceiling_micros_check".into())
        );
    }
    let gone: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.llm_setup_state')::text")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(gone, None, "the wizard state is dropped (§ 34.15)");
    db.drop_db().await;
}

#[tokio::test]
async fn the_upgrade_keeps_existing_assignments() {
    let db = db_or_skip!(Some(BEFORE));
    let (_, m) = models(&db, 5).await;
    let ghost = Uuid::new_v4();
    let rows: [(&str, Vec<Uuid>); 6] = [
        ("hunters", vec![m[0]]),
        ("critic", vec![m[0], m[1], m[2]]),
        ("reporter", vec![m[0], m[1], m[2], m[3], m[4]]),
        ("mapping", vec![ghost, m[1], m[1], m[0]]),
        ("planner", vec![ghost]),
        ("decision", vec![m[0], m[1]]),
    ];
    for (group, list) in &rows {
        sqlx::query(
            "INSERT INTO agent_group_configs (project_id, agent_group, fallback_models) \
             VALUES (NULL, $1, $2)",
        )
        .bind(group)
        .bind(list)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    // m0 was measured by a completed run, m1 only failed with an error: m0 starts evaluated.
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_probe_runs (status, model_ids, groups, probe_version, cost_ceiling_micros, \
           finished_at) VALUES ('completed', $1, ARRAY['critic'], 1, 0, now()) RETURNING id",
    )
    .bind(vec![m[0], m[1]])
    .fetch_one(&db.pool)
    .await
    .unwrap();
    for (model, outcome) in [(m[0], "passed"), (m[1], "error")] {
        sqlx::query(
            "INSERT INTO llm_probe_results (run_id, model_id, agent_group, task_id, outcome, score) \
             VALUES ($1, $2, 'critic', 'critic.t1', $3, 50)",
        )
        .bind(run)
        .bind(model)
        .bind(outcome)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    // A ready proposal ranked with the judge.
    sqlx::query(
        "INSERT INTO llm_setup_proposals (status, method, judge_model_id, groups, rank_rule_version, \
           catalogue_version, content, finished_at) \
         VALUES ('ready', 'judge', $1, ARRAY['critic'], 1, '2026-12-20', '{}', now())",
    )
    .bind(m[0])
    .execute(&db.pool)
    .await
    .unwrap();

    app_core::db::migrate(&db.pool).await.expect("migrate 16");

    let got: Vec<(String, Uuid, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT agent_group, primary_model_id, backup1_model_id, backup2_model_id \
           FROM agent_group_configs ORDER BY agent_group",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    let want = vec![
        ("critic".to_owned(), m[0], Some(m[1]), Some(m[2])),
        ("decision".to_owned(), m[0], None, None),
        ("hunters".to_owned(), m[0], None, None),
        // the deleted model and the repeat are dropped, order kept
        ("mapping".to_owned(), m[1], Some(m[0]), None),
        // later entries are dropped
        ("reporter".to_owned(), m[0], Some(m[1]), Some(m[2])),
        // 'planner' referenced only a deleted model: gone
    ];
    assert_eq!(got, want);

    let status: Vec<(Uuid, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, evaluation_status, evaluation_run_id FROM llm_models WHERE id = ANY($1) ORDER BY model_name",
    )
    .bind(vec![m[0], m[1]])
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        status,
        vec![
            (m[0], "evaluated".to_owned(), Some(run)),
            (m[1], "none".to_owned(), None)
        ]
    );

    let (status, method, referee): (String, String, Option<Uuid>) =
        sqlx::query_as("SELECT status, method, referee_model_id FROM llm_setup_proposals")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), method.as_str(), referee),
        ("superseded", "referee", Some(m[0]))
    );
    db.drop_db().await;
}
