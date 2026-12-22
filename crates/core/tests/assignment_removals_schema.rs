//! The database half of removals from the global assignment and of the provider error reset
//! (`docs/design/stage2.md` § 34.29.2, ADR 0057, migration `20261222000021`):
//! - `llm_assignment_removals` holds exactly the values of `RemovalReason`, `AssignmentPlace`,
//!   `RemovalResolvedVia` and `AgentGroup`, an ensemble place only for Hunters and Critic, only
//!   the primary place for the decision model, and a resolution time exactly with its kind;
//! - the worker may take models out of a global `agent_group_configs` row and delete a global row,
//!   but never put a model in, move an ensemble model into the chain, change anything else or
//!   touch a project override; the API is not limited by the guard;
//! - the worker inserts removals, the API resolves them; the reset columns exist on
//!   `llm_connectors`, and a removal keeps its names when its model and provider are deleted.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster with the service roles.
//! Needs `TEST_DATABASE_URL`.

use api_types::llm::AgentGroup;
use api_types::llm_setup::{AssignmentPlace, RemovalReason, RemovalResolvedVia};

use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];

struct TempDb {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl TempDb {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ROLES {
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("rmv_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPool::connect(url.as_str()).await.expect("connect");
        app_core::db::migrate(&pool).await.expect("migrate");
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
}

/// Runs `sql` as `role` in its own transaction; `Err(SQLSTATE or constraint)` when refused.
async fn as_role(pool: &PgPool, role: &str, sql: &str, bind: Option<Uuid>) -> Result<u64, String> {
    let mut tx = pool.begin().await.unwrap();
    tx.execute(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .await
        .unwrap();
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
    if let Some(b) = bind {
        q = q.bind(b);
    }
    match q.execute(&mut *tx).await {
        Ok(r) => {
            tx.commit().await.unwrap();
            Ok(r.rows_affected())
        }
        Err(e) => {
            let why = app_core::error::constraint_name(&e)
                .map(str::to_owned)
                .or_else(|| {
                    e.as_database_error()
                        .and_then(|d| d.code())
                        .map(|c| c.into_owned())
                })
                .unwrap_or_else(|| e.to_string());
            tx.rollback().await.unwrap();
            Err(why)
        }
    }
}

/// The strings of the `col IN (...)` CHECK of `table.column`.
async fn check_values(pool: &PgPool, table: &str, column: &str) -> Vec<String> {
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c
          WHERE c.conrelid = $1::regclass AND c.contype = 'c'",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .unwrap();
    let needle = format!("{column} = ANY (ARRAY[");
    let def = defs
        .iter()
        .find(|d| {
            d.starts_with(&format!("CHECK (({needle}"))
                || d.starts_with(&format!("CHECK ((({column} IS NULL) OR ({needle}"))
        })
        .unwrap_or_else(|| panic!("{table}.{column}: CHECK constraints {defs:#?}"));
    let list = def
        .split(&needle)
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let mut values: Vec<String> = list
        .split(',')
        .map(|v| {
            v.trim()
                .trim_start_matches('\'')
                .split('\'')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    values.sort();
    values
}

async fn project(pool: &PgPool, slug: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ($1, $1, 'https://github.com/acme/shop') RETURNING id",
    )
    .bind(slug)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A connector and `n` models on it.
async fn models(pool: &PgPool, n: usize) -> (Uuid, Vec<Uuid>) {
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) \
         VALUES ('Spare', 'openai_compat', 'https://llm.example.com/v1') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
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
        .fetch_one(pool)
        .await
        .unwrap();
        out.push(id);
    }
    (connector, out)
}

/// A Hunters configuration: chain `m[0..3]`, ensemble `m[3..5]`; global when `project` is None.
async fn hunters(pool: &PgPool, project: Option<Uuid>, m: &[Uuid]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id, \
           backup1_model_id, backup2_model_id, ensemble_models) \
         VALUES ($1, 'hunters', $2, $3, $4, $5) RETURNING id",
    )
    .bind(project)
    .bind(m[0])
    .bind(m[1])
    .bind(m[2])
    .bind(vec![m[3], m[4]])
    .fetch_one(pool)
    .await
    .unwrap()
}

fn names<T: Copy>(all: &[T], f: impl Fn(T) -> &'static str) -> Vec<String> {
    let mut v: Vec<String> = all.iter().map(|x| f(*x).to_owned()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn removal_columns_match_their_enums_and_invariants() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let p = &db.pool;
    assert_eq!(
        check_values(p, "llm_assignment_removals", "reason").await,
        names(RemovalReason::ALL, RemovalReason::as_str)
    );
    assert_eq!(
        check_values(p, "llm_assignment_removals", "place").await,
        names(AssignmentPlace::ALL, AssignmentPlace::as_str)
    );
    assert_eq!(
        check_values(p, "llm_assignment_removals", "resolved_via").await,
        names(RemovalResolvedVia::ALL, RemovalResolvedVia::as_str)
    );
    assert_eq!(
        check_values(p, "llm_assignment_removals", "agent_group").await,
        names(AgentGroup::ALL, AgentGroup::as_str)
    );

    let insert = |group: &str, place: &str, resolved: &str| {
        format!(
            "INSERT INTO llm_assignment_removals (agent_group, place, model_name, connector_name, \
               reason, resolved_at, resolved_via) \
             VALUES ('{group}', '{place}', 'm', 'c', 'auth', {resolved})"
        )
    };
    let open = "NULL, NULL";
    for (group, place, resolved, want) in [
        ("hunters", "ensemble", open, None),
        ("critic", "backup_2", open, None),
        ("decision", "primary", "now(), 'decision_model_set'", None),
        (
            "planner",
            "ensemble",
            open,
            Some("llm_assignment_removals_ensemble_groups"),
        ),
        (
            "decision",
            "backup_1",
            open,
            Some("llm_assignment_removals_decision_primary"),
        ),
        (
            "mapping",
            "primary",
            "now(), NULL",
            Some("llm_assignment_removals_resolved"),
        ),
        (
            "mapping",
            "primary",
            "NULL, 'hand_edit'",
            Some("llm_assignment_removals_resolved"),
        ),
    ] {
        let got = as_role(p, "scanner_app", &insert(group, place, resolved), None).await;
        match want {
            None => assert_eq!(got, Ok(1), "{group} {place} {resolved}"),
            Some(c) => assert_eq!(got, Err(c.to_owned()), "{group} {place} {resolved}"),
        }
    }
    db.drop_db().await;
}

#[tokio::test]
async fn the_worker_only_takes_models_out_of_global_rows() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let p = &db.pool;
    let (_, m) = models(p, 7).await;
    let global = hunters(p, None, &m).await;
    let shop = project(p, "shop").await;
    let over = hunters(p, Some(shop), &m).await;
    let guard = Err("agent_group_configs_worker_guard".to_owned());
    let upd = |set: &str| format!("UPDATE agent_group_configs SET {set} WHERE id = $1");

    // Taking models out, moving the rest up, dropping an ensemble member: allowed.
    let moved = format!(
        "primary_model_id = '{}', backup1_model_id = '{}', backup2_model_id = NULL, \
         ensemble_models = ARRAY['{}']::uuid[]",
        m[1], m[2], m[3]
    );
    assert_eq!(
        as_role(p, "scanner_worker", &upd(&moved), Some(global)).await,
        Ok(1)
    );
    // Putting a model in: refused, in the chain and in the ensemble.
    for set in [
        format!("backup2_model_id = '{}'", m[5]),
        format!("primary_model_id = '{}'", m[6]),
        format!("ensemble_models = ARRAY['{}', '{}']::uuid[]", m[3], m[6]),
        // An ensemble model moved into the chain.
        format!("backup2_model_id = '{}'", m[3]),
    ] {
        assert_eq!(
            as_role(p, "scanner_worker", &upd(&set), Some(global)).await,
            guard,
            "{set}"
        );
    }
    // Other columns: not granted at all.
    assert_eq!(
        as_role(
            p,
            "scanner_worker",
            &upd("max_iterations = 3"),
            Some(global)
        )
        .await,
        Err("42501".to_owned())
    );
    // A project override: neither updated nor deleted.
    let drop_backup = "backup2_model_id = NULL";
    assert_eq!(
        as_role(p, "scanner_worker", &upd(drop_backup), Some(over)).await,
        guard
    );
    assert_eq!(
        as_role(
            p,
            "scanner_worker",
            "DELETE FROM agent_group_configs WHERE id = $1",
            Some(over)
        )
        .await,
        guard
    );
    // The worker never inserts a configuration.
    assert_eq!(
        as_role(
            p,
            "scanner_worker",
            &format!(
                "INSERT INTO agent_group_configs (agent_group, primary_model_id) \
                 VALUES ('planner', '{}')",
                m[0]
            ),
            None
        )
        .await,
        Err("42501".to_owned())
    );
    // A global row left without a model is deleted by the worker.
    assert_eq!(
        as_role(
            p,
            "scanner_worker",
            "DELETE FROM agent_group_configs WHERE id = $1",
            Some(global)
        )
        .await,
        Ok(1)
    );
    // The API is not limited by the guard (hand edits and applies put models in).
    let put_in = format!("backup2_model_id = '{}'", m[5]);
    assert_eq!(
        as_role(p, "scanner_app", &upd(&put_in), Some(over)).await,
        Ok(1)
    );
    db.drop_db().await;
}

#[tokio::test]
async fn the_worker_records_removals_the_api_resolves_them_and_names_survive_deletes() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let p = &db.pool;
    let (connector, m) = models(p, 1).await;
    let insert = format!(
        "INSERT INTO llm_assignment_removals (agent_group, place, model_id, model_name, \
           connector_id, connector_name, reason) \
         VALUES ('critic', 'primary', '{}', 'm0', '{connector}', 'Spare', 'insufficient_credit')",
        m[0]
    );
    assert_eq!(as_role(p, "scanner_worker", &insert, None).await, Ok(1));
    let resolve = "UPDATE llm_assignment_removals SET resolved_at = now(), \
                   resolved_via = 'proposal_applied' WHERE resolved_at IS NULL";
    assert_eq!(
        as_role(p, "scanner_worker", resolve, None).await,
        Err("42501".to_owned()),
        "only a person's write resolves a removal"
    );
    assert_eq!(
        as_role(
            p,
            "scanner_app",
            "UPDATE llm_assignment_removals SET reason = 'auth'",
            None
        )
        .await,
        Err("42501".to_owned()),
        "the API changes only the resolution"
    );
    assert_eq!(as_role(p, "scanner_app", resolve, None).await, Ok(1));
    assert_eq!(
        as_role(
            p,
            "scanner_app",
            "DELETE FROM llm_assignment_removals",
            None
        )
        .await,
        Err("42501".to_owned())
    );
    // The reset columns: the API writes them, the worker does not.
    let reset = "UPDATE llm_connectors SET failure_cleared_at = now() WHERE id = $1";
    assert_eq!(
        as_role(p, "scanner_app", reset, Some(connector)).await,
        Ok(1)
    );
    assert_eq!(
        as_role(p, "scanner_worker", reset, Some(connector)).await,
        Err("42501".to_owned())
    );
    // Deleting the provider (and with it the model) keeps the note readable.
    assert_eq!(
        as_role(
            p,
            "scanner_app",
            "DELETE FROM llm_connectors WHERE id = $1",
            Some(connector)
        )
        .await,
        Ok(1)
    );
    let (model_id, connector_id, model_name, connector_name): (
        Option<Uuid>,
        Option<Uuid>,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT model_id, connector_id, model_name, connector_name FROM llm_assignment_removals",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!((model_id, connector_id), (None, None));
    assert_eq!(
        (model_name.as_str(), connector_name.as_str()),
        ("m0", "Spare")
    );
    db.drop_db().await;
}
