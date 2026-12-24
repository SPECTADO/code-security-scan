//! The upgrade to migration `20261224000024` (`docs/design/stage2.md` § 39, ADR 0061) on a database
//! seeded at `20261223000023`: an output maximum that the provider or the catalogue named stays, a
//! typed or guessed one is cleared, and the assignment keeps its models. Needs `TEST_DATABASE_URL`.

use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before ADR 0061.
const BEFORE: i64 = 20261223000023;

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("olu_{}", Uuid::new_v4().simple());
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
        app_core::db::MIGRATOR
            .run_to(BEFORE, &pool)
            .await
            .expect("migrate to 23");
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

#[tokio::test]
async fn only_an_output_maximum_somebody_knows_stays() {
    let Some(db) = Db::create().await else {
        return;
    };
    let p = &db.pool;
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) \
         VALUES ('Local', 'ollama', 'https://ollama.example.com') RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    for (name, sources) in [
        (
            "provider",
            json!({"max_output_tokens": "provider", "prices": "manual"}),
        ),
        ("catalogue", json!({"max_output_tokens": "catalogue"})),
        ("guessed", json!({"max_output_tokens": "default"})),
        ("typed", json!({"max_output_tokens": "manual"})),
        ("old", json!({})),
    ] {
        sqlx::query(
            "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, \
               supports_sampling_params, supports_seed, param_sources) \
             VALUES ($1, $2, $2, 131072, 4096, true, true, false, false, $3)",
        )
        .bind(connector)
        .bind(name)
        .bind(sources)
        .execute(p)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO agent_group_configs (agent_group, primary_model_id, max_output_tokens) \
         SELECT 'mapping', id, 2000 FROM llm_models WHERE model_name = 'typed'",
    )
    .execute(p)
    .await
    .unwrap();

    app_core::db::MIGRATOR.run(p).await.expect("upgrade");

    let rows: Vec<(String, Option<i32>, Value)> = sqlx::query_as(
        "SELECT model_name, max_output_tokens, param_sources FROM llm_models ORDER BY model_name",
    )
    .fetch_all(p)
    .await
    .unwrap();
    let known: Vec<(&str, Option<i32>)> = rows.iter().map(|r| (r.0.as_str(), r.1)).collect();
    assert_eq!(
        known,
        [
            ("catalogue", Some(4096)),
            ("guessed", None),
            ("old", None),
            ("provider", Some(4096)),
            ("typed", None),
        ]
    );
    assert!(rows.iter().all(|r| r.2.get("max_output_tokens").is_none()));
    assert_eq!(rows[3].2, json!({"prices": "manual"}), "other sources stay");
    let assigned: String = sqlx::query_scalar(
        "SELECT m.model_name FROM agent_group_configs c JOIN llm_models m \
             ON m.id = c.primary_model_id WHERE c.agent_group = 'mapping'",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(assigned, "typed");
    db.drop_db().await;
}
