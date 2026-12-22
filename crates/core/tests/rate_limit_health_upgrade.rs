//! The upgrade to migration `20261222000020` (`docs/design/stage2.md` § 34.28, ADR 0055) on a
//! database seeded at `20261222000019`: a model out soft after timeouts and a healthy model with
//! two soft failures. After the upgrade both rows read as before through the repository, and a
//! call that gives up on the second model because of a rate limit takes it out soft with the
//! reason `rate_limited` (the third failure in a row). Needs `TEST_DATABASE_URL`.

use api_types::llm::{HealthState, LlmErrorClass};
use app_core::llm_health::{Kind, Reason, Signal, Transition};
use app_core::repo::llm_health;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before ADR 0055.
const BEFORE: i64 = 20261222000019;

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("rlu_{}", Uuid::new_v4().simple());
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
            .expect("migrate to 19");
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
async fn old_health_rows_read_as_before_and_a_rate_limit_can_take_a_model_out() {
    let Some(db) = Db::create().await else {
        return;
    };
    let p = &db.pool;
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) \
         VALUES ('Test', 'openai_compat', 'https://llm.example.com/v1') RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    let mut m = Vec::new();
    for i in 0..2 {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
               supports_seed, price_input, price_output) \
             VALUES ($1, $2, $2, 200000, 8000, true, true, false, false, 1, 1) RETURNING id",
        )
        .bind(connector)
        .bind(format!("m{i}"))
        .fetch_one(p)
        .await
        .unwrap();
        m.push(id);
    }
    // Before the upgrade a rate limit could not be stored as the reason.
    let refused = sqlx::query(
        "INSERT INTO llm_model_health (model_id, state, soft_failures, out_count, reason_class, \
           out_since, out_until) VALUES ($1, 'out_soft', 3, 1, 'rate_limited', now(), now())",
    )
    .bind(m[1])
    .execute(p)
    .await;
    assert!(
        refused.is_err(),
        "rate_limited was allowed before 20261222000020"
    );
    sqlx::query(
        "INSERT INTO llm_model_health (model_id, state, soft_failures, out_count, reason_class, \
           reason_http_status, reason_message, out_since, out_until) \
         VALUES ($1, 'out_soft', 3, 1, 'timeout', NULL, 'timed out', now(), \
                 now() + interval '10 minutes')",
    )
    .bind(m[0])
    .execute(p)
    .await
    .unwrap();
    sqlx::query("INSERT INTO llm_model_health (model_id, soft_failures) VALUES ($1, 2)")
        .bind(m[1])
        .execute(p)
        .await
        .unwrap();

    app_core::db::MIGRATOR.run(p).await.expect("upgrade");

    let out = llm_health::get(p, Kind::Model, m[0]).await.unwrap();
    assert_eq!(out.state, HealthState::OutSoft);
    assert_eq!(out.out_count, 1);
    let reason = out.reason.expect("reason");
    assert_eq!(reason.class, LlmErrorClass::Timeout);
    assert_eq!(reason.message.as_deref(), Some("timed out"));
    let counting = llm_health::get(p, Kind::Model, m[1]).await.unwrap();
    assert_eq!(counting.state, HealthState::Healthy);
    assert_eq!(counting.soft_failures, 2);

    // The third give-up in a row, this time because of a rate limit: out soft, reason kept.
    let limited = Reason {
        class: LlmErrorClass::RateLimited,
        http_status: Some(429),
        message: Some("Rate limit reached".into()),
    };
    let rec = llm_health::record(p, Kind::Model, m[1], Signal::Soft, Some(&limited), None)
        .await
        .unwrap()
        .expect("recorded");
    assert_eq!(rec.transition, Some(Transition::Out));
    let after = llm_health::get(p, Kind::Model, m[1]).await.unwrap();
    assert_eq!(after.state, HealthState::OutSoft);
    assert_eq!(after.out_count, 1);
    assert_eq!(
        after.reason.map(|r| (r.class, r.http_status)),
        Some((LlmErrorClass::RateLimited, Some(429)))
    );
    db.drop_db().await;
}
