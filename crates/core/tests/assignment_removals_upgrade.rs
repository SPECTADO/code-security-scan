//! The upgrade to migration `20261222000021` (`docs/design/stage2.md` § 34.29, ADR 0057) on a
//! database seeded at `20261222000020`, with an assignment written before removals existed:
//! a model of a disabled provider, a model whose provider is out for good (credit), a model whose
//! own row is out for good (`model_not_found`), a model out for a time (soft) and a healthy one,
//! spread over global rows, the global decision row, a project override and a ready proposal.
//!
//! After the upgrade the connectors read as before (no reset yet) and the worker's start-up
//! reconciliation takes exactly the models out for good out of the global places: the remaining
//! models move up, an emptied row (the decision row here) is deleted, one removal row is written
//! per place with the system as actor, the project override is untouched, the proposal naming a
//! removed model is superseded, and the soft-out model stays. A second run changes nothing.
//! Needs `TEST_DATABASE_URL`.

use app_core::repo::{llm_connectors, llm_removals};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before ADR 0057.
const BEFORE: i64 = 20261222000020;

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("aru_{}", Uuid::new_v4().simple());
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
            .expect("migrate to 20");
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

async fn connector(p: &PgPool, name: &str, enabled: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url, enabled) \
         VALUES ($1, 'openai_compat', 'https://llm.example.com/v1', $2) RETURNING id",
    )
    .bind(name)
    .bind(enabled)
    .fetch_one(p)
    .await
    .unwrap()
}

async fn model(p: &PgPool, connector: Uuid, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed, price_input, price_output) \
         VALUES ($1, $2, $2, 200000, 8000, true, true, false, false, 1, 1) RETURNING id",
    )
    .bind(connector)
    .bind(name)
    .fetch_one(p)
    .await
    .unwrap()
}

async fn place(
    p: &PgPool,
    project: Option<Uuid>,
    group: &str,
    chain: &[Uuid],
    ensemble: &[Uuid],
) -> Uuid {
    let engine = (group == "decision").then_some("systemone");
    sqlx::query_scalar(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id, \
           backup1_model_id, backup2_model_id, ensemble_models, decision_engine) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(project)
    .bind(group)
    .bind(chain[0])
    .bind(chain.get(1).copied())
    .bind(chain.get(2).copied())
    .bind(ensemble)
    .bind(engine)
    .fetch_one(p)
    .await
    .unwrap()
}

/// `(primary, backup_1, backup_2, ensemble)` of one row.
async fn row(p: &PgPool, id: Uuid) -> Option<(Uuid, Option<Uuid>, Option<Uuid>, Vec<Uuid>)> {
    sqlx::query_as(
        "SELECT primary_model_id, backup1_model_id, backup2_model_id, ensemble_models \
           FROM agent_group_configs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(p)
    .await
    .unwrap()
}

#[tokio::test]
async fn old_assignments_lose_exactly_the_models_out_for_good_on_the_first_start() {
    let Some(db) = Db::create().await else {
        return;
    };
    let p = &db.pool;
    let ok = connector(p, "Healthy", true).await;
    let off = connector(p, "Disabled", false).await;
    let broke = connector(p, "No credit", true).await;
    let good = model(p, ok, "good").await;
    let soft = model(p, ok, "soft").await;
    let gone = model(p, ok, "gone").await;
    let off_m = model(p, off, "off").await;
    let broke_m = model(p, broke, "broke").await;
    sqlx::query(
        "INSERT INTO llm_connector_health (connector_id, state, out_count, reason_class, \
           reason_http_status, out_since, out_until) \
         VALUES ($1, 'out_hard', 1, 'insufficient_credit', 402, now(), now() + interval '1 hour')",
    )
    .bind(broke)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_model_health (model_id, state, out_count, reason_class, out_since, \
           out_until) VALUES ($1, 'out_hard', 1, 'model_not_found', now(), now() + interval '1 hour')",
    )
    .bind(gone)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_model_health (model_id, state, soft_failures, out_count, reason_class, \
           out_since, out_until) \
         VALUES ($1, 'out_soft', 3, 1, 'timeout', now(), now() + interval '10 minutes')",
    )
    .bind(soft)
    .execute(p)
    .await
    .unwrap();
    let hunters = place(p, None, "hunters", &[off_m, good, broke_m], &[soft, gone]).await;
    let reporter = place(p, None, "reporter", &[soft, gone], &[]).await;
    let decision = place(p, None, "decision", &[off_m], &[]).await;
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ('shop', 'shop', 'https://github.com/acme/shop') RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    let override_row = place(p, Some(project), "critic", &[broke_m, off_m], &[]).await;
    let seat = |role: &str, id: Uuid| serde_json::json!({"role": role, "model_id": id, "headline": "best_score"});
    let content = serde_json::json!({"schema": "llm_setup_proposal.v2", "groups": [{
        "agent_group": "critic", "seats": [seat("primary", good), seat("backup_1", broke_m)],
        "candidates": [], "warnings": [], "better": true}]});
    let proposal: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_setup_proposals (status, method, groups, rank_rule_version, \
           catalogue_version, content, finished_at) \
         VALUES ('ready', 'rule', ARRAY['critic'], 2, '2026-12-20', $1, now()) RETURNING id",
    )
    .bind(&content)
    .fetch_one(p)
    .await
    .unwrap();

    app_core::db::MIGRATOR.run(p).await.expect("upgrade");

    // The connectors read as before: nothing was reset.
    let c = llm_connectors::get(p, broke).await.unwrap().expect("row");
    assert_eq!(c.failure_cleared_at, None);
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_assignment_removals")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(open, 0, "the migration itself removes nothing");

    let done = llm_removals::reconcile(p).await.expect("reconcile");
    let places: usize = done.iter().map(|(_, r)| r.places.len()).sum();
    // hunters: off_m (primary), broke_m, gone (ensemble); reporter: gone (backup_1); decision:
    // off_m (primary).
    assert_eq!(places, 5, "{done:?}");

    assert_eq!(row(p, hunters).await, Some((good, None, None, vec![soft])));
    assert_eq!(row(p, reporter).await, Some((soft, None, None, vec![])));
    assert_eq!(
        row(p, decision).await,
        None,
        "the emptied decision row is deleted"
    );
    assert_eq!(
        row(p, override_row).await,
        Some((broke_m, Some(off_m), None, vec![])),
        "a project override is never changed"
    );

    let mut removals: Vec<(String, String, String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT agent_group, place, model_name, reason, removed_by \
           FROM llm_assignment_removals WHERE resolved_at IS NULL",
    )
    .fetch_all(p)
    .await
    .unwrap();
    removals.sort();
    let want = |g: &str, pl: &str, m: &str, r: &str| {
        (
            g.to_owned(),
            pl.to_owned(),
            m.to_owned(),
            r.to_owned(),
            None,
        )
    };
    assert_eq!(
        removals,
        vec![
            want("decision", "primary", "off", "provider_disabled"),
            // One pass per reason, disabled providers first: `off` left the primary place and the
            // chain moved up, so `broke` is recorded where it stood when it left (backup 1).
            want("hunters", "backup_1", "broke", "insufficient_credit"),
            want("hunters", "ensemble", "gone", "model_not_found"),
            want("hunters", "primary", "off", "provider_disabled"),
            want("reporter", "backup_1", "gone", "model_not_found"),
        ]
    );
    let status: String = sqlx::query_scalar("SELECT status FROM llm_setup_proposals WHERE id = $1")
        .bind(proposal)
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(status, "superseded");
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'llm_assignment.remove' AND actor_kind = 'system'",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert!(audits >= 1, "the system's removals are audited");

    let again = llm_removals::reconcile(p).await.expect("reconcile again");
    assert!(again.iter().all(|(_, r)| r.is_empty()), "{again:?}");
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_assignment_removals")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(total, 5);

    db.drop_db().await;
}
