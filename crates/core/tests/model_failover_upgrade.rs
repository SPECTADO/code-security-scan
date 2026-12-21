//! The upgrade to migration `20261221000016` (`docs/design/stage2.md` § 34.10, § 34.12, § 34.15)
//! seen through the repositories that read the upgraded data: a database seeded at
//! `20261221000015` with fallback lists of 1, 2, 3 and 5 models, a list whose first entry was
//! deleted, a list of deleted models only, a decision row with two entries, a probe run with
//! measured results, a ready wizard proposal and the wizard state. After the upgrade the global
//! rows hold a primary and at most two backups, evaluation statuses follow the measured results,
//! the proposal is a superseded legacy one, the wizard state is gone, `llm_settings` has its
//! defaults, and the constraints refuse a second backup without a first, a duplicate and the
//! delete of a referenced model. Needs `TEST_DATABASE_URL`.

use api_types::llm::{AgentGroup, EvaluationStatus};
use api_types::llm_setup::{ProposalOrigin, ProposalStatus};
use app_core::llm_setup::proposal::StoredProposal;
use app_core::repo::{agent_configs, llm_models, llm_setup};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before § 34.
const BEFORE: i64 = 20261221000015;

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("mfu_{}", Uuid::new_v4().simple());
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
            .expect("migrate to 15");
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

    /// `Err(constraint)` when the database refuses `sql` (ids bound as `$1..`).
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

#[tokio::test]
async fn the_upgraded_data_reads_as_primary_backups_and_evaluations() {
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
    for i in 0..6 {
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
    let deleted = Uuid::new_v4();
    let lists: [(&str, Vec<Uuid>); 7] = [
        ("first_pass", vec![m[0]]),
        ("planner", vec![m[0], m[1]]),
        ("critic", vec![m[0], m[1], m[2]]),
        ("reporter", vec![m[0], m[1], m[2], m[3], m[4]]),
        ("hunters", vec![deleted, m[2], m[3]]),
        ("mapping", vec![deleted]),
        ("decision", vec![m[5], m[1]]),
    ];
    for (group, list) in &lists {
        sqlx::query(
            "INSERT INTO agent_group_configs (project_id, agent_group, fallback_models) \
             VALUES (NULL, $1, $2)",
        )
        .bind(group)
        .bind(list)
        .execute(p)
        .await
        .unwrap();
    }
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_probe_runs (status, model_ids, groups, probe_version, \
           cost_ceiling_micros, finished_at) \
         VALUES ('completed', $1, ARRAY['reporter'], 1, 0, now()) RETURNING id",
    )
    .bind(vec![m[0], m[1]])
    .fetch_one(p)
    .await
    .unwrap();
    for (model, outcome, score) in [(m[0], "passed", 90), (m[1], "not_run", 0)] {
        sqlx::query(
            "INSERT INTO llm_probe_results (run_id, model_id, agent_group, task_id, outcome, \
               score, error_class) \
             VALUES ($1, $2, 'reporter', 'schema', $3, $4, \
                     CASE WHEN $3 = 'not_run' THEN 'insufficient_credit' END)",
        )
        .bind(run)
        .bind(model)
        .bind(outcome)
        .bind(score)
        .execute(p)
        .await
        .unwrap();
    }
    let proposal: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_setup_proposals (status, method, groups, rank_rule_version, \
           catalogue_version, content, finished_at) \
         VALUES ('ready', 'rule', ARRAY['critic'], 1, '2026-12-20', \
                 '{\"schema\": \"llm_setup_proposal.v1\", \"groups\": []}', now()) RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    sqlx::query("UPDATE llm_setup_state SET step = 'assign', proposal_id = $1, probe_run_id = $2")
        .bind(proposal)
        .bind(run)
        .execute(p)
        .await
        .unwrap();

    app_core::db::migrate(p).await.expect("migrate 16");

    // Global rows: first model primary, the next two backups, deleted entries dropped.
    let rows = agent_configs::list_global(p).await.unwrap();
    let chain = |g: AgentGroup| rows.iter().find(|r| r.agent_group == g).map(|r| r.chain());
    assert_eq!(chain(AgentGroup::FirstPass), Some(vec![m[0]]));
    assert_eq!(chain(AgentGroup::Planner), Some(vec![m[0], m[1]]));
    assert_eq!(chain(AgentGroup::Critic), Some(vec![m[0], m[1], m[2]]));
    assert_eq!(chain(AgentGroup::Reporter), Some(vec![m[0], m[1], m[2]]));
    assert_eq!(chain(AgentGroup::Hunters), Some(vec![m[2], m[3]]));
    assert_eq!(
        chain(AgentGroup::Mapping),
        None,
        "only deleted models: row gone"
    );
    assert_eq!(chain(AgentGroup::Decision), Some(vec![m[5]]), "no backups");

    // Evaluation: a measured model starts evaluated with the run's version, the others none.
    let e0 = llm_models::get(p, m[0]).await.unwrap().unwrap().evaluation;
    assert_eq!(e0.status, EvaluationStatus::Evaluated);
    assert_eq!(e0.version, Some(1));
    assert_eq!(e0.run_id, Some(run));
    for id in &m[1..] {
        let e = llm_models::get(p, *id).await.unwrap().unwrap().evaluation;
        assert_eq!(e.status, EvaluationStatus::NotStarted, "{id}");
        assert!(e.evaluated_at.is_none());
    }

    // The wizard proposal is superseded legacy content of the admin.
    let prop = llm_setup::get_proposal(p, proposal).await.unwrap().unwrap();
    assert_eq!(prop.status, ProposalStatus::Superseded);
    assert_eq!(prop.origin, ProposalOrigin::Admin);
    assert!(prop.better_groups.is_empty());
    let content = prop.content.unwrap();
    assert!(StoredProposal::is_legacy(&content));
    assert_eq!(StoredProposal::parse(&content), None);
    assert_eq!(llm_setup::better_proposal_id(p).await.unwrap(), None);
    // The probe run keeps its data and reads as a manual run.
    let r = llm_setup::get_probe_run(p, run).await.unwrap().unwrap();
    assert_eq!(r.origin, api_types::llm_setup::ProbeOrigin::Manual);
    assert_eq!(r.decision_version, None);

    // The wizard state is gone; the settings start with their defaults.
    let gone: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('public.llm_setup_state')::text")
            .fetch_one(p)
            .await
            .unwrap();
    assert_eq!(gone, None);
    let mut conn = p.acquire().await.unwrap();
    let s = llm_setup::settings(&mut conn).await.unwrap();
    drop(conn);
    assert!(s.auto_evaluate);
    assert_eq!(s.evaluation_ceiling_micros, 500_000);

    // Constraints: backup 2 needs backup 1, no model twice, a referenced model stays.
    assert_eq!(
        db.try_exec(
            "UPDATE agent_group_configs SET backup1_model_id = NULL \
             WHERE agent_group = 'critic' AND project_id IS NULL",
            &[],
        )
        .await,
        Err("agent_group_configs_backup_order".into())
    );
    assert_eq!(
        db.try_exec(
            "UPDATE agent_group_configs SET backup1_model_id = $1 \
             WHERE agent_group = 'planner' AND project_id IS NULL",
            &[m[0]],
        )
        .await,
        Err("agent_group_configs_distinct".into())
    );
    let fk = db
        .try_exec("DELETE FROM llm_models WHERE id = $1", &[m[2]])
        .await
        .unwrap_err();
    assert!(fk.contains("agent_group_configs"), "{fk}");
    // An unreferenced model can go.
    assert_eq!(
        db.try_exec("DELETE FROM llm_models WHERE id = $1", &[m[4]])
            .await,
        Ok(())
    );
    db.drop_db().await;
}
