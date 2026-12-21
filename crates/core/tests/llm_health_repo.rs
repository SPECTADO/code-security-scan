//! Instance-wide model health in the database (`docs/design/stage2.md` § 34.4, § 34.5, § 34.17,
//! § 34.21; ADR 0049 D26), run as the roles that use it: concurrent failures from many workers
//! make one transition and one audit entry; concurrent trial claims give one token; an expired
//! lease is claimed again and the late result of the first token changes nothing; a failed trial
//! doubles the out time; an admin's put back resets the row (the API role may update, never
//! insert); putting a connector back leaves its models' rows; scan model events are written once
//! per episode and at most 200 per scan. Each test uses its own database. Needs
//! `TEST_DATABASE_URL`.

use api_types::llm::{HealthBackVia, HealthState, LlmErrorClass};
use app_core::llm_health::{Kind, Reason, Signal};
use app_core::repo::llm_health as repo;
use app_core::repo::scans::{self as scans_repo, NewModelEvent, NewScan};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];

struct Db {
    admin_url: String,
    name: String,
    /// Superuser (seeding, assertions).
    pool: PgPool,
    /// Every connection runs as `scanner_worker`.
    worker: PgPool,
    /// Every connection runs as `scanner_app`.
    app: PgPool,
}

async fn role_pool(url: &str, role: &'static str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(12)
        .after_connect(move |c, _| {
            Box::pin(async move {
                c.execute(sqlx::AssertSqlSafe(format!("SET ROLE {role}")))
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .expect("connect role pool")
}

impl Db {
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
        let name = format!("lhr_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(url.as_str())
            .await
            .expect("connect");
        app_core::db::migrate(&pool).await.expect("migrate");
        let worker = role_pool(url.as_str(), "scanner_worker").await;
        let app = role_pool(url.as_str(), "scanner_app").await;
        Some(Self {
            admin_url,
            name,
            pool,
            worker,
            app,
        })
    }

    async fn drop_db(self) {
        self.worker.close().await;
        self.app.close().await;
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

    /// A connector (timeout 30 s) with one model: `(model, connector)`.
    async fn model(&self) -> (Uuid, Uuid) {
        let connector: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_connectors (name, kind, base_url, timeout_secs) \
             VALUES ('C ' || left(gen_random_uuid()::text, 8), 'openai_compat', \
                     'https://llm.example.com/v1', 30) RETURNING id",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let model: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
               supports_seed, price_input, price_output) \
             VALUES ($1, 'm', 'm', 8000, 1000, true, true, false, false, 1, 1) RETURNING id",
        )
        .bind(connector)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        (model, connector)
    }

    async fn admin(&self) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO users (username, display_name, role) \
             VALUES ('admin-' || left(gen_random_uuid()::text, 8), 'Admin', 'admin') RETURNING id",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn audit(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
            .bind(action)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Moves the row's out time into the past (a trial is due).
    async fn expire(&self, kind: Kind, id: Uuid) {
        let sql = match kind {
            Kind::Model => {
                "UPDATE llm_model_health SET out_since = now() - interval '20 minutes', \
                 out_until = now() - interval '1 second' WHERE model_id = $1"
            }
            Kind::Connector => {
                "UPDATE llm_connector_health SET out_since = now() - interval '20 minutes', \
                 out_until = now() - interval '1 second' WHERE connector_id = $1"
            }
        };
        sqlx::query(sql).bind(id).execute(&self.pool).await.unwrap();
    }
}

macro_rules! db_or_skip {
    () => {
        match Db::create().await {
            Some(db) => db,
            None => {
                eprintln!("SKIPPED: TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn reason(class: LlmErrorClass, status: Option<i16>) -> Reason {
    Reason {
        class,
        http_status: status,
        message: Some("Service unavailable".into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_failures_make_one_transition_and_one_audit_entry() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let pool = db.worker.clone();
        set.spawn(async move {
            repo::record(
                &pool,
                Kind::Model,
                model,
                Signal::Soft,
                Some(&reason(LlmErrorClass::ServerError, Some(503))),
                None,
            )
            .await
            .unwrap()
        });
    }
    let mut transitions = 0;
    while let Some(r) = set.join_next().await {
        if r.unwrap().is_some_and(|r| r.transition.is_some()) {
            transitions += 1;
        }
    }
    assert_eq!(transitions, 1);
    let row = repo::get(&db.worker, Kind::Model, model).await.unwrap();
    assert_eq!(row.state, HealthState::OutSoft);
    assert_eq!((row.soft_failures, row.out_count), (3, 1));
    assert_eq!(
        (row.out_until.unwrap() - row.out_since.unwrap()).whole_minutes(),
        10
    );
    assert_eq!(db.audit("llm_model.out").await, 1);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_in_between_resets_the_count() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let soft = reason(LlmErrorClass::Timeout, None);
    for _ in 0..2 {
        repo::record(
            &db.worker,
            Kind::Model,
            model,
            Signal::Soft,
            Some(&soft),
            None,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        repo::get(&db.worker, Kind::Model, model)
            .await
            .unwrap()
            .soft_failures,
        2
    );
    repo::record(&db.worker, Kind::Model, model, Signal::Answered, None, None)
        .await
        .unwrap();
    for _ in 0..2 {
        repo::record(
            &db.worker,
            Kind::Model,
            model,
            Signal::Soft,
            Some(&soft),
            None,
        )
        .await
        .unwrap();
    }
    let row = repo::get(&db.worker, Kind::Model, model).await.unwrap();
    assert_eq!((row.state, row.soft_failures), (HealthState::Healthy, 2));
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_concurrent_trial_claims_give_one_token() {
    let db = db_or_skip!();
    let (_, connector) = db.model().await;
    repo::record(
        &db.worker,
        Kind::Connector,
        connector,
        Signal::HardConnector,
        Some(&reason(LlmErrorClass::InsufficientCredit, Some(402))),
        None,
    )
    .await
    .unwrap();
    // Not due yet: nobody gets a token.
    assert_eq!(
        repo::claim_trial(&db.worker, Kind::Connector, connector)
            .await
            .unwrap(),
        None
    );
    db.expire(Kind::Connector, connector).await;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let pool = db.worker.clone();
        set.spawn(async move {
            repo::claim_trial(&pool, Kind::Connector, connector)
                .await
                .unwrap()
        });
    }
    let mut tokens = Vec::new();
    while let Some(r) = set.join_next().await {
        tokens.extend(r.unwrap());
    }
    assert_eq!(tokens.len(), 1, "{tokens:?}");
    let row = repo::get(&db.worker, Kind::Connector, connector)
        .await
        .unwrap();
    assert_eq!(row.state, HealthState::Trial);
    assert_eq!(row.trial_token, Some(tokens[0]));
    // Lease = connector timeout (30 s) + 60 s.
    let lease = row.trial_lease_until.unwrap() - time::OffsetDateTime::now_utc();
    assert!(
        (80..=91).contains(&lease.whole_seconds()),
        "{}",
        lease.whole_seconds()
    );
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_lease_is_claimed_again_and_the_late_first_result_changes_nothing() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let soft = reason(LlmErrorClass::ServerError, Some(500));
    for _ in 0..3 {
        repo::record(
            &db.worker,
            Kind::Model,
            model,
            Signal::Soft,
            Some(&soft),
            None,
        )
        .await
        .unwrap();
    }
    db.expire(Kind::Model, model).await;
    let first = repo::claim_trial(&db.worker, Kind::Model, model)
        .await
        .unwrap()
        .expect("claimed");
    sqlx::query(
        "UPDATE llm_model_health SET trial_lease_until = now() - interval '1 second' \
         WHERE model_id = $1",
    )
    .bind(model)
    .execute(&db.pool)
    .await
    .unwrap();
    let second = repo::claim_trial(&db.worker, Kind::Model, model)
        .await
        .unwrap()
        .expect("claimed again after the lease ran out");
    assert_ne!(first, second);
    // The first worker's late answer: no change.
    let late = repo::record(
        &db.worker,
        Kind::Model,
        model,
        Signal::Answered,
        None,
        Some(first),
    )
    .await
    .unwrap();
    assert!(late.is_none(), "{late:?}");
    let row = repo::get(&db.worker, Kind::Model, model).await.unwrap();
    assert_eq!(
        (row.state, row.trial_token),
        (HealthState::Trial, Some(second))
    );
    // The second worker's answer brings the model back.
    let back = repo::record(
        &db.worker,
        Kind::Model,
        model,
        Signal::Answered,
        None,
        Some(second),
    )
    .await
    .unwrap()
    .expect("changed");
    assert_eq!(back.row.state, HealthState::Healthy);
    assert_eq!(back.row.back_via, Some(HealthBackVia::Trial));
    assert_eq!(db.audit("llm_model.back").await, 1);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_trial_doubles_the_out_time() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let soft = reason(LlmErrorClass::Connection, None);
    for _ in 0..3 {
        repo::record(
            &db.worker,
            Kind::Model,
            model,
            Signal::Soft,
            Some(&soft),
            None,
        )
        .await
        .unwrap();
    }
    db.expire(Kind::Model, model).await;
    let token = repo::claim_trial(&db.worker, Kind::Model, model)
        .await
        .unwrap()
        .unwrap();
    let r = repo::record(
        &db.worker,
        Kind::Model,
        model,
        Signal::Soft,
        Some(&soft),
        Some(token),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!((r.row.state, r.row.out_count), (HealthState::OutSoft, 2));
    assert_eq!(
        (r.row.out_until.unwrap() - r.row.out_since.unwrap()).whole_minutes(),
        20
    );
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_put_back_resets_the_row_and_the_api_role_never_inserts() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let admin = db.admin().await;
    repo::record(
        &db.worker,
        Kind::Model,
        model,
        Signal::HardModel,
        Some(&reason(LlmErrorClass::ModelNotFound, Some(404))),
        None,
    )
    .await
    .unwrap();
    let mut c = db.app.acquire().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    let row = repo::put_back(&mut tx, Kind::Model, model, admin)
        .await
        .unwrap()
        .expect("was out");
    tx.commit().await.unwrap();
    assert_eq!(row.state, HealthState::Healthy);
    assert_eq!(row.back_via, Some(HealthBackVia::Admin));
    assert_eq!(row.back_by, Some(admin));
    assert_eq!((row.soft_failures, row.out_count), (0, 0));
    assert!(row.reason.is_none() && row.out_until.is_none());
    let stored = repo::get(&db.app, Kind::Model, model).await.unwrap();
    assert_eq!(stored, row);
    // Already healthy: nothing to put back.
    assert!(
        repo::put_back(&mut c, Kind::Model, model, admin)
            .await
            .unwrap()
            .is_none()
    );
    // A model without a row: nothing to put back, and the API role cannot insert one.
    let (other, _) = db.model().await;
    assert!(
        repo::put_back(&mut c, Kind::Model, other, admin)
            .await
            .unwrap()
            .is_none()
    );
    let insert = sqlx::query("INSERT INTO llm_model_health (model_id) VALUES ($1)")
        .bind(other)
        .execute(&mut *c)
        .await;
    assert!(insert.is_err(), "scanner_app inserted a health row");
    drop(c);
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn putting_a_connector_back_leaves_its_models_rows() {
    let db = db_or_skip!();
    let (model, connector) = db.model().await;
    let admin = db.admin().await;
    for _ in 0..3 {
        repo::record(
            &db.worker,
            Kind::Model,
            model,
            Signal::Soft,
            Some(&reason(LlmErrorClass::Timeout, None)),
            None,
        )
        .await
        .unwrap();
    }
    repo::record(
        &db.worker,
        Kind::Connector,
        connector,
        Signal::HardConnector,
        Some(&reason(LlmErrorClass::Auth, Some(401))),
        None,
    )
    .await
    .unwrap();
    let snap = repo::snapshot(&db.app).await.unwrap();
    assert!(snap.is_out_hard(model, connector));
    let mut c = db.app.acquire().await.unwrap();
    repo::put_back(&mut c, Kind::Connector, connector, admin)
        .await
        .unwrap()
        .expect("was out");
    let snap = repo::snapshot(&db.app).await.unwrap();
    assert!(snap.connector(connector).is_healthy());
    assert_eq!(snap.model(model).state, HealthState::OutSoft);
    assert!(!snap.is_out_hard(model, connector));
    drop(c);
    db.drop_db().await;
}

/// § 34.12: models of an out connector stay `queued` and the job ends; the connector's return
/// by a successful trial must start the job again, or those models wait forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connector_back_by_trial_resumes_the_evaluation_queue() {
    let db = db_or_skip!();
    let (model, connector) = db.model().await;
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'queued', evaluation_requested_at = now(), \
         evaluation_ceiling_micros = 500000 WHERE id = $1",
    )
    .bind(model)
    .execute(&db.pool)
    .await
    .unwrap();
    repo::record(
        &db.worker,
        Kind::Connector,
        connector,
        Signal::HardConnector,
        Some(&reason(LlmErrorClass::InsufficientCredit, Some(402))),
        None,
    )
    .await
    .unwrap()
    .expect("out");
    let jobs = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM jobs WHERE kind = 'llm.evaluate' AND status = 'queued'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap()
    };
    assert_eq!(jobs().await, 0);
    db.expire(Kind::Connector, connector).await;
    let token = repo::claim_trial(&db.worker, Kind::Connector, connector)
        .await
        .unwrap()
        .expect("claimed");
    repo::record(
        &db.worker,
        Kind::Connector,
        connector,
        Signal::Answered,
        None,
        Some(token),
    )
    .await
    .unwrap()
    .expect("back");
    assert_eq!(jobs().await, 1, "the evaluation queue was not resumed");
    db.drop_db().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_model_events_are_written_once_per_episode_and_at_most_200() {
    let db = db_or_skip!();
    let (model, _) = db.model().await;
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ('app', 'app', 'https://github.com/acme/app') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let scan = {
        let mut c = db.pool.acquire().await.unwrap();
        let s = app_core::repo::settings::effective(&mut c, project)
            .await
            .unwrap();
        let new = NewScan::full(
            project,
            app_core::domain::ScanTrigger::Manual,
            None,
            None,
            None,
            &s,
        );
        scans_repo::create(&mut c, &new).await.unwrap().id
    };
    let episode = time::OffsetDateTime::now_utc();
    let ev = |episode| NewModelEvent {
        agent_group: api_types::llm::AgentGroup::Hunters,
        kind: api_types::scans::ModelSwitchKind::GroupExhausted,
        from_model_id: Some(model),
        from_model_name: Some("m".into()),
        from_role: Some(api_types::llm::ModelRole::Primary),
        to_model_id: None,
        to_model_name: None,
        to_role: None,
        error_class: Some(LlmErrorClass::InsufficientCredit),
        http_status: Some(402),
        cause: Some(api_types::llm::HealthCause::Connector),
        out_until: None,
        episode,
    };
    assert!(
        scans_repo::insert_model_event(&db.worker, scan, &ev(episode))
            .await
            .unwrap()
    );
    assert!(
        !scans_repo::insert_model_event(&db.worker, scan, &ev(episode))
            .await
            .unwrap(),
        "the same episode is written once"
    );
    let mut set = tokio::task::JoinSet::new();
    for i in 1..=210 {
        let pool = db.worker.clone();
        let e = ev(episode + time::Duration::seconds(i));
        set.spawn(async move {
            scans_repo::insert_model_event(&pool, scan, &e)
                .await
                .unwrap()
        });
    }
    while set.join_next().await.is_some() {}
    let events = scans_repo::model_events(&db.app, scan).await.unwrap();
    assert_eq!(events.len(), 200);
    // The refusal derived from the events (§ 34.8): the connector, class only.
    let (refused, unreachable) = scans_repo::exhaustion_of(&events);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].error_class, LlmErrorClass::InsufficientCredit);
    assert_eq!(refused[0].model_id, None);
    assert!(unreachable.is_empty());
    db.drop_db().await;
}
