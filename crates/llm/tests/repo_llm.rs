//! Repository tests for `llm_connectors`, `llm_models` and `agent_group_configs` (WP2) against
//! a throwaway PostgreSQL:
//!
//! ```sh
//! TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/css cargo test -p llm --test repo_llm
//! ```
//!
//! Without `TEST_DATABASE_URL` every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1`
//! or `CI=true`). Tests share the database and use unique names.

use api_types::llm::{
    AgentGroup, ConnectorTestStatus, DecisionEngine, LlmConnectorKind, PriceSource,
};
use api_types::{ErrorCode, GlobalRole, Locale};
use app_core::AppError;
use app_core::crypto::Keyring;
use app_core::repo::agent_configs::{self, AgentGroupConfigInput};
use app_core::repo::llm_connectors::{self, LlmConnectorPatch, NewLlmConnector};
use app_core::repo::llm_models::{self, LlmModelPatch, NewLlmModel, Prices};
use app_core::repo::projects::{self, NewProject};
use app_core::repo::users::{self, NewUser};
use app_core::secrets::{self, SecretPurpose};
use serde_json::json;
use sqlx::{Connection, PgPool};
use uuid::Uuid;

async fn pool() -> Option<PgPool> {
    let url = app_core::db::test_database_url()?;
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    Some(pool)
}

/// Same fixed test key as `crates/core/tests/repo.rs` (the db re-encryption test rewraps every
/// secret in a shared database).
fn keyring() -> Keyring {
    Keyring::new(
        "repo-test",
        "HefBh4+gAlRmTE7/uT//JCS8q3O4c98MiuhKoSSTOkA=",
        &[],
    )
    .unwrap()
}

fn uniq() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_string()
}

async fn user(pool: &PgPool) -> Uuid {
    let u = uniq();
    let mut conn = pool.acquire().await.unwrap();
    users::insert(
        &mut conn,
        &NewUser {
            username: format!("wp2{u}"),
            display_name: format!("WP2 {u}"),
            email: None,
            role: GlobalRole::Admin,
            locale: Locale::En,
            is_bootstrap_admin: false,
            password_change_required: false,
        },
    )
    .await
    .unwrap()
    .id
}

async fn project(pool: &PgPool, by: Uuid) -> Uuid {
    let u = uniq();
    let mut conn = pool.acquire().await.unwrap();
    projects::insert(
        &mut conn,
        &NewProject {
            slug: format!("wp2-{u}"),
            name: format!("WP2 {u}"),
            description: String::new(),
            repo_url: format!("https://github.com/example/{u}"),
            default_branch: "main".into(),
            stage_url: None,
            output_language: "en".into(),
            github_credential_id: None,
            created_by: by,
        },
    )
    .await
    .unwrap()
    .id
}

fn new_connector(name: &str, by: Uuid) -> NewLlmConnector {
    NewLlmConnector {
        name: name.into(),
        kind: LlmConnectorKind::OpenaiCompat,
        base_url: "https://openrouter.ai/api/v1".into(),
        key_secret_id: None,
        key_hint: None,
        allow_private_network: false,
        systemone_path: None,
        anthropic_version: None,
        timeout_secs: 600,
        max_concurrency: 4,
        max_models: None,
        enabled: true,
        created_by: by,
    }
}

fn new_model(connector_id: Uuid, name: &str) -> NewLlmModel {
    NewLlmModel {
        connector_id,
        model_name: name.into(),
        display_name: format!("Model {name}"),
        context_tokens: 200_000,
        max_output_tokens: 16_000,
        supports_tools: true,
        supports_json_schema: true,
        supports_sampling_params: false,
        supports_seed: false,
        prices: Prices::default(),
        enabled: true,
        weights_digest: None,
    }
}

fn input(
    project: Option<Uuid>,
    group: AgentGroup,
    models: Vec<Uuid>,
    by: Uuid,
) -> AgentGroupConfigInput {
    AgentGroupConfigInput {
        project_id: project,
        agent_group: group,
        primary_model_id: models[0],
        backup_model_ids: models[1..].to_vec(),
        ensemble_models: vec![],
        max_iterations: 20,
        max_output_tokens: None,
        decision_engine: None,
        updated_by: by,
    }
}

/// `llm_connectors::delete` as an admin would call it; `true` when the row was deleted.
async fn delete_connector(conn: &mut sqlx::PgConnection, id: Uuid) -> app_core::AppResult<bool> {
    llm_connectors::delete(
        conn,
        &app_core::RequestContext::default(),
        id,
        &app_core::audit::Actor::system(),
    )
    .await
    .map(|r| r.is_some())
}

/// `llm_models::delete` as an admin would call it; `true` when the row was deleted.
async fn delete_model(conn: &mut sqlx::PgConnection, id: Uuid) -> app_core::AppResult<bool> {
    llm_models::delete(
        conn,
        &app_core::RequestContext::default(),
        id,
        &app_core::audit::Actor::system(),
    )
    .await
    .map(|r| r.is_some())
}

#[tokio::test]
async fn connector_lifecycle_with_key_and_test_result() {
    let Some(pool) = pool().await else { return };
    let by = user(&pool).await;
    let name = format!("Conn {}", uniq());
    let mut conn = pool.acquire().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    let secret = secrets::create(&mut tx, &keyring(), SecretPurpose::LlmApiKey, b"sk-fake")
        .await
        .unwrap();
    let mut n = new_connector(&name, by);
    n.key_secret_id = Some(secret);
    n.key_hint = Some("fake".into());
    let c = llm_connectors::insert(&mut tx, &n).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(c.kind, LlmConnectorKind::OpenaiCompat);
    assert_eq!(c.last_test_status, ConnectorTestStatus::Untested);
    assert_eq!(c.model_count, 0);

    // duplicate name (case-insensitive)
    let e = llm_connectors::insert(&mut conn, &new_connector(&name.to_uppercase(), by))
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ValidationFailed);

    llm_models::insert(&mut conn, &new_model(c.id, "m1"))
        .await
        .unwrap();
    let got = llm_connectors::get(&pool, c.id).await.unwrap().unwrap();
    assert_eq!(got.model_count, 1);
    assert!(
        llm_connectors::list(&pool)
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == c.id)
    );

    // URL change clearing the key: the trigger deletes the old secret
    let changed = llm_connectors::update(
        &mut conn,
        c.id,
        &LlmConnectorPatch {
            base_url: Some("https://api.openai.com/v1".into()),
            key: Some(None),
            timeout_secs: Some(120),
            ..LlmConnectorPatch::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(changed.before.key_secret_id, Some(secret));
    assert_eq!(changed.after.key_secret_id, None);
    assert_eq!(changed.after.key_hint, None);
    assert_eq!(changed.after.timeout_secs, 120);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets WHERE id = $1")
        .bind(secret)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    // empty patch: unchanged
    let same = llm_connectors::update(&mut conn, c.id, &LlmConnectorPatch::default())
        .await
        .unwrap();
    assert_eq!(same.before, same.after);

    llm_connectors::record_test(
        &mut conn,
        c.id,
        ConnectorTestStatus::Ok,
        &json!({"latency_ms": 12}),
    )
    .await
    .unwrap();
    let got = llm_connectors::get(&pool, c.id).await.unwrap().unwrap();
    assert_eq!(got.last_test_status, ConnectorTestStatus::Ok);
    assert!(got.last_tested_at.is_some());

    assert!(matches!(
        llm_connectors::update(&mut conn, Uuid::new_v4(), &LlmConnectorPatch::default()).await,
        Err(e) if e.code() == ErrorCode::NotFound
    ));
    assert!(delete_connector(&mut conn, c.id).await.unwrap());
    assert!(!delete_connector(&mut conn, c.id).await.unwrap());
    assert!(llm_connectors::get(&pool, c.id).await.unwrap().is_none());
    assert!(
        llm_connectors::record_test(&mut conn, c.id, ConnectorTestStatus::Ok, &json!({}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn model_lifecycle_prices_and_ordering() {
    let Some(pool) = pool().await else { return };
    let by = user(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    let c = llm_connectors::insert(&mut conn, &new_connector(&format!("C {}", uniq()), by))
        .await
        .unwrap();
    let a = llm_models::insert(&mut conn, &new_model(c.id, "a"))
        .await
        .unwrap();
    let mut priced = new_model(c.id, "b");
    priced.prices = Prices {
        input: Some(3_000_000),
        output: Some(15_000_000),
        cache_read: None,
        cache_write: None,
    };
    let b = llm_models::insert(&mut conn, &priced).await.unwrap();
    assert_eq!(a.price_updated_at, None);
    assert!(b.price_updated_at.is_some());
    assert_eq!(b.price_source, PriceSource::Manual);

    let e = llm_models::insert(&mut conn, &new_model(c.id, "a"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ValidationFailed);
    let e = llm_models::insert(&mut conn, &new_model(Uuid::new_v4(), "z"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);

    let many = llm_models::get_many(&pool, &[b.id, Uuid::new_v4(), a.id])
        .await
        .unwrap();
    assert_eq!(
        many.iter().map(|m| m.id).collect::<Vec<_>>(),
        vec![b.id, a.id]
    );
    assert!(llm_models::get_many(&pool, &[]).await.unwrap().is_empty());
    assert_eq!(
        llm_models::list_for_connector(&pool, c.id)
            .await
            .unwrap()
            .len(),
        2
    );

    llm_models::set_prices(
        &mut conn,
        a.id,
        Prices {
            input: Some(1),
            output: Some(2),
            cache_read: Some(0),
            cache_write: None,
        },
        PriceSource::Openrouter,
    )
    .await
    .unwrap();
    let got = llm_models::get(&pool, a.id).await.unwrap().unwrap();
    assert_eq!(got.price_source, PriceSource::Openrouter);
    assert_eq!(got.prices.output, Some(2));

    // a manual price change makes the source manual again
    let ch = llm_models::update(
        &mut conn,
        a.id,
        &LlmModelPatch {
            price_input: Some(Some(5)),
            display_name: Some("A".into()),
            ..LlmModelPatch::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ch.before.prices.input, Some(1));
    assert_eq!(ch.after.prices.input, Some(5));
    assert_eq!(ch.after.price_source, PriceSource::Manual);
    assert_eq!(ch.after.display_name, "A");
    let ch = llm_models::update(
        &mut conn,
        a.id,
        &LlmModelPatch {
            enabled: Some(false),
            ..LlmModelPatch::default()
        },
    )
    .await
    .unwrap();
    assert!(!ch.after.enabled);
    assert_eq!(ch.after.price_source, PriceSource::Manual);

    assert!(delete_model(&mut conn, a.id).await.unwrap());
    assert!(!delete_model(&mut conn, a.id).await.unwrap());
    // cascade with the connector
    assert!(delete_connector(&mut conn, c.id).await.unwrap());
    assert!(llm_models::get(&pool, b.id).await.unwrap().is_none());
}

#[tokio::test]
async fn group_configs_resolve_and_protect_their_models() {
    let Some(pool) = pool().await else { return };
    let by = user(&pool).await;
    let p = project(&pool, by).await;
    let mut conn = pool.acquire().await.unwrap();
    let c = llm_connectors::insert(&mut conn, &new_connector(&format!("C {}", uniq()), by))
        .await
        .unwrap();
    let m1 = llm_models::insert(&mut conn, &new_model(c.id, "m1"))
        .await
        .unwrap();
    let m2 = llm_models::insert(&mut conn, &new_model(c.id, "m2"))
        .await
        .unwrap();

    // a project override for hunters with an ensemble, and for decision with an engine
    let mut hunters = input(Some(p), AgentGroup::Hunters, vec![m1.id, m2.id], by);
    hunters.ensemble_models = vec![m2.id];
    let (before, stored) = agent_configs::upsert(&mut conn, &hunters).await.unwrap();
    assert!(before.is_none());
    assert_eq!(stored.chain(), vec![m1.id, m2.id], "order kept");
    let mut decision = input(Some(p), AgentGroup::Decision, vec![m1.id], by);
    decision.decision_engine = Some(DecisionEngine::StructuredLlm);
    agent_configs::upsert(&mut conn, &decision).await.unwrap();

    // replace keeps the row id and returns the previous row
    let (before, again) = agent_configs::upsert(
        &mut conn,
        &input(Some(p), AgentGroup::Hunters, vec![m2.id], by),
    )
    .await
    .unwrap();
    assert_eq!(before.unwrap().chain(), vec![m1.id, m2.id]);
    assert_eq!(again.id, stored.id);
    assert_eq!(again.chain(), vec![m2.id]);

    let list = agent_configs::list_for_project(&pool, p).await.unwrap();
    assert_eq!(
        list.iter().map(|r| r.agent_group).collect::<Vec<_>>(),
        vec![AgentGroup::Hunters, AgentGroup::Decision]
    );
    let resolved = agent_configs::resolve(&pool, p).await.unwrap();
    let h = resolved
        .iter()
        .find(|r| r.agent_group == AgentGroup::Hunters)
        .unwrap();
    assert_eq!(h.project_id, Some(p), "the override wins");

    // unknown model ids are refused
    let e = agent_configs::upsert(
        &mut conn,
        &input(Some(p), AgentGroup::Critic, vec![Uuid::new_v4()], by),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&e, AppError::Client { fields, .. } if fields[0].field == "primary_model_id"),
        "{e:?}"
    );

    // models used by a project override, and their connector, cannot be deleted (§ 34.29.4)
    let e = delete_model(&mut conn, m2.id).await.unwrap_err();
    assert_eq!(e.code(), ErrorCode::Conflict);
    let e = delete_connector(&mut conn, c.id).await.unwrap_err();
    assert_eq!(e.code(), ErrorCode::Conflict);

    assert!(
        agent_configs::delete_override(&mut conn, p, AgentGroup::Hunters)
            .await
            .unwrap()
    );
    assert!(
        !agent_configs::delete_override(&mut conn, p, AgentGroup::Hunters)
            .await
            .unwrap()
    );
    assert!(
        agent_configs::delete_override(&mut conn, p, AgentGroup::Decision)
            .await
            .unwrap()
    );
    assert!(delete_model(&mut conn, m2.id).await.unwrap());
    assert!(delete_connector(&mut conn, c.id).await.unwrap());
}

#[tokio::test]
async fn global_rows_are_the_fallback_of_resolution() {
    let Some(pool) = pool().await else { return };
    let by = user(&pool).await;
    let p = project(&pool, by).await;
    let mut conn = pool.acquire().await.unwrap();
    let c = llm_connectors::insert(&mut conn, &new_connector(&format!("C {}", uniq()), by))
        .await
        .unwrap();
    let m = llm_models::insert(&mut conn, &new_model(c.id, "g"))
        .await
        .unwrap();
    // Inside a transaction that is rolled back, so the shared database keeps no global row.
    let mut tx = conn.begin().await.unwrap();
    let (_, global) = agent_configs::upsert(
        &mut tx,
        &input(None, AgentGroup::TestWriter, vec![m.id], by),
    )
    .await
    .unwrap();
    assert_eq!(global.project_id, None);
    let seen: Vec<(Option<Uuid>, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (agent_group) project_id, agent_group FROM agent_group_configs
          WHERE (project_id = $1 OR project_id IS NULL) AND agent_group = 'test_writer'
          ORDER BY agent_group, project_id NULLS LAST",
    )
    .bind(p)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(seen, vec![(None, "test_writer".to_owned())]);
    let (_, over) = agent_configs::upsert(
        &mut tx,
        &input(Some(p), AgentGroup::TestWriter, vec![m.id], by),
    )
    .await
    .unwrap();
    assert_eq!(over.project_id, Some(p));
    tx.rollback().await.unwrap();
    // resolve() over the pool: no override any more for this project
    assert!(
        agent_configs::resolve(&pool, p)
            .await
            .unwrap()
            .iter()
            .all(|r| r.project_id != Some(p))
    );
    assert!(agent_configs::list_global(&pool).await.is_ok());
    assert!(delete_connector(&mut conn, c.id).await.unwrap());
}

#[tokio::test]
async fn concurrent_config_and_model_deletion_never_leave_a_dangling_id() {
    let Some(pool) = pool().await else { return };
    let by = user(&pool).await;
    for _ in 0..10 {
        let p = project(&pool, by).await;
        let mut conn = pool.acquire().await.unwrap();
        let c = llm_connectors::insert(&mut conn, &new_connector(&format!("C {}", uniq()), by))
            .await
            .unwrap();
        let m = llm_models::insert(&mut conn, &new_model(c.id, "x"))
            .await
            .unwrap();
        drop(conn);
        let (pa, pb) = (pool.clone(), pool.clone());
        let mid = m.id;
        let up = tokio::spawn(async move {
            let mut conn = pa.acquire().await.unwrap();
            agent_configs::upsert(
                &mut conn,
                &input(Some(p), AgentGroup::Critic, vec![mid], by),
            )
            .await
        });
        let del = tokio::spawn(async move {
            let mut conn = pb.acquire().await.unwrap();
            delete_model(&mut conn, mid).await
        });
        let (up, del) = (up.await.unwrap(), del.await.unwrap());
        // exactly one side wins
        match (&up, &del) {
            (Ok(_), Err(e)) => assert_eq!(e.code(), ErrorCode::Conflict),
            (Err(e), Ok(true)) => assert_eq!(e.code(), ErrorCode::ValidationFailed),
            other => panic!("{other:?}"),
        }
        let dangling: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agent_group_configs g
              WHERE g.project_id = $1
                AND EXISTS (SELECT 1 FROM unnest(g.ensemble_models || g.primary_model_id) AS u(model_id)
                             WHERE NOT EXISTS (SELECT 1 FROM llm_models m WHERE m.id = u.model_id))",
        )
        .bind(p)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(dangling, 0);
        let mut conn = pool.acquire().await.unwrap();
        agent_configs::delete_override(&mut conn, p, AgentGroup::Critic)
            .await
            .unwrap();
        delete_connector(&mut conn, c.id).await.unwrap();
    }
}

/// OpenRouter serves System One at `/api/v1/systemone` (migration 20261220000009 replaced the
/// earlier `/api/v1/decisions` in the CHECK; design § 29.1, item 20).
#[tokio::test]
async fn systemone_paths_follow_the_provider_documentation() {
    let Some(pool) = pool().await else {
        println!("SKIPPED: TEST_DATABASE_URL not set");
        return;
    };
    let by = user(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    for (path, accepted) in [
        ("/api/v1/systemone", true),
        ("/v1/systemone", true),
        ("/api/v1/decisions", false),
    ] {
        let mut n = new_connector(&format!("so-{}", uniq()), by);
        n.kind = LlmConnectorKind::Systemone;
        n.systemone_path = Some(path.into());
        let r = llm_connectors::insert(&mut conn, &n).await;
        assert_eq!(r.is_ok(), accepted, "{path}: {r:?}");
    }
}
