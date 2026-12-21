//! The database half of provider refusals (`docs/design/stage2.md` § 33, ADR 0047, migration
//! `20261221000015`): a failed call stores its error class, HTTP status and sanitised message and
//! reads them back; a successful call cannot carry them; `llm_refused` is a partial reason of
//! scans, probe runs and profile runs; a probe result `not_run` always names its class and scores
//! 0. The calls are committed (to read them back through the pool); the rest runs inside a
//! rolled-back transaction, each refused statement in its own savepoint. Needs
//! `TEST_DATABASE_URL`.

use app_core::domain::{AgentGroup, CostSource, LlmCallOutcome, LlmCallPurpose, LlmErrorClass};
use app_core::repo::scans::{self, NewLlmCall};
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn call(scan_id: Uuid, outcome: LlmCallOutcome) -> NewLlmCall {
    NewLlmCall {
        scan_id: Some(scan_id),
        task_id: None,
        purpose: LlmCallPurpose::Scan,
        run_id: None,
        project_id: None,
        agent_group: AgentGroup::Hunters,
        connector_id: Some(Uuid::from_u128(7)),
        model_id: Some(Uuid::from_u128(8)),
        model_name: "vendor/model".into(),
        prompt_id: "hunt.injection".into(),
        prompt_version: "1.0".into(),
        prompt_hash: H64.into(),
        attempt: 1,
        outcome,
        error_class: None,
        http_status: None,
        error_message: None,
        input_tokens: None,
        output_tokens: None,
        cache_read_tokens: None,
        cache_write_tokens: None,
        cost_micros: 0,
        cost_source: CostSource::Computed,
        temperature_applied: false,
        seed_applied: false,
        latency_ms: 90,
        chain_position: None,
        trial: false,
    }
}

/// Runs `sql` in a savepoint; `Err(constraint)` when the database refuses it.
async fn try_exec(tx: &mut PgConnection, sql: &str, id: Uuid) -> Result<(), String> {
    let mut sp = tx.begin().await.unwrap();
    match sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .execute(&mut *sp)
        .await
    {
        Ok(_) => {
            sp.commit().await.unwrap();
            Ok(())
        }
        Err(e) => {
            let name = app_core::error::constraint_name(&e)
                .unwrap_or("?")
                .to_owned();
            sp.rollback().await.unwrap();
            Err(name)
        }
    }
}

async fn try_record(tx: &mut PgConnection, c: &NewLlmCall) -> Result<i64, String> {
    let mut sp = tx.begin().await.unwrap();
    match scans::record_call(&mut sp, c).await {
        Ok(id) => {
            sp.commit().await.unwrap();
            Ok(id)
        }
        Err(e) => {
            sp.rollback().await.unwrap();
            Err(format!("{e:?}"))
        }
    }
}

#[tokio::test]
async fn failed_calls_keep_their_class_and_refusals_are_typed() {
    let Some(url) = app_core::db::test_database_url() else {
        return;
    };
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    let mut tx = pool.begin().await.unwrap();
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         SELECT s, s, 'https://github.com/acme/p' \
           FROM (SELECT 'refusal-' || substr(gen_random_uuid()::text, 1, 8) AS s) x RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'full', 'manual', 'main', 'running', 1000) RETURNING id",
    )
    .bind(project)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // A refused call: class, status and message stored and read back.
    let mut failed = call(scan, LlmCallOutcome::Error);
    failed.error_class = Some(LlmErrorClass::InsufficientCredit);
    failed.http_status = Some(402);
    failed.error_message = Some("Insufficient credits. Add more at [redacted]".into());
    try_record(&mut tx, &failed).await.expect("failed call");
    // A rate-limited attempt is a failure too.
    let mut limited = call(scan, LlmCallOutcome::RetryableError);
    limited.error_class = Some(LlmErrorClass::RateLimited);
    limited.http_status = Some(429);
    try_record(&mut tx, &limited).await.expect("retryable call");
    // Calls recorded before classes existed stay valid.
    try_record(&mut tx, &call(scan, LlmCallOutcome::Error))
        .await
        .expect("unclassified failure");

    // A successful call cannot carry error details; details need a class.
    let mut ok = call(scan, LlmCallOutcome::Ok);
    ok.error_class = Some(LlmErrorClass::Other);
    assert!(
        try_record(&mut tx, &ok)
            .await
            .unwrap_err()
            .contains("llm_calls_error_only_on_failure")
    );
    let mut no_class = call(scan, LlmCallOutcome::Error);
    no_class.http_status = Some(500);
    assert!(
        try_record(&mut tx, &no_class)
            .await
            .unwrap_err()
            .contains("llm_calls_error_details_need_class")
    );
    let mut bad_status = failed.clone();
    bad_status.http_status = Some(42);
    assert!(
        try_record(&mut tx, &bad_status)
            .await
            .unwrap_err()
            .contains("llm_calls_http_status_check")
    );
    tx.commit().await.unwrap();

    let rows = scans::list_calls(&pool, scan, None, 10).await.unwrap();
    assert_eq!(rows.len(), 3);
    let refused = rows
        .iter()
        .find(|r| r.call.http_status == Some(402))
        .expect("refused call");
    assert_eq!(
        refused.call.error_class,
        Some(LlmErrorClass::InsufficientCredit)
    );
    assert_eq!(
        refused.call.error_message.as_deref(),
        Some("Insufficient credits. Add more at [redacted]")
    );
    assert!(rows.iter().any(|r| r.call.error_class.is_none()));

    let mut tx = pool.begin().await.unwrap();
    // `llm_refused` is a partial reason of scans, probe runs and profile runs.
    try_exec(
        &mut tx,
        "UPDATE scans SET status = 'partial', partial_reasons = ARRAY['llm_refused'] WHERE id = $1",
        scan,
    )
    .await
    .expect("scan partial reason");
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_probe_runs (model_ids, groups, probe_version, cost_ceiling_micros) \
         VALUES (ARRAY[gen_random_uuid()], ARRAY['hunters'], 1, 1000) RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    try_exec(
        &mut tx,
        "UPDATE llm_probe_runs SET status = 'partial', partial_reasons = ARRAY['llm_refused'] \
         WHERE id = $1",
        run,
    )
    .await
    .expect("probe partial reason");

    // A probe result `not_run` names its class and scores 0; other outcomes carry no class.
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) VALUES ('c', 'openai_compat', \
           'https://example.test/v1') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let model: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed) VALUES ($1, 'm', 'm', 8192, 1024, true, true, true, false) RETURNING id",
    )
    .bind(connector)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let insert = |task: &str, outcome: &str, score: i16, class: Option<&str>| {
        format!(
            "INSERT INTO llm_probe_results (run_id, model_id, agent_group, task_id, outcome, \
               score, error_class) VALUES ($1, '{model}', 'hunters', '{task}', '{outcome}', \
               {score}, {})",
            class.map_or("NULL".to_owned(), |c| format!("'{c}'"))
        )
    };
    try_exec(
        &mut tx,
        &insert("schema", "not_run", 0, Some("insufficient_credit")),
        run,
    )
    .await
    .expect("not_run with class");
    assert_eq!(
        try_exec(&mut tx, &insert("tool_read", "not_run", 0, None), run).await,
        Err("llm_probe_results_not_run_class".into())
    );
    assert_eq!(
        try_exec(
            &mut tx,
            &insert("clean_ts", "passed", 90, Some("auth")),
            run
        )
        .await,
        Err("llm_probe_results_not_run_class".into())
    );
    assert_eq!(
        try_exec(
            &mut tx,
            &insert("flaw_sqli_ts", "not_run", 40, Some("auth")),
            run
        )
        .await,
        Err("llm_probe_results_not_run_score".into())
    );
    tx.rollback().await.unwrap();
    // The committed project, scan and calls stay (llm_calls is append-only); the slug is random,
    // so the test can run again on the same database.
}
