//! The `llm.connector_test` and `llm.import_prices` job bodies against a local fake server.

mod common;

use api_types::llm::{ConnectorTestStatus, LlmConnectorKind};
use app_core::repo::llm_connectors::LlmConnectorRow;
use common::*;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

fn row(kind: LlmConnectorKind, base: &str, private: bool) -> LlmConnectorRow {
    LlmConnectorRow {
        id: Uuid::new_v4(),
        name: "c".into(),
        kind,
        base_url: base.into(),
        key_secret_id: None,
        key_hint: None,
        allow_private_network: private,
        systemone_path: (kind == LlmConnectorKind::Systemone).then(|| "/v1/systemone".into()),
        anthropic_version: (kind == LlmConnectorKind::Anthropic).then(|| "2023-06-01".into()),
        timeout_secs: 10,
        max_concurrency: 2,
        max_models: None,
        last_test_status: ConnectorTestStatus::Untested,
        last_test_details: None,
        last_tested_at: None,
        enabled: true,
        model_count: 0,
        failure_cleared_at: None,
        created_by: None,
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    }
}

#[tokio::test]
async fn connector_test_lists_models_per_kind_and_never_stores_a_body() {
    let cases = [
        (
            LlmConnectorKind::OpenaiCompat,
            "/models",
            json!({"object": "list", "data": [{"id": "gpt-a"}, {"id": "gpt-b"}]}),
        ),
        (
            LlmConnectorKind::Anthropic,
            "/v1/models",
            json!({"data": [{"id": "claude-x", "type": "model"}], "has_more": false}),
        ),
        (
            LlmConnectorKind::Ollama,
            "/api/tags",
            json!({"models": [{"name": "qwen:7b", "model": "qwen:7b"}]}),
        ),
        (
            LlmConnectorKind::Systemone,
            "/api/tags",
            json!({"models": [{"name": "nimble"}]}),
        ),
    ];
    for (kind, path, body) in cases {
        let server = FakeServer::start(vec![Answer::json(200, body)]).await;
        let out = llm::test_connector(&row(kind, &server.base(), true), Some(KEY), &[])
            .await
            .unwrap();
        assert_eq!(out.status, ConnectorTestStatus::Ok, "{kind:?}");
        assert!(
            !out.details["models"].as_array().unwrap().is_empty(),
            "{kind:?}"
        );
        let seen = &server.requests()[0];
        assert_eq!(seen.path, path, "{kind:?}");
        assert_eq!(seen.method, "GET");
        if kind == LlmConnectorKind::Anthropic {
            assert_eq!(seen.headers["x-api-key"], KEY);
            assert_eq!(seen.headers["anthropic-version"], "2023-06-01");
        } else {
            assert_eq!(seen.headers["authorization"], format!("Bearer {KEY}"));
        }
        assert!(!out.details.to_string().contains(KEY));
    }
}

#[tokio::test]
async fn connector_test_failures_are_classified() {
    let server = FakeServer::start(vec![Answer::json(
        401,
        json!({"error": {"message": format!("bad key {KEY}")}}),
    )])
    .await;
    let out = llm::test_connector(
        &row(LlmConnectorKind::OpenaiCompat, &server.base(), true),
        Some(KEY),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(out.status, ConnectorTestStatus::Failed);
    assert_eq!(out.details["error_class"], "unauthorised");
    assert_eq!(out.details["http_status"], 401);
    assert!(!out.details.to_string().contains(KEY));

    // private address without the opt-in: refused by policy, nothing sent
    let base = format!("https://127.0.0.1:{}", server.addr.port());
    let out = llm::test_connector(
        &row(LlmConnectorKind::OpenaiCompat, &base, false),
        None,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(out.details["error_class"], "blocked_by_network_policy");
    // own service address with the opt-in
    let out = llm::test_connector(
        &row(LlmConnectorKind::OpenaiCompat, &server.base(), true),
        None,
        &["127.0.0.1".parse().unwrap()],
    )
    .await
    .unwrap();
    assert_eq!(out.details["error_class"], "blocked_by_network_policy");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn openrouter_prices_are_imported_with_pagination() {
    let server = FakeServer::start(vec![
        Answer::json(200, json!({"data": [
            {"id": "anthropic/claude-x", "context_length": 200000,
             "pricing": {"prompt": "0.000003", "completion": "0.000015", "input_cache_read": "0.0000003", "input_cache_write": "0.00000375", "request": "0"}},
            {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}}],
            "total_count": 3, "links": {"next": "/api/v1/models?offset=2"}})),
        Answer::json(200, json!({"data": [{"id": "meta/llama", "pricing": {"prompt": "0", "completion": "0"}}],
            "total_count": 3, "links": {"next": null}})),
    ])
    .await;
    // the base an openai_compat connector to OpenRouter uses
    let base = format!("{}/api/v1", server.base());
    let prices = llm::import_openrouter_prices(
        &row(LlmConnectorKind::OpenaiCompat, &base, true),
        Some(KEY),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(prices.len(), 3);
    assert_eq!(prices[0].0, "anthropic/claude-x");
    assert_eq!(prices[0].1.input, Some(3_000_000));
    assert_eq!(prices[0].1.output, Some(15_000_000));
    assert_eq!(prices[0].1.cache_read, Some(300_000));
    assert_eq!(prices[0].1.cache_write, Some(3_750_000));
    assert_eq!(prices[1].1.input, None, "no fixed price");
    assert_eq!(prices[2].1.input, Some(0));
    let reqs = server.requests();
    assert_eq!(reqs[0].path, "/api/v1/models");
    assert_eq!(reqs[1].path, "/api/v1/models?offset=2");
}

#[tokio::test]
async fn price_import_does_not_follow_links_to_other_origins() {
    let other = FakeServer::start(vec![Answer::json(200, json!({"data": []}))]).await;
    let server = FakeServer::start(vec![Answer::json(
        200,
        json!({"data": [],
        "links": {"next": format!("{}/api/v1/models?offset=1", other.base())}}),
    )])
    .await;
    let prices = llm::import_openrouter_prices(
        &row(LlmConnectorKind::OpenaiCompat, &server.base(), true),
        None,
        &[],
    )
    .await
    .unwrap();
    assert!(prices.is_empty());
    assert!(other.requests().is_empty());
    assert_eq!(server.requests()[0].path, "/api/v1/models");
}
