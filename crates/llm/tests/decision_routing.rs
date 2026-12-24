//! Decision models are recognised and routed per model (`docs/design/stage2.md` § 18, § 34.14,
//! correction of 2026-12-21): a decision model on an `openai_compat` connector (OpenRouter's
//! `typesafe/jev-1.16`) or an `ollama` connector is called on the provider's decision endpoint,
//! never on chat; asked as a chat model it is refused before any HTTP call. The scan's decision
//! layer and the proposal referee resolve their model through [`llm::ConnectorHandle::resolve`]
//! and ask it through [`llm::LlmClient::decide`], which is what these tests drive.
//!
//! No real provider: a local fake server, reached as `openrouter.ai` through a scripted name
//! lookup so the connector is OpenRouter-flavoured.

mod common;

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use api_types::llm::{AgentGroup, LlmConnectorKind, ParamSources, PriceSource};
use app_core::domain::EvaluationStatus;
use app_core::repo::llm_models::{EvaluationRow, LlmModelRow, Prices};
use common::*;
use llm::budget::InMemoryBudget;
use llm::{
    ApiKey, CallContext, ConnectorHandle, DecisionQuestion, DecisionRequest, LlmClient, LlmError,
    Lookup, ModelHandle, StackAddresses,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Every name resolves to the loopback address of the fake server.
struct Loopback;

impl Lookup for Loopback {
    fn lookup(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
        Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
    }
}

/// A connector of `kind` whose base names `host` but reaches `server`.
fn connector(
    kind: LlmConnectorKind,
    server: &FakeServer,
    host: &str,
    path: &str,
) -> ConnectorHandle {
    let base = format!("http://{host}:{}{path}", server.addr.port());
    let mut cfg = config(kind, &base);
    cfg.systemone_path = None;
    ConnectorHandle::with_lookup(
        cfg,
        Some(ApiKey::new(KEY)),
        StackAddresses::default(),
        Arc::new(Loopback),
    )
    .unwrap()
}

fn row(h: &ConnectorHandle, name: &str, marked: bool) -> LlmModelRow {
    let now = time::OffsetDateTime::now_utc();
    LlmModelRow {
        id: Uuid::new_v4(),
        connector_id: h.config().id,
        model_name: name.into(),
        display_name: name.into(),
        context_tokens: 32_768,
        max_output_tokens: Some(16),
        supports_tools: false,
        supports_json_schema: false,
        supports_sampling_params: false,
        supports_seed: false,
        prices: Prices {
            input: Some(21_000),
            output: Some(0),
            cache_read: None,
            cache_write: None,
        },
        price_source: PriceSource::Openrouter,
        price_updated_at: None,
        price_as_of: None,
        param_sources: ParamSources::default(),
        catalogue: None,
        family: None,
        tier: None,
        enabled: true,
        weights_digest: None,
        marked_decision: marked,
        provider_decision: false,
        evaluation: EvaluationRow {
            status: EvaluationStatus::NotEvaluated,
            ..EvaluationRow::default()
        },
        created_at: now,
        updated_at: now,
    }
}

fn question() -> DecisionRequest {
    DecisionRequest {
        state: "<unit>fn handler(req) { db.query(req.q) }</unit>".into(),
        questions: vec![DecisionQuestion {
            name: "reach".into(),
            kind: "noul".into(),
            text: "Does attacker-controlled input reach this unit?".into(),
        }],
    }
}

fn answer() -> serde_json::Value {
    json!({"id": "gen-1", "model": "typesafe/jev-1.16",
           "answers": {"reach": {"type": "noul", "noul": 0.93, "confidence": 0.7}},
           "usage": {"input_tokens": 40, "output_tokens": 0, "cost": 0.00000084}})
}

fn client(group: AgentGroup, models: Vec<llm::ResolvedModel>) -> LlmClient {
    LlmClient::new(
        vec![common::group(group, models, vec![])],
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
}

/// The owner's model: an `openai_compat` OpenRouter connector, recognised by the catalogue, is
/// called on `POST /api/v1/decisions`, the way the scan's decision layer asks it.
#[tokio::test]
async fn an_openrouter_decision_model_is_asked_on_the_decisions_endpoint() {
    let server = FakeServer::start(vec![Answer::json(200, answer())]).await;
    let h = connector(
        LlmConnectorKind::OpenaiCompat,
        &server,
        "openrouter.ai",
        "/api/v1",
    );
    let m = row(&h, "typesafe/jev-1.16", false);
    let resolved = h.resolve(&m).unwrap();
    assert!(matches!(resolved.handle, ModelHandle::Decision(_)));
    let (resp, _) = client(AgentGroup::Decision, vec![resolved])
        .decide(question(), prompt())
        .await
        .unwrap();
    assert_eq!(resp.answers, vec![("reach".to_owned(), 0.93)]);
    let seen = server.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path, "/api/v1/decisions");
    assert_eq!(seen[0].headers["authorization"], format!("Bearer {KEY}"));
    assert_eq!(seen[0].body["model"], "typesafe/jev-1.16");
    assert_eq!(seen[0].body["questions"]["reach"]["type"], "noul");
    assert!(seen[0].body["state"].is_string());
}

/// A decision model in a chat chain is refused before any HTTP call, with its own typed error.
#[tokio::test]
async fn a_decision_model_is_never_sent_to_the_chat_endpoint() {
    let server = FakeServer::start(vec![Answer::json(500, json!({}))]).await;
    let h = connector(
        LlmConnectorKind::OpenaiCompat,
        &server,
        "openrouter.ai",
        "/api/v1",
    );
    let resolved = h.resolve(&row(&h, "typesafe/jev-1.16", false)).unwrap();
    let err = client(AgentGroup::Critic, vec![resolved])
        .run(AgentGroup::Critic, request(None))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, LlmError::Exhausted(r) if r.len() == 1),
        "{err:?}"
    );
    assert!(server.requests().is_empty(), "no request at all");
    let f = llm::classify(&LlmError::DecisionModel { status: 0 }).unwrap();
    assert_eq!(f.class, api_types::llm::LlmErrorClass::Other);
}

/// The provider's own refusal of a decision model on chat/completions maps to the typed error
/// (class `bad_request`, harmless for health), never a generic rejection.
#[tokio::test]
async fn the_providers_chat_refusal_of_a_decision_model_is_recognised() {
    let server = FakeServer::start(vec![Answer::json(
        400,
        json!({"error": {"code": 400, "message": "typesafe/jev-1.16 is a decisions model and \
               cannot be used with the chat/completions endpoint. Use the /api/v1/decisions \
               endpoint instead."}}),
    )])
    .await;
    let h = connector(
        LlmConnectorKind::OpenaiCompat,
        &server,
        "openrouter.ai",
        "/api/v1",
    );
    let chat = h.chat_model("typesafe/jev-1.16", caps(false)).unwrap();
    let cx = CallContext {
        scan_id: None,
        task_id: None,
        group: AgentGroup::Critic,
        cancel: CancellationToken::new(),
        repair: false,
    };
    let err = chat.complete(&request(None), &cx).await.unwrap_err();
    assert_eq!(err, LlmError::DecisionModel { status: 400 });
    assert_eq!(
        llm::classify(&err).unwrap().class,
        api_types::llm::LlmErrorClass::BadRequest
    );
}

/// Ollama's decision models (catalogue: `tev1`, `nimble`, `laya`) go to `{host}/v1/systemone`; a model the
/// admin marked on another OpenAI-compatible server goes to `{base}/systemone`.
#[tokio::test]
async fn ollama_and_marked_decision_models_use_systemone() {
    let server = FakeServer::start(vec![Answer::json(200, answer())]).await;
    let ollama = connector(LlmConnectorKind::Ollama, &server, "ollama", "");
    let r = ollama.resolve(&row(&ollama, "tev1:0.8b", false)).unwrap();
    client(AgentGroup::Decision, vec![r])
        .decide(question(), prompt())
        .await
        .unwrap();
    // `laya` (capability `decision` in Ollama's `/api/show`) is in the catalogue as well.
    let r = ollama.resolve(&row(&ollama, "laya:latest", false)).unwrap();
    assert!(matches!(r.handle, ModelHandle::Decision(_)));
    client(AgentGroup::Decision, vec![r])
        .decide(question(), prompt())
        .await
        .unwrap();
    let compat = connector(LlmConnectorKind::OpenaiCompat, &server, "vllm", "/v1");
    // A chat model by name, but the admin marked it.
    let r = compat.resolve(&row(&compat, "my-decider", true)).unwrap();
    assert!(matches!(r.handle, ModelHandle::Decision(_)));
    client(AgentGroup::Decision, vec![r])
        .decide(question(), prompt())
        .await
        .unwrap();
    // An unmarked chat model stays a chat model.
    let chat = compat.resolve(&row(&compat, "my-decider", false)).unwrap();
    assert!(matches!(chat.handle, ModelHandle::Chat(_)));
    let paths: Vec<String> = server.requests().into_iter().map(|s| s.path).collect();
    assert_eq!(paths, ["/v1/systemone"; 3]);
}

/// `"truncated": true` (the provider read only a prefix of the state) fails closed.
#[tokio::test]
async fn a_truncated_state_fails_closed() {
    let mut a = answer();
    a["truncated"] = json!(true);
    let server = FakeServer::start(vec![Answer::json(200, a)]).await;
    let h = connector(
        LlmConnectorKind::OpenaiCompat,
        &server,
        "openrouter.ai",
        "/api/v1",
    );
    let m = h.decision_model("typesafe/jev-1.16").unwrap();
    let cx = CallContext {
        scan_id: None,
        task_id: None,
        group: AgentGroup::Decision,
        cancel: CancellationToken::new(),
        repair: false,
    };
    assert_eq!(
        m.decide(&question(), &cx).await.unwrap_err(),
        LlmError::ContextOverflow
    );
}
