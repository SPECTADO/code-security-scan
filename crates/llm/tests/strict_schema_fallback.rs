//! Fallback when a provider refuses a large strict schema (`docs/design/stage2.md` § 35.5,
//! ADR 0053) against local fake servers that answer like the owner's stack did: HTTP 400
//! "The compiled grammar is too large ..." (wrapped by an OpenAI-compatible gateway) on every
//! strict request, 200 on plain ones. The schema is the Critic's real `critic_verdict.v1`.
//! No real provider is called.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use api_types::llm::{AgentGroup, LlmConnectorKind, LlmErrorClass};
use api_types::scans::LlmCallOutcome;
use common::*;
use llm::budget::InMemoryBudget;
use llm::{LlmClient, LlmError, MemoryGate, ResolvedModel};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const CRITIC_SCHEMA: &str = include_str!("../../agents/schemas/critic_verdict.v1.json");

fn critic_schema() -> Value {
    serde_json::from_str(CRITIC_SCHEMA).unwrap()
}

/// The refusal as the gateway in the owner's stack returned it (LiteLLM in front of OpenRouter
/// in front of Anthropic): the provider's text only inside the wrapped message.
fn gateway_refusal() -> Answer {
    let raw = json!({"type": "error", "error": {"type": "invalid_request_error",
        "message": "The compiled grammar is too large, which would cause performance issues. \
                    Simplify your tool schemas or reduce the number of strict tools."}});
    let inner = json!({"error": {"message": "Provider returned error", "code": 400,
        "metadata": {"raw": raw.to_string(), "provider_name": "Anthropic"}}});
    Answer::json(
        400,
        json!({"error": {"message": format!(
            "litellm.BadRequestError: OpenrouterException - {inner}"
        ), "type": null, "param": null, "code": "400"}}),
    )
}

/// Anthropic's own 400 for the same refusal.
fn anthropic_refusal() -> Answer {
    Answer::json(
        400,
        json!({"type": "error", "error": {"type": "invalid_request_error",
            "message": "The compiled grammar is too large, which would cause performance \
                        issues. Simplify your tool schemas or reduce the number of strict tools."}}),
    )
}

fn verdict() -> Value {
    json!({"verdict": "undecided", "undecided_reason": "insufficient_context",
           "note": "the sink is not visible", "exploit_path": null, "controls": [],
           "facts": null, "fixed": null})
}

fn openai_answer(content: &str) -> Answer {
    Answer::json(
        200,
        json!({"id": "c1", "object": "chat.completion", "model": "m",
               "choices": [{"index": 0, "finish_reason": "stop",
                            "message": {"role": "assistant", "content": content}}],
               "usage": {"prompt_tokens": 900, "completion_tokens": 60}}),
    )
}

fn anthropic_answer(content: &str) -> Answer {
    Answer::json(
        200,
        json!({"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
               "content": [{"type": "text", "text": content}], "stop_reason": "end_turn",
               "usage": {"input_tokens": 900, "output_tokens": 60}}),
    )
}

/// Whether an `openai_compat` body asks for provider-side strictness.
fn openai_strict(body: &Value) -> bool {
    body.pointer("/response_format/json_schema/strict") == Some(&json!(true))
}

/// Whether an `anthropic` body asks for provider-side strictness.
fn anthropic_strict(body: &Value) -> bool {
    body.get("output_config").is_some()
        || body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|t| t.iter().any(|t| t.get("strict") == Some(&json!(true))))
}

/// A `tracing` writer into a shared buffer (one global subscriber for this test binary).
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    fn global() -> &'static Captured {
        static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
        CAPTURED.get_or_init(|| {
            let c = Captured::default();
            let w = c.clone();
            let sub = tracing_subscriber::fmt()
                .with_writer(move || w.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .finish();
            tracing::subscriber::set_global_default(sub).expect("one global subscriber");
            c
        })
    }
}

fn critic_client(
    models: Vec<ResolvedModel>,
    recorder: Arc<Recorder>,
    gate: Arc<MemoryGate>,
) -> LlmClient {
    Captured::global();
    LlmClient::new(
        vec![group(AgentGroup::Critic, models, vec![])],
        Arc::new(InMemoryBudget::new(i64::MAX / 4, None)),
        recorder,
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
    .with_health(gate)
}

fn critic_request() -> llm::ChatRequest {
    let mut r = request(Some(critic_schema()));
    r.max_output_tokens = 4000;
    r
}

#[tokio::test]
async fn critic_call_succeeds_through_plain_mode_once_then_remembers() {
    let server = FakeServer::start_fn(|_, body| {
        if openai_strict(body) {
            gateway_refusal()
        } else {
            openai_answer(&verdict().to_string())
        }
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let model_name = format!("anthropic/claude-strict-{}", uuid::Uuid::new_v4().simple());
    let m = resolved(&h, &model_name, caps(true));
    let model_id = m.id;
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = critic_client(vec![m.clone()], recorder.clone(), gate.clone());

    // First call: the strict request is refused, the same model answers in plain mode.
    let out = c.run(AgentGroup::Critic, critic_request()).await.unwrap();
    assert_eq!(out.model_ids, vec![model_id]);
    let seen = server.requests();
    assert_eq!(seen.len(), 2, "one extra request the first time");
    assert!(openai_strict(&seen[0].body));
    let plain = &seen[1].body;
    assert!(!openai_strict(plain));
    assert_eq!(plain["response_format"], json!({"type": "json_object"}));
    let system = plain["messages"][0]["content"].as_str().unwrap();
    assert!(
        system.contains("Output format"),
        "the schema is stated in the prompt"
    );
    assert!(system.contains("\"undecided_reason\""));
    assert_eq!(c.plain_schema_calls(), 1);

    // The refused attempt is recorded as bad_request with the specific reason in its message.
    let calls = recorder.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].outcome, LlmCallOutcome::Error);
    assert_eq!(calls[0].error_class, Some(LlmErrorClass::BadRequest));
    assert_eq!(calls[0].http_status, Some(400));
    let msg = calls[0].error_message.as_deref().unwrap();
    assert!(msg.starts_with("strict schema refused"), "{msg}");
    assert_no_key(&calls[0]);
    assert_eq!(calls[1].outcome, LlmCallOutcome::Ok);

    // Health: neither the refusal nor the fallback counts against the model or connector.
    assert!(gate.model(model_id).is_healthy());
    assert_eq!(gate.model(model_id).soft_failures, 0);
    assert!(gate.connector(h.config().id).is_healthy());

    // Later calls, also from another client of the same process: no strict attempt.
    let c2 = critic_client(vec![m], Arc::new(Recorder::default()), gate.clone());
    c2.run(AgentGroup::Critic, critic_request()).await.unwrap();
    c.run(AgentGroup::Critic, critic_request()).await.unwrap();
    let seen = server.requests();
    assert_eq!(seen.len(), 4, "no extra request afterwards");
    assert!(seen[2..].iter().all(|s| !openai_strict(&s.body)));
    assert_eq!(c2.plain_schema_calls(), 1);

    // One warning line for this (model, schema), without the key.
    let log = Captured::global().text();
    let warnings = log
        .lines()
        .filter(|l| l.contains(&model_name) && l.contains("refused the strict schema"))
        .count();
    assert_eq!(warnings, 1, "{log}");
    assert!(!log.contains(KEY));
    assert!(
        !log.lines()
            .any(|l| l.contains(&model_name) && l.contains("LLM call failed")),
        "no generic failure line for the refusal"
    );
}

#[tokio::test]
async fn a_wrong_answer_in_plain_mode_is_still_rejected_locally() {
    let server = FakeServer::start_fn(|_, body| {
        if openai_strict(body) {
            gateway_refusal()
        } else {
            // Not a verdict: wrong enum value and a missing property.
            openai_answer(r#"{"verdict": "maybe", "note": null}"#)
        }
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = resolved(&h, "claude-plain-wrong", caps(true));
    let model_id = m.id;
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = critic_client(vec![m], recorder.clone(), gate.clone());
    let err = c
        .run(AgentGroup::Critic, critic_request())
        .await
        .unwrap_err();
    assert!(matches!(err, LlmError::SchemaInvalid(_)), "{err:?}");
    // strict (refused), plain, plain repair turn
    let seen = server.requests();
    assert_eq!(seen.len(), 3);
    assert!(seen[1..].iter().all(|s| !openai_strict(&s.body)));
    let outcomes: Vec<_> = recorder.calls().iter().map(|c| c.outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            LlmCallOutcome::Error,
            LlmCallOutcome::SchemaInvalid,
            LlmCallOutcome::SchemaInvalid
        ]
    );
    assert!(gate.model(model_id).is_healthy());
}

#[tokio::test]
async fn anthropic_adapter_drops_output_config_and_strict_tools_in_plain_mode() {
    let server = FakeServer::start_fn(|_, body| {
        if anthropic_strict(body) {
            anthropic_refusal()
        } else {
            anthropic_answer(&verdict().to_string())
        }
    })
    .await;
    let h = handle(LlmConnectorKind::Anthropic, &server);
    let m = resolved(&h, "claude-native", caps(true));
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = critic_client(vec![m], recorder.clone(), gate);
    let mut req = critic_request();
    req.tools.push(llm::ToolDefinition {
        name: "read_file".into(),
        description: "Reads a file.".into(),
        input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"], "additionalProperties": false}),
    });
    c.run(AgentGroup::Critic, req).await.unwrap();
    let seen = server.requests();
    assert_eq!(seen.len(), 2);
    assert!(anthropic_strict(&seen[0].body));
    let plain = &seen[1].body;
    assert!(plain.get("output_config").is_none());
    assert_eq!(plain["tools"][0]["strict"], json!(false));
    assert!(
        plain["system"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Output format")
    );
}

#[tokio::test]
async fn a_refusal_in_plain_mode_too_moves_to_the_next_model() {
    // Refuses whatever is sent.
    let refusing = FakeServer::start_fn(|_, _| gateway_refusal()).await;
    let ok = FakeServer::start_fn(|_, _| openai_answer(&verdict().to_string())).await;
    let h1 = handle(LlmConnectorKind::OpenaiCompat, &refusing);
    let h2 = handle(LlmConnectorKind::OpenaiCompat, &ok);
    let m1 = resolved(&h1, "claude-always-refuses", caps(true));
    let m2 = resolved(&h2, "backup-model", caps(true));
    let (id1, id2) = (m1.id, m2.id);
    let gate = Arc::new(MemoryGate::new());
    let c = critic_client(vec![m1, m2], Arc::new(Recorder::default()), gate.clone());
    let out = c.run(AgentGroup::Critic, critic_request()).await.unwrap();
    assert_eq!(out.model_ids, vec![id2]);
    assert_eq!(
        refusing.requests().len(),
        2,
        "strict once, plain once, no more"
    );
    assert!(
        gate.model(id1).is_healthy(),
        "a refused schema is not a sick model"
    );
}

#[tokio::test]
async fn an_unrelated_bad_request_is_not_a_strict_refusal() {
    let server = FakeServer::start_fn(|_, _| {
        Answer::json(
            400,
            json!({"error": {"message": "Invalid schema for response_format 'output': \
                             'x' is not valid", "type": "invalid_request_error"}}),
        )
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = resolved(&h, "gpt-strict-invalid", caps(true));
    let c = critic_client(
        vec![m],
        Arc::new(Recorder::default()),
        Arc::new(MemoryGate::new()),
    );
    let err = c
        .run(AgentGroup::Critic, critic_request())
        .await
        .unwrap_err();
    assert!(
        matches!(err, LlmError::Rejected { status: 400, .. }),
        "{err:?}"
    );
    assert_eq!(server.requests().len(), 1, "no plain resend");
    assert_eq!(c.plain_schema_calls(), 0);
}

/// Plain mode (ADR 0053, § 35.5): a model without provider-side enforcement wraps its verdict
/// in a sentence and a Markdown fence. The verdict is taken from the wrapping and validated as
/// usual, with no repair turn; an answer that really breaks the schema gets one repair turn
/// that carries the validation errors, and that turn is recorded and costed like any call.
#[tokio::test]
async fn a_wrapped_verdict_in_plain_mode_is_extracted_and_a_broken_one_repaired_once() {
    let wrapped = format!(
        "Here is my verdict:\n\n```json\n{}\n```\n\nThe sink is not reachable from a request.",
        verdict()
    );
    let server = FakeServer::start_fn(move |_, body| {
        if openai_strict(body) {
            gateway_refusal()
        } else {
            openai_answer(&wrapped)
        }
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let model_name = format!("anthropic/claude-wrapped-{}", uuid::Uuid::new_v4().simple());
    let m = resolved(&h, &model_name, caps(true));
    let recorder = Arc::new(Recorder::default());
    let c = critic_client(vec![m], recorder.clone(), Arc::new(MemoryGate::new()));
    let out = c.run(AgentGroup::Critic, critic_request()).await.unwrap();
    assert_eq!(
        llm::validate::output_json(&out.outputs[0]).unwrap(),
        verdict()
    );
    let outcomes: Vec<_> = recorder.calls().iter().map(|c| c.outcome).collect();
    assert_eq!(
        outcomes,
        vec![LlmCallOutcome::Error, LlmCallOutcome::Ok],
        "the refused strict call, then the plain answer: no repair turn"
    );

    // A broken verdict first (wrong enum value), the corrected one after the repair turn.
    let server = FakeServer::start_fn(|i, body| {
        if openai_strict(body) {
            gateway_refusal()
        } else if i == 1 {
            let mut v = verdict();
            v["verdict"] = json!("probably");
            openai_answer(&format!("Verdict:\n{v}"))
        } else {
            openai_answer(&verdict().to_string())
        }
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let model_name = format!("anthropic/claude-repair-{}", uuid::Uuid::new_v4().simple());
    let m = resolved(&h, &model_name, caps(true));
    let recorder = Arc::new(Recorder::default());
    let c = critic_client(vec![m], recorder.clone(), Arc::new(MemoryGate::new()));
    c.run(AgentGroup::Critic, critic_request()).await.unwrap();
    let seen = server.requests();
    assert_eq!(seen.len(), 3);
    let repair = seen[2].body["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        repair.contains("did not match the required JSON Schema"),
        "{repair}"
    );
    assert!(
        repair.contains("/verdict"),
        "the validation error names the path: {repair}"
    );
    assert!(
        !repair.contains("probably"),
        "never the invalid content: {repair}"
    );
    // The repair turn is still plain mode (the schema stays in the prompt).
    assert!(!openai_strict(&seen[2].body));
    let calls = recorder.calls();
    let rows: Vec<_> = calls.iter().map(|c| (c.attempt, c.outcome)).collect();
    assert_eq!(
        rows,
        vec![
            (1, LlmCallOutcome::Error),
            (2, LlmCallOutcome::SchemaInvalid),
            (3, LlmCallOutcome::Ok)
        ]
    );
    assert!(calls[1].cost_micros > 0 && calls[2].cost_micros > 0);
}
