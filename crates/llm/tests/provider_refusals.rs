//! Provider refusals through the whole layer (`docs/design/stage2.md` § 33.2-§ 33.4, ADR 0047)
//! against local fake servers with recorded-shape error bodies: the class, status and sanitised
//! message recorded per failed call, the log line (captured subscriber, never a key), retry and
//! fallback by class, and instance-wide health (§ 34.4: one credit refusal takes the connector
//! out of rotation at once, a 429 burst never does). No real provider is called.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use api_types::llm::HealthState;
use api_types::llm::{AgentGroup, LlmConnectorKind, LlmErrorClass};
use api_types::scans::LlmCallOutcome;
use common::*;
use llm::budget::InMemoryBudget;
use llm::{LlmClient, LlmError, MemoryGate};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

fn openai_ok() -> Value {
    json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-x",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "fine", "refusal": null}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}
    })
}

/// OpenRouter's 402 when the credit ran out. The message here also carries the connector's key,
/// another key-like token and an account URL with a query, which must not survive.
fn openrouter_402() -> Value {
    json!({"error": {"code": 402, "message": format!(
        "Insufficient credits. Key {KEY} (also sk-or-v1-0123456789abcdef0123456789) needs more: \
         https://openrouter.ai/settings/credits?account=acct_99887766554433221100\nretry later"
    )}})
}

/// A `tracing` writer into a shared buffer.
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

    /// The process-wide capture: a global subscriber (a thread-local one races with the
    /// callsite interest cache when tests run in parallel), so every test of this binary logs
    /// into it and the key checks cover all of them.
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

fn client(models: Vec<llm::ResolvedModel>, recorder: Arc<Recorder>) -> LlmClient {
    Captured::global();
    LlmClient::new(
        vec![group(AgentGroup::Hunters, models, vec![])],
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        recorder,
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
}

#[tokio::test]
async fn a_402_is_recorded_with_its_class_status_and_a_sanitised_message_and_falls_back() {
    let logs = Captured::global();
    let refusing = FakeServer::start(vec![Answer::json(402, openrouter_402())]).await;
    let healthy = FakeServer::start(vec![Answer::json(200, openai_ok())]).await;
    let h1 = handle(LlmConnectorKind::OpenaiCompat, &refusing);
    let h2 = handle(LlmConnectorKind::OpenaiCompat, &healthy);
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![
            resolved(&h1, "or/model-a", caps(false)),
            resolved(&h2, "backup", caps(false)),
        ],
        recorder.clone(),
    );

    let out = c.run(AgentGroup::Hunters, request(None)).await;
    // § 33.3: missing credit is not retried on the same model and falls back to the next.
    assert!(out.is_ok(), "{out:?}");
    assert_eq!(refusing.requests().len(), 1, "a 402 is not retried");
    assert_eq!(healthy.requests().len(), 1);

    let calls = recorder.calls();
    assert_eq!(calls.len(), 2);
    let failed = &calls[0];
    assert_eq!(failed.outcome, LlmCallOutcome::Error);
    assert_eq!(failed.error_class, Some(LlmErrorClass::InsufficientCredit));
    assert_eq!(failed.http_status, Some(402));
    let msg = failed.error_message.clone().expect("a message");
    assert!(msg.starts_with("Insufficient credits."), "{msg}");
    assert!(!msg.contains(KEY), "{msg}");
    assert!(!msg.contains("sk-or-v1"), "{msg}");
    assert!(!msg.contains("acct_"), "{msg}");
    assert!(!msg.contains("/settings"), "{msg}");
    assert!(msg.contains("https://openrouter.ai"), "{msg}");
    assert!(!msg.contains('\n'), "{msg}");
    assert!(msg.chars().count() <= 301);
    // The success carries no failure fields (DB constraint `llm_calls_error_only_on_failure`).
    assert_eq!(calls[1].outcome, LlmCallOutcome::Ok);
    assert_eq!(
        (
            calls[1].error_class,
            calls[1].http_status,
            &calls[1].error_message
        ),
        (None, None, &None)
    );

    // One warn line per failed attempt with the class and status, never the key or anything
    // key-like.
    let text = logs.text();
    assert!(text.contains("LLM call failed"), "{text}");
    assert!(text.contains("insufficient_credit"), "{text}");
    assert!(text.contains("402"), "{text}");
    assert!(text.contains("WARN"), "{text}");
    assert!(!text.contains(KEY), "key in logs: {text}");
    assert!(!text.contains("NOT-A-REAL-KEY"), "key in logs: {text}");
    assert!(!text.contains("sk-or-v1"), "key-like token in logs: {text}");
    assert!(!text.contains("acct_"), "account id in logs: {text}");
}

#[tokio::test]
async fn openai_quota_sent_as_429_is_insufficient_credit_and_not_retried() {
    let body = json!({"error": {"message": "You exceeded your current quota, please check your \
        plan and billing details.", "type": "insufficient_quota", "param": null,
        "code": "insufficient_quota"}});
    let s = FakeServer::start(vec![Answer::json(429, body)]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let recorder = Arc::new(Recorder::default());
    let c = client(vec![resolved(&h, "gpt-x", caps(false))], recorder.clone());
    let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
    assert!(matches!(e, LlmError::Exhausted(_)), "{e:?}");
    assert_eq!(s.requests().len(), 1, "quota exhaustion is not retried");
    let call = &recorder.calls()[0];
    assert_eq!(call.outcome, LlmCallOutcome::Error);
    assert_eq!(call.error_class, Some(LlmErrorClass::InsufficientCredit));
    assert_eq!(call.http_status, Some(429));
}

#[tokio::test]
async fn embedded_openrouter_402_and_anthropic_credit_message_are_classified() {
    // OpenRouter can embed the error in a 200 answer.
    let embedded = json!({"error": {"code": 402, "message": "Insufficient credits"}});
    let s = FakeServer::start(vec![Answer::json(200, embedded)]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let recorder = Arc::new(Recorder::default());
    let c = client(vec![resolved(&h, "m", caps(false))], recorder.clone());
    let _ = c.run(AgentGroup::Hunters, request(None)).await;
    assert_eq!(s.requests().len(), 1, "an embedded 402 is not retried");
    let call = &recorder.calls()[0];
    assert_eq!(
        (call.error_class, call.http_status),
        (Some(LlmErrorClass::InsufficientCredit), Some(402))
    );

    let anthropic = json!({"type": "error", "error": {"type": "invalid_request_error",
        "message": "Your credit balance is too low to access the Anthropic API. Please go to \
        Plans & Billing to upgrade or purchase credits."}});
    let s = FakeServer::start(vec![Answer::json(400, anthropic)]).await;
    let h = handle(LlmConnectorKind::Anthropic, &s);
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![resolved(&h, "claude-x", caps(false))],
        recorder.clone(),
    );
    let _ = c.run(AgentGroup::Hunters, request(None)).await;
    let call = &recorder.calls()[0];
    assert_eq!(
        (call.error_class, call.http_status),
        (Some(LlmErrorClass::InsufficientCredit), Some(400))
    );
}

#[tokio::test]
async fn other_classes_are_recorded() {
    let cases: Vec<(Answer, LlmErrorClass, Option<i16>)> = vec![
        (
            Answer::json(401, json!({"error": {"message": "Invalid API key"}})),
            LlmErrorClass::Auth,
            Some(401),
        ),
        (
            Answer::json(404, json!({"error": {"message": "No such model"}})),
            LlmErrorClass::ModelNotFound,
            Some(404),
        ),
        (
            Answer::json(
                403,
                json!({"error": {"code": 403, "message": "Your input was flagged by moderation"}}),
            ),
            LlmErrorClass::ContentPolicy,
            Some(403),
        ),
        (
            Answer::json(400, json!({"error": {"message": "bad tools"}})),
            LlmErrorClass::BadRequest,
            Some(400),
        ),
        (
            Answer::json(503, json!({"error": {"message": "overloaded"}})),
            LlmErrorClass::ServerError,
            Some(503),
        ),
        (
            Answer::raw(200, "not json"),
            LlmErrorClass::MalformedResponse,
            None,
        ),
    ];
    for (answer, class, status) in cases {
        let s = FakeServer::start(vec![answer]).await;
        let h = handle(LlmConnectorKind::OpenaiCompat, &s);
        let recorder = Arc::new(Recorder::default());
        let c = client(vec![resolved(&h, "m", caps(false))], recorder.clone());
        let _ = c.run(AgentGroup::Hunters, request(None)).await;
        let call = &recorder.calls()[0];
        assert_eq!(
            (call.error_class, call.http_status),
            (Some(class), status),
            "{call:?}"
        );
    }
}

#[tokio::test]
async fn one_402_takes_the_connector_out_and_later_calls_send_nothing() {
    let s = FakeServer::start(vec![Answer::json(402, openrouter_402())]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let recorder = Arc::new(Recorder::default());
    let gate = Arc::new(MemoryGate::new());
    let c = client(vec![resolved(&h, "m", caps(false))], recorder.clone())
        .with_scan(uuid::Uuid::new_v4())
        .with_health(gate.clone());
    // § 34.4: a hard refusal takes the connector out at once (no threshold of three).
    let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
    assert_eq!(
        e,
        LlmError::OutOfRotation {
            class: LlmErrorClass::InsufficientCredit
        }
    );
    assert_eq!(s.requests().len(), 1);
    let row = gate.connector(h.config().id);
    assert_eq!(row.state, HealthState::OutHard);
    assert_eq!(
        row.reason.as_ref().map(|r| r.class),
        Some(LlmErrorClass::InsufficientCredit)
    );
    // The stored reason is the sanitised message: no key.
    let msg = row.reason.unwrap().message.unwrap();
    assert!(!msg.contains(KEY) && !msg.contains("sk-or-v1"), "{msg}");
    // Later calls fail at once: no request, no row.
    for _ in 0..5 {
        let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
        assert!(llm::health::is_out_of_rotation(&e), "{e:?}");
    }
    assert_eq!(s.requests().len(), 1);
    assert_eq!(recorder.calls().len(), 1);
}

#[tokio::test]
async fn a_429_burst_that_lifts_is_retried_and_never_takes_a_model_out() {
    // Every call meets two rate limits, then an answer (ADR 0055: only a call that gives up on
    // the model because of a rate limit counts).
    let limited = Answer::json(
        429,
        json!({"error": {"message": "Rate limit reached", "code": "rate_limit_exceeded"}}),
    );
    let s = FakeServer::start_fn(move |i, _| {
        if i % 3 == 2 {
            Answer::json(200, openai_ok())
        } else {
            limited.clone()
        }
    })
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let recorder = Arc::new(Recorder::default());
    let gate = Arc::new(MemoryGate::new());
    let m = resolved(&h, "m", caps(false));
    let model_id = m.id;
    let c = client(vec![m], recorder.clone()).with_health(gate.clone());
    for _ in 0..4 {
        c.run(AgentGroup::Hunters, request(None)).await.unwrap();
    }
    // Three attempts per run, every one sent.
    assert_eq!(s.requests().len(), 12);
    assert!(gate.model(model_id).is_healthy());
    assert_eq!(gate.model(model_id).soft_failures, 0);
    assert!(gate.connector(h.config().id).is_healthy());
    let calls = recorder.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.outcome == LlmCallOutcome::RetryableError
                && c.error_class == Some(LlmErrorClass::RateLimited)
                && c.http_status == Some(429))
            .count(),
        8
    );
}
