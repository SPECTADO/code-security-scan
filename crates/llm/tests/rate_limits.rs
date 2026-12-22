//! A provider that keeps refusing with HTTP 429 cannot make a scan spin (ADR 0055,
//! `docs/design/stage2.md` § 33.2, § 34.4) — against local fake servers and the in-memory gate
//! that applies the database's rules:
//!
//! - a LiteLLM gateway's "Budget has been exceeded" sent as 429 is `insufficient_credit`: one
//!   request, the connector out of rotation at once with both of its models, every later call
//!   fails without a request, and the stored message has the key name and fragment masked;
//! - a true rate limit that never lifts takes each model out after three calls in a row that
//!   gave up on it, so many concurrent tasks make a bounded number of requests and then fail
//!   with `OutOfRotation` (the group is exhausted, which ends the scan `partial`);
//! - a `Retry-After` longer than the client waits gives up at once instead of retrying early;
//! - a trial call that meets the rate limit counts as failed (out again, longer) and is not
//!   retried.
//!
//! No real provider is called; key names and fragments are invented.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use api_types::llm::{AgentGroup, HealthState, LlmConnectorKind, LlmErrorClass};
use api_types::scans::{LlmCallOutcome, ModelSwitchKind};
use common::*;
use llm::budget::InMemoryBudget;
use llm::{LlmClient, LlmError, MemoryGate, ResolvedGroup};
use serde_json::json;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// The LiteLLM proxy's answer when the key's budget is used up, as seen on a real instance
/// (key alias and fragment invented).
fn litellm_budget() -> Answer {
    Answer::json(
        429,
        json!({"error": {"message": "Budget has been exceeded! Key=example-team-key \
            (sk-...ab12) Current cost: 100.13, Max budget: 100.0", "type": "budget_exceeded",
            "param": null, "code": "429"}}),
    )
}

fn rate_limited() -> Answer {
    Answer::json(
        429,
        json!({"error": {"message": "litellm.RateLimitError: Too many requests",
            "type": "throttling_error", "code": "429"}}),
    )
}

fn client(groups: Vec<ResolvedGroup>, gate: Arc<MemoryGate>, recorder: Arc<Recorder>) -> LlmClient {
    LlmClient::new(
        groups,
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        recorder,
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
    .with_scan(uuid::Uuid::new_v4())
    .with_health(gate)
}

/// Runs `tasks` Hunter calls, `parallel` at a time (the scan's task workers), and returns their
/// errors (every call is expected to fail).
async fn run_tasks(c: Arc<LlmClient>, tasks: usize, parallel: usize) -> Vec<LlmError> {
    let mut errors = Vec::new();
    let mut set = JoinSet::new();
    let mut started = 0;
    while started < tasks || !set.is_empty() {
        while started < tasks && set.len() < parallel {
            let c = c.clone();
            set.spawn(async move { c.run(AgentGroup::Hunters, request(None)).await });
            started += 1;
        }
        if let Some(r) = set.join_next().await {
            errors.push(r.unwrap().expect_err("every call fails"));
        }
    }
    errors
}

#[tokio::test]
async fn a_litellm_budget_answer_takes_the_connector_out_at_once() {
    let s = FakeServer::start(vec![litellm_budget()]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let primary = resolved(&h, "model-a", caps(false));
    let backup = resolved(&h, "model-b", caps(false));
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![group(AgentGroup::Hunters, vec![primary, backup], vec![])],
        gate.clone(),
        recorder.clone(),
    );

    let errors = run_tasks(Arc::new(c), 260, 1).await;

    // One request in all: not retried, and the backup on the same connector is skipped.
    assert_eq!(s.requests().len(), 1);
    assert!(errors.iter().all(|e| matches!(
        e,
        LlmError::OutOfRotation {
            class: LlmErrorClass::InsufficientCredit
        }
    )));
    let row = gate.connector(h.config().id);
    assert_eq!(row.state, HealthState::OutHard);
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].outcome, LlmCallOutcome::Error);
    assert_eq!(
        (calls[0].error_class, calls[0].http_status),
        (Some(LlmErrorClass::InsufficientCredit), Some(429))
    );
    // The stored message (and the health reason) keep no key name or fragment.
    let stored = calls[0].error_message.clone().unwrap();
    assert!(
        stored.starts_with("Budget has been exceeded! Key=[redacted]"),
        "{stored}"
    );
    for secret in ["example-team-key", "ab12", "sk-"] {
        assert!(!stored.contains(secret), "{stored}");
        let reason = row.reason.as_ref().unwrap().message.clone().unwrap();
        assert!(!reason.contains(secret), "{reason}");
    }
    let kinds: Vec<_> = gate.events().into_iter().map(|(_, e)| e.kind).collect();
    assert_eq!(kinds, vec![ModelSwitchKind::GroupExhausted]);
}

#[tokio::test]
async fn a_rate_limit_that_never_lifts_takes_the_models_out_and_the_calls_stop() {
    // Two models of one gateway connector, as on the instance: every answer is a true 429.
    let s = FakeServer::start(vec![rate_limited()]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let primary = resolved(&h, "model-a", caps(false));
    let backup = resolved(&h, "model-b", caps(false));
    let (a, b) = (primary.id, backup.id);
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![group(AgentGroup::Hunters, vec![primary, backup], vec![])],
        gate.clone(),
        recorder.clone(),
    );

    let tasks = 260;
    let parallel = 8;
    let errors = run_tasks(Arc::new(c), tasks, parallel).await;

    // Without the rule: 260 tasks x 2 models x 3 attempts = 1560 requests. With it, each model
    // gives at most (3 give-ups + the calls in flight) x 3 attempts before it is out.
    let requests = s.requests().len();
    let bound = 2 * (3 + parallel) * 3;
    assert!(requests <= bound, "{requests} requests, bound {bound}");
    // Both models are out (soft, reason rate_limited); the connector stays in.
    for id in [a, b] {
        let row = gate.model(id);
        assert_eq!(row.state, HealthState::OutSoft, "{row:?}");
        assert_eq!(
            row.reason.as_ref().map(|r| r.class),
            Some(LlmErrorClass::RateLimited)
        );
        assert_eq!(row.out_count, 1);
    }
    assert!(gate.connector(h.config().id).is_healthy());
    // Most tasks failed without a request: the group is exhausted (the scan ends `partial`
    // with `llm_unreachable`, § 34.8).
    let out = errors
        .iter()
        .filter(|e| {
            matches!(
                e,
                LlmError::OutOfRotation {
                    class: LlmErrorClass::RateLimited
                }
            )
        })
        .count();
    assert!(out >= tasks - 2 * (3 + parallel), "{out} of {tasks}");
    assert!(
        gate.events()
            .iter()
            .any(|(_, e)| e.kind == ModelSwitchKind::GroupExhausted
                && e.error_class == Some(LlmErrorClass::RateLimited))
    );
    // Every attempt is still recorded as a retryable rate limit.
    assert!(
        recorder
            .calls()
            .iter()
            .all(|c| c.outcome == LlmCallOutcome::RetryableError
                && c.error_class == Some(LlmErrorClass::RateLimited))
    );
}

#[tokio::test]
async fn a_retry_after_longer_than_the_client_waits_gives_up_at_once() {
    // fast_policy waits at most 1.5 s; the provider asks for an hour.
    let s = FakeServer::start(vec![rate_limited().header("Retry-After", "3600")]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let m = resolved(&h, "model-a", caps(false));
    let id = m.id;
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![group(AgentGroup::Hunters, vec![m], vec![])],
        gate.clone(),
        recorder,
    );
    let started = Instant::now();
    for i in 0..3 {
        let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
        // The third give-up takes the only model out, so that call already ends out of
        // rotation.
        assert_eq!(llm::health::is_out_of_rotation(&e), i == 2, "{e:?}");
    }
    // One request per call, no early retry, no long sleep; three give-ups take the model out.
    assert_eq!(s.requests().len(), 3);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(gate.model(id).state, HealthState::OutSoft);
    let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
    assert!(llm::health::is_out_of_rotation(&e), "{e:?}");
    assert_eq!(s.requests().len(), 3);
}

#[tokio::test]
async fn a_trial_that_meets_the_rate_limit_counts_as_failed_and_is_not_retried() {
    let s = FakeServer::start(vec![rate_limited()]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    let m = resolved(&h, "model-a", caps(false));
    let id = m.id;
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let c = client(
        vec![group(AgentGroup::Hunters, vec![m], vec![])],
        gate.clone(),
        recorder.clone(),
    );
    for _ in 0..3 {
        let _ = c.run(AgentGroup::Hunters, request(None)).await;
    }
    assert_eq!(s.requests().len(), 9);
    assert_eq!(gate.model(id).state, HealthState::OutSoft);

    // The out time passes: one trial call, one attempt; it meets the limit and the model is out
    // again for the next, longer time instead of being released for the next call to try.
    gate.advance(time::Duration::minutes(11));
    let _ = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
    assert_eq!(s.requests().len(), 10);
    assert!(recorder.calls().last().unwrap().trial);
    let row = gate.model(id);
    assert_eq!(row.state, HealthState::OutSoft);
    assert_eq!(row.out_count, 2);
    for _ in 0..20 {
        let e = c.run(AgentGroup::Hunters, request(None)).await.unwrap_err();
        assert!(llm::health::is_out_of_rotation(&e), "{e:?}");
    }
    assert_eq!(s.requests().len(), 10);
}
