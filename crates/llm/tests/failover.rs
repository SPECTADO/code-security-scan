//! Failover per call through instance-wide model health (`docs/design/stage2.md` § 34.4-§ 34.7,
//! ADR 0049 D26) against local fake servers, with the in-memory gate that applies the same rules
//! as the database (`app_core::llm_health`): a credit refusal switches to backup 1 on another
//! connector and records the place per call and one `switched` event; a connector out takes all
//! its models out; three server errors in a row take a model out and an answer in between
//! resets; a bad request stops without a switch; a trial after the out time brings the primary
//! back (`restored`); a failed trial doubles the time and is not retried; an ensemble member out
//! of rotation is skipped; the decision model out of rotation gives one `decision_fixed_rule`
//! event. No real provider is called.

mod common;

use std::sync::Arc;

use api_types::llm::{
    AgentGroup, HealthCause, HealthState, LlmConnectorKind, LlmErrorClass, ModelRole,
};
use api_types::scans::{LlmCallOutcome, ModelSwitchKind};
use common::*;
use llm::budget::InMemoryBudget;
use llm::{DecisionQuestion, DecisionRequest, LlmClient, LlmError, MemoryGate, ResolvedGroup};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn ok() -> Answer {
    Answer::json(
        200,
        json!({
            "id": "chatcmpl-1", "object": "chat.completion", "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "fine", "refusal": null}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}
        }),
    )
}

fn credit() -> Answer {
    Answer::json(
        402,
        json!({"error": {"code": 402, "message": "Insufficient credits"}}),
    )
}

fn server_error() -> Answer {
    Answer::json(500, json!({"error": {"message": "internal error"}}))
}

fn bad_request() -> Answer {
    Answer::json(400, json!({"error": {"message": "bad tools"}}))
}

async fn server(answers: Vec<Answer>) -> (FakeServer, llm::ConnectorHandle) {
    let s = FakeServer::start(answers).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &s);
    (s, h)
}

struct Setup {
    client: LlmClient,
    gate: Arc<MemoryGate>,
    recorder: Arc<Recorder>,
    scan: Uuid,
}

fn setup(groups: Vec<ResolvedGroup>) -> Setup {
    let gate = Arc::new(MemoryGate::new());
    let recorder = Arc::new(Recorder::default());
    let scan = Uuid::new_v4();
    let client = LlmClient::new(
        groups,
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        recorder.clone(),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
    .with_scan(scan)
    .with_health(gate.clone());
    Setup {
        client,
        gate,
        recorder,
        scan,
    }
}

fn chain(models: Vec<llm::ResolvedModel>) -> Vec<ResolvedGroup> {
    vec![group(AgentGroup::Hunters, models, vec![])]
}

fn kinds(gate: &MemoryGate) -> Vec<ModelSwitchKind> {
    gate.events().into_iter().map(|(_, e)| e.kind).collect()
}

#[tokio::test]
async fn a_credit_refusal_of_the_primary_switches_to_backup_1_and_takes_its_connector_out() {
    let (a, ha) = server(vec![credit()]).await;
    let (b, hb) = server(vec![ok()]).await;
    let primary = resolved(&ha, "primary-model", caps(false));
    let backup = resolved(&hb, "backup-model", caps(false));
    let (p_id, b_id) = (primary.id, backup.id);
    let s = setup(chain(vec![primary, backup]));

    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![b_id]);
    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![b_id]);

    // The primary was called once (402 is not retried); the second call skipped it.
    assert_eq!(a.requests().len(), 1);
    assert_eq!(b.requests().len(), 2);
    let calls = s.recorder.calls();
    let places: Vec<(Option<Uuid>, Option<i16>, bool, LlmCallOutcome)> = calls
        .iter()
        .map(|c| (c.model_id, c.chain_position, c.trial, c.outcome))
        .collect();
    assert_eq!(
        places,
        vec![
            (Some(p_id), Some(0), false, LlmCallOutcome::Error),
            (Some(b_id), Some(1), false, LlmCallOutcome::Ok),
            (Some(b_id), Some(1), false, LlmCallOutcome::Ok),
        ]
    );
    // The connector (key and credit) is out, not the model row.
    let c = s.gate.connector(ha.config().id);
    assert_eq!(c.state, HealthState::OutHard);
    assert_eq!(c.out_count, 1);
    assert!(s.gate.model(p_id).is_healthy());
    // One `switched` event for the out episode, with roles, class, status and cause.
    let events = s.gate.events();
    assert_eq!(events.len(), 1, "{events:?}");
    let (scan, e) = &events[0];
    assert_eq!(*scan, s.scan);
    assert_eq!(e.kind, ModelSwitchKind::Switched);
    assert_eq!(e.group, AgentGroup::Hunters);
    let from = e.from.as_ref().unwrap();
    let to = e.to.as_ref().unwrap();
    assert_eq!((from.id, from.role), (p_id, Some(ModelRole::Primary)));
    assert_eq!((to.id, to.role), (b_id, Some(ModelRole::Backup1)));
    assert_eq!(e.error_class, Some(LlmErrorClass::InsufficientCredit));
    assert_eq!(e.http_status, Some(402));
    assert_eq!(e.cause, Some(HealthCause::Connector));
    assert!(e.out_until.is_some());
    // A Critic verdict from this client would not be cached.
    assert!(s.client.answered_by_backup());
}

#[tokio::test]
async fn a_connector_out_takes_every_model_of_it_out() {
    let (a, ha) = server(vec![credit()]).await;
    let (b, hb) = server(vec![ok()]).await;
    let a1 = resolved(&ha, "a1", caps(false));
    let a2 = resolved(&ha, "a2", caps(false));
    let backup = resolved(&hb, "b", caps(false));
    let b_id = backup.id;
    let s = setup(chain(vec![a1, a2, backup]));
    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![b_id]);
    // a2 shares the refused connector: skipped without a request or a recorded call.
    assert_eq!(a.requests().len(), 1);
    assert_eq!(b.requests().len(), 1);
    assert_eq!(s.recorder.calls().len(), 2);
    let positions: Vec<Option<i16>> = s
        .recorder
        .calls()
        .iter()
        .map(|c| c.chain_position)
        .collect();
    assert_eq!(positions, vec![Some(0), Some(2)]);
}

#[tokio::test]
async fn three_server_errors_in_a_row_take_the_model_out_and_an_answer_resets() {
    // Call 1: 500 then an answer (the count goes to 1, then back to 0). Call 2: three 500s.
    let (a, ha) = server(vec![
        server_error(),
        ok(),
        server_error(),
        server_error(),
        server_error(),
    ])
    .await;
    let m = resolved(&ha, "m", caps(false));
    let id = m.id;
    let s = setup(chain(vec![m]));

    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(
        s.gate.model(id).soft_failures,
        0,
        "the answer reset the count"
    );
    assert!(s.gate.model(id).is_healthy());

    let e = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        LlmError::OutOfRotation {
            class: LlmErrorClass::ServerError
        }
    );
    let row = s.gate.model(id);
    assert_eq!(row.state, HealthState::OutSoft);
    assert_eq!((row.soft_failures, row.out_count), (3, 1));
    assert_eq!(a.requests().len(), 5);
    // Out: no request.
    let e = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap_err();
    assert!(llm::health::is_out_of_rotation(&e));
    assert_eq!(a.requests().len(), 5);
    // One `group_exhausted` event for the episode.
    assert_eq!(kinds(&s.gate), vec![ModelSwitchKind::GroupExhausted]);
}

#[tokio::test]
async fn a_bad_request_stops_without_a_switch_and_resets_the_count() {
    let (a, ha) = server(vec![server_error(), bad_request()]).await;
    let (b, hb) = server(vec![ok()]).await;
    let m = resolved(&ha, "m", caps(false));
    let id = m.id;
    let s = setup(chain(vec![m, resolved(&hb, "b", caps(false))]));
    let e = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::Rejected { status: 400, .. }), "{e:?}");
    assert_eq!(a.requests().len(), 2);
    assert_eq!(
        b.requests().len(),
        0,
        "a prompt problem surfaces, no switch"
    );
    assert_eq!(s.gate.model(id).soft_failures, 0, "the provider answered");
    assert!(s.gate.events().is_empty());
}

#[tokio::test]
async fn a_trial_after_the_out_time_brings_the_primary_back_and_restored_is_written() {
    let (a, ha) = server(vec![credit(), ok()]).await;
    let (b, hb) = server(vec![ok()]).await;
    let primary = resolved(&ha, "p", caps(false));
    let p_id = primary.id;
    let s = setup(chain(vec![primary, resolved(&hb, "b", caps(false))]));
    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!((a.requests().len(), b.requests().len()), (1, 2));
    // The out time passed: the next call claims the trial and the primary answers.
    s.gate.advance(time::Duration::minutes(11));
    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![p_id]);
    assert_eq!((a.requests().len(), b.requests().len()), (2, 2));
    assert_eq!(s.gate.claims(), 1);
    let c = s.gate.connector(ha.config().id);
    assert_eq!(c.state, HealthState::Healthy);
    assert_eq!(c.back_via, Some(api_types::llm::HealthBackVia::Trial));
    assert_eq!(c.out_count, 0);
    let last = s.recorder.calls().last().cloned().unwrap();
    assert_eq!((last.chain_position, last.trial), (Some(0), true));
    // The next call uses the primary again, as a normal call.
    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(a.requests().len(), 3);
    assert!(!s.recorder.calls().last().unwrap().trial);
    assert_eq!(
        kinds(&s.gate),
        vec![ModelSwitchKind::Switched, ModelSwitchKind::Restored]
    );
    let (_, restored) = s.gate.events().pop().unwrap();
    assert_eq!(restored.from.unwrap().role, Some(ModelRole::Backup1));
    assert_eq!(restored.to.unwrap().id, p_id);
}

#[tokio::test]
async fn a_failed_trial_doubles_the_time_and_is_not_retried() {
    let (a, ha) = server(vec![server_error()]).await;
    let (b, hb) = server(vec![ok()]).await;
    let m = resolved(&ha, "m", caps(false));
    let id = m.id;
    let s = setup(chain(vec![m, resolved(&hb, "b", caps(false))]));
    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(a.requests().len(), 3, "three soft failures in a row");
    let first = s.gate.model(id);
    assert_eq!((first.state, first.out_count), (HealthState::OutSoft, 1));
    let ten = first.out_until.unwrap() - first.out_since.unwrap();
    assert_eq!(ten.whole_minutes(), 10);

    s.gate.advance(time::Duration::minutes(11));
    s.client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    // One attempt only: no retries on a trial; the chain moved on at once.
    assert_eq!(a.requests().len(), 4);
    assert_eq!(b.requests().len(), 2);
    let second = s.gate.model(id);
    assert_eq!((second.state, second.out_count), (HealthState::OutSoft, 2));
    let twenty = second.out_until.unwrap() - second.out_since.unwrap();
    assert_eq!(twenty.whole_minutes(), 20);
    let trials: Vec<bool> = s
        .recorder
        .calls()
        .iter()
        .filter(|c| c.model_id == Some(id))
        .map(|c| c.trial)
        .collect();
    assert_eq!(trials, vec![false, false, false, true]);
}

#[tokio::test]
async fn an_ensemble_member_out_of_rotation_is_skipped() {
    let (e1, h1) = server(vec![credit()]).await;
    let (e2, h2) = server(vec![ok()]).await;
    let (c, hc) = server(vec![ok()]).await;
    let m1 = resolved(&h1, "e1", caps(false));
    let m2 = resolved(&h2, "e2", caps(false));
    let m2_id = m2.id;
    let s = setup(vec![group(
        AgentGroup::Hunters,
        vec![resolved(&hc, "c", caps(false))],
        vec![m1, m2],
    )]);
    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![m2_id]);
    let r = s
        .client
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![m2_id]);
    assert_eq!(e1.requests().len(), 1, "the refused member is skipped");
    assert_eq!(e2.requests().len(), 2);
    assert_eq!(c.requests().len(), 0);
    // Ensemble members carry no chain position.
    assert!(
        s.recorder
            .calls()
            .iter()
            .all(|c| c.chain_position.is_none())
    );
    assert!(!s.client.answered_by_backup());
}

#[tokio::test]
async fn the_decision_model_out_of_rotation_gives_one_decision_fixed_rule_event() {
    let (a, ha) = server(vec![credit()]).await;
    let s = setup(vec![group(
        AgentGroup::Decision,
        vec![resolved(&ha, "decider", caps(true))],
        vec![],
    )]);
    let req = DecisionRequest {
        state: "unit".into(),
        questions: vec![DecisionQuestion {
            name: "relevant".into(),
            kind: "noul".into(),
            text: "Is it relevant?".into(),
        }],
    };
    for _ in 0..3 {
        let e = s.client.decide(req.clone(), prompt()).await.unwrap_err();
        assert_eq!(
            e,
            LlmError::OutOfRotation {
                class: LlmErrorClass::InsufficientCredit
            }
        );
    }
    assert_eq!(a.requests().len(), 1);
    assert_eq!(kinds(&s.gate), vec![ModelSwitchKind::DecisionFixedRule]);
}

#[tokio::test]
async fn without_a_scan_no_event_is_written_and_reports_only_never_skip() {
    // A probe-like client reports signals but does not consult health: it calls the model the
    // admin asked for even when it is out (§ 34.12).
    let (a, ha) = server(vec![credit()]).await;
    let m = resolved(&ha, "m", caps(false));
    let gate = Arc::new(MemoryGate::new());
    let client = LlmClient::new(
        chain(vec![m]),
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
    .with_health_reports(gate.clone());
    for _ in 0..2 {
        let e = client
            .run(AgentGroup::Hunters, request(None))
            .await
            .unwrap_err();
        assert!(matches!(e, LlmError::Exhausted(_)), "{e:?}");
    }
    assert_eq!(a.requests().len(), 2);
    assert_eq!(gate.connector(ha.config().id).state, HealthState::OutHard);
    assert!(gate.events().is_empty());
}
