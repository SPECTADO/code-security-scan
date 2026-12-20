//! `LlmClient` behaviour with scripted in-process models: the retry/fallback matrix of § 4.4,
//! ensembles (§ 4.5), the budget reservation and waiting rules of § 4.7 under concurrency,
//! the decision layer (§ 18) and cancellation.

mod common;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_types::llm::AgentGroup;
use api_types::scans::LlmCallOutcome;
use app_core::repo::llm_models::Prices;
use common::*;
use llm::budget::InMemoryBudget;
use llm::{
    CallContext, Capabilities, ChatModel, ChatRequest, ChatResponse, ContentBlock, DecisionModel,
    DecisionQuestion, DecisionRequest, DecisionResponse, LlmClient, LlmError, ModelHandle,
    ResolvedModel, StopReason, Usage,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// A model answering from a script (the last entry repeats), counting its calls.
struct Scripted {
    caps: Capabilities,
    script: Mutex<VecDeque<Result<ChatResponse, LlmError>>>,
    last: Mutex<Option<Result<ChatResponse, LlmError>>>,
    calls: AtomicU32,
    delay: Duration,
    seen: Mutex<Vec<ChatRequest>>,
}

impl Scripted {
    fn new(caps: Capabilities, script: Vec<Result<ChatResponse, LlmError>>) -> Arc<Self> {
        Arc::new(Self {
            caps,
            script: Mutex::new(script.into()),
            last: Mutex::new(None),
            calls: AtomicU32::new(0),
            delay: Duration::ZERO,
            seen: Mutex::new(vec![]),
        })
    }

    fn slow(
        caps: Capabilities,
        script: Vec<Result<ChatResponse, LlmError>>,
        delay: Duration,
    ) -> Arc<Self> {
        let s = Self::new(caps, script);
        Arc::new(Self {
            caps: s.caps.clone(),
            script: Mutex::new(s.script.lock().unwrap().drain(..).collect()),
            last: Mutex::new(None),
            calls: AtomicU32::new(0),
            delay,
            seen: Mutex::new(vec![]),
        })
    }

    fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl ChatModel for Scripted {
    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    async fn complete(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
    ) -> Result<ChatResponse, LlmError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push(req.clone());
        if !self.delay.is_zero() {
            tokio::select! {
                () = cx.cancel.cancelled() => return Err(LlmError::Cancelled),
                () = tokio::time::sleep(self.delay) => {}
            }
        }
        let next = self.script.lock().unwrap().pop_front();
        match next {
            Some(r) => {
                *self.last.lock().unwrap() = Some(r.clone());
                r
            }
            None => self.last.lock().unwrap().clone().expect("empty script"),
        }
    }
}

fn text(t: &str) -> Result<ChatResponse, LlmError> {
    Ok(ChatResponse {
        content: vec![ContentBlock::Text { text: t.into() }],
        stop_reason: StopReason::End,
        usage: Some(Usage {
            input_tokens: 100,
            output_tokens: 10,
            ..Usage::default()
        }),
        temperature_applied: false,
        seed_applied: false,
    })
}

fn refusal() -> Result<ChatResponse, LlmError> {
    Ok(ChatResponse {
        content: vec![],
        stop_reason: StopReason::Refusal,
        usage: None,
        temperature_applied: false,
        seed_applied: false,
    })
}

fn model(name: &str, m: Arc<Scripted>) -> ResolvedModel {
    ResolvedModel {
        id: Uuid::new_v4(),
        connector_id: Uuid::new_v4(),
        model_name: name.into(),
        prices: prices(),
        capabilities: m.caps.clone(),
        handle: ModelHandle::Chat(m),
    }
}

fn ctx(tokens: u32) -> Capabilities {
    Capabilities {
        context_tokens: tokens,
        ..caps(true)
    }
}

fn client(
    models: Vec<ResolvedModel>,
    ensemble: Vec<ResolvedModel>,
    rec: Arc<Recorder>,
) -> LlmClient {
    LlmClient::new(
        vec![group(AgentGroup::Hunters, models, ensemble)],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec,
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
}

fn transient() -> Result<ChatResponse, LlmError> {
    Err(LlmError::Transient("HTTP 503: unavailable".into()))
}

// ------------------------------------------------------------------------------------------
// retry and fallback matrix (§ 4.4)
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn fallback_matrix() {
    struct Case {
        name: &'static str,
        first: Vec<Result<ChatResponse, LlmError>>,
        first_calls: u32,
        second_called: bool,
        ok: bool,
    }
    let rejected = |s: u16| {
        Err(LlmError::Rejected {
            status: s,
            message: "x".into(),
        })
    };
    let cases = vec![
        Case {
            name: "transient then ok: retried on the same model",
            first: vec![transient(), text("ok")],
            first_calls: 2,
            second_called: false,
            ok: true,
        },
        Case {
            name: "transient x3: fall back",
            first: vec![transient()],
            first_calls: 3,
            second_called: true,
            ok: true,
        },
        Case {
            name: "rate limited x3: fall back",
            first: vec![Err(LlmError::RateLimited {
                retry_after_ms: Some(1),
                message: "x".into(),
            })],
            first_calls: 3,
            second_called: true,
            ok: true,
        },
        Case {
            name: "401: fall back, no retry",
            first: vec![rejected(401)],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
        Case {
            name: "403: fall back, no retry",
            first: vec![rejected(403)],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
        Case {
            name: "404: fall back, no retry",
            first: vec![rejected(404)],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
        Case {
            name: "400: no retry, no fallback",
            first: vec![rejected(400)],
            first_calls: 1,
            second_called: false,
            ok: false,
        },
        Case {
            name: "refusal: fall back",
            first: vec![refusal()],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
        Case {
            name: "network policy: fall back",
            first: vec![Err(LlmError::Blocked("x".into()))],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
        Case {
            name: "context overflow: fall back to a larger context",
            first: vec![Err(LlmError::ContextOverflow)],
            first_calls: 1,
            second_called: true,
            ok: true,
        },
    ];
    for c in cases {
        let a = Scripted::new(ctx(8_000), c.first);
        let b = Scripted::new(ctx(128_000), vec![text("from b")]);
        let rec = Arc::new(Recorder::default());
        let cl = client(
            vec![model("a", a.clone()), model("b", b.clone())],
            vec![],
            rec,
        );
        let r = cl.run(AgentGroup::Hunters, request(None)).await;
        assert_eq!(a.calls(), c.first_calls, "{}", c.name);
        assert_eq!(b.calls() > 0, c.second_called, "{}", c.name);
        assert_eq!(r.is_ok(), c.ok, "{}: {r:?}", c.name);
    }
}

#[tokio::test]
async fn context_overflow_skips_models_that_are_not_larger() {
    let a = Scripted::new(ctx(32_000), vec![Err(LlmError::ContextOverflow)]);
    let same = Scripted::new(ctx(32_000), vec![text("same")]);
    let smaller = Scripted::new(ctx(8_000), vec![text("small")]);
    let larger = Scripted::new(ctx(200_000), vec![text("large")]);
    let cl = client(
        vec![
            model("a", a),
            model("same", same.clone()),
            model("smaller", smaller.clone()),
            model("larger", larger.clone()),
        ],
        vec![],
        Arc::new(Recorder::default()),
    );
    let r = cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(same.calls() + smaller.calls(), 0);
    assert_eq!(larger.calls(), 1);
    assert_eq!(
        r.outputs[0].content,
        vec![ContentBlock::Text {
            text: "large".into()
        }]
    );
}

#[tokio::test]
async fn all_models_failing_is_exhausted_with_reasons() {
    let a = Scripted::new(
        ctx(8_000),
        vec![Err(LlmError::Rejected {
            status: 401,
            message: "bad key".into(),
        })],
    );
    let b = Scripted::new(ctx(8_000), vec![refusal()]);
    let rec = Arc::new(Recorder::default());
    let cl = client(vec![model("a", a), model("b", b)], vec![], rec.clone());
    match cl.run(AgentGroup::Hunters, request(None)).await {
        Err(LlmError::Exhausted(r)) => {
            assert_eq!(r.len(), 2);
            assert_eq!(r[0].0, "a");
            assert_eq!(r[1].0, "b");
        }
        other => panic!("{other:?}"),
    }
    let outcomes: Vec<_> = rec.calls().iter().map(|c| c.outcome).collect();
    assert_eq!(
        outcomes,
        vec![LlmCallOutcome::Error, LlmCallOutcome::Refused]
    );
}

#[tokio::test]
async fn missing_group_is_no_model() {
    let cl = client(vec![], vec![], Arc::new(Recorder::default()));
    assert!(matches!(
        cl.run(AgentGroup::Critic, request(None)).await,
        Err(LlmError::NoModel(AgentGroup::Critic))
    ));
    assert!(!cl.has_group(AgentGroup::Hunters));
}

#[tokio::test]
async fn group_output_cap_and_model_cap_bound_the_request() {
    let a = Scripted::new(
        Capabilities {
            max_output_tokens: 500,
            ..ctx(8_000)
        },
        vec![text("x")],
    );
    let mut g = group(AgentGroup::Hunters, vec![model("a", a.clone())], vec![]);
    g.max_output_tokens = Some(700);
    let cl = LlmClient::new(
        vec![g],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    );
    cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(a.seen.lock().unwrap()[0].max_output_tokens, 500);
}

#[tokio::test]
async fn run_on_stays_on_the_chosen_model() {
    let a = Scripted::new(ctx(8_000), vec![transient()]);
    let b = Scripted::new(ctx(8_000), vec![text("b")]);
    let mb = model("b", b.clone());
    let id = mb.id;
    let cl = client(
        vec![model("a", a.clone()), mb],
        vec![],
        Arc::new(Recorder::default()),
    );
    let r = cl
        .run_on(AgentGroup::Hunters, id, request(None))
        .await
        .unwrap();
    assert_eq!(r.model_ids, vec![id]);
    assert_eq!(a.calls(), 0);
    assert!(matches!(
        cl.run_on(AgentGroup::Hunters, Uuid::new_v4(), request(None))
            .await,
        Err(LlmError::NoModel(_))
    ));
}

// ------------------------------------------------------------------------------------------
// ensembles (§ 4.5)
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn ensemble_runs_every_member_and_returns_outputs_in_member_order() {
    let a = Scripted::slow(ctx(8_000), vec![text("a")], Duration::from_millis(60));
    let b = Scripted::new(ctx(8_000), vec![text("b")]);
    let c = Scripted::new(ctx(8_000), vec![refusal()]);
    let fallback = Scripted::new(ctx(8_000), vec![text("fallback")]);
    let (ma, mb) = (model("a", a), model("b", b));
    let ids = vec![ma.id, mb.id];
    let rec = Arc::new(Recorder::default());
    let cl = client(
        vec![model("f", fallback.clone())],
        vec![ma, mb, model("c", c)],
        rec.clone(),
    );
    let r = cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(r.model_ids, ids, "member order, the failed member dropped");
    assert_eq!(r.outputs.len(), 2);
    assert_eq!(fallback.calls(), 0);
    assert_eq!(rec.calls().len(), 3, "every member's call is recorded");
}

#[tokio::test]
async fn ensemble_with_no_successful_member_falls_back_to_the_list() {
    let a = Scripted::new(ctx(8_000), vec![refusal()]);
    let fallback = Scripted::new(ctx(8_000), vec![text("fallback")]);
    let mf = model("f", fallback.clone());
    let fid = mf.id;
    let cl = client(vec![mf], vec![model("a", a)], Arc::new(Recorder::default()));
    let r = cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(r.model_ids, vec![fid]);
}

#[tokio::test]
async fn ensemble_member_schema_failure_ends_the_run() {
    let schema = json!({"type": "object", "required": ["x"]});
    let a = Scripted::new(ctx(8_000), vec![text("{}")]);
    let b = Scripted::new(ctx(8_000), vec![text(r#"{"x":1}"#)]);
    let cl = client(
        vec![model("b2", b.clone())],
        vec![model("a", a.clone()), model("b", b)],
        Arc::new(Recorder::default()),
    );
    let e = cl
        .run(AgentGroup::Hunters, request(Some(schema)))
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::SchemaInvalid(_)), "{e:?}");
    assert_eq!(a.calls(), 2, "one repair turn");
}

// ------------------------------------------------------------------------------------------
// budget (§ 4.7)
// ------------------------------------------------------------------------------------------

/// Reservation for `request(None)` on `prices()`: estimate the input and add 1000 output.
fn reservation_of(req: &ChatRequest) -> i64 {
    llm::cost::reservation(
        &prices(),
        llm::cost::estimate_input_tokens(req),
        u64::from(req.max_output_tokens),
    )
    .0
}

#[tokio::test]
async fn reservation_is_made_before_and_settled_after_every_call() {
    let a = Scripted::new(ctx(8_000), vec![transient(), text("ok")]);
    let budget = Arc::new(InMemoryBudget::new(i64::MAX, None));
    let cl = LlmClient::new(
        vec![group(AgentGroup::Hunters, vec![model("a", a)], vec![])],
        budget.clone(),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy());
    cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    let s = budget.state();
    assert_eq!(s.open_reservations, 0);
    assert_eq!(s.reserved_micros, 0);
    // the failed attempt was not billed; the successful one costs 100*3 + 10*15 micro-USD
    assert_eq!(s.spent_micros, 450);
    assert!(!s.cost_incomplete);
}

#[tokio::test]
async fn final_denial_is_budget_exhaustion_and_recorded() {
    let a = Scripted::new(ctx(8_000), vec![text("ok")]);
    let rec = Arc::new(Recorder::default());
    let cl = LlmClient::new(
        vec![group(
            AgentGroup::Hunters,
            vec![model("a", a.clone())],
            vec![],
        )],
        Arc::new(InMemoryBudget::new(10, None)),
        rec.clone(),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy());
    let e = cl
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::Budget(d) if d.final_denial), "{e:?}");
    assert_eq!(a.calls(), 0, "no call without a reservation");
    assert_eq!(rec.calls()[0].outcome, LlmCallOutcome::BudgetDenied);
}

#[tokio::test]
async fn token_ceiling_is_enforced() {
    let a = Scripted::new(ctx(8_000), vec![text("ok")]);
    let cl = LlmClient::new(
        vec![group(
            AgentGroup::Hunters,
            vec![model("a", a.clone())],
            vec![],
        )],
        Arc::new(InMemoryBudget::new(i64::MAX, Some(100))),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    );
    assert!(matches!(
        cl.run(AgentGroup::Hunters, request(None)).await,
        Err(LlmError::Budget(_))
    ));
    assert_eq!(a.calls(), 0);
}

#[tokio::test]
async fn a_denial_while_others_are_open_waits_for_their_settlement() {
    // Each call reserves the worst case R but costs only 450: two parallel calls do not fit
    // (2R > ceiling) yet both must succeed because the second waits for the first to settle.
    let req = request(None);
    let r = reservation_of(&req);
    let ceiling = r + r / 2;
    let a = Scripted::slow(ctx(8_000), vec![text("ok")], Duration::from_millis(80));
    let budget = Arc::new(InMemoryBudget::new(ceiling, None));
    let cl = Arc::new(
        LlmClient::new(
            vec![group(
                AgentGroup::Hunters,
                vec![model("a", a.clone())],
                vec![],
            )],
            budget.clone(),
            Arc::new(Recorder::default()),
            CancellationToken::new(),
        )
        .with_retry_policy(fast_policy()),
    );
    let (x, y) = tokio::join!(
        cl.run(AgentGroup::Hunters, req.clone()),
        cl.run(AgentGroup::Hunters, req.clone())
    );
    assert!(x.is_ok() && y.is_ok(), "{x:?} {y:?}");
    assert_eq!(budget.state().spent_micros, 900);
}

#[tokio::test]
async fn concurrent_reservations_never_overspend_the_ceiling() {
    let req = request(None);
    let r = reservation_of(&req);
    // Room for a few calls only: actual cost 450 each, reservation r each.
    let ceiling = r + 450 * 5;
    let a = Scripted::slow(ctx(8_000), vec![text("ok")], Duration::from_millis(5));
    let budget = Arc::new(InMemoryBudget::new(ceiling, None));
    let cl = Arc::new(
        LlmClient::new(
            vec![group(
                AgentGroup::Hunters,
                vec![model("a", a.clone())],
                vec![],
            )],
            budget.clone(),
            Arc::new(Recorder::default()),
            CancellationToken::new(),
        )
        .with_retry_policy(fast_policy()),
    );
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let cl = cl.clone();
        let req = req.clone();
        set.spawn(async move { cl.run(AgentGroup::Hunters, req).await });
    }
    let (mut ok, mut denied) = (0, 0);
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            Ok(_) => ok += 1,
            Err(LlmError::Budget(d)) => {
                assert!(d.final_denial);
                denied += 1;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    let s = budget.state();
    assert!(s.spent_micros <= ceiling, "{s:?}");
    assert_eq!(s.open_reservations, 0);
    assert_eq!(ok + denied, 40);
    assert!(ok >= 5, "calls that fit must not be refused early: {ok}");
    assert_eq!(a.calls(), ok as u32, "no call ran without a reservation");
}

#[tokio::test]
async fn unpriced_models_cost_nothing_and_say_so() {
    let a = Scripted::new(ctx(8_000), vec![text("ok")]);
    let mut m = model("a", a);
    m.prices = Prices::default();
    let rec = Arc::new(Recorder::default());
    let cl = LlmClient::new(
        vec![group(AgentGroup::Hunters, vec![m], vec![])],
        Arc::new(InMemoryBudget::new(0, None)),
        rec.clone(),
        CancellationToken::new(),
    );
    cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(
        rec.calls()[0].cost_source,
        api_types::scans::CostSource::Unpriced
    );
    assert_eq!(rec.calls()[0].cost_micros, 0);
}

// ------------------------------------------------------------------------------------------
// cancellation, scope
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn cancellation_stops_an_in_flight_call_and_settles_conservatively() {
    let a = Scripted::slow(ctx(8_000), vec![text("late")], Duration::from_secs(10));
    let budget = Arc::new(InMemoryBudget::new(i64::MAX, None));
    let rec = Arc::new(Recorder::default());
    let token = CancellationToken::new();
    let task = Uuid::new_v4();
    let scan = Uuid::new_v4();
    let base = LlmClient::new(
        vec![group(AgentGroup::Hunters, vec![model("a", a)], vec![])],
        budget.clone(),
        rec.clone(),
        token.clone(),
    )
    .with_scan(scan);
    let cl = base.for_task(task, budget.clone(), rec.clone());
    let t2 = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t2.cancel();
    });
    let e = cl
        .run(AgentGroup::Hunters, request(None))
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::Cancelled));
    let c = &rec.calls()[0];
    assert_eq!(c.outcome, LlmCallOutcome::Cancelled);
    assert_eq!((c.scan_id, c.task_id), (Some(scan), Some(task)));
    let s = budget.state();
    assert_eq!(s.open_reservations, 0);
    assert!(s.cost_incomplete);
    assert!(matches!(
        cl.run(AgentGroup::Hunters, request(None)).await,
        Err(LlmError::Cancelled)
    ));
}

// ------------------------------------------------------------------------------------------
// decision layer (§ 18)
// ------------------------------------------------------------------------------------------

struct Engine(Mutex<VecDeque<Result<DecisionResponse, LlmError>>>);

#[async_trait::async_trait]
impl DecisionModel for Engine {
    async fn decide(
        &self,
        _: &DecisionRequest,
        _: &CallContext,
    ) -> Result<DecisionResponse, LlmError> {
        self.0.lock().unwrap().pop_front().expect("script")
    }
}

fn dreq() -> DecisionRequest {
    DecisionRequest {
        state: "unit".into(),
        questions: vec![
            DecisionQuestion {
                name: "authz".into(),
                kind: "noul".into(),
                text: "Relevant to authz?".into(),
            },
            DecisionQuestion {
                name: "suspicion".into(),
                kind: "score".into(),
                text: "Suspicion?".into(),
            },
        ],
    }
}

fn engine_model(script: Vec<Result<DecisionResponse, LlmError>>) -> ResolvedModel {
    ResolvedModel {
        id: Uuid::new_v4(),
        connector_id: Uuid::new_v4(),
        model_name: "nimble".into(),
        prices: Prices {
            input: Some(0),
            output: Some(0),
            ..Prices::default()
        },
        capabilities: ctx(8_000),
        handle: ModelHandle::Decision(Arc::new(Engine(Mutex::new(script.into())))),
    }
}

#[tokio::test]
async fn decide_with_a_systemone_engine_retries_and_falls_back_on_refusal() {
    let ok = DecisionResponse {
        answers: vec![("authz".into(), 0.4), ("suspicion".into(), 3.0)],
        usage: None,
    };
    let first = engine_model(vec![
        Err(LlmError::Transient("x".into())),
        Err(LlmError::Refused),
    ]);
    let second = engine_model(vec![Ok(ok.clone())]);
    let sid = second.id;
    let rec = Arc::new(Recorder::default());
    let cl = LlmClient::new(
        vec![group(AgentGroup::Decision, vec![first, second], vec![])],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec.clone(),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy());
    let (r, id) = cl.decide(dreq(), prompt()).await.unwrap();
    assert_eq!((r, id), (ok, sid));
    let outcomes: Vec<_> = rec.calls().iter().map(|c| c.outcome).collect();
    assert_eq!(
        outcomes,
        vec![
            LlmCallOutcome::RetryableError,
            LlmCallOutcome::Refused,
            LlmCallOutcome::Ok
        ]
    );
    assert!(
        rec.calls()
            .iter()
            .all(|c| c.agent_group == AgentGroup::Decision)
    );
}

#[tokio::test]
async fn decide_fails_closed_on_a_malformed_answer_and_when_off() {
    let cl = LlmClient::new(
        vec![group(
            AgentGroup::Decision,
            vec![
                engine_model(vec![Err(LlmError::SchemaInvalid("no answer".into()))]),
                engine_model(vec![]),
            ],
            vec![],
        )],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    );
    assert!(matches!(
        cl.decide(dreq(), prompt()).await,
        Err(LlmError::SchemaInvalid(_))
    ));
    let off = LlmClient::new(
        vec![],
        Arc::new(InMemoryBudget::new(0, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    );
    assert!(matches!(
        off.decide(dreq(), prompt()).await,
        Err(LlmError::NoModel(AgentGroup::Decision))
    ));
}

#[tokio::test]
async fn decide_with_the_structured_llm_engine() {
    let chat = Scripted::new(
        ctx(8_000),
        vec![
            text(r#"{"authz": 0.7, "suspicion": 5}"#),
            text(r#"{"authz": 0.7, "suspicion": 2}"#),
        ],
    );
    let m = model("small-llm", chat.clone());
    let cl = LlmClient::new(
        vec![group(AgentGroup::Decision, vec![m], vec![])],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
    );
    let (r, _) = cl.decide(dreq(), prompt()).await.unwrap();
    assert_eq!(
        r.answers,
        vec![("authz".into(), 0.7), ("suspicion".into(), 2.0)]
    );
    let seen = chat.seen.lock().unwrap();
    let schema: &Value = seen[0].output_schema.as_ref().unwrap();
    assert_eq!(schema["properties"]["suspicion"]["maximum"], 4);
    assert_eq!(schema["properties"]["authz"]["maximum"], 1);
    assert_eq!(seen.len(), 2, "an out-of-range score gets the repair turn");
}

#[tokio::test]
async fn debug_payloads_only_when_enabled() {
    let a = Scripted::new(ctx(8_000), vec![text("ok")]);
    let rec = Arc::new(Recorder::default());
    let cl = client(vec![model("a", a.clone())], vec![], rec.clone());
    cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert!(rec.payloads().is_empty(), "off by default");
    let cl = cl.with_payload_log(true);
    cl.run(AgentGroup::Hunters, request(None)).await.unwrap();
    let p = rec.payloads();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].0["system"], "You are a careful reviewer.");
    assert_eq!(p[0].1.as_ref().unwrap()["stop_reason"], "end");
}

// ------------------------------------------------------------------------------------------
// circuit breaker (ADR 0040)
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_unreachable_connector_is_no_longer_called_once_its_circuit_opens() {
    let down = Scripted::new(
        ctx(8_000),
        vec![Err(LlmError::Transient("connection failed".into()))],
    );
    let up = Scripted::new(ctx(8_000), vec![text("ok")]);
    let a = model("a", down.clone());
    let b = model("b", up.clone());
    let down_connector = a.connector_id;
    let breaker = Arc::new(llm::CircuitBreaker::new(3));
    let rec = Arc::new(Recorder::default());
    let cl = client(vec![a], vec![], rec.clone()).with_breaker(breaker.clone());
    // Every call fails to connect: retried per policy, then the circuit opens at the third
    // consecutive failure.
    let mut tries = 0;
    while !breaker.is_open(down_connector) {
        tries += 1;
        assert!(tries < 10, "the circuit never opened");
        let r = cl.run(AgentGroup::Hunters, request(None)).await;
        assert!(r.is_err());
    }
    assert_eq!(down.calls(), 3);
    assert_eq!(rec.calls().len(), 3);
    // Open: no request, no recorded call, and the error says why (not retried).
    let r = cl.run(AgentGroup::Hunters, request(None)).await;
    match &r {
        Err(e @ LlmError::Exhausted(_)) => assert!(llm::breaker::is_unreachable(e), "{e:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(down.calls(), 3);
    assert_eq!(rec.calls().len(), 3);
    // A task client of the same scan shares the breaker; the fallback model still answers.
    let task = LlmClient::new(
        vec![group(
            AgentGroup::Hunters,
            vec![model_on(down_connector, down.clone()), b],
            vec![],
        )],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec.clone(),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
    .with_breaker(breaker.clone());
    let ok = task.run(AgentGroup::Hunters, request(None)).await.unwrap();
    assert_eq!(ok.outputs.len(), 1);
    assert_eq!(down.calls(), 3);
    assert_eq!(up.calls(), 1);
    assert_eq!(breaker.open_connectors(), vec![down_connector]);
}

#[tokio::test]
async fn http_errors_do_not_open_the_circuit() {
    let flaky = Scripted::new(ctx(8_000), vec![transient()]);
    let a = model("a", flaky.clone());
    let c = a.connector_id;
    let breaker = Arc::new(llm::CircuitBreaker::new(2));
    let cl = client(vec![a], vec![], Arc::new(Recorder::default())).with_breaker(breaker.clone());
    for _ in 0..3 {
        assert!(cl.run(AgentGroup::Hunters, request(None)).await.is_err());
    }
    assert!(
        !breaker.is_open(c),
        "a 503 is an answer: the connector is reachable"
    );
}

fn model_on(connector_id: Uuid, m: Arc<Scripted>) -> ResolvedModel {
    ResolvedModel {
        connector_id,
        ..model("down-again", m)
    }
}
