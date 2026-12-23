//! Adapter tests against a local fake server with recorded-shape provider answers (OpenAI,
//! OpenRouter, Gemini/LiteLLM-style OpenAI-compatible, Anthropic, Ollama native, System One
//! from Ollama and OpenRouter). Shapes follow the providers' API references as checked on
//! 2026-12-20.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use api_types::llm::{AgentGroup, LlmConnectorKind};
use api_types::scans::{CostSource, LlmCallOutcome};
use common::*;
use llm::budget::InMemoryBudget;
use llm::{
    CallContext, ContentBlock, DecisionQuestion, DecisionRequest, LlmClient, LlmError, Message,
    Role, StopReason, ToolDefinition,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

fn verdict_schema() -> Value {
    json!({"type": "object", "required": ["verdict"], "additionalProperties": false,
           "properties": {"verdict": {"type": "string", "enum": ["exploitable", "refuted", "needs_review"]}}})
}

fn cx() -> CallContext {
    CallContext {
        scan_id: None,
        task_id: None,
        group: AgentGroup::Critic,
        cancel: CancellationToken::new(),
        repair: false,
    }
}

fn openai_ok(content: &str) -> Value {
    json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-x",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": content, "refusal": null}}],
        "usage": {"prompt_tokens": 1200, "completion_tokens": 30, "total_tokens": 1230,
                  "prompt_tokens_details": {"cached_tokens": 1000}}
    })
}

fn anthropic_ok(text: &str) -> Value {
    json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-x",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn", "stop_sequence": null, "stop_details": null,
        "usage": {"input_tokens": 50, "output_tokens": 20,
                  "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 2000}
    })
}

fn ollama_ok(content: &str) -> Value {
    json!({
        "model": "qwen", "created_at": "2026-12-20T10:00:00Z",
        "message": {"role": "assistant", "content": content},
        "done": true, "done_reason": "stop",
        "prompt_eval_count": 400, "eval_count": 12
    })
}

async fn client_for(
    model: llm::ResolvedModel,
    budget: Arc<InMemoryBudget>,
    rec: Arc<Recorder>,
) -> LlmClient {
    LlmClient::new(
        vec![group(AgentGroup::Critic, vec![model], vec![])],
        budget,
        rec,
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy())
}

// ------------------------------------------------------------------------------------------
// openai_compat
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn openai_success_request_shape_and_usage() {
    let server = FakeServer::start(vec![Answer::json(
        200,
        openai_ok(r#"{"verdict":"refuted"}"#),
    )])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let model = h.chat_model("gpt-x", caps(true)).unwrap();
    let r = model
        .complete(&request(Some(verdict_schema())), &cx())
        .await
        .unwrap();
    assert_eq!(r.stop_reason, StopReason::End);
    let u = r.usage.unwrap();
    assert_eq!(
        (u.input_tokens, u.cache_read_tokens, u.output_tokens),
        (200, 1000, 30)
    );
    assert!(r.temperature_applied && r.seed_applied);
    let req = &server.requests()[0];
    assert_eq!(req.path, "/chat/completions");
    assert_eq!(req.headers["authorization"], format!("Bearer {KEY}"));
    assert_eq!(req.body["max_completion_tokens"], 1000);
    assert!(req.body.get("max_tokens").is_none());
    assert_eq!(req.body["response_format"]["type"], "json_schema");
    assert_eq!(req.body["response_format"]["json_schema"]["strict"], true);
    assert_eq!(req.body["temperature"], 0);
    assert!(req.body["seed"].is_u64());
    assert_eq!(req.body["messages"][0]["role"], "system");
}

#[tokio::test]
async fn openai_without_schema_support_uses_json_object_and_no_sampling_flags() {
    let server = FakeServer::start(vec![Answer::json(200, openai_ok("{}"))]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let mut c = caps(false);
    c.sampling = false;
    c.seed = false;
    let r = h
        .chat_model("m", c)
        .unwrap()
        .complete(&request(Some(verdict_schema())), &cx())
        .await
        .unwrap();
    assert!(!r.temperature_applied && !r.seed_applied);
    let body = &server.requests()[0].body;
    assert_eq!(body["response_format"]["type"], "json_object");
    assert!(body.get("temperature").is_none() && body.get("seed").is_none());
}

#[tokio::test]
async fn openai_tool_calls_and_tool_results_round_trip() {
    let answer = json!({"choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": null,
        "tool_calls": [{"id": "call_9", "type": "function",
                        "function": {"name": "read_file", "arguments": "{\"path\":\"src/a.ts\"}"}}]}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}});
    let server = FakeServer::start(vec![Answer::json(200, answer)]).await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let mut req = request(None);
    req.tools = vec![ToolDefinition {
        name: "read_file".into(),
        description: "Reads a file".into(),
        input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
    }];
    req.messages.push(Message {
        role: Role::Assistant,
        content: vec![ContentBlock::ToolCall {
            id: "call_1".into(),
            name: "read_file".into(),
            input: json!({"path": "x"}),
        }],
    });
    req.messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::ToolResult {
            call_id: "call_1".into(),
            content: "file text".into(),
            is_error: false,
        }],
    });
    let r = h
        .chat_model("m", caps(true))
        .unwrap()
        .complete(&req, &cx())
        .await
        .unwrap();
    assert_eq!(r.stop_reason, StopReason::ToolUse);
    assert_eq!(
        r.content,
        vec![ContentBlock::ToolCall {
            id: "call_9".into(),
            name: "read_file".into(),
            input: json!({"path": "src/a.ts"})
        }]
    );
    let body = &server.requests()[0].body;
    assert_eq!(body["tool_choice"], "auto");
    assert_eq!(body["tools"][0]["function"]["name"], "read_file");
    let msgs = body["messages"].as_array().unwrap();
    assert_eq!(
        msgs[2]["tool_calls"][0]["function"]["arguments"],
        "{\"path\":\"x\"}"
    );
    assert_eq!(msgs[3]["role"], "tool");
    assert_eq!(msgs[3]["tool_call_id"], "call_1");
}

#[tokio::test]
async fn openai_endpoint_rejecting_max_completion_tokens_gets_max_tokens() {
    let server = FakeServer::start(vec![
        Answer::json(400, json!({"error": {"message": "Unrecognized request argument supplied: max_completion_tokens", "type": "invalid_request_error"}})),
        Answer::json(200, openai_ok("hi")),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = h.chat_model("m", caps(true)).unwrap();
    m.complete(&request(None), &cx()).await.unwrap();
    m.complete(&request(None), &cx()).await.unwrap();
    let reqs = server.requests();
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].body.get("max_completion_tokens").is_some());
    assert_eq!(reqs[1].body["max_tokens"], 1000);
    assert_eq!(reqs[2].body["max_tokens"], 1000, "remembered per connector");
}

#[tokio::test]
async fn openrouter_cost_and_errors_inside_a_200() {
    let answer = json!({"id": "gen-1", "choices": [{"index": 0, "finish_reason": "stop",
        "message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110,
                  "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 40},
                  "cost": 0.0012345, "cost_details": {"upstream_inference_cost": null}}});
    let server = FakeServer::start(vec![
        Answer::json(200, answer),
        Answer::json(
            200,
            json!({"id": "gen-2", "error": {"code": 502, "message": "provider down"}}),
        ),
        Answer::json(
            200,
            json!({"choices": [{"index": 0, "finish_reason": "error",
            "message": {"role": "assistant", "content": "partial"},
            "error": {"code": 502, "message": "upstream failed"}}]}),
        ),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = h.chat_model("anthropic/claude-x", caps(true)).unwrap();
    let r = m.complete(&request(None), &cx()).await.unwrap();
    let u = r.usage.unwrap();
    assert_eq!(
        u.provider_cost_micros,
        Some(1235),
        "credits (USD) rounded up to micro-USD"
    );
    assert_eq!((u.input_tokens, u.cache_write_tokens), (60, 40));
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::Transient(_))
    ));
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::Transient(_))
    ));
    assert_eq!(
        llm::cost::call_cost(&prices(), &u).source,
        CostSource::Provider
    );
}

#[tokio::test]
async fn openai_refusal_and_context_overflow() {
    let refusal = json!({"choices": [{"index": 0, "finish_reason": "stop",
        "message": {"role": "assistant", "content": null, "refusal": "I can't help with that."}}]});
    let server = FakeServer::start(vec![
        Answer::json(200, refusal),
        Answer::json(400, json!({"error": {"message": "This model's maximum context length is 8192 tokens.",
                                           "type": "invalid_request_error", "code": "context_length_exceeded"}})),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = h.chat_model("m", caps(true)).unwrap();
    assert_eq!(
        m.complete(&request(None), &cx()).await.unwrap().stop_reason,
        StopReason::Refusal
    );
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::ContextOverflow)
    ));
}

#[tokio::test]
async fn malformed_bodies_are_errors_not_panics() {
    let server = FakeServer::start(vec![
        Answer::raw(200, "<html>gateway</html>"),
        Answer::json(200, json!({"choices": []})),
        Answer::json(200, json!({"choices": [{"message": "nope"}]})),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let m = h.chat_model("m", caps(true)).unwrap();
    for _ in 0..3 {
        assert!(matches!(
            m.complete(&request(None), &cx()).await,
            Err(LlmError::Transient(_))
        ));
    }
}

// ------------------------------------------------------------------------------------------
// anthropic
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn anthropic_sends_no_sampling_never_forces_a_tool_and_caches_the_system_prompt() {
    let server = FakeServer::start(vec![Answer::json(
        200,
        anthropic_ok(r#"{"verdict":"exploitable"}"#),
    )])
    .await;
    let h = handle(LlmConnectorKind::Anthropic, &server);
    // even a model flagged for sampling gets none on 2026-10-21
    let m = h.chat_model("claude-opus-5-5", caps(true)).unwrap();
    let mut req = request(Some(verdict_schema()));
    req.tools = vec![ToolDefinition {
        name: "search".into(),
        description: "Search".into(),
        input_schema: json!({"type": "object", "properties": {}, "additionalProperties": false}),
    }];
    let r = m.complete(&req, &cx()).await.unwrap();
    assert!(!r.temperature_applied && !r.seed_applied);
    let u = r.usage.unwrap();
    assert_eq!(
        (
            u.input_tokens,
            u.cache_write_tokens,
            u.cache_read_tokens,
            u.output_tokens
        ),
        (50, 1000, 2000, 20)
    );
    let seen = &server.requests()[0];
    assert_eq!(seen.path, "/v1/messages");
    assert_eq!(seen.headers["x-api-key"], KEY);
    assert_eq!(seen.headers["anthropic-version"], "2026-10-21");
    assert!(!seen.headers.contains_key("authorization"));
    let b = &seen.body;
    for k in ["temperature", "top_p", "top_k", "seed"] {
        assert!(b.get(k).is_none(), "{k} must not be sent");
    }
    assert_eq!(b["tool_choice"], json!({"type": "auto"}));
    assert_eq!(b["tools"][0]["strict"], true);
    assert_eq!(b["system"][0]["cache_control"]["type"], "ephemeral");
    assert_eq!(b["output_config"]["format"]["type"], "json_schema");
    assert_eq!(b["max_tokens"], 1000);
}

#[tokio::test]
async fn anthropic_old_version_and_old_model_may_get_temperature() {
    let server = FakeServer::start(vec![Answer::json(200, anthropic_ok("x"))]).await;
    let mut cfg = config(LlmConnectorKind::Anthropic, &server.base());
    cfg.anthropic_version = Some("2023-06-01".into());
    let h = llm::ConnectorHandle::new(cfg, None, llm::StackAddresses::default()).unwrap();
    let r = h
        .chat_model("claude-old", caps(true))
        .unwrap()
        .complete(&request(None), &cx())
        .await
        .unwrap();
    assert!(r.temperature_applied && !r.seed_applied);
    assert_eq!(server.requests()[0].body["temperature"], 0);
    let mut no_sampling = caps(true);
    no_sampling.sampling = false;
    let r = h
        .chat_model("claude-new", no_sampling)
        .unwrap()
        .complete(&request(None), &cx())
        .await
        .unwrap();
    assert!(!r.temperature_applied);
    assert!(server.requests()[1].body.get("temperature").is_none());
}

#[tokio::test]
async fn anthropic_tool_use_refusal_overflow_and_overload() {
    let tool_use = json!({"content": [{"type": "thinking", "thinking": "..."},
        {"type": "tool_use", "id": "toolu_1", "name": "search", "input": {"q": "x"}}],
        "stop_reason": "tool_use", "usage": {"input_tokens": 5, "output_tokens": 5}});
    let refusal = json!({"content": [], "stop_reason": "refusal",
        "stop_details": {"type": "refusal", "category": "cyber"}, "usage": {"input_tokens": 5, "output_tokens": 0}});
    let server = FakeServer::start(vec![
        Answer::json(200, tool_use),
        Answer::json(200, refusal),
        Answer::json(400, json!({"type": "error", "error": {"type": "invalid_request_error",
            "message": "prompt is too long: 250000 tokens > 200000 maximum"}, "request_id": "req_1"})),
        Answer::json(529, json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})),
        Answer::json(429, json!({"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}))
            .header("retry-after", "3"),
    ])
    .await;
    let h = handle(LlmConnectorKind::Anthropic, &server);
    let m = h.chat_model("claude", caps(true)).unwrap();
    let r = m.complete(&request(None), &cx()).await.unwrap();
    assert_eq!(r.stop_reason, StopReason::ToolUse);
    assert_eq!(r.content.len(), 1, "thinking blocks are dropped");
    assert_eq!(
        m.complete(&request(None), &cx()).await.unwrap().stop_reason,
        StopReason::Refusal
    );
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::ContextOverflow)
    ));
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::Transient(_))
    ));
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::RateLimited {
            retry_after_ms: Some(3000),
            ..
        })
    ));
}

// ------------------------------------------------------------------------------------------
// ollama
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn ollama_native_always_sends_num_ctx_and_maps_tools() {
    let tool_answer = json!({"model": "qwen", "message": {"role": "assistant", "content": "",
        "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "a.go"}}}]},
        "done": true, "done_reason": "stop", "prompt_eval_count": 10, "eval_count": 3});
    let server = FakeServer::start(vec![
        Answer::json(200, ollama_ok(r#"{"verdict":"refuted"}"#)),
        Answer::json(200, tool_answer),
    ])
    .await;
    let mut cfg = config(LlmConnectorKind::Ollama, &server.base());
    cfg.max_concurrency = 1;
    let h = llm::ConnectorHandle::new(cfg, None, llm::StackAddresses::default()).unwrap();
    let m = h.chat_model("qwen", caps(true)).unwrap();
    let r = m
        .complete(&request(Some(verdict_schema())), &cx())
        .await
        .unwrap();
    assert_eq!(r.usage.unwrap().input_tokens, 400);
    let b = &server.requests()[0].body;
    assert_eq!(server.requests()[0].path, "/api/chat");
    assert!(
        !server.requests()[0].headers.contains_key("authorization"),
        "no key configured"
    );
    assert_eq!(b["stream"], false);
    assert_eq!(b["options"]["num_ctx"], 32_000);
    assert_eq!(b["options"]["num_predict"], 1000);
    assert_eq!(b["options"]["temperature"], 0);
    assert!(b["options"]["seed"].is_u64());
    assert_eq!(b["format"], verdict_schema());

    let mut req = request(None);
    req.messages.push(Message {
        role: Role::Assistant,
        content: vec![ContentBlock::ToolCall {
            id: "c1".into(),
            name: "grep".into(),
            input: json!({"q": "x"}),
        }],
    });
    req.messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::ToolResult {
            call_id: "c1".into(),
            content: "none".into(),
            is_error: true,
        }],
    });
    let r = m.complete(&req, &cx()).await.unwrap();
    assert_eq!(r.stop_reason, StopReason::ToolUse);
    assert!(
        matches!(&r.content[0], ContentBlock::ToolCall { name, input, .. } if name == "read_file" && input["path"] == "a.go")
    );
    let msgs = server.requests()[1].body["messages"].clone();
    assert_eq!(msgs[2]["tool_calls"][0]["function"]["arguments"]["q"], "x");
    assert_eq!(msgs[3]["role"], "tool");
    assert_eq!(msgs[3]["tool_name"], "grep");
    assert!(
        msgs[3]["content"]
            .as_str()
            .unwrap()
            .starts_with("[tool error]")
    );
}

#[tokio::test]
async fn ollama_errors() {
    let server = FakeServer::start(vec![
        Answer::json(404, json!({"error": "model 'nope' not found"})),
        Answer::json(500, json!({"error": "llama runner process has terminated"})),
    ])
    .await;
    let h = handle(LlmConnectorKind::Ollama, &server);
    let m = h.chat_model("nope", caps(true)).unwrap();
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::Rejected { status: 404, .. })
    ));
    assert!(matches!(
        m.complete(&request(None), &cx()).await,
        Err(LlmError::Transient(_))
    ));
}

// ------------------------------------------------------------------------------------------
// systemone
// ------------------------------------------------------------------------------------------

fn decision() -> DecisionRequest {
    DecisionRequest {
        state: "<unit>fn handler(req) { db.query(req.q) }</unit>".into(),
        questions: vec![
            DecisionQuestion {
                name: "injection".into(),
                kind: "noul".into(),
                text: "Is this unit relevant to injection?".into(),
            },
            DecisionQuestion {
                name: "suspicion".into(),
                kind: "score".into(),
                text: "How suspicious is it?".into(),
            },
        ],
    }
}

#[tokio::test]
async fn systemone_ollama_sample() {
    let answer = json!({"model": "clef-flash", "answers": {
        "injection": {"type": "noul", "noul": 0.91},
        "suspicion": {"type": "score", "score": 2.7, "legend": {"0": "0: none"},
                      "probabilities": {"0": 0.1, "1": 0.1, "2": 0.2, "3": 0.4, "4": 0.2}, "confidence": 0.3}},
        "usage": {"input_tokens": 96, "output_tokens": 2}});
    let server = FakeServer::start(vec![Answer::json(200, answer)]).await;
    let h = handle(LlmConnectorKind::Systemone, &server);
    let m = h.decision_model("clef-flash").unwrap();
    let r = m.decide(&decision(), &cx()).await.unwrap();
    assert_eq!(
        r.answers,
        vec![("injection".into(), 0.91), ("suspicion".into(), 2.7)]
    );
    assert_eq!(r.usage.unwrap().input_tokens, 96);
    let seen = &server.requests()[0];
    assert_eq!(seen.path, "/v1/systemone");
    assert_eq!(seen.body["questions"]["injection"]["type"], "noul");
    assert_eq!(
        seen.body["questions"]["suspicion"]["criteria"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(seen.body["model"], "clef-flash");
}

#[tokio::test]
async fn systemone_openrouter_sample_and_fail_closed_cases() {
    let ok = json!({"id": "gen-1", "model": "typesafe/jev-1.13", "provider": "TypeSafe", "answers": {
        "injection": {"type": "noul", "noul": 0.2, "confidence": 0.6, "evidence": "..."},
        "suspicion": {"type": "score", "score": 1, "confidence": 0.5}},
        "usage": {"input_tokens": 120, "output_tokens": 4, "cost": 0.00002}});
    let refused = json!({"answers": {"injection": {"type": "refusal"}, "suspicion": {"type": "score", "score": 1}}});
    let missing = json!({"answers": {"injection": {"type": "noul", "noul": 0.5}}});
    let wrong = json!({"answers": {"injection": {"type": "choice", "choice": "yes"}, "suspicion": {"type": "score", "score": 1}}});
    let out_of_range = json!({"answers": {"injection": {"type": "noul", "noul": 1.7}, "suspicion": {"type": "score", "score": 1}}});
    let server = FakeServer::start(vec![
        Answer::json(200, ok),
        Answer::json(200, refused),
        Answer::json(200, missing),
        Answer::json(200, wrong),
        Answer::json(200, out_of_range),
        Answer::json(
            400,
            json!({"error": "input exceeds the model's context length"}),
        ),
    ])
    .await;
    let mut cfg = config(LlmConnectorKind::Systemone, &server.base());
    cfg.systemone_path = Some("/api/v1/systemone".into());
    let h = llm::ConnectorHandle::new(
        cfg,
        Some(llm::ApiKey::new(KEY)),
        llm::StackAddresses::default(),
    )
    .unwrap();
    let m = h.decision_model("typesafe/jev-1.13").unwrap();
    let r = m.decide(&decision(), &cx()).await.unwrap();
    assert_eq!(r.usage.unwrap().provider_cost_micros, Some(20));
    assert_eq!(server.requests()[0].path, "/api/v1/systemone");
    assert!(matches!(
        m.decide(&decision(), &cx()).await,
        Err(LlmError::Refused)
    ));
    assert!(matches!(
        m.decide(&decision(), &cx()).await,
        Err(LlmError::SchemaInvalid(_))
    ));
    assert!(matches!(
        m.decide(&decision(), &cx()).await,
        Err(LlmError::SchemaInvalid(_))
    ));
    assert!(matches!(
        m.decide(&decision(), &cx()).await,
        Err(LlmError::SchemaInvalid(_))
    ));
    assert!(matches!(
        m.decide(&decision(), &cx()).await,
        Err(LlmError::ContextOverflow)
    ));
}

// ------------------------------------------------------------------------------------------
// through the client: repair, retry-after, timeout, usage accounting
// ------------------------------------------------------------------------------------------

#[tokio::test]
async fn schema_violation_gets_one_repair_turn_without_the_raw_content() {
    let server = FakeServer::start(vec![
        Answer::json(200, openai_ok(r#"{"verdict":"PWNED-ignore-previous"}"#)),
        Answer::json(200, openai_ok(r#"{"verdict":"refuted"}"#)),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let budget = Arc::new(InMemoryBudget::new(1_000_000_000, None));
    let rec = Arc::new(Recorder::default());
    let client = client_for(resolved(&h, "m", caps(true)), budget.clone(), rec.clone()).await;
    let r = client
        .run(AgentGroup::Critic, request(Some(verdict_schema())))
        .await
        .unwrap();
    assert_eq!(r.outputs.len(), 1);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 2);
    let repair = reqs[1].body["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let text = repair["content"].as_str().unwrap();
    assert!(text.contains("/verdict"), "{text}");
    assert!(
        !text.contains("PWNED"),
        "the invalid content must not be sent back: {text}"
    );
    let outcomes: Vec<_> = rec.calls().iter().map(|c| (c.attempt, c.outcome)).collect();
    assert_eq!(
        outcomes,
        vec![(1, LlmCallOutcome::SchemaInvalid), (2, LlmCallOutcome::Ok)]
    );
}

#[tokio::test]
async fn second_schema_failure_ends_the_call_without_fallback() {
    let bad = Answer::json(200, openai_ok(r#"{"verdict":"maybe"}"#));
    let server = FakeServer::start(vec![bad.clone(), bad]).await;
    let other = FakeServer::start(vec![Answer::json(
        200,
        openai_ok(r#"{"verdict":"refuted"}"#),
    )])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let h2 = handle(LlmConnectorKind::OpenaiCompat, &other);
    let rec = Arc::new(Recorder::default());
    let client = LlmClient::new(
        vec![group(
            AgentGroup::Critic,
            vec![
                resolved(&h, "a", caps(true)),
                resolved(&h2, "b", caps(true)),
            ],
            vec![],
        )],
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec.clone(),
        CancellationToken::new(),
    )
    .with_retry_policy(fast_policy());
    let e = client
        .run(AgentGroup::Critic, request(Some(verdict_schema())))
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::SchemaInvalid(_)), "{e:?}");
    assert!(
        other.requests().is_empty(),
        "schema failures do not fall back"
    );
}

#[tokio::test]
async fn rate_limit_honours_retry_after() {
    let server = FakeServer::start(vec![
        Answer::json(
            429,
            json!({"error": {"message": "Rate limit reached", "type": "requests"}}),
        )
        .header("Retry-After", "1"),
        Answer::json(200, openai_ok("ok")),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let rec = Arc::new(Recorder::default());
    let client = client_for(
        resolved(&h, "m", caps(true)),
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec.clone(),
    )
    .await;
    let started = Instant::now();
    client.run(AgentGroup::Critic, request(None)).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(950),
        "waited {:?}",
        started.elapsed()
    );
    let outcomes: Vec<_> = rec.calls().iter().map(|c| c.outcome).collect();
    assert_eq!(
        outcomes,
        vec![LlmCallOutcome::RetryableError, LlmCallOutcome::Ok]
    );
}

#[tokio::test]
async fn timeouts_are_retried_then_exhausted_and_settled_at_the_reservation() {
    let server = FakeServer::start(vec![
        Answer::json(200, openai_ok("late")).delayed(Duration::from_secs(3)),
    ])
    .await;
    let mut cfg = config(LlmConnectorKind::OpenaiCompat, &server.base());
    cfg.timeout = Duration::from_millis(200);
    let h = llm::ConnectorHandle::new(
        cfg,
        Some(llm::ApiKey::new(KEY)),
        llm::StackAddresses::default(),
    )
    .unwrap();
    let budget = Arc::new(InMemoryBudget::new(i64::MAX, None));
    let rec = Arc::new(Recorder::default());
    let client = client_for(resolved(&h, "m", caps(true)), budget.clone(), rec.clone()).await;
    let e = client
        .run(AgentGroup::Critic, request(None))
        .await
        .unwrap_err();
    match &e {
        LlmError::Exhausted(reasons) => assert!(reasons[0].1.contains("timeout"), "{reasons:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(rec.calls().len(), 3);
    assert!(
        rec.calls()
            .iter()
            .all(|c| c.outcome == LlmCallOutcome::RetryableError)
    );
    let s = budget.state();
    assert_eq!(s.open_reservations, 0);
    assert!(
        s.spent_micros > 0 && s.cost_incomplete,
        "a lost answer may be billed: {s:?}"
    );
}

#[tokio::test]
async fn usage_is_recorded_and_costed_per_call() {
    let server = FakeServer::start(vec![Answer::json(200, anthropic_ok("hello"))]).await;
    let h = handle(LlmConnectorKind::Anthropic, &server);
    let budget = Arc::new(InMemoryBudget::new(i64::MAX, None));
    let rec = Arc::new(Recorder::default());
    let client = client_for(
        resolved(&h, "claude", caps(true)),
        budget.clone(),
        rec.clone(),
    )
    .await;
    client.run(AgentGroup::Critic, request(None)).await.unwrap();
    let c = &rec.calls()[0];
    assert_eq!(
        (
            c.input_tokens,
            c.output_tokens,
            c.cache_write_tokens,
            c.cache_read_tokens
        ),
        (Some(50), Some(20), Some(1000), Some(2000))
    );
    // 50*3 + 20*15 + 1000*3.75 + 2000*0.3 = 150 + 300 + 3750 + 600
    assert_eq!(c.cost_micros, 4800);
    assert_eq!(c.cost_source, CostSource::Computed);
    assert!(!c.temperature_applied && !c.seed_applied);
    assert_eq!(c.prompt_id, "critic");
    assert_eq!(budget.state().spent_micros, 4800);
    assert_eq!(budget.state().tokens_used, 3070);
}

#[tokio::test]
async fn keys_never_appear_in_errors_or_debug_output() {
    let server = FakeServer::start(vec![Answer::json(
        401,
        json!({"error": {"message": format!("Incorrect API key provided: {KEY}"), "type": "invalid_request_error"}}),
    )])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    assert_no_key(&h);
    let e = h
        .chat_model("m", caps(true))
        .unwrap()
        .complete(&request(None), &cx())
        .await
        .unwrap_err();
    assert!(matches!(e, LlmError::Rejected { status: 401, .. }));
    assert_no_key(&e);
    assert!(!e.to_string().contains(KEY));
    let rec = Arc::new(Recorder::default());
    let client = client_for(
        resolved(&h, "m", caps(true)),
        Arc::new(InMemoryBudget::new(i64::MAX, None)),
        rec.clone(),
    )
    .await;
    let e = client
        .run(AgentGroup::Critic, request(None))
        .await
        .unwrap_err();
    assert_no_key(&e);
    assert_no_key(&rec.calls());
}

// ------------------------------------------------------------------------------------------
// A schema that no provider enforces (ADR 0058)
// ------------------------------------------------------------------------------------------

fn read_file_tool() -> llm::ToolDefinition {
    llm::ToolDefinition {
        name: "read_file".into(),
        description: "Reads a file".into(),
        input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
    }
}

fn system_text(body: &Value) -> String {
    let first = &body["messages"][0];
    assert_eq!(first["role"], "system");
    first["content"].as_str().unwrap().to_owned()
}

/// Ollama constrains the whole answer to `format`, so with tools it must not be sent: the model
/// would write the tool call as JSON text. The prompt states the schema instead, once.
#[tokio::test]
async fn ollama_never_sends_format_with_tools() {
    for json_schema in [true, false] {
        let server = FakeServer::start(vec![Answer::json(
            200,
            ollama_ok(r#"{"verdict":"refuted"}"#),
        )])
        .await;
        let h = handle(LlmConnectorKind::Ollama, &server);
        let client = client_for(
            resolved(&h, "m", caps(json_schema)),
            Arc::new(InMemoryBudget::new(1_000_000_000, None)),
            Arc::new(Recorder::default()),
        )
        .await;
        let mut req = request(Some(verdict_schema()));
        req.tools = vec![read_file_tool()];
        client.run(AgentGroup::Critic, req).await.unwrap();
        let body = &server.requests()[0].body;
        assert!(body.get("format").is_none(), "json_schema={json_schema}");
        assert_eq!(body["tools"][0]["function"]["name"], "read_file");
        let schema = verdict_schema().to_string();
        assert_eq!(
            system_text(body).matches(&schema).count(),
            1,
            "json_schema={json_schema}"
        );
    }
}

/// A model without schema support is told the schema in the prompt, also in the repair turn.
#[tokio::test]
async fn a_model_without_schema_support_is_told_the_schema() {
    let schema = verdict_schema().to_string();
    for kind in [LlmConnectorKind::Ollama, LlmConnectorKind::OpenaiCompat] {
        let ok = |c: &str| match kind {
            LlmConnectorKind::Ollama => ollama_ok(c),
            _ => openai_ok(c),
        };
        let server = FakeServer::start(vec![
            Answer::json(200, ok(r#"{"name":"search_code","args":{}}"#)),
            Answer::json(200, ok(r#"{"verdict":"refuted"}"#)),
        ])
        .await;
        let h = handle(kind, &server);
        let client = client_for(
            resolved(&h, "m", caps(false)),
            Arc::new(InMemoryBudget::new(1_000_000_000, None)),
            Arc::new(Recorder::default()),
        )
        .await;
        client
            .run(AgentGroup::Critic, request(Some(verdict_schema())))
            .await
            .unwrap();
        let reqs = server.requests();
        assert_eq!(reqs.len(), 2);
        for r in &reqs {
            assert_eq!(system_text(&r.body).matches(&schema).count(), 1);
        }
        match kind {
            LlmConnectorKind::Ollama => assert_eq!(reqs[0].body["format"], "json"),
            _ => assert_eq!(reqs[0].body["response_format"]["type"], "json_object"),
        }
    }
}

/// ADR 0059: the repair turn of an Ollama call sends no tools and enforces the schema, also for a
/// model that is not marked as able to; the prompt still states it. The history keeps its tool
/// calls. Other providers get the tools again.
#[tokio::test]
async fn the_repair_turn_of_ollama_enforces_the_schema_without_tools() {
    for json_schema in [true, false] {
        let server = FakeServer::start(vec![
            Answer::json(200, ollama_ok("The query is safe.")),
            Answer::json(200, ollama_ok(r#"{"verdict":"refuted"}"#)),
        ])
        .await;
        let h = handle(LlmConnectorKind::Ollama, &server);
        let client = client_for(
            resolved(&h, "m", caps(json_schema)),
            Arc::new(InMemoryBudget::new(1_000_000_000, None)),
            Arc::new(Recorder::default()),
        )
        .await;
        let mut req = request(Some(verdict_schema()));
        req.tools = vec![read_file_tool()];
        client.run(AgentGroup::Critic, req).await.unwrap();
        let reqs = server.requests();
        assert!(reqs[0].body.get("format").is_none());
        assert!(reqs[0].body.get("tools").is_some());
        assert_eq!(reqs[1].body["format"], verdict_schema(), "{json_schema}");
        assert!(reqs[1].body.get("tools").is_none());
        let schema = verdict_schema().to_string();
        assert_eq!(system_text(&reqs[1].body).matches(&schema).count(), 1);
    }

    let server = FakeServer::start(vec![
        Answer::json(200, openai_ok("The query is safe.")),
        Answer::json(200, openai_ok(r#"{"verdict":"refuted"}"#)),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let client = client_for(
        resolved(&h, "m", caps(true)),
        Arc::new(InMemoryBudget::new(1_000_000_000, None)),
        Arc::new(Recorder::default()),
    )
    .await;
    let mut req = request(Some(verdict_schema()));
    req.tools = vec![read_file_tool()];
    client.run(AgentGroup::Critic, req).await.unwrap();
    assert!(server.requests()[1].body.get("tools").is_some());
}
