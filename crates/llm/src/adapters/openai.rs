//! `openai_compat`: `POST {base}/chat/completions` (OpenAI, OpenRouter, Gemini's
//! OpenAI-compatible endpoint, vLLM, a LiteLLM proxy). Field names checked against the OpenAI
//! chat completions reference and OpenRouter's usage-accounting and error pages (2026-12-20).
//!
//! - `max_completion_tokens`; an endpoint that rejects it (older OpenAI-compatible servers) gets
//!   `max_tokens` from then on (one automatic resend, remembered per connector).
//! - Tools as `function` tools with `tool_choice: auto`.
//! - `response_format`: `json_schema` (strict) when the model supports it, else `json_object`;
//!   the layer validates locally either way. Plain mode (§ 35.5, after a provider refused the
//!   strict schema as too large) always sends `json_object`. Tools are never sent `strict`.
//! - `temperature: 0` / `seed` only when the model's flags allow (recorded per call).
//! - OpenRouter: `usage.cost` (credits, 1 credit = 1 USD) is the provider cost; a 200 answer
//!   carrying an `error` object, or a choice with `finish_reason: "error"`, is an error.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Map, Value, json};

use super::{
    cancellable, error_message, mentions_context_overflow, status_error, strict_refused,
    transport_error, u64_at,
};
use crate::connector::{Connector, ModelSpec, SEED};
use crate::cost::parse_decimal_scaled;
use crate::{
    CallContext, Capabilities, ChatModel, ChatRequest, ChatResponse, ContentBlock, LlmError, Role,
    StopReason, Usage,
};

pub(crate) struct OpenAiModel {
    connector: Arc<Connector>,
    spec: ModelSpec,
}

impl OpenAiModel {
    pub(crate) fn new(connector: Arc<Connector>, spec: ModelSpec) -> Self {
        Self { connector, spec }
    }
}

/// The request body; returns it with whether temperature 0 and the seed were sent. `plain`:
/// no strict `json_schema` (plain mode, § 35.5).
pub(crate) fn build_request(
    spec: &ModelSpec,
    req: &ChatRequest,
    legacy_max_tokens: bool,
    plain: bool,
) -> (Value, bool, bool) {
    let mut messages = Vec::new();
    if !req.system.is_empty() {
        messages.push(json!({"role": "system", "content": req.system}));
    }
    for m in &req.messages {
        match m.role {
            Role::User => {
                // Tool results first: they must follow the assistant turn that called the tools.
                let mut text = String::new();
                for b in &m.content {
                    match b {
                        ContentBlock::ToolResult {
                            call_id,
                            content,
                            is_error,
                        } => {
                            let content = if *is_error {
                                format!("[tool error] {content}")
                            } else {
                                content.clone()
                            };
                            messages.push(json!({"role": "tool", "tool_call_id": call_id, "content": content}));
                        }
                        ContentBlock::Text { text: t } => {
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            text.push_str(t);
                        }
                        ContentBlock::ToolCall { .. } => {}
                    }
                }
                if !text.is_empty() {
                    messages.push(json!({"role": "user", "content": text}));
                }
            }
            Role::Assistant => {
                let mut text = String::new();
                let mut calls = Vec::new();
                for b in &m.content {
                    match b {
                        ContentBlock::Text { text: t } => text.push_str(t),
                        ContentBlock::ToolCall { id, name, input } => calls.push(json!({
                            "id": id,
                            "type": "function",
                            "function": {"name": name, "arguments": input.to_string()},
                        })),
                        ContentBlock::ToolResult { .. } => {}
                    }
                }
                let mut msg = Map::new();
                msg.insert("role".into(), json!("assistant"));
                msg.insert(
                    "content".into(),
                    if text.is_empty() {
                        Value::Null
                    } else {
                        json!(text)
                    },
                );
                if !calls.is_empty() {
                    msg.insert("tool_calls".into(), Value::Array(calls));
                }
                messages.push(Value::Object(msg));
            }
        }
    }
    let caps: &Capabilities = &spec.capabilities;
    let mut body = Map::new();
    body.insert("model".into(), json!(spec.name));
    body.insert("messages".into(), Value::Array(messages));
    let max = spec.max_output(req.max_output_tokens);
    if legacy_max_tokens {
        body.insert("max_tokens".into(), json!(max));
    } else {
        body.insert("max_completion_tokens".into(), json!(max));
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({"type": "function", "function": {
                    "name": t.name, "description": t.description, "parameters": t.input_schema,
                }})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
        body.insert("tool_choice".into(), json!("auto"));
    }
    if let Some(schema) = &req.output_schema {
        if caps.json_schema && !plain {
            body.insert(
                "response_format".into(),
                json!({"type": "json_schema", "json_schema": {"name": "output", "schema": schema, "strict": true}}),
            );
        } else {
            body.insert("response_format".into(), json!({"type": "json_object"}));
        }
    }
    let temperature = caps.sampling;
    if temperature {
        body.insert("temperature".into(), json!(0));
    }
    let seed = caps.seed;
    if seed {
        body.insert("seed".into(), json!(SEED));
    }
    (Value::Object(body), temperature, seed)
}

/// Usage in the neutral form: `input_tokens` excludes cached and cache-written tokens, which
/// OpenAI-style `prompt_tokens` include.
pub(crate) fn parse_usage(v: &Value) -> Option<Usage> {
    let u = v.get("usage")?;
    if !u.is_object() {
        return None;
    }
    let prompt = u64_at(u, "/prompt_tokens").unwrap_or(0);
    let cached = u64_at(u, "/prompt_tokens_details/cached_tokens").unwrap_or(0);
    let written = u64_at(u, "/prompt_tokens_details/cache_write_tokens").unwrap_or(0);
    let output = u64_at(u, "/completion_tokens").unwrap_or(0);
    let provider_cost_micros = u
        .get("cost")
        .filter(|c| c.is_number())
        .and_then(|c| parse_decimal_scaled(&c.to_string(), 6));
    Some(Usage {
        input_tokens: prompt.saturating_sub(cached).saturating_sub(written),
        output_tokens: output,
        cache_read_tokens: cached,
        cache_write_tokens: written,
        provider_cost_micros,
    })
}

fn embedded_error(err: &Value, connector: &Connector) -> LlmError {
    let message = connector.clean(&error_message(Some(&json!({"error": err}))));
    // § 35.5: a refused strict schema embedded in a success answer (an OpenRouter-style error
    // object; the provider's text may sit in `metadata.raw`).
    if matches!(
        err.get("code").and_then(Value::as_u64),
        None | Some(400 | 422)
    ) && crate::strict_schema::mentions_schema_too_large(&err.to_string())
    {
        let status = err
            .get("code")
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok())
            .unwrap_or(400);
        return strict_refused(status, &message);
    }
    let code = err.get("code").and_then(Value::as_u64).unwrap_or(502);
    // § 33.2: OpenRouter embeds a 402 (credit exhausted) in a success answer; string codes
    // (`insufficient_quota`, moderation, `model_not_found`) name the class directly.
    // The recorded status is the embedded client-error code, else the 200 the answer came with.
    let numeric = err.get("code").and_then(Value::as_u64);
    let signal_status = match numeric {
        Some(c) => u16::try_from(c).ok().filter(|c| (400..=499).contains(c)),
        None => Some(400),
    };
    if let Some(s) = signal_status
        && let Some(class) =
            crate::provider_error::provider_signal(s, Some(&json!({ "error": err })), &message)
    {
        return LlmError::Provider {
            status: if numeric.is_some() { s } else { 200 },
            class,
            message,
        };
    }
    match code {
        402 => LlmError::Rejected {
            status: 402,
            message,
        },
        429 => LlmError::RateLimited {
            retry_after_ms: None,
            message,
        },
        400 if mentions_context_overflow(&message) => LlmError::ContextOverflow,
        413 => LlmError::ContextOverflow,
        401 | 403 | 404 | 400 => LlmError::Rejected {
            status: code as u16,
            message,
        },
        _ => LlmError::Transient(format!("provider error: {message}")),
    }
}

/// Parses a 200 answer.
pub(crate) fn parse_response(
    v: &Value,
    connector: &Connector,
    temperature_applied: bool,
    seed_applied: bool,
) -> Result<ChatResponse, LlmError> {
    let choice = v.pointer("/choices/0");
    if choice.is_none() {
        if let Some(err) = v.get("error") {
            return Err(embedded_error(err, connector));
        }
        return Err(LlmError::Transient("malformed response: no choices".into()));
    }
    let choice = choice.unwrap_or(&Value::Null);
    let finish = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .unwrap_or("");
    if finish == "error" {
        let err = choice.get("error").cloned().unwrap_or(json!({}));
        return Err(embedded_error(&err, connector));
    }
    let msg = choice
        .get("message")
        .filter(|m| m.is_object())
        .ok_or_else(|| LlmError::Transient("malformed response: no message".into()))?;
    let usage = parse_usage(v);
    let refused = msg
        .get("refusal")
        .and_then(Value::as_str)
        .is_some_and(|r| !r.is_empty());
    let mut content = Vec::new();
    if let Some(t) = msg.get("content").and_then(Value::as_str)
        && !t.is_empty()
    {
        content.push(ContentBlock::Text { text: t.to_owned() });
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
        for (i, c) in calls.iter().enumerate() {
            let name = c
                .pointer("/function/name")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    LlmError::Transient("malformed response: tool call without a name".into())
                })?;
            let raw = c.pointer("/function/arguments");
            let input = match raw {
                Some(Value::String(s)) => {
                    serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone()))
                }
                Some(other) => other.clone(),
                None => json!({}),
            };
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("call_{i}"), str::to_owned);
            content.push(ContentBlock::ToolCall {
                id,
                name: name.to_owned(),
                input,
            });
        }
    }
    let has_calls = content
        .iter()
        .any(|b| matches!(b, ContentBlock::ToolCall { .. }));
    let stop_reason = if refused || finish == "content_filter" {
        StopReason::Refusal
    } else if has_calls || finish == "tool_calls" {
        StopReason::ToolUse
    } else {
        match finish {
            "stop" => StopReason::End,
            "length" => StopReason::MaxTokens,
            _ => StopReason::Other,
        }
    };
    Ok(ChatResponse {
        content,
        stop_reason,
        usage,
        temperature_applied,
        seed_applied,
    })
}

#[async_trait::async_trait]
impl ChatModel for OpenAiModel {
    fn capabilities(&self) -> &Capabilities {
        &self.spec.capabilities
    }

    async fn complete(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
    ) -> Result<ChatResponse, LlmError> {
        self.send(req, cx, false).await
    }

    async fn complete_plain(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
    ) -> Result<ChatResponse, LlmError> {
        self.send(req, cx, true).await
    }
}

impl OpenAiModel {
    async fn send(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
        plain: bool,
    ) -> Result<ChatResponse, LlmError> {
        let c = &self.connector;
        cancellable(cx, async {
            let _permit = c.permits.acquire().await.map_err(|_| LlmError::Cancelled)?;
            let url = c.url("/chat/completions")?;
            let mut legacy = c.legacy_max_tokens.load(Ordering::Relaxed);
            loop {
                let (body, temperature, seed) = build_request(&self.spec, req, legacy, plain);
                let reply = c
                    .http
                    .post_json(&url, c.bearer(), &body)
                    .await
                    .map_err(transport_error)?;
                let json = reply.json();
                if reply.is_success() {
                    let v =
                        json.ok_or_else(|| LlmError::Transient("malformed response body".into()))?;
                    return parse_response(&v, c, temperature, seed);
                }
                let message = c.clean(&error_message(json.as_ref()));
                if reply.status == 400 && !legacy && message.contains("max_completion_tokens") {
                    legacy = true;
                    c.legacy_max_tokens.store(true, Ordering::Relaxed);
                    continue;
                }
                let code = json
                    .as_ref()
                    .and_then(|j| j.pointer("/error/code"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let overflow =
                    code == "context_length_exceeded" || mentions_context_overflow(&message);
                return Err(status_error(&reply, message, overflow));
            }
        })
        .await
    }
}
