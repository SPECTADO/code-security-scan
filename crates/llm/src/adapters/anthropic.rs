//! `anthropic`: `POST {base}/v1/messages` with the connector's pinned `anthropic-version`.
//! Field names checked against the Messages API reference, the stop-reason, structured-output
//! and error pages (2026-12-20).
//!
//! - **No sampling parameters** unless the model flag allows them **and** the version is
//!   `2023-06-01` (on `2026-10-21` any `temperature`/`top_p`/`top_k` is a 400 on every model);
//!   never a seed (Anthropic has none). Both are recorded as not applied (D6).
//! - Tools with `strict: true` and `tool_choice: {"type": "auto"}` only (a forced choice is a
//!   400 on current models).
//! - Structured output through `output_config.format = {type: json_schema, schema}`.
//! - Plain mode (§ 35.5, after the provider refused the strict schema as too large): no
//!   `output_config` and tools without `strict`; the client states the schema in the prompt and
//!   validates locally.
//! - One prompt-cache breakpoint on the system prompt (every task of a scan repeats it).
//! - `stop_reason: refusal` (an HTTP 200) is a refusal; `model_context_window_exceeded` is a
//!   truncated answer.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::{
    cancellable, error_message, mentions_context_overflow, status_error, transport_error, u64_at,
};
use crate::connector::{Connector, DEFAULT_ANTHROPIC_VERSION, ModelSpec};
use crate::http::secret_header;
use crate::{
    CallContext, Capabilities, ChatModel, ChatRequest, ChatResponse, ContentBlock, LlmError, Role,
    StopReason, Usage,
};

/// The only version on which sampling parameters may still be sent (to older models).
const SAMPLING_VERSION: &str = "2023-06-01";

pub(crate) struct AnthropicModel {
    connector: Arc<Connector>,
    spec: ModelSpec,
}

impl AnthropicModel {
    pub(crate) fn new(connector: Arc<Connector>, spec: ModelSpec) -> Self {
        Self { connector, spec }
    }
}

fn block(b: &ContentBlock) -> Value {
    match b {
        ContentBlock::Text { text } => json!({"type": "text", "text": text}),
        ContentBlock::ToolCall { id, name, input } => {
            json!({"type": "tool_use", "id": id, "name": name, "input": input})
        }
        ContentBlock::ToolResult {
            call_id,
            content,
            is_error,
        } => {
            json!({"type": "tool_result", "tool_use_id": call_id, "content": content, "is_error": is_error})
        }
    }
}

/// The request body; returns it with whether temperature 0 was sent (a seed never is).
/// `plain`: nothing strict (plain mode, § 35.5).
pub(crate) fn build_request(
    spec: &ModelSpec,
    req: &ChatRequest,
    version: &str,
    plain: bool,
) -> (Value, bool) {
    let mut body = Map::new();
    body.insert("model".into(), json!(spec.name));
    body.insert(
        "max_tokens".into(),
        json!(spec.max_output(req.max_output_tokens)),
    );
    if !req.system.is_empty() {
        body.insert(
            "system".into(),
            json!([{"type": "text", "text": req.system, "cache_control": {"type": "ephemeral"}}]),
        );
    }
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|m| {
            let role = match m.role {
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            json!({"role": role, "content": m.content.iter().map(block).collect::<Vec<_>>()})
        })
        .collect();
    body.insert("messages".into(), Value::Array(messages));
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({"name": t.name, "description": t.description,
                       "input_schema": t.input_schema, "strict": !plain})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
        body.insert("tool_choice".into(), json!({"type": "auto"}));
    }
    if let Some(schema) = &req.output_schema
        && spec.capabilities.json_schema
        && !plain
    {
        body.insert(
            "output_config".into(),
            json!({"format": {"type": "json_schema", "schema": schema}}),
        );
    }
    let temperature = spec.capabilities.sampling && version == SAMPLING_VERSION;
    if temperature {
        body.insert("temperature".into(), json!(0));
    }
    (Value::Object(body), temperature)
}

pub(crate) fn parse_usage(v: &Value) -> Option<Usage> {
    let u = v.get("usage").filter(|u| u.is_object())?;
    Some(Usage {
        input_tokens: u64_at(u, "/input_tokens").unwrap_or(0),
        output_tokens: u64_at(u, "/output_tokens").unwrap_or(0),
        cache_read_tokens: u64_at(u, "/cache_read_input_tokens").unwrap_or(0),
        cache_write_tokens: u64_at(u, "/cache_creation_input_tokens").unwrap_or(0),
        provider_cost_micros: None,
    })
}

pub(crate) fn parse_response(
    v: &Value,
    temperature_applied: bool,
) -> Result<ChatResponse, LlmError> {
    let blocks = v
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| LlmError::Transient("malformed response: no content".into()))?;
    let mut content = Vec::new();
    for b in blocks {
        match b.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = b.get("text").and_then(Value::as_str) {
                    content.push(ContentBlock::Text { text: t.to_owned() });
                }
            }
            Some("tool_use") => {
                let id = b.get("id").and_then(Value::as_str);
                let name = b.get("name").and_then(Value::as_str);
                let (Some(id), Some(name)) = (id, name) else {
                    return Err(LlmError::Transient(
                        "malformed response: incomplete tool_use".into(),
                    ));
                };
                content.push(ContentBlock::ToolCall {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    input: b.get("input").cloned().unwrap_or(json!({})),
                });
            }
            // thinking, redacted_thinking and server-tool blocks carry nothing the agents use
            _ => {}
        }
    }
    let stop_reason = match v.get("stop_reason").and_then(Value::as_str) {
        Some("end_turn" | "stop_sequence") => StopReason::End,
        Some("tool_use") => StopReason::ToolUse,
        Some("max_tokens" | "model_context_window_exceeded") => StopReason::MaxTokens,
        Some("refusal") => StopReason::Refusal,
        _ => StopReason::Other,
    };
    Ok(ChatResponse {
        content,
        stop_reason,
        usage: parse_usage(v),
        temperature_applied,
        seed_applied: false,
    })
}

#[async_trait::async_trait]
impl ChatModel for AnthropicModel {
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

impl AnthropicModel {
    async fn send(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
        plain: bool,
    ) -> Result<ChatResponse, LlmError> {
        let c = &self.connector;
        cancellable(cx, async {
            let _permit = c.permits.acquire().await.map_err(|_| LlmError::Cancelled)?;
            let version = c
                .config
                .anthropic_version
                .as_deref()
                .unwrap_or(DEFAULT_ANTHROPIC_VERSION);
            let (body, temperature) = build_request(&self.spec, req, version, plain);
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(k) = &c.key
                && let Some((n, v)) = secret_header("x-api-key", k.expose())
            {
                headers.insert(n, v);
            }
            if let Ok(v) = reqwest::header::HeaderValue::from_str(version) {
                headers.insert("anthropic-version", v);
            }
            let url = c.url("/v1/messages")?;
            let reply = c
                .http
                .post_json(&url, headers, &body)
                .await
                .map_err(transport_error)?;
            let json = reply.json();
            if reply.is_success() {
                let v =
                    json.ok_or_else(|| LlmError::Transient("malformed response body".into()))?;
                return parse_response(&v, temperature);
            }
            let message = c.clean(&error_message(json.as_ref()));
            let overflow = mentions_context_overflow(&message);
            Err(status_error(&reply, message, overflow))
        })
        .await
    }
}
