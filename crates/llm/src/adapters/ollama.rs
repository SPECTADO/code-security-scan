//! `ollama`: native `POST {base}/api/chat` (checked against Ollama's API documentation,
//! 2026-12-20). The native API is used because it takes `options.num_ctx` (always sent, equal
//! to the model's configured context: Ollama otherwise truncates silently), `options.seed`,
//! `options.temperature`, `format` as a JSON Schema and native tools. `stream: false`.
//!
//! `format` and `tools` are never sent together (ADR 0058): Ollama constrains the whole answer to
//! `format`, so the model cannot emit a native tool call and writes it as JSON text instead. A
//! request with tools states the schema in the system prompt; the client validates the answer.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::{
    cancellable, clean_message, error_message, mentions_context_overflow, status_error,
    transport_error, u64_at,
};
use crate::connector::{Connector, ModelSpec, SEED};
use crate::secret::ApiKey;
use crate::strict_schema;
use crate::{
    CallContext, Capabilities, ChatModel, ChatRequest, ChatResponse, ContentBlock, LlmError, Role,
    StopReason, Usage,
};

pub(crate) struct OllamaModel {
    connector: Arc<Connector>,
    spec: ModelSpec,
}

impl OllamaModel {
    pub(crate) fn new(connector: Arc<Connector>, spec: ModelSpec) -> Self {
        Self { connector, spec }
    }
}

/// Tool results name the tool, not the call: find the name of call `id` in earlier turns.
fn tool_name_of<'a>(req: &'a ChatRequest, id: &str) -> Option<&'a str> {
    req.messages
        .iter()
        .flat_map(|m| &m.content)
        .find_map(|b| match b {
            ContentBlock::ToolCall { id: i, name, .. } if i == id => Some(name.as_str()),
            _ => None,
        })
}

/// The request body; `plain`: `format: "json"` instead of the schema (plain mode, § 35.5).
/// With tools no `format` is sent at all.
/// Ollama compiles the schema locally and has no known size refusal; plain mode is reached only
/// if a server answers with one of [`crate::strict_schema`]'s phrases.
pub(crate) fn build_request(
    spec: &ModelSpec,
    req: &ChatRequest,
    plain: bool,
    repair: bool,
) -> (Value, bool, bool) {
    // ADR 0058: `format` binds the whole answer, so it cannot go together with tools. The repair
    // turn needs the answer and nothing else: no tools, and the schema enforced for every model.
    let tools: &[crate::ToolDefinition] = if repair && req.output_schema.is_some() {
        &[]
    } else {
        &req.tools
    };
    let mut messages = Vec::new();
    // In plain mode the client has already put the schema into the system prompt.
    let system = match &req.output_schema {
        Some(schema) if !req.tools.is_empty() && !plain => {
            strict_schema::with_schema_note(&req.system, schema)
        }
        _ => req.system.clone(),
    };
    if !system.is_empty() {
        messages.push(json!({"role": "system", "content": system}));
    }
    for m in &req.messages {
        match m.role {
            Role::User => {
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
                            let mut msg = json!({"role": "tool", "content": content});
                            if let Some(name) = tool_name_of(req, call_id) {
                                msg["tool_name"] = json!(name);
                            }
                            messages.push(msg);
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
                        ContentBlock::ToolCall { name, input, .. } => {
                            calls.push(json!({"function": {"name": name, "arguments": input}}));
                        }
                        ContentBlock::ToolResult { .. } => {}
                    }
                }
                let mut msg = json!({"role": "assistant", "content": text});
                if !calls.is_empty() {
                    msg["tool_calls"] = Value::Array(calls);
                }
                messages.push(msg);
            }
        }
    }
    let caps = &spec.capabilities;
    let mut options = Map::new();
    options.insert("num_ctx".into(), json!(caps.context_tokens));
    options.insert(
        "num_predict".into(),
        json!(spec.max_output(req.max_output_tokens)),
    );
    if caps.sampling {
        options.insert("temperature".into(), json!(0));
    }
    if caps.seed {
        options.insert("seed".into(), json!(SEED));
    }
    let mut body = Map::new();
    body.insert("model".into(), json!(spec.name));
    body.insert("messages".into(), Value::Array(messages));
    body.insert("stream".into(), json!(false));
    body.insert("options".into(), Value::Object(options));
    if !tools.is_empty() {
        let tools: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({"type": "function", "function": {
                    "name": t.name, "description": t.description, "parameters": t.input_schema,
                }})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    if let Some(schema) = &req.output_schema
        && tools.is_empty()
    {
        body.insert(
            "format".into(),
            if repair || (caps.json_schema && !plain) {
                schema.clone()
            } else {
                json!("json")
            },
        );
    }
    (Value::Object(body), caps.sampling, caps.seed)
}

pub(crate) fn parse_response(
    v: &Value,
    key: Option<&ApiKey>,
    temperature_applied: bool,
    seed_applied: bool,
) -> Result<ChatResponse, LlmError> {
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(LlmError::Transient(format!(
            "provider error: {}",
            clean_message(e, key)
        )));
    }
    let msg = v
        .get("message")
        .filter(|m| m.is_object())
        .ok_or_else(|| LlmError::Transient("malformed response: no message".into()))?;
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
            let input = match c.pointer("/function/arguments") {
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
    let stop_reason = if has_calls {
        StopReason::ToolUse
    } else {
        match v.get("done_reason").and_then(Value::as_str) {
            Some("stop") | None => StopReason::End,
            Some("length") => StopReason::MaxTokens,
            Some(_) => StopReason::Other,
        }
    };
    let usage = match (u64_at(v, "/prompt_eval_count"), u64_at(v, "/eval_count")) {
        (None, None) => None,
        (i, o) => Some(Usage {
            input_tokens: i.unwrap_or(0),
            output_tokens: o.unwrap_or(0),
            ..Usage::default()
        }),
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
impl ChatModel for OllamaModel {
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

impl OllamaModel {
    async fn send(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
        plain: bool,
    ) -> Result<ChatResponse, LlmError> {
        let c = &self.connector;
        cancellable(cx, async {
            let _permit = c.permits.acquire().await.map_err(|_| LlmError::Cancelled)?;
            let (body, temperature, seed) = build_request(&self.spec, req, plain, cx.repair);
            let url = c.url("/api/chat")?;
            let reply = c
                .http
                .post_json(&url, c.bearer(), &body)
                .await
                .map_err(transport_error)?;
            let json = reply.json();
            if reply.is_success() {
                let v =
                    json.ok_or_else(|| LlmError::Transient("malformed response body".into()))?;
                return parse_response(&v, c.key.as_ref(), temperature, seed);
            }
            let message = c.clean(&error_message(json.as_ref()));
            let overflow = mentions_context_overflow(&message);
            Err(status_error(&reply, message, overflow))
        })
        .await
    }
}
