//! LLM connector layer (`docs/design/stage2.md` § 4; ADR 0034).
//!
//! - The traits and types every consumer builds against ([`ChatModel`], [`DecisionModel`],
//!   [`Budget`], [`CallRecorder`], [`ChatRequest`], [`ChatResponse`], ...), fixed by WP1.
//! - Adapters `openai_compat`, `anthropic`, `ollama` and `systemone` behind a
//!   [`ConnectorHandle`] (one per configured connector: SSRF-checked transport, key, concurrency
//!   limit), see [`connector`] and the `adapters` module.
//! - [`LlmClient`]: reservation before every call, settlement, recording, retries, local schema
//!   validation with one repair turn, failover along primary and backups through instance-wide
//!   model health ([`health`], § 34), and ensembles.
//! - The worker job bodies [`test_connector`] and [`import_openrouter_prices`].

pub mod budget;
pub mod client;
pub mod connector;
pub mod cost;
pub mod health;
pub mod http;
pub mod jobs;
pub mod limits;
pub mod listing;
pub mod provider_error;
pub mod secret;
pub mod strict_schema;
pub mod validate;

mod adapters;

pub use adapters::systemone::{MAX_QUESTIONS as MAX_DECISION_QUESTIONS, SCORE_LEVELS};
pub use client::{LlmClient, RetryPolicy, structured_decision_request};
pub use connector::{ConnectorConfig, ConnectorHandle, capabilities_of};
pub use health::{HealthGate, MemoryGate};
pub use http::{Lookup, StackAddresses, SystemLookup};
pub use jobs::{import_openrouter_prices, test_connector};
pub use provider_error::{CallFailure, classify};
pub use secret::ApiKey;
pub use validate::validate_output;

use std::sync::Arc;

use api_types::llm::{AgentGroup, LlmErrorClass};
use app_core::NotImplemented;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// What a model supports (from `llm_models`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub tools: bool,
    pub json_schema: bool,
    pub sampling: bool,
    pub seed: bool,
    pub context_tokens: u32,
    /// The most the model can write in one answer, as its provider or the catalogue says; `None` =
    /// not known. A bound of the provider, not a setting (ADR 0061).
    pub max_output_tokens: Option<u32>,
}

impl Capabilities {
    /// The output cap to send: the requested one, within what the model can write.
    pub fn output_cap(&self, requested: u32) -> u32 {
        requested.clamp(1, self.max_output_tokens.unwrap_or(u32::MAX).max(1))
    }
}

/// Role of a conversation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

/// A content block of a message or response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    ToolCall {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        call_id: String,
        content: String,
        is_error: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
}

/// A read-only tool offered to an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    /// JSON Schema of the input.
    pub input_schema: Value,
}

/// Identity of the prompt (recorded in `llm_calls`, § 5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptRef {
    pub id: String,
    /// `major.minor`.
    pub version: String,
    /// sha256 of the rendered template, 64 hex characters.
    pub hash: String,
}

/// A provider-neutral request (§ 4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatRequest {
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDefinition>,
    /// JSON Schema of the expected output (`crates/agents/schemas`); validated locally always.
    pub output_schema: Option<Value>,
    pub max_output_tokens: u32,
    pub prompt: PromptRef,
}

/// Why the model stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    End,
    ToolUse,
    MaxTokens,
    Refusal,
    Other,
}

/// Token usage of one call; `provider_cost_micros` when the provider reports a cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub provider_cost_micros: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResponse {
    pub content: Vec<ContentBlock>,
    pub stop_reason: StopReason,
    /// `None` when the provider returned no usage (scan marked `cost_incomplete`).
    pub usage: Option<Usage>,
    /// Whether temperature 0 / a fixed seed were actually sent (D6, recorded per call).
    pub temperature_applied: bool,
    pub seed_applied: bool,
}

/// Per-call context: scan, task, cancellation.
#[derive(Debug, Clone)]
pub struct CallContext {
    pub scan_id: Option<Uuid>,
    pub task_id: Option<Uuid>,
    pub group: AgentGroup,
    pub cancel: CancellationToken,
    /// The repair turn after an answer that did not match its schema: the model must answer now.
    /// An adapter whose provider cannot enforce a schema next to tools sends no tools then.
    pub repair: bool,
}

/// A decision-layer request (§ 18): named questions about one fenced state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub state: String,
    pub questions: Vec<DecisionQuestion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionQuestion {
    pub name: String,
    /// `noul` (yes/no with P(true)) or `score` (0-4).
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    /// Answers by question name; a missing answer fails closed.
    pub answers: Vec<(String, f64)>,
    pub usage: Option<Usage>,
}

/// Cost of a call in micro-USD and how it was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub micros: i64,
    pub source: api_types::scans::CostSource,
}

/// An open reservation (§ 4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    pub scan_id: Uuid,
    pub task_id: Option<Uuid>,
    pub micros: i64,
    pub tokens: i64,
}

/// A refused reservation; `final_denial` is false while other reservations of the scan are open
/// (the caller waits for a settlement instead of declaring the budget exhausted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("budget reservation denied (final: {final_denial})")]
pub struct BudgetDenied {
    pub final_denial: bool,
}

/// Errors of the LLM layer.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum LlmError {
    #[error(transparent)]
    NotImplemented(#[from] NotImplemented),
    #[error(transparent)]
    Budget(#[from] BudgetDenied),
    #[error("cancelled")]
    Cancelled,
    /// The output failed schema validation twice (one repair turn, § 4.3).
    #[error("schema invalid: {0}")]
    SchemaInvalid(String),
    #[error("refused by the model")]
    Refused,
    #[error("context overflow")]
    ContextOverflow,
    /// Retryable on the same model (408, 5xx, timeout, connection).
    #[error("transient: {0}")]
    Transient(String),
    /// HTTP 429, retryable on the same model after `retry_after_ms` (the provider's
    /// `Retry-After`, capped by the retry policy) or the usual backoff.
    #[error("rate limited: {message}")]
    RateLimited {
        retry_after_ms: Option<u64>,
        message: String,
    },
    /// The outbound network policy (§ 4.8) refused the target; no connection was made.
    #[error("blocked: {0}")]
    Blocked(String),
    /// Not retried on the same model (400, 401, 403, 404, 413).
    #[error("request rejected ({status}): {message}")]
    Rejected { status: u16, message: String },
    /// The provider's error body named a class its status alone does not give (§ 33.2): missing
    /// credit sent as 429 or 400, moderation, an unknown model sent as 400. Not retried on the
    /// same model; falls back by class (§ 33.3). `message` is sanitised.
    #[error("provider error ({status}, {class}): {message}")]
    Provider {
        status: u16,
        class: LlmErrorClass,
        message: String,
    },
    /// The model is a decision model (§ 18, § 34.14): its provider serves it on the decision
    /// endpoint only, never on chat. `status` 0: refused before any HTTP call (a decision model
    /// asked as a chat model); 400: the provider answered so (OpenRouter: "... is a decisions
    /// model and cannot be used with the chat/completions endpoint"). Class `bad_request` for the
    /// provider's answer and `other` for the local refusal: neither counts against model or
    /// connector health (§ 34.4); not retried on the same model.
    #[error("decision model: served on the decision endpoint only (status {status})")]
    DecisionModel { status: u16 },
    /// The provider refused the strict schema of the request as too large or too complex to
    /// enforce (§ 35.5, ADR 0053; [`strict_schema`]). Class `bad_request` (no new wire class);
    /// `message` is sanitised and starts with "strict schema refused". The client resends the
    /// call once on the same model in plain mode; it never counts against model or connector
    /// health (§ 34.4: `bad_request` is an answer). If plain mode is refused too, the chain
    /// moves to the next model.
    #[error("strict schema refused ({status}): {message}")]
    StrictSchemaRefused { status: u16, message: String },
    /// Every model of the group failed; `(model name, reason)` per model.
    #[error("all models failed")]
    Exhausted(Vec<(String, String)>),
    #[error("no usable model configured for group {0}")]
    NoModel(AgentGroup),
    /// No model of the group was available (§ 34.7 step 4): every one was out of rotation
    /// instance-wide (or became so through this call) and no trial could be claimed. No request,
    /// no reservation, no recorded call for the skipped models. `class` is the reason of the
    /// models left: a hard refusal (`insufficient_credit`, `auth`, `model_not_found`) when any of
    /// them was out for one, else the first model's soft class. Replaces the per-scan circuit
    /// breaker's `CircuitOpen` and `ProviderRefused` (ADR 0049).
    #[error("out of rotation ({class})")]
    OutOfRotation { class: LlmErrorClass },
}

/// A chat model behind one connector (§ 4.1).
#[async_trait::async_trait]
pub trait ChatModel: Send + Sync {
    fn capabilities(&self) -> &Capabilities;
    async fn complete(&self, req: &ChatRequest, cx: &CallContext)
    -> Result<ChatResponse, LlmError>;

    /// The same call without provider-side strictness (§ 35.5, ADR 0053): no enforced output
    /// schema (JSON mode where the provider has one) and non-strict tools. The client uses it
    /// after [`LlmError::StrictSchemaRefused`] and validates the answer locally as always. The
    /// default is [`ChatModel::complete`] (an engine that sends nothing strict).
    async fn complete_plain(
        &self,
        req: &ChatRequest,
        cx: &CallContext,
    ) -> Result<ChatResponse, LlmError> {
        self.complete(req, cx).await
    }
}

/// A decision-layer engine (§ 18).
#[async_trait::async_trait]
pub trait DecisionModel: Send + Sync {
    async fn decide(
        &self,
        req: &DecisionRequest,
        cx: &CallContext,
    ) -> Result<DecisionResponse, LlmError>;
}

/// Budget accounting, implemented by the worker over `scans` (§ 4.7).
#[async_trait::async_trait]
pub trait Budget: Send + Sync {
    async fn reserve(&self, micros: i64, tokens: i64) -> Result<Reservation, BudgetDenied>;
    async fn settle(
        &self,
        r: Reservation,
        usage: Option<&Usage>,
        cost: Cost,
    ) -> Result<(), LlmError>;
}

/// Records one call in `llm_calls` (and the debug payload when enabled), implemented by the
/// worker.
#[async_trait::async_trait]
pub trait CallRecorder: Send + Sync {
    async fn record(
        &self,
        call: app_core::repo::scans::NewLlmCall,
        payload: Option<(Value, Option<Value>)>,
    ) -> Result<i64, LlmError>;
}

/// The result of running a group: the merged output and the models that produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupResult {
    /// Validated outputs, one per ensemble member (one without an ensemble).
    pub outputs: Vec<ChatResponse>,
    /// `llm_models.id` of the model behind each output.
    pub model_ids: Vec<Uuid>,
}

/// The engine behind one configured model: a chat model, or a decision engine (§ 18): any model
/// that is a decision model by the rule of § 34.14, whatever its connector kind, called on its
/// provider's decision endpoint. The `structured_llm` engine is a chat model answering a JSON
/// Schema.
#[derive(Clone)]
pub enum ModelHandle {
    Chat(Arc<dyn ChatModel>),
    Decision(Arc<dyn DecisionModel>),
}

/// One model of a group as resolved at scan start: what the client needs to price, reserve and
/// record a call (`llm_calls.connector_id`, `model_id`, `model_name`) besides the engine itself.
#[derive(Clone)]
pub struct ResolvedModel {
    /// `llm_models.id`.
    pub id: Uuid,
    pub connector_id: Uuid,
    /// `llm_models.model_name` as sent to the provider.
    pub model_name: String,
    /// Micro-USD per million tokens; a `None` price makes the model unusable while a cost
    /// ceiling applies (§ 4.6), which the resolver checks before the scan starts.
    pub prices: app_core::repo::llm_models::Prices,
    pub capabilities: Capabilities,
    pub handle: ModelHandle,
}

/// A group's resolved models (from `scans.config_snapshot`).
pub struct ResolvedGroup {
    pub group: AgentGroup,
    /// The chain: primary, backup 1, backup 2 (the usable ones at scan start, § 34.7). The
    /// configured place of each entry is given to the client with
    /// [`LlmClient::with_roles`]; without it the index is the place.
    pub models: Vec<ResolvedModel>,
    /// Ensemble members (`hunters`, `critic` only).
    pub ensemble: Vec<ResolvedModel>,
    pub max_iterations: u32,
}

/// Result of a connector test (`llm_connectors.last_test_*`, § 21.1 `llm_connectors.test`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorTestOutcome {
    pub status: api_types::llm::ConnectorTestStatus,
    /// Stored in `last_test_details`: latency, models the endpoint lists, the error class.
    /// Never contains the key or a response body.
    pub details: Value,
}
