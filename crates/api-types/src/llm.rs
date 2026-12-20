//! LLM connectors, models and agent group configuration (docs/design/stage2.md § 3.2, § 4,
//! § 21.1). Admin-only. Keys are write-only: responses carry `key_hint`, never a key.
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;

crate::wire_enum! {
    /// Connector adapter (§ 4.2).
    pub enum LlmConnectorKind {
        OpenaiCompat => "openai_compat",
        Anthropic => "anthropic",
        Ollama => "ollama",
        Systemone => "systemone",
    }
}

crate::wire_enum! {
    /// Result of the last `llm_connectors.test` run.
    pub enum ConnectorTestStatus {
        Untested => "untested",
        Ok => "ok",
        Failed => "failed",
    }
}

crate::wire_enum! {
    /// Where a model's prices come from (§ 4.6).
    pub enum PriceSource {
        Manual => "manual",
        Openrouter => "openrouter",
    }
}

crate::wire_enum! {
    /// Agent group (§ 2); each has an ordered model list.
    pub enum AgentGroup {
        Mapping => "mapping",
        Planner => "planner",
        FirstPass => "first_pass",
        Hunters => "hunters",
        Critic => "critic",
        Reporter => "reporter",
        TestWriter => "test_writer",
        Decision => "decision",
    }
}

crate::wire_enum! {
    /// Engine of the optional decision layer (§ 18).
    pub enum DecisionEngine {
        Systemone => "systemone",
        StructuredLlm => "structured_llm",
    }
}

/// An LLM endpoint configured by an admin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmConnector {
    pub id: uuid::Uuid,
    pub name: String,
    pub kind: LlmConnectorKind,
    /// Canonical serialisation (§ 4.8).
    pub base_url: String,
    /// Last characters of the stored key; `null` when no key is stored.
    pub key_hint: Option<String>,
    /// Admin opt-in to private addresses (audited).
    pub allow_private_network: bool,
    /// Only for `systemone`: `/v1/systemone` or `/api/v1/systemone`.
    pub systemone_path: Option<String>,
    /// Only for `anthropic` (`YYYY-MM-DD`).
    pub anthropic_version: Option<String>,
    pub timeout_secs: i32,
    pub max_concurrency: i32,
    pub last_test_status: ConnectorTestStatus,
    pub last_test_details: Option<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_tested_at: Option<Timestamp>,
    pub enabled: bool,
    pub model_count: i32,
    pub created_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `llm_connectors.create` (admin + re-auth).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateLlmConnectorRequest {
    pub name: String,
    pub kind: LlmConnectorKind,
    pub base_url: String,
    /// Write-only API key; stored encrypted (purpose `llm_api_key`).
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default)]
    pub systemone_path: Option<String>,
    #[serde(default)]
    pub anthropic_version: Option<String>,
    /// Default 600.
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    /// Default 4.
    #[serde(default)]
    pub max_concurrency: Option<i32>,
    #[serde(default)]
    pub enabled: bool,
}

/// PATCH of a connector. Changing `base_url` or `kind` clears the stored key unless `key` is sent (§ 4.8).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateLlmConnectorRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<LlmConnectorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// A new key, or `null` to remove the stored key.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub key: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_private_network: Option<bool>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub systemone_path: Option<Option<String>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub anthropic_version: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// `llm_connectors.update` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateLlmConnectorParams {
    pub id: uuid::Uuid,
    pub patch: UpdateLlmConnectorRequest,
}

/// A worker job was enqueued; its result arrives as an event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobAccepted {
    pub job_id: uuid::Uuid,
}

/// A model offered by a connector. Prices are micro-USD per million tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModel {
    pub id: uuid::Uuid,
    pub connector_id: uuid::Uuid,
    pub model_name: String,
    pub display_name: String,
    pub context_tokens: i32,
    pub max_output_tokens: i32,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    pub supports_sampling_params: bool,
    pub supports_seed: bool,
    pub price_input: Option<i64>,
    pub price_output: Option<i64>,
    pub price_cache_read: Option<i64>,
    pub price_cache_write: Option<i64>,
    pub price_source: PriceSource,
    #[serde(with = "time::serde::rfc3339::option")]
    pub price_updated_at: Option<Timestamp>,
    pub enabled: bool,
    /// Recorded for decision models (licence drift, § 18).
    pub weights_digest: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `llm_models.list` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmModelListQuery {
    pub connector_id: uuid::Uuid,
}

/// Params naming one connector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorIdParams {
    pub connector_id: uuid::Uuid,
}

/// `llm_models.create` (admin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateLlmModelRequest {
    pub connector_id: uuid::Uuid,
    pub model_name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub context_tokens: i32,
    pub max_output_tokens: i32,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    pub supports_sampling_params: bool,
    pub supports_seed: bool,
    #[serde(default)]
    pub price_input: Option<i64>,
    #[serde(default)]
    pub price_output: Option<i64>,
    #[serde(default)]
    pub price_cache_read: Option<i64>,
    #[serde(default)]
    pub price_cache_write: Option<i64>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub weights_digest: Option<String>,
}

/// PATCH of a model.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UpdateLlmModelRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_json_schema: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_sampling_params: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_seed: Option<bool>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub price_input: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub price_output: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub price_cache_read: Option<Option<i64>>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub price_cache_write: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub weights_digest: Option<Option<String>>,
}

/// `llm_models.update` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateLlmModelParams {
    pub id: uuid::Uuid,
    pub patch: UpdateLlmModelRequest,
}

/// A model as referenced from a group configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRef {
    pub id: uuid::Uuid,
    pub connector_id: uuid::Uuid,
    pub connector_name: String,
    pub model_name: String,
    pub display_name: String,
    /// Enabled, connector enabled, priced when a ceiling applies.
    pub usable: bool,
}

/// Configuration of one agent group, global (`project_id = null`) or a project override.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentGroupConfig {
    pub id: uuid::Uuid,
    pub project_id: Option<uuid::Uuid>,
    pub agent_group: AgentGroup,
    /// Ordered: the first usable model runs, the rest are fallbacks.
    pub fallback_models: Vec<ModelRef>,
    /// Only `hunters` and `critic`.
    pub ensemble_models: Vec<ModelRef>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
    pub decision_engine: Option<DecisionEngine>,
    pub updated_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// What a scan of the project would use for one group (§ 4.9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedAgentGroup {
    pub agent_group: AgentGroup,
    /// `project`, `global` or `none`.
    pub source: String,
    pub config: Option<AgentGroupConfig>,
    /// Capability warnings, e.g. no usable model.
    pub problems: Vec<String>,
}

/// `agent_configs.get` params.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentConfigsQuery {
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
}

/// Global group configs, the project's overrides and the resolved result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentConfigsResponse {
    pub global: Vec<AgentGroupConfig>,
    pub project_overrides: Vec<AgentGroupConfig>,
    pub resolved: Vec<ResolvedAgentGroup>,
}

/// `agent_configs.put`: global (admin) or a project override (`project_id`, project admin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutAgentConfigParams {
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
    pub agent_group: AgentGroup,
    pub fallback_models: Vec<uuid::Uuid>,
    #[serde(default)]
    pub ensemble_models: Vec<uuid::Uuid>,
    #[serde(default)]
    pub max_iterations: Option<i32>,
    #[serde(default)]
    pub max_output_tokens: Option<i32>,
    #[serde(default)]
    pub decision_engine: Option<DecisionEngine>,
}

/// `agent_configs.delete_override` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeleteAgentOverrideParams {
    pub project_id: uuid::Uuid,
    pub agent_group: AgentGroup,
}
