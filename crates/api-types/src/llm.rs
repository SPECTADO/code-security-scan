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
    /// Typed class of a failed model call (§ 33.2, ADR 0047), recorded in `llm_calls.error_class`
    /// and derived in `crates/llm` from the provider's answer (never from free text alone):
    /// `insufficient_credit` (HTTP 402 and provider equivalents such as OpenAI's 429
    /// `insufficient_quota` or Anthropic's "credit balance is too low"), `auth` (401, 403 that is
    /// not a content refusal), `model_not_found` (404 or the provider's "model does not exist"),
    /// `bad_request` (400, 413 that is not a context overflow, 422), `rate_limited` (429 that is
    /// not a credit refusal), `context_overflow`, `timeout`, `connection` (refused, reset or
    /// failed connection; no HTTP answer), `server_error` (5xx, 408), `malformed_response` (a
    /// success status with a body that is not the documented shape), `content_policy` (the
    /// provider refused the request on moderation grounds), `blocked_by_network_policy` (our
    /// outbound policy refused the address, § 4.8; no request left), `other`.
    ///
    /// Hard refusals, which retrying does not heal: `insufficient_credit` and `auth` (per
    /// connector) and `model_not_found` (per model).
    pub enum LlmErrorClass {
        InsufficientCredit => "insufficient_credit",
        Auth => "auth",
        ModelNotFound => "model_not_found",
        BadRequest => "bad_request",
        RateLimited => "rate_limited",
        ContextOverflow => "context_overflow",
        Timeout => "timeout",
        Connection => "connection",
        ServerError => "server_error",
        MalformedResponse => "malformed_response",
        ContentPolicy => "content_policy",
        BlockedByNetworkPolicy => "blocked_by_network_policy",
        Other => "other",
    }
}

impl LlmErrorClass {
    /// A refusal that retrying does not heal (§ 33.3): the probe stops calling the model, and
    /// model health takes the model (`model_not_found`) or its connector (`insufficient_credit`,
    /// `auth`) out of rotation at once (§ 34.4).
    pub fn is_hard_refusal(self) -> bool {
        matches!(
            self,
            Self::InsufficientCredit | Self::Auth | Self::ModelNotFound
        )
    }
}

crate::wire_enum! {
    /// Instance-wide health of a model or a connector (§ 34.3, ADR 0049 D26). `healthy`: in
    /// rotation; `out_soft`: out after three soft failures in a row (models only); `out_hard`:
    /// out after a hard refusal (`model_not_found` for a model, `insufficient_credit` or `auth`
    /// for a connector); `trial`: one trial call is deciding whether it comes back. A model's
    /// effective state is the worse of its own and its connector's (`out_hard` > `out_soft` >
    /// `trial` > `healthy`).
    pub enum HealthState {
        Healthy => "healthy",
        OutSoft => "out_soft",
        OutHard => "out_hard",
        Trial => "trial",
    }
}

crate::wire_enum! {
    /// Whose row decides a model's effective health (§ 34.3, § 34.6).
    pub enum HealthCause {
        Model => "model",
        Connector => "connector",
    }
}

crate::wire_enum! {
    /// How a model or connector last came back into rotation (§ 34.5).
    pub enum HealthBackVia {
        Trial => "trial",
        Admin => "admin",
    }
}

/// Health of a connector (`llm_connectors.list`/`get`, admin only, § 34.3). A connector out of
/// rotation takes every model of it out (§ 34.6). `reason_message` is the sanitised provider text
/// (plain text, at most 300 characters plus an ellipsis); the reason fields are set while the
/// state is not `healthy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorHealth {
    /// Never `out_soft`.
    pub state: HealthState,
    /// Consecutive out episodes without a successful trial (the backoff step).
    pub out_count: i16,
    /// `insufficient_credit` or `auth`.
    pub reason_class: Option<LlmErrorClass>,
    pub reason_http_status: Option<i16>,
    pub reason_message: Option<String>,
    /// Start of the current out episode.
    #[serde(with = "time::serde::rfc3339::option")]
    pub out_since: Option<Timestamp>,
    /// A trial call is due from this time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub out_until: Option<Timestamp>,
    pub back_via: Option<HealthBackVia>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub back_at: Option<Timestamp>,
    /// The admin who put it back (`back_via = admin`).
    pub back_by: Option<UserRef>,
}

impl ConnectorHealth {
    /// No health row: in rotation, never out.
    pub fn healthy() -> Self {
        Self {
            state: HealthState::Healthy,
            out_count: 0,
            reason_class: None,
            reason_http_status: None,
            reason_message: None,
            out_since: None,
            out_until: None,
            back_via: None,
            back_at: None,
            back_by: None,
        }
    }
}

/// Effective health of a model (`llm_models.list`, admin only, § 34.3): the worse of the model's
/// own row and its connector's. With `cause = connector` the reason, times and `back_*` fields
/// are the connector's; `soft_failures` is always the model's own count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelHealth {
    pub state: HealthState,
    /// `null` while `healthy`.
    pub cause: Option<HealthCause>,
    /// Soft failures in a row, 0..=3 (instance-wide).
    pub soft_failures: i16,
    pub out_count: i16,
    pub reason_class: Option<LlmErrorClass>,
    pub reason_http_status: Option<i16>,
    /// Sanitised provider text (admin only, plain text).
    pub reason_message: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub out_since: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub out_until: Option<Timestamp>,
    pub back_via: Option<HealthBackVia>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub back_at: Option<Timestamp>,
    pub back_by: Option<UserRef>,
}

impl ModelHealth {
    /// No health row for the model or its connector.
    pub fn healthy() -> Self {
        Self {
            state: HealthState::Healthy,
            cause: None,
            soft_failures: 0,
            out_count: 0,
            reason_class: None,
            reason_http_status: None,
            reason_message: None,
            out_since: None,
            out_until: None,
            back_via: None,
            back_at: None,
            back_by: None,
        }
    }
}

crate::wire_enum! {
    /// Evaluation state of a model (§ 34.12, ADR 0049 D27). Stored in
    /// `llm_models.evaluation_status` except `outdated`, which is computed on read: an
    /// `evaluated` model whose task-set version is older than the current one. `not_evaluated`
    /// always carries a reason and never a score.
    pub enum EvaluationStatus {
        NotStarted => "none",
        WaitingForPrice => "waiting_for_price",
        Queued => "queued",
        Running => "running",
        Evaluated => "evaluated",
        NotEvaluated => "not_evaluated",
        Outdated => "outdated",
    }
}

impl EvaluationStatus {
    /// The values `llm_models.evaluation_status` stores (all but `outdated`).
    pub const STORED: &'static [Self] = &[
        Self::NotStarted,
        Self::WaitingForPrice,
        Self::Queued,
        Self::Running,
        Self::Evaluated,
        Self::NotEvaluated,
    ];
}

crate::wire_enum! {
    /// Why a model ended `not_evaluated` (§ 34.12): the provider refused (with a hard class) or
    /// only failed, the ceiling did not allow the first call, the admin cancelled, no group can
    /// use the model, or the worker failed. `decision_model`: the provider answered that the
    /// model is a decision model, which is not served on the chat endpoint (§ 34.14); the admin
    /// marks it as a decision model and it is evaluated again on the decision endpoint.
    pub enum EvaluationReason {
        ProviderRefused => "provider_refused",
        ProviderFailed => "provider_failed",
        BudgetExhausted => "budget_exhausted",
        Cancelled => "cancelled",
        NoApplicableGroup => "no_applicable_group",
        InternalError => "internal_error",
        DecisionModel => "decision_model",
    }
}

crate::wire_enum! {
    /// Why a model counts as a decision model (§ 34.14, D29), a property of the model: a System
    /// One connector, the catalogue tier `decision`, the provider's model list (OpenRouter's
    /// `decisions` output modality), or the admin's mark.
    pub enum DecisionSource {
        Connector => "connector",
        Catalogue => "catalogue",
        Provider => "provider",
        Manual => "manual",
    }
}

/// A model's measured aptitude for one group (latest run per pair, § 30.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEvaluation {
    pub agent_group: AgentGroup,
    /// 0..=100.
    pub aptitude: i16,
    pub median_latency_ms: Option<i32>,
}

crate::wire_enum! {
    /// How thorough an evaluation is (§ 38): `quick` runs by itself after a model is added,
    /// `deep` is started by the admin and gives the score per agent.
    pub enum EvaluationDepth {
        Quick => "quick",
        Deep => "deep",
    }
}

crate::wire_enum! {
    /// Why a thorough evaluation has no score for an agent (§ 38).
    pub enum SuitabilityGap {
        NoTools => "no_tools",
        BudgetExhausted => "budget_exhausted",
        Cancelled => "cancelled",
        ProviderFailed => "provider_failed",
        NotMeasured => "not_measured",
    }
}

crate::wire_enum! {
    /// The model is below what the agent asks for; it was measured anyway (§ 38).
    pub enum SuitabilityWarning {
        ContextTooSmall => "context_too_small",
        OutputTooSmall => "output_too_small",
    }
}

/// How well a model does the job of one agent (§ 38).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSuitability {
    pub agent_group: AgentGroup,
    /// Tenths of a point, 0..=100: 87 is shown as 8.7 out of 10. `null` = no score, see `gap`.
    pub score: Option<i16>,
    pub gap: Option<SuitabilityGap>,
    pub warnings: Vec<SuitabilityWarning>,
    /// Cases of this agent, and how many the model answered (right or wrong).
    pub cases: i32,
    pub answered: i32,
    /// Cases with a real flaw that the model did not find or called safe.
    pub missed: i32,
    /// Safe cases that the model called a flaw.
    pub false_alarms: i32,
    /// Median time of one case; shown apart, it is not a part of the score.
    pub median_latency_ms: Option<i32>,
}

/// The result of a model's thorough evaluation (§ 38).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSuitability {
    pub run_id: uuid::Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub measured_at: Timestamp,
    /// The cases changed since; the score is still shown.
    pub outdated: bool,
    /// One entry per agent, in the order of the agents.
    pub groups: Vec<GroupSuitability>,
}

/// A model's evaluation (§ 34.12): state, reason, score and per-group aptitudes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEvaluation {
    pub status: EvaluationStatus,
    /// `not_evaluated` only.
    pub reason: Option<EvaluationReason>,
    /// With `provider_refused` / `provider_failed` only.
    pub error_class: Option<LlmErrorClass>,
    /// `queued` while the model's connector is `out_hard`: the queue skips it until the
    /// connector is back ("waiting for the provider").
    pub waiting_for_provider: bool,
    /// `queued` or `running` while a scan runs on, or waits for, the model's limited provider:
    /// the name of that scan's project (§ 37). A running evaluation then stops before its next
    /// case and continues after the scan.
    pub waiting_for_scan: Option<String>,
    /// Rounded mean of `groups[].aptitude`; `null` when no group was measured (never 0 for a
    /// model that was not measured).
    pub score: Option<i16>,
    pub groups: Vec<GroupEvaluation>,
    /// The thorough evaluation (§ 38); `null` when the model never had one.
    pub suitability: Option<ModelSuitability>,
    /// What is queued or running now; `null` in every other state.
    pub depth: Option<EvaluationDepth>,
    /// The latest evaluation run (`llm_probe.get` gives its detail).
    pub run_id: Option<uuid::Uuid>,
    /// Task-set versions of the latest `evaluated` run.
    pub version: Option<i16>,
    pub decision_version: Option<i16>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub evaluated_at: Option<Timestamp>,
    /// When the current request was queued (`queued`, `running`).
    #[serde(with = "time::serde::rfc3339::option")]
    pub requested_at: Option<Timestamp>,
    /// The ceiling of the current or latest request, micro-USD.
    pub ceiling_micros: Option<i64>,
}

impl ModelEvaluation {
    /// Never evaluated (`none`).
    pub fn not_started() -> Self {
        Self {
            status: EvaluationStatus::NotStarted,
            reason: None,
            error_class: None,
            waiting_for_provider: false,
            waiting_for_scan: None,
            score: None,
            groups: Vec::new(),
            suitability: None,
            depth: None,
            run_id: None,
            version: None,
            decision_version: None,
            evaluated_at: None,
            requested_at: None,
            ceiling_micros: None,
        }
    }
}

crate::wire_enum! {
    /// A place of a group's model chain (§ 34.7, § 34.10, D28).
    pub enum ModelRole {
        Primary => "primary",
        Backup1 => "backup_1",
        Backup2 => "backup_2",
    }
}

impl ModelRole {
    /// The role of position `i` of a chain (0 primary); `None` beyond the third place.
    pub fn at(i: usize) -> Option<Self> {
        Self::ALL.get(i).copied()
    }
}

/// The last classified failed call of a connector (`llm_connectors.list`/`get`, admin only,
/// § 33.8). `message` is the sanitised provider text (plain text, at most 300 characters plus an
/// ellipsis, key-like strings redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmCallFailure {
    pub error_class: LlmErrorClass,
    pub http_status: Option<i16>,
    pub model_name: String,
    pub message: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub at: Timestamp,
}

crate::wire_enum! {
    /// Where a model's prices come from (§ 4.6, § 30.4): entered by an admin, the OpenRouter
    /// model list, the model catalogue in the repository (with `price_as_of`), or zero confirmed
    /// by the admin for a self-hosted model.
    pub enum PriceSource {
        Manual => "manual",
        Openrouter => "openrouter",
        Catalogue => "catalogue",
        SelfHosted => "self_hosted",
    }
}

crate::wire_enum! {
    /// Where one model parameter came from (§ 30.4).
    pub enum ParamSource {
        Manual => "manual",
        Provider => "provider",
        Catalogue => "catalogue",
        Estimate => "estimate",
        Default => "default",
    }
}

crate::wire_enum! {
    /// Capability tier of a model (§ 30.5): `decision` = a decision-model engine (§ 18).
    pub enum ModelTier {
        Frontier => "frontier",
        Strong => "strong",
        Efficient => "efficient",
        Small => "small",
        Decision => "decision",
    }
}

crate::wire_enum! {
    /// Where a model's tier came from (§ 30.5): a catalogue entry, an estimate from provider
    /// data (price and context), or the admin.
    pub enum TierSource {
        Catalogue => "catalogue",
        Estimate => "estimate",
        Manual => "manual",
    }
}

/// Source of each parameter of a model (§ 30.4); absent keys in storage read as `manual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSources {
    #[serde(default = "manual")]
    pub context_tokens: ParamSource,
    #[serde(default = "manual")]
    pub supports_tools: ParamSource,
    #[serde(default = "manual")]
    pub supports_json_schema: ParamSource,
    #[serde(default = "manual")]
    pub supports_sampling_params: ParamSource,
    #[serde(default = "manual")]
    pub supports_seed: ParamSource,
    #[serde(default = "manual")]
    pub prices: ParamSource,
}

fn manual() -> ParamSource {
    ParamSource::Manual
}

impl Default for ParamSources {
    /// Every value entered by hand (rows created before § 30).
    fn default() -> Self {
        let m = ParamSource::Manual;
        Self {
            context_tokens: m,
            supports_tools: m,
            supports_json_schema: m,
            supports_sampling_params: m,
            supports_seed: m,
            prices: m,
        }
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
    /// Calls at the same time, over all scans and evaluations (§ 37).
    pub max_concurrency: i32,
    /// Different models that may work at the same time; `null` = no limit (§ 37).
    pub max_models: Option<i32>,
    pub last_test_status: ConnectorTestStatus,
    pub last_test_details: Option<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_tested_at: Option<Timestamp>,
    pub enabled: bool,
    pub model_count: i32,
    /// The connector's most recent classified failed call after the last reset (a later
    /// successful call does not clear it; compare `at`). `null` when none is recorded.
    pub last_failure: Option<LlmCallFailure>,
    /// When an admin last reset the connector's error (`llm_connectors.clear_failure` or
    /// `llm_connectors.put_back`, § 34.29): `last_failure` is returned only when newer, and a
    /// failed connection test older than this carries no label. `null` when never reset.
    #[serde(with = "time::serde::rfc3339::option")]
    pub failure_cleared_at: Option<Timestamp>,
    /// Instance-wide health (§ 34.3); healthy when the connector was never taken out.
    pub health: ConnectorHealth,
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
    /// Left out: 1 for `ollama`, no limit for the others; `null` = no limit.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_models: Option<Option<i32>>,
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
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_models: Option<Option<i32>>,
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
    /// `YYYY-MM-DD` of the catalogue prices (only with `price_source = catalogue`).
    pub price_as_of: Option<String>,
    /// Where each parameter came from (§ 30.4).
    pub param_sources: ParamSources,
    /// Matched catalogue entry id and the catalogue version it came from (§ 30.5).
    pub catalogue_entry: Option<String>,
    pub catalogue_version: Option<String>,
    /// Catalogue family id (e.g. `claude`, `qwen`).
    pub family: Option<String>,
    pub tier: Option<ModelTier>,
    pub tier_source: Option<TierSource>,
    pub enabled: bool,
    /// Recorded for decision models (licence drift, § 18).
    pub weights_digest: Option<String>,
    /// The admin marked the model as a decision model (§ 34.14).
    pub marked_decision: bool,
    /// Why the model counts as a decision model; `null` = it is not one (§ 34.14).
    pub decision_source: Option<DecisionSource>,
    /// Effective instance-wide health (§ 34.3).
    pub health: ModelHealth,
    /// Evaluation state, score and aptitudes (§ 34.12).
    pub evaluation: ModelEvaluation,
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
    /// Mark or unmark the model as a decision model (§ 34.14). Unmarking the configured decision
    /// model is refused (`conflict`, `in_use_as_decision_model`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marked_decision: Option<bool>,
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
    /// The model calls go to first (§ 34.7).
    pub primary: ModelRef,
    /// Backup 1 and backup 2, in order (0..=2; always empty for `decision`). Calls go to them
    /// while the primary is out of rotation (§ 34.7, D26).
    pub backups: Vec<ModelRef>,
    /// Only `hunters` and `critic`.
    pub ensemble_models: Vec<ModelRef>,
    pub max_iterations: i32,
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
/// `agent_group = decision` is refused (`validation_failed`, field `agent_group`, reason
/// `decision_model_section`): the decision model is set with `llm_decision_model.set` (§ 34.14).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutAgentConfigParams {
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
    pub agent_group: AgentGroup,
    pub primary_model_id: uuid::Uuid,
    /// 0..=2, distinct, not the primary (§ 34.10).
    #[serde(default)]
    pub backup_model_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    pub ensemble_models: Vec<uuid::Uuid>,
    #[serde(default)]
    pub max_iterations: Option<i32>,
    #[serde(default)]
    pub decision_engine: Option<DecisionEngine>,
}

/// `agent_configs.delete_override` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeleteAgentOverrideParams {
    pub project_id: uuid::Uuid,
    pub agent_group: AgentGroup,
}
