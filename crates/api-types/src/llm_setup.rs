//! LLM settings: provider model lists, model import, model evaluation (the aptitude probe),
//! the assignment proposal of a primary and two backups per agent group, the decision model and
//! the evaluation settings (`docs/design/stage2.md` § 30 and § 34, ADR 0044, ADR 0049). Admin
//! only.
//!
//! Everything a provider says about its models (names, display names, descriptions) is untrusted
//! data: it is shown as text and never placed unfenced in a prompt. Proposal reasons are enum
//! codes and numbers, never free text. Nothing here changes `agent_group_configs` except
//! `llm_assignment.apply` (after the admin confirmed) and `llm_decision_model.set`.
//!
//! The TypeScript mirror is `web/src/api/types.onboarding.ts`.

use serde::{Deserialize, Serialize};

use crate::llm::{
    AgentGroup, DecisionSource, LlmErrorClass, LlmModel, ModelEvaluation, ModelHealth, ModelRef,
    ModelRole, ModelTier, PriceSource, TierSource,
};
use crate::{Timestamp, UserRef};

crate::wire_enum! {
    /// Result of the last provider model listing of a connector (§ 30.3).
    pub enum ModelListStatus {
        Never => "never",
        Ok => "ok",
        Failed => "failed",
    }
}

crate::wire_enum! {
    /// Why a provider model listing failed (the connector-test classes plus `malformed`).
    pub enum ModelListError {
        BlockedByNetworkPolicy => "blocked_by_network_policy",
        Timeout => "timeout",
        Unavailable => "unavailable",
        RateLimited => "rate_limited",
        Unauthorised => "unauthorised",
        NotFound => "not_found",
        Rejected => "rejected",
        Malformed => "malformed",
        Error => "error",
    }
}

crate::wire_enum! {
    /// Status of an aptitude probe run (§ 30.7).
    pub enum ProbeRunStatus {
        Queued => "queued",
        Running => "running",
        Completed => "completed",
        Partial => "partial",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Outcome of one probe task on one model (§ 30.7, § 33.5). `not_run`: the call never
    /// produced a model answer (the provider refused or failed, `error_class` says how), or the
    /// model was not called again after a hard refusal; it is not a score and aptitude leaves
    /// it out. `error` is kept for rows written before `not_run` existed and is treated the
    /// same way. `refused` is a model that answered with a refusal (it ran).
    pub enum ProbeOutcome {
        Passed => "passed",
        Failed => "failed",
        SchemaInvalid => "schema_invalid",
        Refused => "refused",
        Error => "error",
        NotRun => "not_run",
        SkippedBudget => "skipped_budget",
        SkippedCapability => "skipped_capability",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Status of a proposal (§ 30.10).
    pub enum ProposalStatus {
        Queued => "queued",
        Running => "running",
        Ready => "ready",
        Failed => "failed",
        Applied => "applied",
        Superseded => "superseded",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Who started a probe run (§ 34.12): an admin's request (`manual`) or the automatic
    /// evaluation of a newly added model (`auto`).
    pub enum ProbeOrigin {
        Manual => "manual",
        Auto => "auto",
    }
}

crate::wire_enum! {
    /// Who asked for a proposal (§ 34.13): an admin, or the worker after the evaluation queue
    /// drained (`auto`, rule only, no model call).
    pub enum ProposalOrigin {
        Admin => "admin",
        Auto => "auto",
    }
}

crate::wire_enum! {
    /// How candidates were ranked (§ 30.8, § 34.13): the fixed rule, or the rule with the
    /// decision model as referee.
    pub enum RankMethod {
        Rule => "rule",
        Referee => "referee",
    }
}

crate::wire_enum! {
    /// Why a model cannot serve a group (hard requirements, § 30.8, `rank.v2` § 34.13).
    /// `decision_engine_only`: a System One engine serves only the decision model;
    /// `out_of_rotation`: the model or its connector is `out_hard`.
    pub enum ExclusionReason {
        Disabled => "disabled",
        ConnectorDisabled => "connector_disabled",
        Unpriced => "unpriced",
        NoTools => "no_tools",
        ContextTooSmall => "context_too_small",
        OutputTooSmall => "output_too_small",
        DecisionEngineOnly => "decision_engine_only",
        ProbeSchemaFailed => "probe_schema_failed",
        OutOfRotation => "out_of_rotation",
    }
}

crate::wire_enum! {
    /// A reason shown next to a candidate (§ 30.8, § 30.9); the UI renders each code in the
    /// reader's language with the candidate's facts. `probe_not_run`: the latest probe of this
    /// model and group ran no task (the provider refused or failed every call), so it is ranked
    /// as not probed (§ 33.5). `other_provider_backup`: a backup chosen over a better-scoring
    /// model because its connector differs from the primary's (§ 34.13); `out_soft_now`: out of
    /// rotation for soft failures now, eligible because it comes back by itself.
    pub enum ProposalReason {
        ProbeScoreHigh => "probe_score_high",
        ProbeScoreLow => "probe_score_low",
        NotProbed => "not_probed",
        TierFits => "tier_fits",
        TierBelowNeed => "tier_below_need",
        TierAboveNeed => "tier_above_need",
        TierEstimated => "tier_estimated",
        Cheap => "cheap",
        Expensive => "expensive",
        LargeContext => "large_context",
        Fast => "fast",
        Slow => "slow",
        DifferentFamilyFromHunters => "different_family_from_hunters",
        OtherProviderBackup => "other_provider_backup",
        RefereeFit => "referee_fit",
        RefereeNoFit => "referee_no_fit",
        RefereeUnanswered => "referee_unanswered",
        ProbeNotRun => "probe_not_run",
        OutSoftNow => "out_soft_now",
        ThoroughScore => "thorough_score",
        QuickScoreOnly => "quick_score_only",
    }
}

crate::wire_enum! {
    /// A warning about one group of a proposal (§ 34.13): no eligible model (the group is left
    /// out), only one backup, no backup, every chosen model on the primary's connector, and the
    /// kept warnings of § 30.10.
    pub enum ProposalWarning {
        NoCandidate => "no_candidate",
        OneBackup => "one_backup",
        NoBackup => "no_backup",
        BackupsSameProvider => "backups_same_provider",
        SameFamilyAsHunters => "same_family_as_hunters",
        UnpricedIgnored => "unpriced_ignored",
        RefereeFailedRuleUsed => "referee_failed_rule_used",
        NothingProbed => "nothing_probed",
    }
}

crate::wire_enum! {
    /// The headline reason of a proposed place (§ 34.13): the best score (primary), another
    /// provider (a backup chosen by the provider rule), the next best (other backups), or set by
    /// the admin before applying (in the apply record).
    pub enum SeatReason {
        BestScore => "best_score",
        OtherProvider => "other_provider",
        NextBest => "next_best",
        HandPicked => "hand_picked",
    }
}

crate::wire_enum! {
    /// A warning about the configured decision model (§ 34.14): the global `decision` row holds
    /// a model that is not a decision model by the rule of D29 (kept until the admin chooses).
    pub enum DecisionModelWarning {
        NotADecisionModel => "not_a_decision_model",
    }
}

crate::wire_enum! {
    /// Why `llm_models.evaluate` did not queue a model (§ 34.12). `decision_model`: a decision
    /// model has no thorough evaluation (§ 38).
    pub enum EvaluateRefusalReason {
        Unpriced => "unpriced",
        Disabled => "disabled",
        AlreadyQueued => "already_queued",
        Running => "running",
        DecisionModel => "decision_model",
    }
}

crate::wire_enum! {
    /// Why a model of an import request was not imported.
    pub enum ImportSkipReason {
        AlreadyImported => "already_imported",
        NotListed => "not_listed",
        Invalid => "invalid",
    }
}

/// A text in both UI languages (fixed product text from the repository, not user data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizedText {
    pub en: String,
    pub cs: String,
}

/// What a group needs from a model (§ 30.6; hard requirements of the ranking rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleNeeds {
    pub tools: bool,
    pub min_context_tokens: i32,
    pub min_output_tokens: i32,
    /// Best first.
    pub preferred_tiers: Vec<ModelTier>,
    /// `decision` only: a System One engine may serve it.
    pub decision_engine_allowed: bool,
    /// The group may stay without a model (decision; test writer without isolated tests).
    pub optional: bool,
}

/// The fixed description of one agent group (§ 30.6): shown in the settings and the wizard,
/// and (English) the judge's job description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRole {
    pub agent_group: AgentGroup,
    pub title: LocalizedText,
    pub summary: LocalizedText,
    pub needs: RoleNeeds,
}

/// Prices in micro-USD per million tokens; `null` = unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPrices {
    pub input: Option<i64>,
    pub output: Option<i64>,
    pub cache_read: Option<i64>,
    pub cache_write: Option<i64>,
}

/// A catalogue entry matched to a provider model id (§ 30.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueMatch {
    pub entry: String,
    pub family: String,
    pub tier: ModelTier,
    pub open_weights: bool,
    /// `YYYY-MM-DD` of the entry's list prices; `null` when the entry carries none.
    pub price_as_of: Option<String>,
}

/// One model as the provider's list reported it (§ 30.3). `display_name` is provider text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderModel {
    pub model_name: String,
    pub display_name: Option<String>,
    pub context_tokens: Option<i32>,
    pub max_output_tokens: Option<i32>,
    pub supports_tools: Option<bool>,
    pub supports_json_schema: Option<bool>,
    /// What the provider reported; `null` when it reports no prices.
    pub prices: Option<ModelPrices>,
    /// The prices an import would set without the self-hosted confirmation (§ 30.4, § 33.10):
    /// the provider's, else the catalogue entry's; `null` when neither knows a price.
    pub effective_prices: Option<ModelPrices>,
    /// Where `effective_prices` come from: `openrouter` (the provider list) or `catalogue`;
    /// `null` with `effective_prices`.
    pub price_source: Option<PriceSource>,
    /// `YYYY-MM-DD` of catalogue prices (only with `price_source = catalogue`).
    pub price_as_of: Option<String>,
    pub catalogue: Option<CatalogueMatch>,
    /// The `llm_models` row of this connector with this name, if imported.
    pub imported_model_id: Option<uuid::Uuid>,
    /// Groups this model is suggested for (§ 30.3 suggestion rule); empty = not suggested.
    pub suggested_for: Vec<AgentGroup>,
}

/// `llm_connectors.provider_models` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderModelsQuery {
    pub connector_id: uuid::Uuid,
    /// Case-insensitive substring of the model name.
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub suggested_only: bool,
    /// Default 0.
    #[serde(default)]
    pub offset: Option<i32>,
    /// Default 200, at most 500.
    #[serde(default)]
    pub limit: Option<i32>,
}

/// The stored provider model list of a connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderModelList {
    pub connector_id: uuid::Uuid,
    pub status: ModelListStatus,
    pub error: Option<ModelListError>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub fetched_at: Option<Timestamp>,
    /// Matching models in all (before offset and limit).
    pub total: i32,
    /// The provider list had more models than are stored (cap 2000).
    pub truncated: bool,
    pub models: Vec<ProviderModel>,
}

/// One model of `llm_models.import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportModelItem {
    pub model_name: String,
    /// Default `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `llm_models.import` params (§ 30.4, § 34.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportModelsParams {
    pub connector_id: uuid::Uuid,
    pub models: Vec<ImportModelItem>,
    /// The connector is self-hosted with no per-token cost: models without a known price get
    /// price 0 (`price_source = self_hosted`). Ollama connectors only; absent = `true` for an
    /// Ollama connector (ADR 0049) and `false` otherwise. The admin sends `false` for an Ollama
    /// that fronts a paid service.
    #[serde(default)]
    pub self_hosted_zero_price: Option<bool>,
}

/// A model of an import request that was not imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSkipped {
    pub model_name: String,
    pub reason: ImportSkipReason,
}

/// `llm_models.import` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportModelsResult {
    pub imported: Vec<LlmModel>,
    pub skipped: Vec<ImportSkipped>,
    /// Imported models whose evaluation was queued automatically (§ 34.11).
    pub evaluation_queued: i32,
}

/// One named check of a probe task (booleans only; never model text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCheck {
    pub check: String,
    pub passed: bool,
}

/// One probe task on one model for one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub model_id: uuid::Uuid,
    pub agent_group: AgentGroup,
    pub task_id: String,
    pub outcome: ProbeOutcome,
    /// 0..=100; always 0 for `not_run` (not a measurement).
    pub score: i16,
    /// `not_run` only: why the call produced no model answer (§ 33.5).
    pub error_class: Option<LlmErrorClass>,
    pub latency_ms: Option<i32>,
    pub cost_micros: i64,
    pub checks: Vec<ProbeCheck>,
}

/// Aggregated aptitude of one model for one group (§ 30.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelAptitude {
    pub model_id: uuid::Uuid,
    pub agent_group: AgentGroup,
    /// 0..=100, weighted mean of the group's tasks that ran (`not_run`, `error`,
    /// `skipped_budget` and `cancelled` are left out, § 33.5).
    pub score: i16,
    /// Tasks that ran.
    pub tasks: i32,
    pub passed: i32,
    pub median_latency_ms: Option<i32>,
    pub cost_micros: i64,
    pub run_id: uuid::Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub measured_at: Timestamp,
}

crate::wire_enum! {
    /// How far the probe got with one model (§ 33.5), decided by the server from the planned
    /// tasks and the result rows. `waiting`: no result yet; `in_progress`: some results, the run
    /// is active; `measured`: at least one task ran (a model answer was scored); `refused`: no
    /// task ran and a hard refusal (`insufficient_credit`, `auth`, `model_not_found`) stopped the
    /// model; `not_run`: no task ran for another provider or connection failure; `skipped_budget`:
    /// no task ran because the run's ceiling was reached; `cancelled`: no task ran before the
    /// cancel. Only `measured` gives an aptitude.
    pub enum ProbeModelState {
        Waiting => "waiting",
        InProgress => "in_progress",
        Measured => "measured",
        Refused => "refused",
        NotRun => "not_run",
        SkippedBudget => "skipped_budget",
        Cancelled => "cancelled",
    }
}

/// One model's progress and outcome in a probe run (§ 33.5): the server's answer, so the web
/// does not infer it from result rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeModelSummary {
    pub model_id: uuid::Uuid,
    pub state: ProbeModelState,
    /// Result rows the run plans for this model: one per group and task (a task shared by
    /// several groups counts once per group, as its rows do).
    pub planned_tasks: i32,
    /// Rows with a model answer (`passed`, `failed`, `schema_invalid`, `refused`).
    pub ran_tasks: i32,
    /// Rows `not_run` or `error`.
    pub not_run_tasks: i32,
    /// Rows `skipped_budget`, `skipped_capability` or `cancelled`.
    pub skipped_tasks: i32,
    /// The class of the first hard refusal, else of the latest failed call; `null` when no call
    /// failed.
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    /// Sanitised provider message of that call (admin-only method; plain text).
    pub error_message: Option<String>,
}

/// A probe run with its results (an evaluation run, § 34.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRun {
    pub id: uuid::Uuid,
    pub status: ProbeRunStatus,
    pub origin: ProbeOrigin,
    pub depth: crate::llm::EvaluationDepth,
    pub model_ids: Vec<uuid::Uuid>,
    pub groups: Vec<AgentGroup>,
    /// Version of the task set of `depth`.
    pub probe_version: i16,
    /// Version of the decision task set, for a run that measured a decision model (§ 34.14).
    pub decision_version: Option<i16>,
    pub cost_ceiling_micros: i64,
    pub cost_spent_micros: i64,
    pub cost_reserved_micros: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
    /// `budget_exhausted`, `tasks_failed`, `llm_unreachable`, `llm_refused`.
    pub partial_reasons: Vec<String>,
    pub error: Option<String>,
    pub cancel_requested: bool,
    pub requested_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
    pub results: Vec<ProbeResult>,
    /// Only models with at least one task that ran (§ 33.5).
    pub aptitude: Vec<ModelAptitude>,
    /// One entry per model of `model_ids`, in that order.
    pub models: Vec<ProbeModelSummary>,
}

/// The facts a candidate was ranked on (§ 30.8); the only referee input besides the role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateFacts {
    pub tier: Option<ModelTier>,
    pub tier_source: Option<TierSource>,
    pub family: Option<String>,
    pub price_input: Option<i64>,
    pub price_output: Option<i64>,
    pub context_tokens: i32,
    /// `null` = the provider does not say.
    pub max_output_tokens: Option<i32>,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    /// Probe score for this group, 0..=100; `null` = not probed.
    pub aptitude: Option<i16>,
    /// Score of the thorough evaluation for this group, 0..=100; `null` = none (§ 38).
    #[serde(default)]
    pub suitability: Option<i16>,
    pub median_latency_ms: Option<i32>,
}

/// One ranked model for one group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposalCandidate {
    pub model: ModelRef,
    /// 1 = best; `null` for an excluded model.
    pub rank: Option<i32>,
    /// Fixed-rule score 0..=100 (§ 30.8, kept by `rank.v2`).
    pub rule_score: i16,
    /// The referee's probability that the model fits, in per mille; `null` without a referee
    /// answer.
    pub referee_permille: Option<i16>,
    pub excluded: Option<ExclusionReason>,
    pub reasons: Vec<ProposalReason>,
    pub facts: CandidateFacts,
}

/// One proposed place of a group (§ 34.13).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposedSeat {
    pub role: ModelRole,
    pub model: ModelRef,
    pub headline: SeatReason,
    /// Detail reasons of § 30.8, rendered as plain sentences.
    pub reasons: Vec<ProposalReason>,
    /// The candidate's rule score.
    pub score: i16,
}

/// The proposal for one group: a primary, up to two backups and every candidate (`rank.v2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupProposal {
    pub agent_group: AgentGroup,
    /// `null` when no candidate qualifies (warning `no_candidate`).
    pub primary: Option<ProposedSeat>,
    /// Backup 1 and backup 2, in order (0..=2).
    pub backups: Vec<ProposedSeat>,
    pub candidates: Vec<ProposalCandidate>,
    pub warnings: Vec<ProposalWarning>,
    /// The group differs from the current global assignment by a clear gain (§ 34.13: a primary
    /// at least 5 points better, an empty backup place filled, or a current model out of
    /// rotation, disabled or unpriced).
    pub better: bool,
}

/// A proposed assignment of a primary and two backups per agent group (§ 34.13, content
/// `llm_setup_proposal.v2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssignmentProposal {
    pub id: uuid::Uuid,
    pub status: ProposalStatus,
    pub origin: ProposalOrigin,
    pub method: RankMethod,
    pub method_applied: Option<RankMethod>,
    /// The decision model asked as referee.
    pub referee_model: Option<ModelRef>,
    pub rank_rule_version: i16,
    pub catalogue_version: String,
    pub cost_ceiling_micros: i64,
    pub cost_spent_micros: i64,
    pub error: Option<String>,
    /// A proposal of the retired wizard (content `llm_setup_proposal.v1`): returned superseded
    /// and without groups.
    pub legacy: bool,
    pub groups: Vec<GroupProposal>,
    /// Groups flagged `better` (auto proposals).
    pub better_groups: Vec<AgentGroup>,
    pub requested_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
    pub applied_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub applied_at: Option<Timestamp>,
}

/// `llm_assignment.propose` params (§ 34.13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposeAssignmentParams {
    /// Ask the configured decision model as referee; `validation_failed` (`use_referee`,
    /// `no_decision_model`) when none is set or it is not available.
    #[serde(default)]
    pub use_referee: bool,
    /// Empty = every group but `decision` (which is refused here: `groups`,
    /// `decision_model_section`).
    #[serde(default)]
    pub groups: Vec<AgentGroup>,
}

/// `llm_assignment.get` params: one proposal (`not_found` for an unknown id), default the
/// newest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentGetParams {
    #[serde(default)]
    pub proposal_id: Option<uuid::Uuid>,
}

/// `llm_assignment.get` result: `proposal = null` when no proposal exists and none was named.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssignmentGetResult {
    pub proposal: Option<AssignmentProposal>,
}

/// `llm_assignment.discard` params: the proposal to discard for good (it must be `ready`).
/// Returns the proposal, now `cancelled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscardAssignmentParams {
    pub proposal_id: uuid::Uuid,
}

crate::wire_enum! {
    /// Why a model left a place of the global assignment (`docs/design/stage2.md` § 34.29, ADR
    /// 0057): it is out for good. Models out for a time (`out_soft`) stay in their places.
    pub enum RemovalReason {
        ProviderDisabled => "provider_disabled",
        ProviderDeleted => "provider_deleted",
        ModelDeleted => "model_deleted",
        InsufficientCredit => "insufficient_credit",
        Auth => "auth",
        ModelNotFound => "model_not_found",
    }
}

crate::wire_enum! {
    /// The place a removed model had in its group (§ 34.29.2).
    pub enum AssignmentPlace {
        Primary => "primary",
        Backup1 => "backup_1",
        Backup2 => "backup_2",
        Ensemble => "ensemble",
    }
}

crate::wire_enum! {
    /// How an open removal was resolved: a person wrote the group again (§ 34.29.2). Stored in
    /// `llm_assignment_removals.resolved_via`; not sent (the list returns open removals only).
    pub enum RemovalResolvedVia {
        HandEdit => "hand_edit",
        ProposalApplied => "proposal_applied",
        DecisionModelSet => "decision_model_set",
    }
}

/// One place of the global assignment (or the global decision model) that lost its model and
/// that no person has written since (§ 34.29.2). Names are snapshots at removal; the ids are
/// `null` once the model or provider is deleted. `removed_by = null`: removed by the system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentRemoval {
    pub id: uuid::Uuid,
    pub agent_group: AgentGroup,
    pub place: AssignmentPlace,
    pub model_id: Option<uuid::Uuid>,
    pub model_name: String,
    pub connector_id: Option<uuid::Uuid>,
    pub connector_name: String,
    pub reason: RemovalReason,
    #[serde(with = "time::serde::rfc3339")]
    pub removed_at: Timestamp,
    pub removed_by: Option<UserRef>,
}

/// `llm_assignment.removals` result: the open removals, newest first, at most 200.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentRemovals {
    pub removals: Vec<AssignmentRemoval>,
}

/// One group as the admin confirmed it (may differ from the proposal: `hand_picked`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyAssignmentGroup {
    pub agent_group: AgentGroup,
    pub primary_model_id: uuid::Uuid,
    /// 0..=2, distinct, not the primary.
    #[serde(default)]
    pub backup_model_ids: Vec<uuid::Uuid>,
}

/// `llm_assignment.apply` params: writes the global rows of exactly the listed groups after the
/// `agent_configs.put` validation; the proposal must be `ready`. Returns `agent_configs.get`
/// (global).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyAssignmentParams {
    pub proposal_id: uuid::Uuid,
    pub groups: Vec<ApplyAssignmentGroup>,
}

/// Models per evaluation status (§ 34.12), and how many `llm_models.evaluate_missing` would
/// queue now (`missing`: enabled, priced, status `none`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationCounts {
    pub none: i32,
    pub waiting_for_price: i32,
    pub queued: i32,
    pub running: i32,
    pub evaluated: i32,
    pub not_evaluated: i32,
    pub outdated: i32,
    pub missing: i32,
}

/// The decision model section (§ 34.14): the global `decision` row, its health and evaluation.
/// `model = null`: none, the fixed rule decides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionModelSummary {
    pub model: Option<ModelRef>,
    /// `null` with a model that is not a decision model (then `warning` is set).
    pub decision_source: Option<DecisionSource>,
    pub health: Option<ModelHealth>,
    pub evaluation: Option<ModelEvaluation>,
    pub warning: Option<DecisionModelWarning>,
}

/// `llm_settings.get` (§ 34.12, § 34.16): the evaluation settings, the fixed role descriptions
/// and versions, evaluation counts and spend, the better-proposal flag and the decision model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmSettings {
    pub auto_evaluate: bool,
    /// Ceiling of one model's evaluation, micro-USD (default 500000 = USD 0.50).
    pub evaluation_ceiling_micros: i64,
    /// Default ceiling of a thorough evaluation, micro-USD (§ 38), and its number of cases.
    pub deep_evaluation_ceiling_micros: i64,
    pub deep_evaluation_cases: i32,
    /// Bounds of the ceiling (USD 0.05 and 5.00).
    pub ceiling_min_micros: i64,
    pub ceiling_max_micros: i64,
    pub roles: Vec<AgentRole>,
    pub catalogue_version: String,
    pub probe_version: i16,
    pub decision_probe_version: i16,
    pub rank_rule_version: i16,
    pub counts: EvaluationCounts,
    /// Spent by evaluation runs in the last 30 days.
    pub evaluation_spent_30d_micros: i64,
    /// The newest `ready` proposal with groups flagged `better`, newer than the last apply.
    pub better_proposal_id: Option<uuid::Uuid>,
    pub decision_model: DecisionModelSummary,
    /// Groups that have a global configuration now.
    pub configured_groups: Vec<AgentGroup>,
    pub updated_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `llm_settings.update` (PATCH).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateLlmSettingsParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_evaluate: Option<bool>,
    /// Within `ceiling_min_micros..=ceiling_max_micros`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_ceiling_micros: Option<i64>,
}

/// `llm_models.evaluate` params: queue 1..=50 models (§ 34.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateModelsParams {
    pub model_ids: Vec<uuid::Uuid>,
    /// Default the setting; within its bounds.
    #[serde(default)]
    pub ceiling_micros: Option<i64>,
    /// Default `quick`. `deep` has its own default ceiling
    /// (`LlmSettings::deep_evaluation_ceiling_micros`).
    #[serde(default)]
    pub depth: Option<crate::llm::EvaluationDepth>,
}

/// A model `llm_models.evaluate` did not queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateRefusal {
    pub model_id: uuid::Uuid,
    pub reason: EvaluateRefusalReason,
}

/// `llm_models.evaluate` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateModelsResult {
    pub queued: Vec<uuid::Uuid>,
    pub refused: Vec<EvaluateRefusal>,
}

/// `llm_models.evaluate_missing` result: models queued and the most they can cost together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateMissingResult {
    pub queued: i32,
    pub ceiling_total_micros: i64,
}

/// `llm_models.evaluation_cancel` params; the result is the model's evaluation afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationCancelParams {
    pub model_id: uuid::Uuid,
}

/// `llm_decision_model.set` params: a decision model, or `null` to remove the global decision
/// row (the fixed rule decides). The result is the decision model section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDecisionModelParams {
    pub model_id: Option<uuid::Uuid>,
}
