//! Scans, phases, coverage, candidates, analyser hits and LLM usage (docs/design/stage2.md
//! § 3.4, § 3.5, § 3.8, § 6, § 21.1).
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;
use crate::llm::{AgentGroup, HealthCause, LlmErrorClass, ModelRole};

crate::wire_enum! {
    /// `reverify` re-examines one finding (§ 11.5); `quick` sends the classic analysers' hits
    /// to the Critic without Mapping, Planner or Hunters (ADR 0040, § 6.8); `tools_only` stores
    /// the analysers' hits as `unverified` findings without any model call (ADR 0042, § 6.9);
    /// `targeted` is a quick scan plus the checks of the packs that apply (ADR 0048, § 36).
    pub enum ScanKind {
        Full => "full",
        Reverify => "reverify",
        Quick => "quick",
        ToolsOnly => "tools_only",
        Targeted => "targeted",
    }
}

crate::wire_enum! {
    /// What started a scan; `auto` = the automatic tools-only scan when a project becomes
    /// ready (§ 31.10, ADR 0045).
    pub enum ScanTrigger {
        Manual => "manual",
        Schedule => "schedule",
        Bench => "bench",
        Reverify => "reverify",
        Auto => "auto",
    }
}

crate::wire_enum! {
    /// Scan status (§ 6.1, § 6.6).
    pub enum ScanStatus {
        Queued => "queued",
        Running => "running",
        Completed => "completed",
        Partial => "partial",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Phase of the scan state machine (§ 6.1).
    pub enum ScanPhase {
        Queued => "queued",
        Source => "source",
        Sandbox => "sandbox",
        Prepare => "prepare",
        Index => "index",
        Analysers => "analysers",
        Mapping => "mapping",
        Plan => "plan",
        Hunt => "hunt",
        Isotest => "isotest",
        Report => "report",
        Finalise => "finalise",
        Cleanup => "cleanup",
        Done => "done",
    }
}

crate::wire_enum! {
    /// Status of one phase.
    pub enum PhaseStatus {
        Pending => "pending",
        Running => "running",
        Done => "done",
        Failed => "failed",
        Skipped => "skipped",
    }
}

crate::wire_enum! {
    /// Why a scan ended `partial` (D1). `llm_unreachable`: the per-scan circuit breaker
    /// stopped calling an LLM connector after repeated connection failures (§ 4.4); the
    /// connector ids are in `config_snapshot.llm_unreachable`. `llm_refused`: the provider
    /// refused calls in a way retrying does not heal (no credit, authentication, model not
    /// found) and the breaker stopped calling that connector or model (§ 33.6, ADR 0047); the
    /// details are in `Scan.llm_refusals`.
    pub enum PartialReason {
        BudgetExhausted => "budget_exhausted",
        TokenLimit => "token_limit",
        TimeLimit => "time_limit",
        TasksFailed => "tasks_failed",
        LlmUnreachable => "llm_unreachable",
        LlmRefused => "llm_refused",
    }
}

crate::wire_enum! {
    /// Kind of a scan task (§ 6, § 9.3).
    pub enum TaskKind {
        Mapping => "mapping",
        Planner => "planner",
        FirstPass => "first_pass",
        Hunt => "hunt",
        Critic => "critic",
        Reexamine => "reexamine",
        ControlRecheck => "control_recheck",
        TestWrite => "test_write",
        TestRun => "test_run",
        Report => "report",
    }
}

crate::wire_enum! {
    /// Status of a scan task.
    pub enum TaskStatus {
        Queued => "queued",
        Running => "running",
        Done => "done",
        Failed => "failed",
        SkippedBudget => "skipped_budget",
        SkippedTime => "skipped_time",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Hunter class (§ 10.1).
    pub enum AgentClass {
        Injection => "injection",
        Authz => "authz",
        SecretsCrypto => "secrets_crypto",
        Dependencies => "dependencies",
        Configuration => "configuration",
        BusinessLogic => "business_logic",
    }
}

crate::wire_enum! {
    /// Outcome of one LLM call (`llm_calls`).
    pub enum LlmCallOutcome {
        Ok => "ok",
        RetryableError => "retryable_error",
        Error => "error",
        SchemaInvalid => "schema_invalid",
        Refused => "refused",
        ContextOverflow => "context_overflow",
        BudgetDenied => "budget_denied",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// How a call's cost was determined (§ 4.6).
    pub enum CostSource {
        Computed => "computed",
        Provider => "provider",
        Unpriced => "unpriced",
    }
}

crate::wire_enum! {
    /// Classic analyser (§ 19).
    pub enum AnalyserTool {
        Semgrep => "semgrep",
        Gitleaks => "gitleaks",
        Trivy => "trivy",
        Gosec => "gosec",
        OsvScanner => "osv_scanner",
    }
}

crate::wire_enum! {
    /// Status of one analyser run.
    pub enum AnalyserRunStatus {
        Running => "running",
        Done => "done",
        Failed => "failed",
        Timeout => "timeout",
        Skipped => "skipped",
    }
}

crate::wire_enum! {
    /// What happened to an analyser hit.
    pub enum HitDisposition {
        Pending => "pending",
        UsedInCandidate => "used_in_candidate",
        DismissedByHunter => "dismissed_by_hunter",
        NotReviewed => "not_reviewed",
    }
}

crate::wire_enum! {
    /// Why a planned unit x class was not done (§ 3.8).
    pub enum CoverageReason {
        Budget => "budget",
        TimeLimit => "time_limit",
        TaskFailed => "task_failed",
        Cancelled => "cancelled",
        TooLarge => "too_large",
    }
}

crate::wire_enum! {
    /// Typed reason of a failed scan (`scans.error_code`, § 6.5, ADR 0039); `error` keeps a
    /// short English text. `repository_not_public`: no credential and GitHub refused an
    /// anonymous clone (the repository turned private or was removed);
    /// `repository_visibility_unknown`: no credential and GitHub could not be asked;
    /// `repository_not_accessible`: the assigned credential cannot read the repository;
    /// `commit_unavailable`: a continuation's pinned commit is gone (§ 32.6).
    pub enum ScanErrorCode {
        RepositoryNotPublic => "repository_not_public",
        RepositoryVisibilityUnknown => "repository_visibility_unknown",
        RepositoryNotAccessible => "repository_not_accessible",
        RepositoryTooLarge => "repository_too_large",
        CloneFailed => "clone_failed",
        IndexFailed => "index_failed",
        NoUsableModels => "no_usable_models",
        Internal => "internal",
        CommitUnavailable => "commit_unavailable",
    }
}

crate::wire_enum! {
    /// What happened to a git submodule in a scan (`scan_submodules.status`, ADR 0038 D12).
    /// Everything but `fetched` is listed among the parts not scanned.
    pub enum SubmoduleStatus {
        Fetched => "fetched",
        NotFetched => "not_fetched",
        OtherHost => "other_host",
        NotAccessible => "not_accessible",
        FetchFailed => "fetch_failed",
        Nested => "nested",
        TooLarge => "too_large",
    }
}

/// A git submodule named by the scanned commit (ADR 0038 D12). Only the host of its URL is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSubmodule {
    pub path: String,
    pub url_host: Option<String>,
    /// `owner/name` for a submodule on github.com.
    pub repo: Option<String>,
    pub commit_sha: Option<String>,
    pub status: SubmoduleStatus,
}

crate::wire_enum! {
    /// Status of a Hunter candidate (§ 3.6).
    pub enum CandidateStatus {
        Pending => "pending",
        Merged => "merged",
        Verified => "verified",
        Rejected => "rejected",
        UnverifiedBudget => "unverified_budget",
        UnverifiedTime => "unverified_time",
    }
}

/// Budget of a scan in micro-USD and tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanBudget {
    pub cost_ceiling_micros: i64,
    pub token_ceiling: Option<i64>,
    pub cost_spent_micros: i64,
    pub cost_reserved_micros: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
}

/// A scan in `scans.list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanListItem {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub kind: ScanKind,
    pub trigger: ScanTrigger,
    pub requested_by: Option<UserRef>,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub status: ScanStatus,
    pub phase: ScanPhase,
    pub partial_reasons: Vec<PartialReason>,
    pub budget: ScanBudget,
    /// Counts of new/fixed/regressions from the summary.
    pub findings_delta: Option<serde_json::Value>,
    pub threat_model_unapproved: bool,
    /// The scan this one continues (§ 32, ADR 0046 D19), if it is a continuation.
    pub continues_scan_id: Option<uuid::Uuid>,
    /// The scan that continues this one, if any (at most one, enforced by the database).
    pub continued_by_scan_id: Option<uuid::Uuid>,
    /// Whether the caller can continue this scan now and, if not, why (§ 32.4). `null` for
    /// scan kinds that are never continued (`reverify`, `tools_only`).
    pub continuation: Option<ScanContinuation>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
}

/// One phase of a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanPhaseInfo {
    pub phase: ScanPhase,
    pub status: PhaseStatus,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
    pub detail: serde_json::Value,
}

/// A scan with phases, budget, estimate and summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub kind: ScanKind,
    pub target_finding_id: Option<uuid::Uuid>,
    pub trigger: ScanTrigger,
    pub requested_by: Option<UserRef>,
    pub schedule_id: Option<uuid::Uuid>,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub status: ScanStatus,
    pub phase: ScanPhase,
    pub partial_reasons: Vec<PartialReason>,
    pub error: Option<String>,
    /// Set only for `failed` scans.
    pub error_code: Option<ScanErrorCode>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub cancel_requested_at: Option<Timestamp>,
    pub cancel_requested_by: Option<UserRef>,
    pub budget: ScanBudget,
    pub phases: Vec<ScanPhaseInfo>,
    /// Submodules of the scanned commit and whether they were scanned (D12).
    pub submodules: Vec<ScanSubmodule>,
    pub threat_model_version_id: Option<uuid::Uuid>,
    pub threat_model_unapproved: bool,
    /// Models, prompt versions, settings and image digests used.
    pub config_snapshot: serde_json::Value,
    pub estimate: Option<serde_json::Value>,
    pub summary: Option<serde_json::Value>,
    /// Connectors and models the scan stopped calling because the provider refused (§ 33.6),
    /// sorted by connector then model; empty when none. Derived from the scan's
    /// `group_exhausted` model events for new scans (§ 34.8), from
    /// `config_snapshot.llm_refused` for scans recorded before them.
    pub llm_refusals: Vec<LlmRefusal>,
    /// What the scan switched and why (§ 34.17), oldest first, at most 200. Model names, roles,
    /// class and HTTP status only: never provider text (members read this).
    pub model_switches: Vec<ModelSwitch>,
    /// Why a queued scan has not started: its limited provider is taken (§ 37).
    pub llm_wait: Option<crate::llm_activity::ScanLlmWait>,
    /// The scan this one continues (§ 32, ADR 0046 D19), if it is a continuation.
    pub continues_scan_id: Option<uuid::Uuid>,
    /// The scan that continues this one, if any.
    pub continued_by_scan_id: Option<uuid::Uuid>,
    /// The chain this scan belongs to, with its totals (§ 32.8); `null` for a scan that neither
    /// continues nor was continued.
    pub chain: Option<ScanChain>,
    /// Whether the caller can continue this scan now and, if not, why (§ 32.4). `null` for
    /// scan kinds that are never continued (`reverify`, `tools_only`).
    pub continuation: Option<ScanContinuation>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
}

/// `scans.list`: keyset pagination by `created_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanListQuery {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub status: Option<ScanStatus>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub before: Option<Timestamp>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// A page of scans; pass `next_before` as `before` for the next page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanListResponse {
    pub items: Vec<ScanListItem>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_before: Option<Timestamp>,
}

/// `scans.start`: uses the admin's configuration only. `kind` is `full` (default), `quick`,
/// `targeted` or `tools_only`; `reverify` is refused (`validation_failed`, field `kind`, reason `not_allowed`): a
/// re-verification is started with `findings.reverify`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartScanParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub kind: Option<ScanKind>,
}

/// `scans.coverage`: aggregated by directory and file, units below a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanCoverageQuery {
    pub scan_id: uuid::Uuid,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub gaps_only: bool,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// A directory, file or unit in the coverage tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageNode {
    /// Directory or file path; for a unit `path#qualified_name`.
    pub path: String,
    /// `dir`, `file` or `unit`.
    pub kind: String,
    pub units: i32,
    pub units_complete: i32,
    pub gaps: i32,
    pub reasons: Vec<CoverageReason>,
    pub tier: Option<i16>,
}

/// Coverage below `path_prefix`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanCoverageResponse {
    pub items: Vec<CoverageNode>,
    pub page: u32,
    pub per_page: u32,
    pub total: i64,
    /// Submodules not fetched (always reported, § 7.6).
    pub submodules: Vec<String>,
    /// Files that failed to parse.
    pub parse_failures: Vec<String>,
}

/// Paged list of one scan's items.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanItemsQuery {
    pub scan_id: uuid::Uuid,
    /// `scans.candidates` only: keep these statuses (of `rejected`, `unverified_budget`,
    /// `unverified_time`; any other status matches nothing). Empty: all three.
    #[serde(default)]
    pub statuses: Vec<CandidateStatus>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// A Hunter candidate that did not become a finding (or not yet).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub id: uuid::Uuid,
    pub scan_id: uuid::Uuid,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub title: String,
    pub file_path: String,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub claim: String,
    pub status: CandidateStatus,
    pub finding_id: Option<uuid::Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `scans.analyser_hits` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyserHitsQuery {
    pub scan_id: uuid::Uuid,
    #[serde(default)]
    pub tool: Option<AnalyserTool>,
    #[serde(default)]
    pub disposition: Option<HitDisposition>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// A normalised analyser hit; secrets are redacted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyserHitInfo {
    pub id: i64,
    pub tool: AnalyserTool,
    pub rule_id: String,
    pub file_path: String,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub tool_severity: Option<String>,
    pub message: String,
    pub cwe: Vec<String>,
    pub package: Option<String>,
    pub package_version: Option<String>,
    pub advisory_id: Option<String>,
    pub disposition: HitDisposition,
}

crate::wire_enum! {
    /// What a scan model event records (§ 34.17): a call of the group skipped or left a model for
    /// the next one (`switched`), used a lower position again after a switch (`restored`),
    /// found no model left (`group_exhausted`), or the decision call fell back to the fixed rule
    /// (`decision_fixed_rule`).
    pub enum ModelSwitchKind {
        Switched => "switched",
        Restored => "restored",
        GroupExhausted => "group_exhausted",
        DecisionFixedRule => "decision_fixed_rule",
    }
}

/// One model event of a scan (`scans.get`, members and admins; § 34.17). Never provider text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSwitch {
    #[serde(with = "time::serde::rfc3339")]
    pub at: Timestamp,
    pub agent_group: AgentGroup,
    pub kind: ModelSwitchKind,
    /// The model left (`switched`, `group_exhausted`: the first unavailable one; `restored`:
    /// the backup that served meanwhile). Names are snapshots of the time of the event.
    pub from_model_id: Option<uuid::Uuid>,
    pub from_model_name: Option<String>,
    pub from_role: Option<ModelRole>,
    /// The model used instead (`switched`) or again (`restored`).
    pub to_model_id: Option<uuid::Uuid>,
    pub to_model_name: Option<String>,
    pub to_role: Option<ModelRole>,
    /// Why the model was out or failed.
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    /// Whose health took the model out.
    pub cause: Option<HealthCause>,
    /// Until when the model was out (a trial is due from then).
    #[serde(with = "time::serde::rfc3339::option")]
    pub out_until: Option<Timestamp>,
}

crate::wire_enum! {
    /// The place of a model in a scan's usage (§ 34.17): its configured place in the group's
    /// chain, an ensemble member, or `other` (no place recorded, e.g. calls before § 34).
    pub enum UsageRole {
        Primary => "primary",
        Backup1 => "backup_1",
        Backup2 => "backup_2",
        Ensemble => "ensemble",
        Other => "other",
    }
}

/// Tokens and cost of one agent group and model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    pub agent_group: AgentGroup,
    pub model_name: String,
    /// The model's place in the group (§ 34.17).
    pub role: UsageRole,
    /// Tasks this model answered (`scan_tasks.model_ids`).
    pub tasks: i64,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_micros: i64,
    pub failed_calls: i64,
}

/// Failed calls of one agent group and model with one error class and HTTP status (§ 33.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallFailureRow {
    pub agent_group: AgentGroup,
    pub model_name: String,
    /// `null` for calls recorded before error classes existed.
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    pub calls: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub last_at: Timestamp,
    /// The newest sanitised provider message of these calls: global administrators only,
    /// `null` for everyone else (plain text, never rendered as markup).
    pub message: Option<String>,
}

/// A connector (or one of its models) the scan stopped calling after hard refusals (§ 33.6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmRefusal {
    pub connector_id: uuid::Uuid,
    /// Set when only this model was closed (`model_not_found`); `null` = the whole connector.
    pub model_id: Option<uuid::Uuid>,
    pub model_name: Option<String>,
    /// `insufficient_credit`, `auth` or `model_not_found`.
    pub error_class: LlmErrorClass,
}

/// `scans.usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanUsage {
    pub scan_id: uuid::Uuid,
    pub rows: Vec<UsageRow>,
    pub budget: ScanBudget,
    /// Failed calls by group, model, class and status, most calls first, at most 50 rows
    /// (§ 33.7). Members see classes and counts; only administrators get `message`.
    pub failures: Vec<CallFailureRow>,
}

/// `scans.llm_calls` (admin): keyset by id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmCallsQuery {
    pub scan_id: uuid::Uuid,
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Metadata of one LLM call (no text).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmCallInfo {
    pub id: i64,
    pub task_id: Option<uuid::Uuid>,
    pub agent_group: AgentGroup,
    pub model_name: String,
    pub prompt_id: String,
    pub prompt_version: String,
    pub attempt: i16,
    pub outcome: LlmCallOutcome,
    /// Place in the group's chain (0 primary, 1, 2; § 34.7); `null` for ensemble members and
    /// calls recorded before § 34.
    pub chain_position: Option<i16>,
    /// The call was the trial call that decided whether a model or connector comes back.
    pub trial: bool,
    /// Failed calls only (§ 33.2); `null` on success and on calls recorded before classes.
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    /// Sanitised provider message (this method is admin-only).
    pub error_message: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cost_micros: i64,
    pub cost_source: CostSource,
    pub temperature_applied: bool,
    pub seed_applied: bool,
    pub latency_ms: i32,
    pub has_payload: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// A page of LLM calls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmCallsResponse {
    pub items: Vec<LlmCallInfo>,
    pub next_before_id: Option<i64>,
}

/// `scans.llm_payload.get` (admin + re-auth; audited).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmPayloadParams {
    pub call_id: i64,
}

/// Debug payload of one call; contains source code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmPayload {
    pub call_id: i64,
    pub request: Option<serde_json::Value>,
    pub response: Option<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: Timestamp,
}

crate::wire_enum! {
    /// Why a scan type cannot be started now (`scans.availability`, § 6.9). `scans.start`
    /// refuses with the same reasons: `no_connector` / `no_usable_models` /
    /// `models_out_of_rotation` as `validation_failed` (field `models`), `project_not_ready` as `validation_failed` (field `repository`, reason
    /// `credential_required`), `repository_not_accessible` as `validation_failed` (field
    /// `repository`, reason `repository_not_accessible`: the assigned credential's access check
    /// fails, § 35.1), `cap_reached` as `too_many_requests`, `scan_active` as `conflict`,
    /// `not_allowed` as `forbidden` (the caller is not a resolver of the project).
    /// `no_pack_applies` (targeted scans only, § 36.4): no check pack fits the project's profile;
    /// refused as `validation_failed` (field `kind`, reason `no_pack_applies`).
    pub enum ScanUnavailableReason {
        NoConnector => "no_connector",
        NoUsableModels => "no_usable_models",
        ModelsOutOfRotation => "models_out_of_rotation",
        ProjectNotReady => "project_not_ready",
        RepositoryNotAccessible => "repository_not_accessible",
        CapReached => "cap_reached",
        ScanActive => "scan_active",
        NotAllowed => "not_allowed",
        NoPackApplies => "no_pack_applies",
    }
}

/// `scans.availability` params (member).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanAvailabilityQuery {
    pub project_id: uuid::Uuid,
}

/// Whether one scan type can be started by the caller now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanKindAvailability {
    pub kind: ScanKind,
    pub available: bool,
    /// The first blocking reason in the order of `scans.start`'s checks (`None` when available).
    pub reason: Option<ScanUnavailableReason>,
    /// `no_usable_models`: the first agent group the scan type needs that has no usable model;
    /// `models_out_of_rotation`: the first one whose every configured model is `out_hard` (an
    /// administrator must put one back, § 34.8).
    pub group: Option<AgentGroup>,
    /// `cap_reached`: seconds until the next UTC midnight.
    pub retry_after_seconds: Option<u64>,
    /// User-started scans of this type's cap counted today, and the cap (`None` for admins,
    /// who are not limited).
    pub used_today: i64,
    pub daily_cap: Option<i16>,
    /// Whether the scan type calls a model at all (`tools_only` does not).
    pub needs_model: bool,
}

/// `scans.availability`: one entry per startable scan type (`full`, `quick`, `tools_only`), the
/// backend's single answer to "can this be started" (§ 6.9). Changes are announced by the
/// existing events (`scan.*`, `llm.*`, `agent_configs.updated`, `project.*`); the client
/// refetches on them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanAvailability {
    pub project_id: uuid::Uuid,
    pub kinds: Vec<ScanKindAvailability>,
    /// The project's newest scan that could be continued apart from the momentary start
    /// reasons (§ 32.4: the last link of its chain, `partial` or `failed` with usable work, not
    /// superseded, younger than 14 days), with the caller's full answer; `null` when there is
    /// none.
    pub continuable: Option<ScanContinuation>,
}

crate::wire_enum! {
    /// Why a scan cannot be continued now (§ 32.4, ADR 0046 D21), in the order the server
    /// checks. `not_allowed`: the caller is not a resolver (`forbidden`);
    /// `kind_not_continuable`: only full and quick scans are continued (a tools-only scan is
    /// run again); `not_unfinished`: queued, running, completed or cancelled (only `partial` and
    /// `failed` are continued); `no_usable_work`: a failed scan that ended before its plan was
    /// made; `already_continued`: only the last link of a chain is continued, once;
    /// `superseded`: a later scan of the project and branch outside the chain ended `completed`
    /// or `partial`, so continuing the older commit could reopen what it closed; `too_old`: more
    /// than 14 days since the scan ended; `data_pruned`: the stored plan, candidates or coverage
    /// the continuation needs were removed by retention. These are refused by `scans.continue`
    /// as `validation_failed`, field `scan_id`, with the value as the field reason. The rest are
    /// the reasons of `scans.availability` with the same meaning and the same refusals as
    /// `scans.start`: `project_not_ready`, `repository_not_accessible` (§ 35.1), `cap_reached`
    /// (`too_many_requests`), `no_connector`, `no_usable_models`, `models_out_of_rotation`,
    /// `scan_active` (`conflict`).
    pub enum ScanContinueReason {
        NotAllowed => "not_allowed",
        KindNotContinuable => "kind_not_continuable",
        NotUnfinished => "not_unfinished",
        NoUsableWork => "no_usable_work",
        AlreadyContinued => "already_continued",
        Superseded => "superseded",
        TooOld => "too_old",
        DataPruned => "data_pruned",
        ProjectNotReady => "project_not_ready",
        RepositoryNotAccessible => "repository_not_accessible",
        CapReached => "cap_reached",
        NoConnector => "no_connector",
        NoUsableModels => "no_usable_models",
        ModelsOutOfRotation => "models_out_of_rotation",
        ScanActive => "scan_active",
    }
}

/// Whether one scan can be continued by the caller now (§ 32.4): the single server-side answer
/// that `scans.get`, `scans.list`, `scans.availability` and the refusals of `scans.continue`
/// share.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanContinuation {
    /// The scan that would be continued.
    pub scan_id: uuid::Uuid,
    /// Its kind (`full` or `quick`); the continuation has the same kind.
    pub kind: ScanKind,
    pub available: bool,
    /// The first blocking reason (`None` when available).
    pub reason: Option<ScanContinueReason>,
    /// `no_usable_models`: the first agent group without a usable model;
    /// `models_out_of_rotation`: the first group whose every model is `out_hard`.
    pub group: Option<AgentGroup>,
    /// `cap_reached`: seconds until the next UTC midnight.
    pub retry_after_seconds: Option<u64>,
    /// User-started scans counted today toward the cap of the scan's kind, and that cap (`None`
    /// for admins, who are not limited). A continuation counts as one scan of its kind.
    pub used_today: i64,
    pub daily_cap: Option<i16>,
    /// The end of the 14-day window (`finished_at` + 14 days); `None` while the scan has not
    /// ended.
    #[serde(with = "time::serde::rfc3339::option")]
    pub continuable_until: Option<Timestamp>,
}

/// `scans.continue` (resolver): continue an unfinished scan as a new linked scan (§ 32, ADR
/// 0046). Branch, commit and kind come from the earlier scan; models, ceilings and settings
/// from the current configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContinueScanParams {
    pub scan_id: uuid::Uuid,
}

/// One scan of a chain, oldest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanChainLink {
    pub id: uuid::Uuid,
    pub status: ScanStatus,
    pub partial_reasons: Vec<PartialReason>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
}

/// Totals over every link of a chain (§ 32.8). Findings are project-level identities, so
/// `findings_new` counts each finding once (the link that first saw it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanChainTotals {
    pub cost_spent_micros: i64,
    pub cost_incomplete: bool,
    pub tokens_in: i64,
    pub tokens_out: i64,
    /// LLM calls recorded for the links (`llm_calls` rows).
    pub llm_calls: i64,
    /// Sum of each link's `finished_at - started_at` (a running link counts until now).
    pub duration_seconds: i64,
    /// Counted findings first seen by a link of the chain.
    pub findings_new: i64,
}

/// The chain of a scan: the first scan and every continuation (§ 32.8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanChain {
    pub root_scan_id: uuid::Uuid,
    /// Oldest first; includes the scan the chain was read for.
    pub links: Vec<ScanChainLink>,
    pub totals: ScanChainTotals,
}

// --- Targeted scan: check packs and check states (docs/design/stage2.md § 36.4, ADR 0048) -------

/// A text in both UI languages (pack and check titles come from our own pack files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalText {
    pub en: String,
    pub cs: String,
}

crate::wire_enum! {
    /// Kind of a profile signal of a pack's `applies_when` (§ 36.2).
    pub enum PackSignalKind {
        Tech => "tech",
        Category => "category",
        Entry => "entry",
    }
}

crate::wire_enum! {
    /// How a check works: a fixed semgrep rule, a question to the Hunters, or both (§ 36.2).
    pub enum CheckKind {
        Rule => "rule",
        Question => "question",
        Both => "both",
    }
}

crate::wire_enum! {
    /// State of one check in a scan (§ 36.3). `pending` and `running` only while the scan runs.
    pub enum CheckState {
        Pending => "pending",
        Running => "running",
        Passed => "passed",
        Finding => "finding",
        NotApplicable => "not_applicable",
        NotRun => "not_run",
    }
}

crate::wire_enum! {
    /// Why a check is `not_applicable` or `not_run` (§ 36.3). Not applicable:
    /// `condition_not_met` (its own `applies_when` fails), `superseded` (a check of another
    /// applying pack replaces it), `nothing_selected` (its selection is empty),
    /// `no_matching_files` (no file of its rule language). Not run: `budget`, `time`,
    /// `models_out_of_rotation`, `task_failed`, `analyser_failed`, `cancelled`.
    pub enum CheckReason {
        ConditionNotMet => "condition_not_met",
        Superseded => "superseded",
        NothingSelected => "nothing_selected",
        NoMatchingFiles => "no_matching_files",
        Budget => "budget",
        Time => "time",
        ModelsOutOfRotation => "models_out_of_rotation",
        TaskFailed => "task_failed",
        AnalyserFailed => "analyser_failed",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Which threat model ordered the questions of a targeted scan (§ 36.5): the approved
    /// version, the newest preliminary draft (ordering only, never a prompt), or none.
    pub enum TargetedThreatModel {
        Approved => "approved",
        Preliminary => "preliminary",
        None => "none",
    }
}

crate::wire_enum! {
    /// Whether the project has a model-free profile layer the preview could use.
    pub enum PreviewProfileState {
        Ready => "ready",
        Missing => "missing",
    }
}

/// A profile signal that made a pack apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackSignalMatch {
    /// `tech:express`, `category:auth`, `entry:http_route`.
    pub signal: String,
    pub kind: PackSignalKind,
    /// Technology or category name, or the entry point kind (`Express`).
    pub label: String,
    /// First evidence path (untrusted text, e.g. `package.json`).
    pub evidence: Option<String>,
}

/// A detected technology no applying pack names (D22), only of the categories of § 36.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncoveredTech {
    pub id: String,
    /// Untrusted display name from the profile rules.
    pub name: String,
    pub category: crate::profile::TechCategory,
}

/// The profile the preview was computed from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviewProfile {
    pub state: PreviewProfileState,
    pub version_id: Option<uuid::Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub computed_at: Option<Timestamp>,
}

/// Cost range of a targeted scan in micro-USD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostRange {
    pub low_micros: i64,
    pub high_micros: i64,
}

/// One pack that applies, as the start dialog shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackPreview {
    pub id: String,
    pub version: i32,
    pub title: LocalText,
    pub summary: LocalText,
    pub because: Vec<PackSignalMatch>,
    pub checks: i32,
    pub question_checks: i32,
    /// Known before the run (condition, superseded, nothing selected).
    pub not_applicable: i32,
    pub units_selected: i32,
}

/// `scans.targeted_preview` params (resolver).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetedPreviewQuery {
    pub project_id: uuid::Uuid,
}

/// `scans.targeted_preview`: what a targeted scan of the project would run now (§ 36.4). The
/// availability of the targeted kind is carried here; `scans.availability` lists the other kinds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetedPreview {
    pub project_id: uuid::Uuid,
    /// Availability of the targeted kind, with the meaning of a `scans.availability` entry.
    pub available: bool,
    /// The first blocking reason in the order of `scans.start` (incl. `no_pack_applies`).
    pub reason: Option<ScanUnavailableReason>,
    pub group: Option<AgentGroup>,
    pub retry_after_seconds: Option<u64>,
    pub profile: PreviewProfile,
    /// Packs that apply, in run order; empty with `no_pack_applies` or a missing profile.
    pub packs: Vec<PackPreview>,
    /// With `no_pack_applies`: the detected technologies the reason names.
    pub not_covered: Vec<UncoveredTech>,
    pub checks_total: i32,
    /// `both` counts in each of the two.
    pub rule_checks: i32,
    pub question_checks: i32,
    /// Hunter tasks planned (checks x batches of up to 8 units).
    pub question_tasks: i32,
    /// `None` when a needed model has no price or the profile is missing.
    pub estimate: Option<CostRange>,
    /// The effective targeted-scan ceiling (§ 36.9).
    pub ceiling_micros: i64,
    pub threat_model: TargetedThreatModel,
}

/// Counts of check states.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CheckTotals {
    pub passed: i32,
    pub finding: i32,
    pub not_applicable: i32,
    pub not_run: i32,
    /// `pending` and `running`.
    pub pending: i32,
}

/// A finding linked to a check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckFindingRef {
    pub finding_id: uuid::Uuid,
    /// The finding's number, for its link (as in `findings.list`).
    pub number: i32,
    pub title: String,
    pub severity: crate::findings::Severity,
    pub outcome: crate::findings::FindingOutcome,
    pub file: String,
    pub line: Option<i32>,
}

/// One check of a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanCheck {
    /// `express.send-file-path`.
    pub id: String,
    pub title: LocalText,
    pub kind: CheckKind,
    pub cwe: Vec<String>,
    pub severity_hint: crate::findings::Severity,
    pub state: CheckState,
    pub reason: Option<CheckReason>,
    pub superseded_by: Option<String>,
    /// State `finding` while some batches did not run.
    pub incomplete: bool,
    /// `None` for rule-only checks.
    pub units_selected: Option<i32>,
    pub units_checked: Option<i32>,
    pub units_over_cap: i32,
    /// `None` for question-only checks.
    pub rule_hits: Option<i32>,
    /// Candidates the Critic refuted.
    pub refuted: i32,
    pub findings: Vec<CheckFindingRef>,
    /// Threats of the ordering threat model that moved the check up (§ 36.5).
    pub threat_ids: Vec<String>,
    pub cost_micros: i64,
}

/// One pack of a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanPack {
    pub id: String,
    pub version: i32,
    pub title: LocalText,
    pub because: Vec<PackSignalMatch>,
    pub totals: CheckTotals,
    pub checks: Vec<ScanCheck>,
}

/// `scans.checks` params (member).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanChecksQuery {
    pub scan_id: uuid::Uuid,
}

/// `scans.checks`: the packs and check states of a scan (§ 36.4); empty packs for other kinds.
/// Invalidated by `scan.updated`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanChecks {
    pub scan_id: uuid::Uuid,
    pub packs: Vec<ScanPack>,
    pub not_covered: Vec<UncoveredTech>,
    pub totals: CheckTotals,
    /// Which threat model ordered the questions.
    pub threat_model: TargetedThreatModel,
    /// English sentence the UI may show as is, like `summary.quick.statement`.
    pub statement: String,
}
