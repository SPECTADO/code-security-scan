//! Scans, phases, coverage, candidates, analyser hits and LLM usage (docs/design/stage2.md
//! § 3.4, § 3.5, § 3.8, § 6, § 21.1).
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;
use crate::llm::AgentGroup;

crate::wire_enum! {
    /// `reverify` re-examines one finding (§ 11.5); `quick` sends the classic analysers' hits
    /// to the Critic without Mapping, Planner or Hunters (ADR 0040, § 6.8); `tools_only` stores
    /// the analysers' hits as `unverified` findings without any model call (ADR 0042, § 6.9).
    pub enum ScanKind {
        Full => "full",
        Reverify => "reverify",
        Quick => "quick",
        ToolsOnly => "tools_only",
    }
}

crate::wire_enum! {
    /// What started a scan.
    pub enum ScanTrigger {
        Manual => "manual",
        Schedule => "schedule",
        Bench => "bench",
        Reverify => "reverify",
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
    /// connector ids are in `config_snapshot.llm_unreachable`.
    pub enum PartialReason {
        BudgetExhausted => "budget_exhausted",
        TokenLimit => "token_limit",
        TimeLimit => "time_limit",
        TasksFailed => "tasks_failed",
        LlmUnreachable => "llm_unreachable",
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
    /// `repository_not_accessible`: the assigned credential cannot read the repository.
    pub enum ScanErrorCode {
        RepositoryNotPublic => "repository_not_public",
        RepositoryVisibilityUnknown => "repository_visibility_unknown",
        RepositoryNotAccessible => "repository_not_accessible",
        RepositoryTooLarge => "repository_too_large",
        CloneFailed => "clone_failed",
        IndexFailed => "index_failed",
        NoUsableModels => "no_usable_models",
        Internal => "internal",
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

/// `scans.start`: uses the admin's configuration only. `kind` is `full` (default), `quick` or
/// `tools_only`; `reverify` is refused (`validation_failed`, field `kind`, reason `not_allowed`): a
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

/// Tokens and cost of one agent group and model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    pub agent_group: AgentGroup,
    pub model_name: String,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_micros: i64,
    pub failed_calls: i64,
}

/// `scans.usage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanUsage {
    pub scan_id: uuid::Uuid,
    pub rows: Vec<UsageRow>,
    pub budget: ScanBudget,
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
    /// refuses with the same reasons: `no_connector` / `no_usable_models` as `validation_failed`
    /// (field `models`), `project_not_ready` as `validation_failed` (field `repository`, reason
    /// `credential_required`), `cap_reached` as `too_many_requests`, `scan_active` as `conflict`,
    /// `not_allowed` as `forbidden` (the caller is not a resolver of the project).
    pub enum ScanUnavailableReason {
        NoConnector => "no_connector",
        NoUsableModels => "no_usable_models",
        ProjectNotReady => "project_not_ready",
        CapReached => "cap_reached",
        ScanActive => "scan_active",
        NotAllowed => "not_allowed",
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
    /// `no_usable_models`: the first agent group the scan type needs that has no usable model.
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
}
