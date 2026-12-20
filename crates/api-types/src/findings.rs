//! Findings and everything attached to them: facts, evidence, controls, history, comments,
//! severity overrides, isolated tests (docs/design/stage2.md § 3.6, § 11-15, § 21.1).
//!
//! Three independent dimensions describe a finding (D3): lifecycle [`FindingState`], verification
//! [`FindingOutcome`] and verification [`VerificationLevel`].
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;
use crate::scans::AgentClass;

crate::wire_enum! {
    /// Lifecycle state (§ 15).
    pub enum FindingState {
        New => "new",
        Confirmed => "confirmed",
        Fixed => "fixed",
        FalsePositive => "false_positive",
        AcceptedRisk => "accepted_risk",
    }
}

crate::wire_enum! {
    /// Verification outcome (D3). `unverified`: reported by the classic analysers in a
    /// tools-only scan and not yet verified by a model (ADR 0042, ADR 0043); its level is always
    /// `code_only`, its severity is the tool's estimate (`severity_source = tool`), and a Critic
    /// verdict in a later quick or full scan replaces it.
    pub enum FindingOutcome {
        Exploitable => "exploitable",
        Protected => "protected",
        NeedsReview => "needs_review",
        Unverified => "unverified",
    }
}

crate::wire_enum! {
    /// Where a finding's severity comes from: `rule` = the fixed severity rule over the
    /// Critic's facts (ADR 0029); `tool` = the analyser's estimate of an unverified finding
    /// (shown as "tool estimate", replaced by the rule once the Critic verifies it).
    pub enum SeveritySource {
        Rule => "rule",
        Tool => "tool",
    }
}

crate::wire_enum! {
    /// Which findings `findings.list` returns (ADR 0043). `counted` (default): the regular
    /// findings, i.e. everything except unverified findings, but leaked secrets and vulnerable
    /// dependencies count even when unverified; `unverified`: every unverified finding (their own
    /// filter); `all`: no restriction.
    pub enum FindingScope {
        Counted => "counted",
        Unverified => "unverified",
        All => "all",
    }
}

crate::wire_enum! {
    /// Why a finding needs review (§ 11.5).
    pub enum NeedsReviewReason {
        CriticUndecided => "critic_undecided",
        IterationLimit => "iteration_limit",
        ConflictingEnsemble => "conflicting_ensemble",
        VerificationFailed => "verification_failed",
        ContextTooLarge => "context_too_large",
    }
}

crate::wire_enum! {
    /// Verification level (D3); `live` arrives in stage 4.
    pub enum VerificationLevel {
        CodeOnly => "code_only",
        Critic => "critic",
        IsolatedTest => "isolated_test",
        Live => "live",
    }
}

crate::wire_enum! {
    /// Severity (§ 12). Ordered from least to most severe in [`Severity::ALL`].
    pub enum Severity {
        Info => "info",
        Low => "low",
        Medium => "medium",
        High => "high",
        Critical => "critical",
    }
}

crate::wire_enum! {
    /// Kind of a `finding_events` row.
    pub enum FindingEventKind {
        Created => "created",
        Seen => "seen",
        StateChanged => "state_changed",
        OutcomeChanged => "outcome_changed",
        LevelChanged => "level_changed",
        SeverityChanged => "severity_changed",
        OverrideProposed => "override_proposed",
        OverrideApproved => "override_approved",
        OverrideRejected => "override_rejected",
        OverrideExpired => "override_expired",
        OverrideWithdrawn => "override_withdrawn",
        Reopened => "reopened",
        Regression => "regression",
        Moved => "moved",
        ControlGone => "control_gone",
        Comment => "comment",
        Assigned => "assigned",
        ReverifyRequested => "reverify_requested",
        TestAttached => "test_attached",
        FixContradicted => "fix_contradicted",
    }
}

crate::wire_enum! {
    /// Who caused a finding event.
    pub enum EventActorKind {
        User => "user",
        System => "system",
    }
}

crate::wire_enum! {
    /// Role of an evidence excerpt.
    pub enum EvidenceRole {
        Source => "source",
        Step => "step",
        Sink => "sink",
        Control => "control",
        Config => "config",
        Test => "test",
    }
}

crate::wire_enum! {
    /// Kind of a protecting control (§ 11.4).
    pub enum ControlKind {
        InputValidation => "input_validation",
        Authorization => "authorization",
        Authentication => "authentication",
        FrameworkProtection => "framework_protection",
        Configuration => "configuration",
        Network => "network",
        Other => "other",
    }
}

crate::wire_enum! {
    /// Whether a protecting control was still found.
    pub enum ControlStatus {
        Present => "present",
        Gone => "gone",
    }
}

crate::wire_enum! {
    /// Status of a severity override request (§ 12.5).
    pub enum OverrideStatus {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        Expired => "expired",
        Withdrawn => "withdrawn",
    }
}

crate::wire_enum! {
    /// Framework of an isolated test (§ 13).
    pub enum TestFramework {
        Vitest => "vitest",
        Jest => "jest",
        Mocha => "mocha",
        NodeTest => "node_test",
        GoTest => "go_test",
    }
}

crate::wire_enum! {
    /// Why an isolated test ran.
    pub enum TestRunPurpose {
        Confirm => "confirm",
        FixCheck => "fix_check",
    }
}

crate::wire_enum! {
    /// Result of an isolated test run.
    pub enum TestRunResult {
        Demonstrated => "demonstrated",
        NotDemonstrated => "not_demonstrated",
        Error => "error",
        Timeout => "timeout",
        BuildFailed => "build_failed",
    }
}

crate::wire_enum! {
    /// Resolver action on a `needs_review` finding (§ 11.5).
    pub enum ReviewAction {
        Confirm => "confirm",
        FalsePositive => "false_positive",
        Reverify => "reverify",
    }
}

crate::wire_enum! {
    /// Sort order of `findings.list`.
    pub enum FindingSort {
        Severity => "severity",
        Newest => "newest",
        Oldest => "oldest",
        Path => "path",
        Number => "number",
    }
}

crate::wire_enum! {
    /// Fact `reachability` (§ 12.1).
    pub enum Reachability {
        Network => "network",
        Adjacent => "adjacent",
        Local => "local",
        Physical => "physical",
    }
}

crate::wire_enum! {
    /// Fact `attack_complexity`.
    pub enum AttackComplexity {
        Low => "low",
        High => "high",
    }
}

crate::wire_enum! {
    /// Fact `attack_requirements`.
    pub enum AttackRequirements {
        None => "none",
        Present => "present",
    }
}

crate::wire_enum! {
    /// Fact `privileges_required`.
    pub enum PrivilegesRequired {
        None => "none",
        User => "user",
        Privileged => "privileged",
    }
}

crate::wire_enum! {
    /// Fact `user_interaction`.
    pub enum UserInteraction {
        None => "none",
        Passive => "passive",
        Active => "active",
    }
}

crate::wire_enum! {
    /// Impact facts (C/I/A and subsequent systems).
    pub enum ImpactLevel {
        None => "none",
        Low => "low",
        High => "high",
    }
}

crate::wire_enum! {
    /// Fact `sensitive_data`.
    pub enum SensitiveData {
        None => "none",
        Sensitive => "sensitive",
        HighlySensitive => "highly_sensitive",
    }
}

crate::wire_enum! {
    /// How much of the sink input the attacker controls.
    pub enum AttackerControl {
        Full => "full",
        Partial => "partial",
        None => "none",
    }
}

/// A `Reachability` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactReachability {
    pub value: Reachability,
    pub reason: String,
}

/// A `AttackComplexity` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactAttackComplexity {
    pub value: AttackComplexity,
    pub reason: String,
}

/// A `AttackRequirements` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactAttackRequirements {
    pub value: AttackRequirements,
    pub reason: String,
}

/// A `PrivilegesRequired` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactPrivilegesRequired {
    pub value: PrivilegesRequired,
    pub reason: String,
}

/// A `UserInteraction` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactUserInteraction {
    pub value: UserInteraction,
    pub reason: String,
}

/// A `ImpactLevel` fact with the Critic's reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactImpact {
    pub value: ImpactLevel,
    pub reason: String,
}

/// The `sensitive_data` fact; `asset_id` names the threat model asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FactSensitiveData {
    pub value: SensitiveData,
    pub reason: String,
    pub asset_id: Option<String>,
}

/// The Critic's facts (§ 12.1), input to the severity rule and CVSS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingFacts {
    pub reachability: FactReachability,
    pub attack_complexity: FactAttackComplexity,
    pub attack_requirements: FactAttackRequirements,
    pub privileges_required: FactPrivilegesRequired,
    pub user_interaction: FactUserInteraction,
    pub confidentiality: FactImpact,
    pub integrity: FactImpact,
    pub availability: FactImpact,
    pub subsequent_confidentiality: FactImpact,
    pub subsequent_integrity: FactImpact,
    pub subsequent_availability: FactImpact,
    pub sensitive_data: FactSensitiveData,
}

/// One step of an exploit path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathStep {
    pub file: String,
    pub line: Option<i32>,
    pub note: String,
}

/// Where every exploit path breaks (refuted/protected).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathBreak {
    pub file: String,
    pub line: Option<i32>,
    pub why: String,
}

/// The Critic's exploit path (§ 11.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExploitPath {
    pub entry_point: Option<String>,
    pub steps: Vec<PathStep>,
    pub sink: Option<PathStep>,
    pub attacker_control: AttackerControl,
    pub path_broken_at: Option<PathBreak>,
}

/// An excerpt cut from the snapshot by the worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingEvidence {
    pub id: uuid::Uuid,
    pub role: EvidenceRole,
    pub file_path: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub commit_sha: Option<String>,
    pub excerpt: String,
    pub note: Option<String>,
    pub position: i16,
}

/// A control that blocks exploitation (§ 11.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProtectingControl {
    pub id: uuid::Uuid,
    pub kind: ControlKind,
    pub file_path: Option<String>,
    pub symbol: Option<String>,
    pub description: String,
    pub status: ControlStatus,
}

/// A severity override request (§ 12.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeverityOverride {
    pub id: uuid::Uuid,
    pub finding_id: uuid::Uuid,
    pub proposed_severity: Severity,
    pub reason: String,
    pub requested_by: Option<UserRef>,
    pub status: OverrideStatus,
    pub decided_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<Timestamp>,
    pub decision_note: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// Isolated test summary on a finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingTestSummary {
    pub framework: TestFramework,
    pub last_result: Option<TestRunResult>,
    pub runs: i32,
}

/// The basis of a tool estimate (`severity_source = tool`): the analyser hit whose severity
/// was highest. `label` is the tool's own severity text (for example `HIGH`, `ERROR`,
/// `MODERATE`), `cvss_score` the advisory's CVSS base score when the tool reported one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeverityEstimate {
    pub tool: crate::scans::AnalyserTool,
    pub rule_id: String,
    pub label: Option<String>,
    pub cvss_score: Option<f64>,
}

/// A finding in `findings.list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingListItem {
    pub id: uuid::Uuid,
    pub number: i32,
    pub title: String,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub file_path: String,
    /// The git submodule (its path in the repository) the file belongs to (ADR 0038 D12).
    pub submodule_path: Option<String>,
    pub symbol: Option<String>,
    pub state: FindingState,
    pub is_regression: bool,
    pub outcome: FindingOutcome,
    pub needs_review_reason: Option<NeedsReviewReason>,
    pub level: VerificationLevel,
    pub severity: Severity,
    pub computed_severity: Severity,
    pub severity_source: SeveritySource,
    /// Counts among the regular findings (ADR 0043): false only for unverified findings other
    /// than leaked secrets and vulnerable dependencies.
    pub counted: bool,
    pub override_active: bool,
    pub assignee: Option<UserRef>,
    pub changed_since_decision: bool,
    pub review_date: Option<String>,
    pub threat_model_unapproved: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `findings.list` filters (offset pagination).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingListQuery {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub states: Vec<FindingState>,
    #[serde(default)]
    pub outcomes: Vec<FindingOutcome>,
    #[serde(default)]
    pub severities: Vec<Severity>,
    #[serde(default)]
    pub levels: Vec<VerificationLevel>,
    #[serde(default)]
    pub classes: Vec<AgentClass>,
    #[serde(default)]
    pub regression: Option<bool>,
    /// Default `counted` (ADR 0043).
    #[serde(default)]
    pub scope: Option<FindingScope>,
    #[serde(default)]
    pub assignee_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub changed_since_decision: Option<bool>,
    #[serde(default)]
    pub review_due: Option<bool>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub sort: Option<FindingSort>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// `findings.get`: by `id`, or by `project_id` + `number`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FindingGetParams {
    #[serde(default)]
    pub id: Option<uuid::Uuid>,
    #[serde(default)]
    pub project_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub number: Option<i32>,
}

/// A finding with facts, evidence, controls and test summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub number: i32,
    pub fingerprint: String,
    pub agent_class: AgentClass,
    pub cwe: String,
    pub cwe_class: String,
    pub title: String,
    pub file_path: String,
    /// The git submodule (its path in the repository) the file belongs to (ADR 0038 D12).
    pub submodule_path: Option<String>,
    pub symbol: Option<String>,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub entry_points: Vec<String>,
    pub state: FindingState,
    pub is_regression: bool,
    pub outcome: FindingOutcome,
    pub needs_review_reason: Option<NeedsReviewReason>,
    pub needs_review_note: Option<String>,
    pub level: VerificationLevel,
    pub severity: Severity,
    pub computed_severity: Severity,
    pub severity_rule_version: i16,
    pub severity_source: SeveritySource,
    /// The tool estimate's basis; kept after a Critic verdict replaced the estimate.
    pub severity_estimate: Option<SeverityEstimate>,
    pub counted: bool,
    pub active_override: Option<SeverityOverride>,
    pub pending_override: Option<SeverityOverride>,
    pub facts: Option<FindingFacts>,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f64>,
    pub exploit_path: Option<ExploitPath>,
    pub description: Option<String>,
    pub impact: Option<String>,
    pub fix_proposal: Option<String>,
    pub report_language: Option<String>,
    pub accepted_risk_reason: Option<String>,
    /// `YYYY-MM-DD`.
    pub review_date: Option<String>,
    pub false_positive_reason: Option<String>,
    pub assignee: Option<UserRef>,
    pub changed_since_decision: bool,
    pub evidence: Vec<FindingEvidence>,
    pub controls: Vec<ProtectingControl>,
    pub test: Option<FindingTestSummary>,
    pub first_seen_scan_id: uuid::Uuid,
    pub last_seen_scan_id: uuid::Uuid,
    pub last_verified_scan_id: Option<uuid::Uuid>,
    pub threat_model_unapproved: bool,
    pub state_changed_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub state_changed_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `findings.history`: keyset by event id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingHistoryQuery {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One `finding_events` row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingEvent {
    pub id: i64,
    pub kind: FindingEventKind,
    pub scan_id: Option<uuid::Uuid>,
    pub actor_kind: EventActorKind,
    pub actor: Option<UserRef>,
    pub data: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
}

/// A page of finding events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingHistoryResponse {
    pub items: Vec<FindingEvent>,
    pub next_before_id: Option<i64>,
}

/// A comment on a finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingComment {
    pub id: uuid::Uuid,
    pub finding_id: uuid::Uuid,
    pub author: Option<UserRef>,
    pub body: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub edited_at: Option<Timestamp>,
}

/// `findings.comments.create` (resolver).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateFindingCommentParams {
    pub id: uuid::Uuid,
    pub body: String,
}

/// `findings.set_state` (resolver, § 15); `fixed` is refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetFindingStateParams {
    pub id: uuid::Uuid,
    pub state: FindingState,
    #[serde(default)]
    pub reason: Option<String>,
    /// `YYYY-MM-DD`.
    #[serde(default)]
    pub review_date: Option<String>,
}

/// `findings.assign`; `null` unassigns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssignFindingParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub assignee_id: Option<uuid::Uuid>,
}

/// `findings.resolve_review` (§ 11.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolveReviewParams {
    pub id: uuid::Uuid,
    pub action: ReviewAction,
    #[serde(default)]
    pub note: Option<String>,
}

/// `findings.reverify`: the note reaches the Critic as fenced context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReverifyParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub note: Option<String>,
}

/// `findings.severity.propose`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposeSeverityParams {
    pub id: uuid::Uuid,
    pub severity: Severity,
    pub reason: String,
}

/// `findings.severity.decide` (project admin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecideSeverityParams {
    pub request_id: uuid::Uuid,
    pub approve: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// One run of an isolated test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingTestRun {
    pub id: uuid::Uuid,
    pub scan_id: uuid::Uuid,
    pub purpose: TestRunPurpose,
    pub result: TestRunResult,
    pub exit_code: Option<i32>,
    pub output_tail: Option<String>,
    pub duration_ms: Option<i32>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// The isolated test of a finding (plain text code).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingTest {
    pub id: uuid::Uuid,
    pub framework: TestFramework,
    pub file_path: String,
    pub code: String,
    pub target_package: Option<String>,
    pub created_scan_id: uuid::Uuid,
    pub review: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `findings.test.get`: `test` is `null` when there is none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingTestResponse {
    pub test: Option<FindingTest>,
    pub runs: Vec<FindingTestRun>,
}

/// `findings.counts` params (member).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingCountsQuery {
    pub project_id: uuid::Uuid,
}

/// Findings per effective severity.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub info: i64,
    pub total: i64,
}

/// `findings.counts`: the project's open findings (`new`, `confirmed`), counted in SQL by the
/// rule of ADR 0043. `open`: counted findings that are not `protected` (exploitable, needs
/// review, and unverified leaked secrets and vulnerable dependencies); `protected`: counted and
/// protected; `needs_review`: open findings that need review; `not_model_verified`: the
/// counted unverified findings (part of `open`, shown with a "not verified by a model" marker);
/// `unverified`: every open unverified finding by tool-estimated severity (their own counter,
/// which includes the counted secrets and dependencies).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FindingCounts {
    pub project_id: uuid::Uuid,
    pub open: SeverityCounts,
    pub protected: i64,
    pub needs_review: i64,
    pub not_model_verified: i64,
    pub unverified: SeverityCounts,
}
