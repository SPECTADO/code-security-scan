// Stage-2 wire types (docs/design/stage2.md § 21): mirror of the `llm`, `settings`, `scans`,
// `findings` and `threat_models` modules of `crates/api-types`, same conventions as `types.ts`.
// `tests/wire-contract.test.ts` checks it against the backend fixture.

import type { Timestamp, UserRef, Uuid } from "./types";
import type { ModelTier, ParamSources, TechCategory, TierSource } from "./types.onboarding";

/** Connector adapter (§ 4.2). */
export type LlmConnectorKind = "openai_compat" | "anthropic" | "ollama" | "systemone";
export const LLM_CONNECTOR_KIND_VALUES: readonly LlmConnectorKind[] = [
  "openai_compat",
  "anthropic",
  "ollama",
  "systemone",
] as const;
/** Result of the last `llm_connectors.test` run. */
export type ConnectorTestStatus = "untested" | "ok" | "failed";
export const CONNECTOR_TEST_STATUS_VALUES: readonly ConnectorTestStatus[] = [
  "untested",
  "ok",
  "failed",
] as const;

/** Where a model's prices come from (§ 4.6). */
export type PriceSource = "manual" | "openrouter" | "catalogue" | "self_hosted";
export const PRICE_SOURCE_VALUES: readonly PriceSource[] = [
  "manual",
  "openrouter",
  "catalogue",
  "self_hosted",
] as const;
/**
 * Typed class of a failed model call (§ 33.2, ADR 0047). Hard refusals (retrying does not heal):
 * `insufficient_credit`, `auth` (per connector) and `model_not_found` (per model).
 */
export type LlmErrorClass =
  | "insufficient_credit"
  | "auth"
  | "model_not_found"
  | "bad_request"
  | "rate_limited"
  | "context_overflow"
  | "timeout"
  | "connection"
  | "server_error"
  | "malformed_response"
  | "content_policy"
  | "blocked_by_network_policy"
  | "other";
export const LLM_ERROR_CLASS_VALUES: readonly LlmErrorClass[] = [
  "insufficient_credit",
  "auth",
  "model_not_found",
  "bad_request",
  "rate_limited",
  "context_overflow",
  "timeout",
  "connection",
  "server_error",
  "malformed_response",
  "content_policy",
  "blocked_by_network_policy",
  "other",
] as const;
/** Health of a model or connector (§ 34.3); a connector is never `out_soft`. */
export type HealthState = "healthy" | "out_soft" | "out_hard" | "trial";
export const HEALTH_STATE_VALUES: readonly HealthState[] = [
  "healthy",
  "out_soft",
  "out_hard",
  "trial",
] as const;
/** Whether a model is out because of itself or its connector. */
export type HealthCause = "model" | "connector";
/** How an out model or connector came back. */
export type HealthBackVia = "trial" | "admin";
/** Evaluation state of a model (§ 34.12); `none` = never evaluated, `outdated` is derived. */
export type EvaluationStatus =
  | "none"
  | "waiting_for_price"
  | "queued"
  | "running"
  | "evaluated"
  | "not_evaluated"
  | "outdated";
/** Why a model is `not_evaluated`. */
export type EvaluationReason =
  | "provider_refused"
  | "provider_failed"
  | "budget_exhausted"
  | "cancelled"
  | "no_applicable_group"
  | "internal_error"
  | "decision_model";
/** Who says a model is a decision model (§ 34.14): a property of the model, on any connector. */
export type DecisionSource = "connector" | "catalogue" | "provider" | "manual";
/** Seat of a model in a group's chain (§ 34.10). */
export type ModelRole = "primary" | "backup_1" | "backup_2";
/** What a scan recorded about its models (§ 34.17). */
export type ModelSwitchKind = "switched" | "restored" | "group_exhausted" | "decision_fixed_rule";
/** Seat of a usage row (§ 34.18); `other` = not a chain seat at the time of the call. */
export type UsageRole = "primary" | "backup_1" | "backup_2" | "ensemble" | "other";
/** Agent group (§ 2); each has a primary model and up to two backups (§ 34.10). */
export type AgentGroup =
  | "mapping"
  | "planner"
  | "first_pass"
  | "hunters"
  | "critic"
  | "reporter"
  | "test_writer"
  | "decision";
export const AGENT_GROUP_VALUES: readonly AgentGroup[] = [
  "mapping",
  "planner",
  "first_pass",
  "hunters",
  "critic",
  "reporter",
  "test_writer",
  "decision",
] as const;
/** Engine of the optional decision layer (§ 18). */
export type DecisionEngine = "systemone" | "structured_llm";
export const DECISION_ENGINE_VALUES: readonly DecisionEngine[] = [
  "systemone",
  "structured_llm",
] as const;
/** Decision layer mode (§ 18). */
export type DecisionMode = "off" | "shadow" | "active";
export const DECISION_MODE_VALUES: readonly DecisionMode[] = ["off", "shadow", "active"] as const;
/** Project decision layer mode; `inherit` uses the global default. */
export type ProjectDecisionMode = "inherit" | "off" | "shadow" | "active";
export const PROJECT_DECISION_MODE_VALUES: readonly ProjectDecisionMode[] = [
  "inherit",
  "off",
  "shadow",
  "active",
] as const;
/** Install/build step mode of a project (§ 7). */
export type CommandMode = "auto" | "skip" | "custom";
export const COMMAND_MODE_VALUES: readonly CommandMode[] = ["auto", "skip", "custom"] as const;
/** Git submodule policy (ADR 0038 D12): `list` never fetches; `fetch_github` fetches github.com ones. */
export type SubmoduleMode = "list" | "fetch_github";
export const SUBMODULE_MODE_VALUES: readonly SubmoduleMode[] = ["list", "fetch_github"] as const;
/** Private package registry kind (ADR 0038 D9, § 7.8). */
export type RegistryKind = "npm" | "go_proxy";
export const REGISTRY_KIND_VALUES: readonly RegistryKind[] = ["npm", "go_proxy"] as const;
/** Typed reason of a failed scan (§ 6.5, ADR 0039). */
export type ScanErrorCode =
  | "repository_not_public"
  | "repository_visibility_unknown"
  | "repository_not_accessible"
  | "repository_too_large"
  | "clone_failed"
  | "index_failed"
  | "no_usable_models"
  | "internal"
  | "commit_unavailable";
/** What happened to a git submodule in a scan (ADR 0038 D12). */
export type SubmoduleStatus =
  | "fetched"
  | "not_fetched"
  | "other_host"
  | "not_accessible"
  | "fetch_failed"
  | "nested"
  | "too_large";
/**
 * `reverify` re-examines one finding (§ 11.5); `quick` verifies analyser hits only (§ 6.8);
 * `tools_only` stores analyser hits as unverified findings without any model (§ 6.9);
 * `targeted` is a quick scan plus the checks of the packs that apply (§ 36, ADR 0048).
 */
export type ScanKind = "full" | "reverify" | "quick" | "tools_only" | "targeted";
export const SCAN_KIND_VALUES: readonly ScanKind[] = [
  "full",
  "reverify",
  "quick",
  "tools_only",
  "targeted",
] as const;
/** Why a scan type cannot be started now (`scans.availability`, ADR 0043). */
export type ScanUnavailableReason =
  | "no_connector"
  | "no_usable_models"
  | "models_out_of_rotation"
  | "project_not_ready"
  | "repository_not_accessible"
  | "cap_reached"
  | "scan_active"
  | "not_allowed"
  | "no_pack_applies";
export const SCAN_UNAVAILABLE_REASON_VALUES: readonly ScanUnavailableReason[] = [
  "no_connector",
  "no_usable_models",
  "models_out_of_rotation",
  "project_not_ready",
  "repository_not_accessible",
  "cap_reached",
  "scan_active",
  "not_allowed",
  "no_pack_applies",
] as const;
/**
 * Why a scan cannot be continued now (§ 32.4, ADR 0046), in the server's check order. The
 * continuation-specific reasons come first; the last five mean what they mean for starting.
 */
export type ScanContinueReason =
  | "not_allowed"
  | "kind_not_continuable"
  | "not_unfinished"
  | "no_usable_work"
  | "already_continued"
  | "superseded"
  | "too_old"
  | "data_pruned"
  | "project_not_ready"
  | "repository_not_accessible"
  | "cap_reached"
  | "no_connector"
  | "no_usable_models"
  | "models_out_of_rotation"
  | "scan_active";
export const SCAN_CONTINUE_REASON_VALUES: readonly ScanContinueReason[] = [
  "not_allowed",
  "kind_not_continuable",
  "not_unfinished",
  "no_usable_work",
  "already_continued",
  "superseded",
  "too_old",
  "data_pruned",
  "project_not_ready",
  "repository_not_accessible",
  "cap_reached",
  "no_connector",
  "no_usable_models",
  "models_out_of_rotation",
  "scan_active",
] as const;
/** What started a scan; `auto` = the automatic tools-only scan of a new project (§ 31.10). */
export type ScanTrigger = "manual" | "schedule" | "bench" | "reverify" | "auto";
export const SCAN_TRIGGER_VALUES: readonly ScanTrigger[] = [
  "manual",
  "schedule",
  "bench",
  "reverify",
  "auto",
] as const;
/** Scan status (§ 6.1, § 6.6). */
export type ScanStatus = "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
export const SCAN_STATUS_VALUES: readonly ScanStatus[] = [
  "queued",
  "running",
  "completed",
  "partial",
  "failed",
  "cancelled",
] as const;
/** Phase of the scan state machine (§ 6.1). */
export type ScanPhase =
  | "queued"
  | "source"
  | "sandbox"
  | "prepare"
  | "index"
  | "analysers"
  | "mapping"
  | "plan"
  | "hunt"
  | "isotest"
  | "report"
  | "finalise"
  | "cleanup"
  | "done";
export const SCAN_PHASE_VALUES: readonly ScanPhase[] = [
  "queued",
  "source",
  "sandbox",
  "prepare",
  "index",
  "analysers",
  "mapping",
  "plan",
  "hunt",
  "isotest",
  "report",
  "finalise",
  "cleanup",
  "done",
] as const;
/** Status of one phase. */
export type PhaseStatus = "pending" | "running" | "done" | "failed" | "skipped";
export const PHASE_STATUS_VALUES: readonly PhaseStatus[] = [
  "pending",
  "running",
  "done",
  "failed",
  "skipped",
] as const;
/** Why a scan ended `partial` (D1); `llm_refused`: hard provider refusals (§ 33.6). */
export type PartialReason =
  | "budget_exhausted"
  | "token_limit"
  | "time_limit"
  | "tasks_failed"
  | "llm_unreachable"
  | "llm_refused";
export const PARTIAL_REASON_VALUES: readonly PartialReason[] = [
  "budget_exhausted",
  "token_limit",
  "time_limit",
  "tasks_failed",
  "llm_unreachable",
  "llm_refused",
] as const;
/** Kind of a scan task (§ 6, § 9.3). */
export type TaskKind =
  | "mapping"
  | "planner"
  | "first_pass"
  | "hunt"
  | "critic"
  | "reexamine"
  | "control_recheck"
  | "test_write"
  | "test_run"
  | "report";
export const TASK_KIND_VALUES: readonly TaskKind[] = [
  "mapping",
  "planner",
  "first_pass",
  "hunt",
  "critic",
  "reexamine",
  "control_recheck",
  "test_write",
  "test_run",
  "report",
] as const;
/** Status of a scan task. */
export type TaskStatus =
  | "queued"
  | "running"
  | "done"
  | "failed"
  | "skipped_budget"
  | "skipped_time"
  | "cancelled";
export const TASK_STATUS_VALUES: readonly TaskStatus[] = [
  "queued",
  "running",
  "done",
  "failed",
  "skipped_budget",
  "skipped_time",
  "cancelled",
] as const;
/** Hunter class (§ 10.1). */
export type AgentClass =
  | "injection"
  | "authz"
  | "secrets_crypto"
  | "dependencies"
  | "configuration"
  | "business_logic";
export const AGENT_CLASS_VALUES: readonly AgentClass[] = [
  "injection",
  "authz",
  "secrets_crypto",
  "dependencies",
  "configuration",
  "business_logic",
] as const;
/** Outcome of one LLM call (`llm_calls`). */
export type LlmCallOutcome =
  | "ok"
  | "retryable_error"
  | "error"
  | "schema_invalid"
  | "refused"
  | "context_overflow"
  | "budget_denied"
  | "cancelled";
export const LLM_CALL_OUTCOME_VALUES: readonly LlmCallOutcome[] = [
  "ok",
  "retryable_error",
  "error",
  "schema_invalid",
  "refused",
  "context_overflow",
  "budget_denied",
  "cancelled",
] as const;
/** How a call's cost was determined (§ 4.6). */
export type CostSource = "computed" | "provider" | "unpriced";
export const COST_SOURCE_VALUES: readonly CostSource[] = [
  "computed",
  "provider",
  "unpriced",
] as const;
/** Classic analyser (§ 19). */
export type AnalyserTool = "semgrep" | "gitleaks" | "trivy" | "gosec" | "osv_scanner";
export const ANALYSER_TOOL_VALUES: readonly AnalyserTool[] = [
  "semgrep",
  "gitleaks",
  "trivy",
  "gosec",
  "osv_scanner",
] as const;
/** Status of one analyser run. */
export type AnalyserRunStatus = "running" | "done" | "failed" | "timeout" | "skipped";
export const ANALYSER_RUN_STATUS_VALUES: readonly AnalyserRunStatus[] = [
  "running",
  "done",
  "failed",
  "timeout",
  "skipped",
] as const;
/** What happened to an analyser hit. */
export type HitDisposition =
  | "pending"
  | "used_in_candidate"
  | "dismissed_by_hunter"
  | "not_reviewed";
export const HIT_DISPOSITION_VALUES: readonly HitDisposition[] = [
  "pending",
  "used_in_candidate",
  "dismissed_by_hunter",
  "not_reviewed",
] as const;
/** Why a planned unit x class was not done (§ 3.8). */
export type CoverageReason = "budget" | "time_limit" | "task_failed" | "cancelled" | "too_large";
export const COVERAGE_REASON_VALUES: readonly CoverageReason[] = [
  "budget",
  "time_limit",
  "task_failed",
  "cancelled",
  "too_large",
] as const;
/** Status of a Hunter candidate (§ 3.6). */
export type CandidateStatus =
  | "pending"
  | "merged"
  | "verified"
  | "rejected"
  | "unverified_budget"
  | "unverified_time";
export const CANDIDATE_STATUS_VALUES: readonly CandidateStatus[] = [
  "pending",
  "merged",
  "verified",
  "rejected",
  "unverified_budget",
  "unverified_time",
] as const;
/** Lifecycle state (§ 15). */
export type FindingState = "new" | "confirmed" | "fixed" | "false_positive" | "accepted_risk";
export const FINDING_STATE_VALUES: readonly FindingState[] = [
  "new",
  "confirmed",
  "fixed",
  "false_positive",
  "accepted_risk",
] as const;
/** Verification outcome (D3); `unverified`: reported by the analysers only (ADR 0043). */
export type FindingOutcome = "exploitable" | "protected" | "needs_review" | "unverified";
export const FINDING_OUTCOME_VALUES: readonly FindingOutcome[] = [
  "exploitable",
  "protected",
  "needs_review",
  "unverified",
] as const;
/** Where a finding's severity comes from: the fixed rule, or the tool's estimate (ADR 0043). */
export type SeveritySource = "rule" | "tool";
export const SEVERITY_SOURCE_VALUES: readonly SeveritySource[] = ["rule", "tool"] as const;
/** Which findings `findings.list` returns: counted (default), unverified only, or all. */
export type FindingScope = "counted" | "unverified" | "all";
export const FINDING_SCOPE_VALUES: readonly FindingScope[] = [
  "counted",
  "unverified",
  "all",
] as const;
/** Why a finding needs review (§ 11.5). */
export type NeedsReviewReason =
  | "critic_undecided"
  | "iteration_limit"
  | "conflicting_ensemble"
  | "verification_failed"
  | "context_too_large";
export const NEEDS_REVIEW_REASON_VALUES: readonly NeedsReviewReason[] = [
  "critic_undecided",
  "iteration_limit",
  "conflicting_ensemble",
  "verification_failed",
  "context_too_large",
] as const;
/** Verification level (D3); `live` arrives in stage 4. */
export type VerificationLevel = "code_only" | "critic" | "isolated_test" | "live";
export const VERIFICATION_LEVEL_VALUES: readonly VerificationLevel[] = [
  "code_only",
  "critic",
  "isolated_test",
  "live",
] as const;
/** Severity (§ 12). Ordered from least to most severe in [`Severity::ALL`]. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITY_VALUES: readonly Severity[] = [
  "info",
  "low",
  "medium",
  "high",
  "critical",
] as const;
/** Kind of a `finding_events` row. */
export type FindingEventKind =
  | "created"
  | "seen"
  | "state_changed"
  | "outcome_changed"
  | "level_changed"
  | "severity_changed"
  | "override_proposed"
  | "override_approved"
  | "override_rejected"
  | "override_expired"
  | "override_withdrawn"
  | "reopened"
  | "regression"
  | "moved"
  | "control_gone"
  | "comment"
  | "assigned"
  | "reverify_requested"
  | "test_attached"
  | "fix_contradicted";
export const FINDING_EVENT_KIND_VALUES: readonly FindingEventKind[] = [
  "created",
  "seen",
  "state_changed",
  "outcome_changed",
  "level_changed",
  "severity_changed",
  "override_proposed",
  "override_approved",
  "override_rejected",
  "override_expired",
  "override_withdrawn",
  "reopened",
  "regression",
  "moved",
  "control_gone",
  "comment",
  "assigned",
  "reverify_requested",
  "test_attached",
  "fix_contradicted",
] as const;
/** Who caused a finding event. */
export type EventActorKind = "user" | "system";
export const EVENT_ACTOR_KIND_VALUES: readonly EventActorKind[] = ["user", "system"] as const;
/** Role of an evidence excerpt. */
export type EvidenceRole = "source" | "step" | "sink" | "control" | "config" | "test";
export const EVIDENCE_ROLE_VALUES: readonly EvidenceRole[] = [
  "source",
  "step",
  "sink",
  "control",
  "config",
  "test",
] as const;
/** Kind of a protecting control (§ 11.4). */
export type ControlKind =
  | "input_validation"
  | "authorization"
  | "authentication"
  | "framework_protection"
  | "configuration"
  | "network"
  | "other";
export const CONTROL_KIND_VALUES: readonly ControlKind[] = [
  "input_validation",
  "authorization",
  "authentication",
  "framework_protection",
  "configuration",
  "network",
  "other",
] as const;
/** Whether a protecting control was still found. */
export type ControlStatus = "present" | "gone";
export const CONTROL_STATUS_VALUES: readonly ControlStatus[] = ["present", "gone"] as const;
/** Status of a severity override request (§ 12.5). */
export type OverrideStatus = "pending" | "approved" | "rejected" | "expired" | "withdrawn";
export const OVERRIDE_STATUS_VALUES: readonly OverrideStatus[] = [
  "pending",
  "approved",
  "rejected",
  "expired",
  "withdrawn",
] as const;
/** Framework of an isolated test (§ 13). */
export type TestFramework = "vitest" | "jest" | "mocha" | "node_test" | "go_test";
export const TEST_FRAMEWORK_VALUES: readonly TestFramework[] = [
  "vitest",
  "jest",
  "mocha",
  "node_test",
  "go_test",
] as const;
/** Why an isolated test ran. */
export type TestRunPurpose = "confirm" | "fix_check";
export const TEST_RUN_PURPOSE_VALUES: readonly TestRunPurpose[] = ["confirm", "fix_check"] as const;
/** Result of an isolated test run. */
export type TestRunResult =
  | "demonstrated"
  | "not_demonstrated"
  | "error"
  | "timeout"
  | "build_failed";
export const TEST_RUN_RESULT_VALUES: readonly TestRunResult[] = [
  "demonstrated",
  "not_demonstrated",
  "error",
  "timeout",
  "build_failed",
] as const;
/** Resolver action on a `needs_review` finding (§ 11.5). */
export type ReviewAction = "confirm" | "false_positive" | "reverify";
export const REVIEW_ACTION_VALUES: readonly ReviewAction[] = [
  "confirm",
  "false_positive",
  "reverify",
] as const;
/** Sort order of `findings.list`. */
export type FindingSort = "severity" | "newest" | "oldest" | "path" | "number";
export const FINDING_SORT_VALUES: readonly FindingSort[] = [
  "severity",
  "newest",
  "oldest",
  "path",
  "number",
] as const;
/** Fact `reachability` (§ 12.1). */
export type Reachability = "network" | "adjacent" | "local" | "physical";
export const REACHABILITY_VALUES: readonly Reachability[] = [
  "network",
  "adjacent",
  "local",
  "physical",
] as const;
/** Fact `attack_complexity`. */
export type AttackComplexity = "low" | "high";
export const ATTACK_COMPLEXITY_VALUES: readonly AttackComplexity[] = ["low", "high"] as const;
/** Fact `attack_requirements`. */
export type AttackRequirements = "none" | "present";
export const ATTACK_REQUIREMENTS_VALUES: readonly AttackRequirements[] = [
  "none",
  "present",
] as const;
/** Fact `privileges_required`. */
export type PrivilegesRequired = "none" | "user" | "privileged";
export const PRIVILEGES_REQUIRED_VALUES: readonly PrivilegesRequired[] = [
  "none",
  "user",
  "privileged",
] as const;
/** Fact `user_interaction`. */
export type UserInteraction = "none" | "passive" | "active";
export const USER_INTERACTION_VALUES: readonly UserInteraction[] = [
  "none",
  "passive",
  "active",
] as const;
/** Impact facts (C/I/A and subsequent systems). */
export type ImpactLevel = "none" | "low" | "high";
export const IMPACT_LEVEL_VALUES: readonly ImpactLevel[] = ["none", "low", "high"] as const;
/** Fact `sensitive_data`. */
export type SensitiveData = "none" | "sensitive" | "highly_sensitive";
export const SENSITIVE_DATA_VALUES: readonly SensitiveData[] = [
  "none",
  "sensitive",
  "highly_sensitive",
] as const;
/** How much of the sink input the attacker controls. */
export type AttackerControl = "full" | "partial" | "none";
export const ATTACKER_CONTROL_VALUES: readonly AttackerControl[] = [
  "full",
  "partial",
  "none",
] as const;
/** Status of a threat model version (D2). */
export type ThreatModelStatus = "draft" | "proposed" | "approved" | "rejected" | "superseded";
export const THREAT_MODEL_STATUS_VALUES: readonly ThreatModelStatus[] = [
  "draft",
  "proposed",
  "approved",
  "rejected",
  "superseded",
] as const;
/**
 * Where a threat model version came from. `profile`: the preliminary threat model built from
 * the project profile (ADR 0050), a draft until an admin decides.
 */
export type ThreatModelOrigin = "mapping" | "admin_edit" | "change_request" | "profile";
export const THREAT_MODEL_ORIGIN_VALUES: readonly ThreatModelOrigin[] = [
  "mapping",
  "admin_edit",
  "change_request",
  "profile",
] as const;
/** Who put a threat on a preliminary threat model's list. */
export type TmThreatOrigin = "rule" | "model";
export const TM_THREAT_ORIGIN_VALUES: readonly TmThreatOrigin[] = ["rule", "model"] as const;
/** How a preliminary threat model was made. */
export type PreliminaryFill = "rules" | "rules_and_model";
export const PRELIMINARY_FILL_VALUES: readonly PreliminaryFill[] = [
  "rules",
  "rules_and_model",
] as const;
/** Status of a threat model change request (§ 16.3). */
export type ChangeRequestStatus = "pending" | "approved" | "rejected" | "stale";
export const CHANGE_REQUEST_STATUS_VALUES: readonly ChangeRequestStatus[] = [
  "pending",
  "approved",
  "rejected",
  "stale",
] as const;
/** Asset sensitivity. */
export type TmSensitivity = "sensitive" | "highly_sensitive";
export const TM_SENSITIVITY_VALUES: readonly TmSensitivity[] = [
  "sensitive",
  "highly_sensitive",
] as const;
/** Exposure of an entry surface. */
export type TmExposure = "internet" | "internal" | "local";
export const TM_EXPOSURE_VALUES: readonly TmExposure[] = ["internet", "internal", "local"] as const;
/** A list section of the threat model content. */
export type TmSection =
  | "application"
  | "assets"
  | "trust_boundaries"
  | "entry_surfaces"
  | "roles"
  | "attacker_profiles"
  | "security_controls"
  | "not_a_vulnerability"
  | "assumptions";
export const TM_SECTION_VALUES: readonly TmSection[] = [
  "application",
  "assets",
  "trust_boundaries",
  "entry_surfaces",
  "roles",
  "attacker_profiles",
  "security_controls",
  "not_a_vulnerability",
  "assumptions",
] as const;
/** Operation of a change request patch. */
export type TmPatchKind = "add" | "update" | "remove";
export const TM_PATCH_KIND_VALUES: readonly TmPatchKind[] = ["add", "update", "remove"] as const;
/** Kind of a structural diff entry. */
export type TmChangeKind = "added" | "removed" | "changed";
export const TM_CHANGE_KIND_VALUES: readonly TmChangeKind[] = [
  "added",
  "removed",
  "changed",
] as const;

/** An LLM endpoint configured by an admin. */
/** `Scan.llm_wait`: the scan's limited provider is taken (§ 37). */
export type LlmWaitsFor = "scan" | "evaluation";
export interface ScanLlmWait {
  waits_for: LlmWaitsFor;
  project_id: Uuid | null;
  since: Timestamp;
}

export interface LlmConnector {
  id: Uuid;
  name: string;
  kind: LlmConnectorKind;
  /** Canonical serialisation (§ 4.8). */
  base_url: string;
  /** Last characters of the stored key; `null` when no key is stored. */
  key_hint: string | null;
  /** Admin opt-in to private addresses (audited). */
  allow_private_network: boolean;
  /** Only for `systemone`: `/v1/systemone` or `/api/v1/systemone`. */
  systemone_path: string | null;
  /** Only for `anthropic` (`YYYY-MM-DD`). */
  anthropic_version: string | null;
  timeout_secs: number;
  max_concurrency: number;
  /** Different models at the same time; `null` = no limit (§ 37). */
  max_models: number | null;
  last_test_status: ConnectorTestStatus;
  last_test_details: unknown | null;
  last_tested_at: Timestamp | null;
  enabled: boolean;
  model_count: number;
  /** The most recent classified failed call (§ 33.8) after the last reset; a later success does
   * not clear it. */
  last_failure: LlmCallFailure | null;
  /** Last "Reset error" (§ 34.29): a failed test older than this carries no label. */
  failure_cleared_at: Timestamp | null;
  /** Instance-wide health (§ 34.3); `reason_message` is provider text for admins. */
  health: ConnectorHealth;
  created_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** Health of a connector (§ 34.3). */
export interface ConnectorHealth {
  state: HealthState;
  out_count: number;
  reason_class: LlmErrorClass | null;
  reason_http_status: number | null;
  /** Sanitised provider message (admin-only data). Plain text. */
  reason_message: string | null;
  out_since: Timestamp | null;
  out_until: Timestamp | null;
  back_via: HealthBackVia | null;
  back_at: Timestamp | null;
  back_by: UserRef | null;
}

/** Health of a model (§ 34.3); `cause = connector` while its connector is out. */
export interface ModelHealth {
  state: HealthState;
  cause: HealthCause | null;
  soft_failures: number;
  out_count: number;
  reason_class: LlmErrorClass | null;
  reason_http_status: number | null;
  /** Sanitised provider message (admin-only data). Plain text. */
  reason_message: string | null;
  out_since: Timestamp | null;
  out_until: Timestamp | null;
  back_via: HealthBackVia | null;
  back_at: Timestamp | null;
  back_by: UserRef | null;
}

/** The score of a model for one group. */
export interface GroupEvaluation {
  agent_group: AgentGroup;
  aptitude: number;
  median_latency_ms: number | null;
}

/** `deep` = the thorough evaluation with a score per agent (§ 38). */
export type EvaluationDepth = "quick" | "deep";
/** Why an agent has no thorough score (§ 38). */
export type SuitabilityGap =
  | "no_tools"
  | "budget_exhausted"
  | "cancelled"
  | "provider_failed"
  | "not_measured";
/** The model is below the agent's minimum: scored, but proposals leave it out (§ 38). */
export type SuitabilityWarning = "context_too_small" | "output_too_small";

/** How well a model does the work of one agent (§ 38). */
export interface GroupSuitability {
  agent_group: AgentGroup;
  /** 0..=100, shown as 0-10 with one decimal. */
  score: number | null;
  gap: SuitabilityGap | null;
  warnings: SuitabilityWarning[];
  cases: number;
  answered: number;
  missed: number;
  false_alarms: number;
  /** Median time of one case. */
  median_latency_ms: number | null;
}
export interface ModelSuitability {
  run_id: Uuid;
  measured_at: Timestamp;
  /** Measured with older cases. */
  outdated: boolean;
  groups: GroupSuitability[];
}

/** Evaluation of a model (§ 34.12). */
export interface ModelEvaluation {
  status: EvaluationStatus;
  reason: EvaluationReason | null;
  error_class: LlmErrorClass | null;
  /** Queued behind a connector that is out of rotation. */
  waiting_for_provider: boolean;
  /** Queued or paused behind a scan on the same limited provider: that scan's project (§ 37). */
  waiting_for_scan: string | null;
  score: number | null;
  groups: GroupEvaluation[];
  /** The thorough evaluation; `null` when the model never had one. */
  suitability: ModelSuitability | null;
  /** What is queued or running now; `null` in every other state. */
  depth: EvaluationDepth | null;
  run_id: Uuid | null;
  version: number | null;
  decision_version: number | null;
  evaluated_at: Timestamp | null;
  requested_at: Timestamp | null;
  ceiling_micros: number | null;
}

/** The last classified failed call of a connector (admin only; `message` is sanitised plain text). */
export interface LlmCallFailure {
  error_class: LlmErrorClass;
  http_status: number | null;
  model_name: string;
  message: string | null;
  at: Timestamp;
}

/** `llm_connectors.create` (admin + re-auth). */
export interface CreateLlmConnectorRequest {
  name: string;
  kind: LlmConnectorKind;
  base_url: string;
  /** Write-only API key; stored encrypted (purpose `llm_api_key`). */
  key?: string | null;
  allow_private_network?: boolean;
  systemone_path?: string | null;
  anthropic_version?: string | null;
  /** Default 600. */
  timeout_secs?: number | null;
  /** Default 4. */
  max_concurrency?: number | null;
  max_models?: number | null;
  enabled?: boolean;
}

/** PATCH of a connector. Changing `base_url` or `kind` clears the stored key unless `key` is sent (§ 4.8). */
export interface UpdateLlmConnectorRequest {
  name?: string;
  kind?: LlmConnectorKind;
  base_url?: string;
  /** A new key, or `null` to remove the stored key. */
  key?: string | null;
  allow_private_network?: boolean;
  systemone_path?: string | null;
  anthropic_version?: string | null;
  timeout_secs?: number;
  max_concurrency?: number;
  max_models?: number | null;
  enabled?: boolean;
}

/** `llm_connectors.update` params. */
export interface UpdateLlmConnectorParams {
  id: Uuid;
  patch: UpdateLlmConnectorRequest;
}

/** A worker job was enqueued; its result arrives as an event. */
export interface JobAccepted {
  job_id: Uuid;
}

/** A model offered by a connector. Prices are micro-USD per million tokens. */
export interface LlmModel {
  id: Uuid;
  connector_id: Uuid;
  model_name: string;
  display_name: string;
  context_tokens: number;
  supports_tools: boolean;
  supports_json_schema: boolean;
  supports_sampling_params: boolean;
  supports_seed: boolean;
  price_input: number | null;
  price_output: number | null;
  price_cache_read: number | null;
  price_cache_write: number | null;
  price_source: PriceSource;
  price_updated_at: Timestamp | null;
  /** `YYYY-MM-DD` of catalogue prices (only with `price_source = catalogue`). */
  price_as_of: string | null;
  /** Where each parameter came from (§ 30.4). */
  param_sources: ParamSources;
  catalogue_entry: string | null;
  catalogue_version: string | null;
  family: string | null;
  tier: ModelTier | null;
  tier_source: TierSource | null;
  enabled: boolean;
  /** Recorded for decision models (licence drift, § 18). */
  weights_digest: string | null;
  /** The admin marked this model as a decision model (§ 34.14). */
  marked_decision: boolean;
  /** Why it counts as a decision model; `null` when it does not. */
  decision_source: DecisionSource | null;
  health: ModelHealth;
  evaluation: ModelEvaluation;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** `llm_models.list` params. */
export interface LlmModelListQuery {
  connector_id: Uuid;
}

/** Params naming one connector. */
export interface ConnectorIdParams {
  connector_id: Uuid;
}

/** `llm_models.create` (admin). */
export interface CreateLlmModelRequest {
  connector_id: Uuid;
  model_name: string;
  display_name?: string | null;
  context_tokens: number;
  supports_tools: boolean;
  supports_json_schema: boolean;
  supports_sampling_params: boolean;
  supports_seed: boolean;
  price_input?: number | null;
  price_output?: number | null;
  price_cache_read?: number | null;
  price_cache_write?: number | null;
  enabled?: boolean;
  weights_digest?: string | null;
}

/** PATCH of a model. */
export interface UpdateLlmModelRequest {
  display_name?: string;
  context_tokens?: number;
  supports_tools?: boolean;
  supports_json_schema?: boolean;
  supports_sampling_params?: boolean;
  supports_seed?: boolean;
  price_input?: number | null;
  price_output?: number | null;
  price_cache_read?: number | null;
  price_cache_write?: number | null;
  enabled?: boolean;
  weights_digest?: string | null;
  marked_decision?: boolean;
}

/** `llm_models.update` params. */
export interface UpdateLlmModelParams {
  id: Uuid;
  patch: UpdateLlmModelRequest;
}

/** A model as referenced from a group configuration. */
export interface ModelRef {
  id: Uuid;
  connector_id: Uuid;
  connector_name: string;
  model_name: string;
  display_name: string;
  /** Enabled, connector enabled, priced when a ceiling applies. */
  usable: boolean;
}

/** Configuration of one agent group, global (`project_id = null`) or a project override. */
export interface AgentGroupConfig {
  id: Uuid;
  project_id: Uuid | null;
  agent_group: AgentGroup;
  /** Runs first; a backup takes over only while it is out of rotation (§ 34.4). */
  primary: ModelRef;
  /** At most two, in order; always empty for `decision`. */
  backups: ModelRef[];
  /** Only `hunters` and `critic`. */
  ensemble_models: ModelRef[];
  max_iterations: number;
  decision_engine: DecisionEngine | null;
  updated_by: UserRef | null;
  updated_at: Timestamp;
}

/** What a scan of the project would use for one group (§ 4.9). */
export interface ResolvedAgentGroup {
  agent_group: AgentGroup;
  /** `project`, `global` or `none`. */
  source: string;
  config: AgentGroupConfig | null;
  /** Capability warnings, e.g. no usable model. */
  problems: string[];
}

/** `agent_configs.get` params. */
export interface AgentConfigsQuery {
  project_id?: Uuid | null;
}

/** Global group configs, the project's overrides and the resolved result. */
export interface AgentConfigsResponse {
  global: AgentGroupConfig[];
  project_overrides: AgentGroupConfig[];
  resolved: ResolvedAgentGroup[];
}

/** `agent_configs.put`: global (admin) or a project override (`project_id`, project admin). */
export interface PutAgentConfigParams {
  project_id?: Uuid | null;
  agent_group: AgentGroup;
  primary_model_id: Uuid;
  /** At most two, distinct from the primary; none for `decision`. */
  backup_model_ids?: Uuid[];
  ensemble_models?: Uuid[];
  max_iterations?: number | null;
  decision_engine?: DecisionEngine | null;
}

/** `agent_configs.delete_override` params. */
export interface DeleteAgentOverrideParams {
  project_id: Uuid;
  agent_group: AgentGroup;
}

/** Global scan settings (one row). */
export interface ScanSettings {
  cost_ceiling_micros: number;
  token_ceiling: number | null;
  wall_clock_limit_secs: number;
  critic_reserve_pct: number;
  reverify_ceiling_micros: number;
  isolated_tests_default: boolean;
  egress_hosts: string[];
  llm_debug_log_days: number;
  carry_over_first: boolean;
  decision_mode_default: DecisionMode;
  manual_scans_per_day: number;
  reverify_per_day: number;
  tools_only_scans_per_day: number;
  /** § 31.8: ceiling of one profile model-layer run, micro-USD (0 = off). */
  profile_ceiling_micros: number;
  /** § 36.9: targeted-scan ceiling, micro-USD; `null` = half of `cost_ceiling_micros`. */
  targeted_cost_ceiling_micros: number | null;
  /** § 31.10: start a tools-only scan when a project becomes ready. */
  auto_first_scan: boolean;
  updated_by: UserRef | null;
  updated_at: Timestamp;
}

/** `scan_settings.put` (admin): PATCH semantics. */
export interface UpdateScanSettingsRequest {
  cost_ceiling_micros?: number;
  token_ceiling?: number | null;
  wall_clock_limit_secs?: number;
  critic_reserve_pct?: number;
  reverify_ceiling_micros?: number;
  isolated_tests_default?: boolean;
  egress_hosts?: string[];
  llm_debug_log_days?: number;
  carry_over_first?: boolean;
  decision_mode_default?: DecisionMode;
  manual_scans_per_day?: number;
  reverify_per_day?: number;
  tools_only_scans_per_day?: number;
  profile_ceiling_micros?: number;
  /** `null` = back to half of the full-scan ceiling. */
  targeted_cost_ceiling_micros?: number | null;
  auto_first_scan?: boolean;
}

/** Admin-only part of a project's scan configuration. */
export interface ProjectScanConfigAdmin {
  install_command: string | null;
  build_command: string | null;
  extra_egress_hosts: string[];
}

/** Project override or global default, as the next scan would use it. */
export interface EffectiveScanConfig {
  branch: string;
  cost_ceiling_micros: number;
  token_ceiling: number | null;
  wall_clock_limit_secs: number;
  isolated_tests: boolean;
  decision_mode: DecisionMode;
  manual_scans_per_day: number;
  reverify_per_day: number;
  tools_only_scans_per_day: number;
  profile_ceiling_micros: number;
  /** § 36.9: override, else global, else half of `cost_ceiling_micros`. */
  targeted_cost_ceiling_micros: number;
}

/** A project's scan configuration. Commands and egress hosts only for admins (`admin`, § 21.1). */
export interface ProjectScanConfig {
  project_id: Uuid;
  branch: string | null;
  cost_ceiling_micros: number | null;
  token_ceiling: number | null;
  wall_clock_limit_secs: number | null;
  isolated_tests: boolean | null;
  decision_mode: ProjectDecisionMode;
  install_mode: CommandMode;
  build_mode: CommandMode;
  ignore_install_scripts: boolean;
  deprioritised_paths: string[];
  manual_scans_per_day: number | null;
  reverify_per_day: number | null;
  tools_only_scans_per_day: number | null;
  profile_ceiling_micros: number | null;
  targeted_cost_ceiling_micros: number | null;
  submodules: SubmoduleMode;
  admin: ProjectScanConfigAdmin | null;
  effective: EffectiveScanConfig;
  /** Benchmark gate of the decision layer (§ 18). */
  decision_gate_passed: boolean;
  updated_by: UserRef | null;
  updated_at: Timestamp | null;
}

/** PATCH of a project's scan configuration; `null` clears an override. Custom commands need re-auth. */
export interface UpdateProjectScanConfigRequest {
  branch?: string | null;
  cost_ceiling_micros?: number | null;
  token_ceiling?: number | null;
  wall_clock_limit_secs?: number | null;
  isolated_tests?: boolean | null;
  decision_mode?: ProjectDecisionMode;
  install_mode?: CommandMode;
  install_command?: string | null;
  build_mode?: CommandMode;
  build_command?: string | null;
  ignore_install_scripts?: boolean;
  extra_egress_hosts?: string[];
  deprioritised_paths?: string[];
  manual_scans_per_day?: number | null;
  reverify_per_day?: number | null;
  tools_only_scans_per_day?: number | null;
  profile_ceiling_micros?: number | null;
  targeted_cost_ceiling_micros?: number | null;
  submodules?: SubmoduleMode;
}

/** `projects.scan_config.put` params. */
export interface UpdateProjectScanConfigParams {
  project_id: Uuid;
  patch: UpdateProjectScanConfigRequest;
}

/** A private package registry of a project (project admins only; the token is write-only). */
export interface ProjectRegistry {
  id: Uuid;
  project_id: Uuid;
  kind: RegistryKind;
  url: string;
  /** npm scope (`@acme`, `null` = all packages) or Go module path pattern (required). */
  scope: string | null;
  /** Last characters of the token, or `null` when none is stored. */
  token_hint: string | null;
  updated_by: UserRef | null;
  updated_at: Timestamp;
}

/**
 * `projects.registries.put` (step-up): creates (`id` absent) or replaces a registry. `token`
 * absent keeps the stored one unless the address changes (then it is cleared); `null` removes it.
 */
export interface PutRegistryParams {
  project_id: Uuid;
  id?: Uuid | null;
  kind: RegistryKind;
  url: string;
  scope?: string | null;
  token?: string | null;
}

/** A git submodule of the scanned commit (D12); only the URL's host is kept. */
export interface ScanSubmodule {
  path: string;
  url_host: string | null;
  /** `owner/name` on github.com. */
  repo: string | null;
  commit_sha: string | null;
  status: SubmoduleStatus;
}

/** A cron schedule of a project (§ 17). */
export interface ScanSchedule {
  id: Uuid;
  project_id: Uuid;
  cron: string;
  time_zone: string;
  branch: string | null;
  /** `full` or `quick` (ADR 0040). */
  kind: ScanKind;
  enabled: boolean;
  next_run_at: Timestamp | null;
  last_run_at: Timestamp | null;
  last_scan_id: Uuid | null;
  /** The next three occurrences (preview). */
  next_runs: Timestamp[];
  created_by: UserRef | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** `projects.schedules.put`: creates (`id` absent) or replaces a schedule. */
export interface PutScheduleParams {
  project_id: Uuid;
  id?: Uuid | null;
  cron: string;
  /** IANA name; default `UTC`. */
  time_zone?: string | null;
  branch?: string | null;
  /** `full` or `quick`; omitted: `full` for a new schedule, unchanged otherwise. */
  kind?: ScanKind | null;
  enabled?: boolean;
}

/** Budget of a scan in micro-USD and tokens. */
export interface ScanBudget {
  cost_ceiling_micros: number;
  token_ceiling: number | null;
  cost_spent_micros: number;
  cost_reserved_micros: number;
  tokens_in: number;
  tokens_out: number;
  cost_incomplete: boolean;
}

/** A scan in `scans.list`. */
export interface ScanListItem {
  id: Uuid;
  project_id: Uuid;
  kind: ScanKind;
  trigger: ScanTrigger;
  requested_by: UserRef | null;
  branch: string;
  commit_sha: string | null;
  status: ScanStatus;
  phase: ScanPhase;
  partial_reasons: PartialReason[];
  budget: ScanBudget;
  /** Counts of new/fixed/regressions from the summary. */
  findings_delta: unknown | null;
  threat_model_unapproved: boolean;
  /** The scan this one continues (§ 32), if it is a continuation. */
  continues_scan_id: Uuid | null;
  /** The scan that continues this one, if any. */
  continued_by_scan_id: Uuid | null;
  /** Can the caller continue this scan now (§ 32.4)? `null` for kinds never continued. */
  continuation: ScanContinuation | null;
  created_at: Timestamp;
  started_at: Timestamp | null;
  finished_at: Timestamp | null;
}

/** One phase of a scan. */
export interface ScanPhaseInfo {
  phase: ScanPhase;
  status: PhaseStatus;
  started_at: Timestamp | null;
  finished_at: Timestamp | null;
  detail: unknown;
}

/** A scan with phases, budget, estimate and summary. */
export interface Scan {
  id: Uuid;
  project_id: Uuid;
  kind: ScanKind;
  target_finding_id: Uuid | null;
  trigger: ScanTrigger;
  requested_by: UserRef | null;
  schedule_id: Uuid | null;
  branch: string;
  commit_sha: string | null;
  status: ScanStatus;
  phase: ScanPhase;
  partial_reasons: PartialReason[];
  error: string | null;
  /** Set only for failed scans. */
  error_code: ScanErrorCode | null;
  cancel_requested_at: Timestamp | null;
  cancel_requested_by: UserRef | null;
  budget: ScanBudget;
  phases: ScanPhaseInfo[];
  submodules: ScanSubmodule[];
  threat_model_version_id: Uuid | null;
  threat_model_unapproved: boolean;
  /** Models, prompt versions, settings and image digests used. */
  config_snapshot: unknown;
  estimate: unknown | null;
  summary: unknown | null;
  /** Connectors and models the scan stopped calling after hard refusals (§ 33.6). */
  llm_refusals: LlmRefusal[];
  /** Model switches of this scan, oldest first (§ 34.17); provider text never included. */
  model_switches: ModelSwitch[];
  /** Why a queued scan has not started (§ 37). */
  llm_wait: ScanLlmWait | null;
  /** The scan this one continues (§ 32), if it is a continuation. */
  continues_scan_id: Uuid | null;
  /** The scan that continues this one, if any. */
  continued_by_scan_id: Uuid | null;
  /** The chain with its totals (§ 32.8); `null` for a scan that neither continues nor was continued. */
  chain: ScanChain | null;
  /** Can the caller continue this scan now (§ 32.4)? `null` for kinds never continued. */
  continuation: ScanContinuation | null;
  created_at: Timestamp;
  started_at: Timestamp | null;
  finished_at: Timestamp | null;
}

/** Whether one scan can be continued by the caller now (§ 32.4). */
export interface ScanContinuation {
  /** The scan that would be continued. */
  scan_id: Uuid;
  kind: ScanKind;
  available: boolean;
  reason: ScanContinueReason | null;
  /** With `no_usable_models`: the first group without a usable model. */
  group: AgentGroup | null;
  /** With `cap_reached`: seconds until the next UTC midnight. */
  retry_after_seconds: number | null;
  /** A continuation counts as one scan of its kind toward this cap. */
  used_today: number;
  /** Absent for administrators (never capped). */
  daily_cap: number | null;
  /** `finished_at` + 14 days; `null` while the scan has not ended. */
  continuable_until: Timestamp | null;
}

/** `scans.continue` (resolver). */
export interface ContinueScanParams {
  scan_id: Uuid;
}

/** One scan of a chain, oldest first. */
export interface ScanChainLink {
  id: Uuid;
  status: ScanStatus;
  partial_reasons: PartialReason[];
  created_at: Timestamp;
  finished_at: Timestamp | null;
}

/** Totals over every link of a chain; each finding is counted once. */
export interface ScanChainTotals {
  cost_spent_micros: number;
  cost_incomplete: boolean;
  tokens_in: number;
  tokens_out: number;
  llm_calls: number;
  duration_seconds: number;
  findings_new: number;
}

/** The chain of a scan (§ 32.8). */
export interface ScanChain {
  root_scan_id: Uuid;
  links: ScanChainLink[];
  totals: ScanChainTotals;
}

/** `scans.list`: keyset pagination by `created_at`. */
export interface ScanListQuery {
  project_id: Uuid;
  status?: ScanStatus | null;
  before?: Timestamp | null;
  limit?: number | null;
}

/** A page of scans; pass `next_before` as `before` for the next page. */
export interface ScanListResponse {
  items: ScanListItem[];
  next_before: Timestamp | null;
}

/** `scans.start`: the scan type (default `full`); everything else from the admin's configuration. */
export interface StartScanParams {
  project_id: Uuid;
  /** `full` (default), `quick` (ADR 0040) or `tools_only` (ADR 0042); `reverify` is refused. */
  kind?: ScanKind | null;
}

/** `scans.availability`. */
export interface ScanAvailabilityQuery {
  project_id: Uuid;
}

/** Whether the caller can start one scan type now, and if not why (ADR 0043). */
export interface ScanKindAvailability {
  kind: ScanKind;
  available: boolean;
  reason: ScanUnavailableReason | null;
  /** With `no_usable_models`: the first group without a usable model. */
  group: AgentGroup | null;
  /** With `cap_reached`: seconds until the next UTC midnight. */
  retry_after_seconds: number | null;
  used_today: number;
  /** The caller's daily cap of this type; absent for administrators (never capped). */
  daily_cap: number | null;
  needs_model: boolean;
}

/** `scans.availability` result: one entry per startable type. */
export interface ScanAvailability {
  project_id: Uuid;
  kinds: ScanKindAvailability[];
  /** The newest scan that could be continued apart from momentary reasons (§ 32.4), if any. */
  continuable: ScanContinuation | null;
}

/** `scans.coverage`: aggregated by directory and file, units below a file. */
export interface ScanCoverageQuery {
  scan_id: Uuid;
  path_prefix?: string | null;
  gaps_only?: boolean;
  page?: number | null;
  per_page?: number | null;
}

/** A directory, file or unit in the coverage tree. */
export interface CoverageNode {
  /** Directory or file path; for a unit `path#qualified_name`. */
  path: string;
  /** `dir`, `file` or `unit`. */
  kind: string;
  units: number;
  units_complete: number;
  gaps: number;
  reasons: CoverageReason[];
  tier: number | null;
}

/** Coverage below `path_prefix`. */
export interface ScanCoverageResponse {
  items: CoverageNode[];
  page: number;
  per_page: number;
  total: number;
  /** Submodules not fetched (always reported, § 7.6). */
  submodules: string[];
  /** Files that failed to parse. */
  parse_failures: string[];
}

/** Paged list of one scan's items. */
export interface ScanItemsQuery {
  scan_id: Uuid;
  /** `scans.candidates` only: keep these statuses (empty or absent: rejected and both unverified). */
  statuses?: CandidateStatus[];
  page?: number | null;
  per_page?: number | null;
}

/** A Hunter candidate that did not become a finding (or not yet). */
export interface Candidate {
  id: Uuid;
  scan_id: Uuid;
  agent_class: AgentClass;
  cwe: string;
  title: string;
  file_path: string;
  symbol: string | null;
  start_line: number | null;
  end_line: number | null;
  claim: string;
  status: CandidateStatus;
  finding_id: Uuid | null;
  created_at: Timestamp;
}

/** `scans.analyser_hits` params. */
export interface AnalyserHitsQuery {
  scan_id: Uuid;
  tool?: AnalyserTool | null;
  disposition?: HitDisposition | null;
  page?: number | null;
  per_page?: number | null;
}

/** A normalised analyser hit; secrets are redacted. */
export interface AnalyserHitInfo {
  id: number;
  tool: AnalyserTool;
  rule_id: string;
  file_path: string;
  start_line: number | null;
  end_line: number | null;
  tool_severity: string | null;
  message: string;
  cwe: string[];
  package: string | null;
  package_version: string | null;
  advisory_id: string | null;
  disposition: HitDisposition;
}

/** One model switch of a scan (§ 34.17). */
export interface ModelSwitch {
  at: Timestamp;
  agent_group: AgentGroup;
  kind: ModelSwitchKind;
  from_model_id: Uuid | null;
  from_model_name: string | null;
  from_role: ModelRole | null;
  to_model_id: Uuid | null;
  to_model_name: string | null;
  to_role: ModelRole | null;
  error_class: LlmErrorClass | null;
  http_status: number | null;
  cause: HealthCause | null;
  out_until: Timestamp | null;
}

/** Tokens and cost of one agent group and model. */
export interface UsageRow {
  agent_group: AgentGroup;
  model_name: string;
  /** The model's seat in the group (§ 34.18). */
  role: UsageRole;
  /** Tasks this model ran. */
  tasks: number;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cost_micros: number;
  failed_calls: number;
}

/** Failed calls of one group and model with one class and status (§ 33.7). */
export interface CallFailureRow {
  agent_group: AgentGroup;
  model_name: string;
  /** `null` for calls recorded before error classes existed. */
  error_class: LlmErrorClass | null;
  http_status: number | null;
  calls: number;
  last_at: Timestamp;
  /** Sanitised provider message: administrators only, `null` for everyone else. Plain text. */
  message: string | null;
}

/** A connector (or one model) the scan stopped calling after hard refusals (§ 33.6). */
export interface LlmRefusal {
  connector_id: Uuid;
  /** Set when only this model was closed (`model_not_found`). */
  model_id: Uuid | null;
  model_name: string | null;
  error_class: LlmErrorClass;
}

/** `scans.usage`. */
export interface ScanUsage {
  scan_id: Uuid;
  rows: UsageRow[];
  budget: ScanBudget;
  /** Failed calls by group, model, class and status; most calls first, at most 50 rows. */
  failures: CallFailureRow[];
}

/** `scans.llm_calls` (admin): keyset by id. */
export interface LlmCallsQuery {
  scan_id: Uuid;
  before_id?: number | null;
  limit?: number | null;
}

/** Metadata of one LLM call (no text). */
export interface LlmCallInfo {
  id: number;
  task_id: Uuid | null;
  agent_group: AgentGroup;
  model_name: string;
  prompt_id: string;
  prompt_version: string;
  attempt: number;
  outcome: LlmCallOutcome;
  /** Failed calls only (§ 33.2). */
  error_class: LlmErrorClass | null;
  http_status: number | null;
  /** Sanitised provider message (admin-only method). Plain text. */
  error_message: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  cost_micros: number;
  cost_source: CostSource;
  temperature_applied: boolean;
  seed_applied: boolean;
  latency_ms: number;
  has_payload: boolean;
  /** 0 primary, 1 and 2 backups; `null` outside scan and profile calls (§ 34.7). */
  chain_position: number | null;
  /** The call tested an out model or connector (§ 34.6). */
  trial: boolean;
  created_at: Timestamp;
}

/** A page of LLM calls. */
export interface LlmCallsResponse {
  items: LlmCallInfo[];
  next_before_id: number | null;
}

/** `scans.llm_payload.get` (admin + re-auth; audited). */
export interface LlmPayloadParams {
  call_id: number;
}

/** Debug payload of one call; contains source code. */
export interface LlmPayload {
  call_id: number;
  request: unknown | null;
  response: unknown | null;
  expires_at: Timestamp;
}

/** A `Reachability` fact with the Critic's reason. */
export interface FactReachability {
  value: Reachability;
  reason: string;
}

/** A `AttackComplexity` fact with the Critic's reason. */
export interface FactAttackComplexity {
  value: AttackComplexity;
  reason: string;
}

/** A `AttackRequirements` fact with the Critic's reason. */
export interface FactAttackRequirements {
  value: AttackRequirements;
  reason: string;
}

/** A `PrivilegesRequired` fact with the Critic's reason. */
export interface FactPrivilegesRequired {
  value: PrivilegesRequired;
  reason: string;
}

/** A `UserInteraction` fact with the Critic's reason. */
export interface FactUserInteraction {
  value: UserInteraction;
  reason: string;
}

/** A `ImpactLevel` fact with the Critic's reason. */
export interface FactImpact {
  value: ImpactLevel;
  reason: string;
}

/** The `sensitive_data` fact; `asset_id` names the threat model asset. */
export interface FactSensitiveData {
  value: SensitiveData;
  reason: string;
  asset_id: string | null;
}

/** The Critic's facts (§ 12.1), input to the severity rule and CVSS. */
export interface FindingFacts {
  reachability: FactReachability;
  attack_complexity: FactAttackComplexity;
  attack_requirements: FactAttackRequirements;
  privileges_required: FactPrivilegesRequired;
  user_interaction: FactUserInteraction;
  confidentiality: FactImpact;
  integrity: FactImpact;
  availability: FactImpact;
  subsequent_confidentiality: FactImpact;
  subsequent_integrity: FactImpact;
  subsequent_availability: FactImpact;
  sensitive_data: FactSensitiveData;
}

/** One step of an exploit path. */
export interface PathStep {
  file: string;
  line: number | null;
  note: string;
}

/** Where every exploit path breaks (refuted/protected). */
export interface PathBreak {
  file: string;
  line: number | null;
  why: string;
}

/** The Critic's exploit path (§ 11.2). */
export interface ExploitPath {
  entry_point: string | null;
  steps: PathStep[];
  sink: PathStep | null;
  attacker_control: AttackerControl;
  path_broken_at: PathBreak | null;
}

/** An excerpt cut from the snapshot by the worker. */
export interface FindingEvidence {
  id: Uuid;
  role: EvidenceRole;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  commit_sha: string | null;
  excerpt: string;
  note: string | null;
  position: number;
}

/** A control that blocks exploitation (§ 11.4). */
export interface ProtectingControl {
  id: Uuid;
  kind: ControlKind;
  file_path: string | null;
  symbol: string | null;
  description: string;
  status: ControlStatus;
}

/** A severity override request (§ 12.5). */
export interface SeverityOverride {
  id: Uuid;
  finding_id: Uuid;
  proposed_severity: Severity;
  reason: string;
  requested_by: UserRef | null;
  status: OverrideStatus;
  decided_by: UserRef | null;
  decided_at: Timestamp | null;
  decision_note: string | null;
  created_at: Timestamp;
}

/** Isolated test summary on a finding. */
export interface FindingTestSummary {
  framework: TestFramework;
  last_result: TestRunResult | null;
  runs: number;
}

/** The basis of an unverified finding's severity: the tool's own rating (ADR 0043). */
export interface SeverityEstimate {
  tool: AnalyserTool;
  rule_id: string;
  /** The tool's severity label (`ERROR`, `HIGH`, `MODERATE`, ...). */
  label: string | null;
  /** The CVSS base score of the advisory (dependency findings). */
  cvss_score: number | null;
}

/** Open findings by severity. */
export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

/** `findings.counts`. */
export interface FindingCountsQuery {
  project_id: Uuid;
}

/** The project's finding counters (open = new or confirmed). */
export interface FindingCounts {
  project_id: Uuid;
  /** Counted open findings other than protected ones, by severity. */
  open: SeverityCounts;
  protected: number;
  needs_review: number;
  /** Of `open`: leaked secrets and vulnerable dependencies not verified by a model yet. */
  not_model_verified: number;
  /** Every open unverified finding, by severity (its own counter). */
  unverified: SeverityCounts;
}

/** A finding in `findings.list`. */
export interface FindingListItem {
  id: Uuid;
  number: number;
  title: string;
  agent_class: AgentClass;
  cwe: string;
  file_path: string;
  /** The git submodule the file belongs to (D12). */
  submodule_path: string | null;
  symbol: string | null;
  state: FindingState;
  is_regression: boolean;
  outcome: FindingOutcome;
  needs_review_reason: NeedsReviewReason | null;
  level: VerificationLevel;
  severity: Severity;
  computed_severity: Severity;
  /** `tool`: the severity is the analyser's estimate (an unverified finding). */
  severity_source: SeveritySource;
  /** Counts among the regular findings (unverified ones do not, except secrets and dependencies). */
  counted: boolean;
  override_active: boolean;
  assignee: UserRef | null;
  changed_since_decision: boolean;
  review_date: string | null;
  threat_model_unapproved: boolean;
  updated_at: Timestamp;
}

/** `findings.list` filters (offset pagination). */
export interface FindingListQuery {
  project_id: Uuid;
  states?: FindingState[];
  outcomes?: FindingOutcome[];
  severities?: Severity[];
  levels?: VerificationLevel[];
  classes?: AgentClass[];
  regression?: boolean | null;
  /** Default `counted`: unverified findings are listed apart (ADR 0043). */
  scope?: FindingScope | null;
  assignee_id?: Uuid | null;
  changed_since_decision?: boolean | null;
  review_due?: boolean | null;
  path_prefix?: string | null;
  q?: string | null;
  sort?: FindingSort | null;
  page?: number | null;
  per_page?: number | null;
}

/** `findings.get`: by `id`, or by `project_id` + `number`. */
export interface FindingGetParams {
  id?: Uuid | null;
  project_id?: Uuid | null;
  number?: number | null;
}

/** A finding with facts, evidence, controls and test summary. */
export interface Finding {
  id: Uuid;
  project_id: Uuid;
  number: number;
  fingerprint: string;
  agent_class: AgentClass;
  cwe: string;
  cwe_class: string;
  title: string;
  file_path: string;
  /** The git submodule the file belongs to (D12). */
  submodule_path: string | null;
  symbol: string | null;
  start_line: number | null;
  end_line: number | null;
  entry_points: string[];
  state: FindingState;
  is_regression: boolean;
  outcome: FindingOutcome;
  needs_review_reason: NeedsReviewReason | null;
  needs_review_note: string | null;
  level: VerificationLevel;
  severity: Severity;
  computed_severity: Severity;
  severity_rule_version: number;
  severity_source: SeveritySource;
  /** The basis of a tool estimate (`severity_source = tool`). */
  severity_estimate: SeverityEstimate | null;
  counted: boolean;
  active_override: SeverityOverride | null;
  pending_override: SeverityOverride | null;
  facts: FindingFacts | null;
  cvss_vector: string | null;
  cvss_score: number | null;
  exploit_path: ExploitPath | null;
  description: string | null;
  impact: string | null;
  fix_proposal: string | null;
  report_language: string | null;
  accepted_risk_reason: string | null;
  /** `YYYY-MM-DD`. */
  review_date: string | null;
  false_positive_reason: string | null;
  assignee: UserRef | null;
  changed_since_decision: boolean;
  evidence: FindingEvidence[];
  controls: ProtectingControl[];
  test: FindingTestSummary | null;
  first_seen_scan_id: Uuid;
  last_seen_scan_id: Uuid;
  last_verified_scan_id: Uuid | null;
  threat_model_unapproved: boolean;
  state_changed_by: UserRef | null;
  state_changed_at: Timestamp;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** `findings.history`: keyset by event id. */
export interface FindingHistoryQuery {
  id: Uuid;
  before_id?: number | null;
  limit?: number | null;
}

/** One `finding_events` row. */
export interface FindingEvent {
  id: number;
  kind: FindingEventKind;
  scan_id: Uuid | null;
  actor_kind: EventActorKind;
  actor: UserRef | null;
  data: unknown;
  occurred_at: Timestamp;
}

/** A page of finding events. */
export interface FindingHistoryResponse {
  items: FindingEvent[];
  next_before_id: number | null;
}

/** A comment on a finding. */
export interface FindingComment {
  id: Uuid;
  finding_id: Uuid;
  author: UserRef | null;
  body: string;
  created_at: Timestamp;
  edited_at: Timestamp | null;
}

/** `findings.comments.create` (resolver). */
export interface CreateFindingCommentParams {
  id: Uuid;
  body: string;
}

/** `findings.set_state` (resolver, § 15); `fixed` is refused. */
export interface SetFindingStateParams {
  id: Uuid;
  state: FindingState;
  reason?: string | null;
  /** `YYYY-MM-DD`. */
  review_date?: string | null;
}

/** `findings.assign`; `null` unassigns. */
export interface AssignFindingParams {
  id: Uuid;
  assignee_id?: Uuid | null;
}

/** `findings.resolve_review` (§ 11.5). */
export interface ResolveReviewParams {
  id: Uuid;
  action: ReviewAction;
  note?: string | null;
}

/** `findings.reverify`: the note reaches the Critic as fenced context. */
export interface ReverifyParams {
  id: Uuid;
  note?: string | null;
}

/** `findings.severity.propose`. */
export interface ProposeSeverityParams {
  id: Uuid;
  severity: Severity;
  reason: string;
}

/** `findings.severity.decide` (project admin). */
export interface DecideSeverityParams {
  request_id: Uuid;
  approve: boolean;
  note?: string | null;
}

/** One run of an isolated test. */
export interface FindingTestRun {
  id: Uuid;
  scan_id: Uuid;
  purpose: TestRunPurpose;
  result: TestRunResult;
  exit_code: number | null;
  output_tail: string | null;
  duration_ms: number | null;
  created_at: Timestamp;
}

/** The isolated test of a finding (plain text code). */
export interface FindingTest {
  id: Uuid;
  framework: TestFramework;
  file_path: string;
  code: string;
  target_package: string | null;
  created_scan_id: Uuid;
  review: unknown;
  created_at: Timestamp;
}

/** `findings.test.get`: `test` is `null` when there is none. */
export interface FindingTestResponse {
  test: FindingTest | null;
  runs: FindingTestRun[];
}

/** What the application is. */
export interface TmApplication {
  type: string;
  purpose: string;
}

/** An asset worth protecting. */
export interface TmAsset {
  id: string;
  name: string;
  data_classes: string[];
  sensitivity: TmSensitivity;
}

/** A trust boundary. */
export interface TmTrustBoundary {
  id: string;
  description: string;
}

/** An entry surface. */
export interface TmEntrySurface {
  id: string;
  kind: string;
  description: string;
  exposure: TmExposure;
}

/** A user role. */
export interface TmRole {
  id: string;
  name: string;
  privileged: boolean;
}

/** An attacker profile the Critic plays. */
export interface TmAttackerProfile {
  id: string;
  position: string;
  capabilities: string[];
  cannot: string[];
  entry_via: string[];
}

/** A security control of the application. */
export interface TmSecurityControl {
  id: string;
  kind: string;
  description: string;
  where: string;
}

/** A statement of what is not a vulnerability here. */
export interface TmNotAVulnerability {
  id: string;
  statement: string;
  scope: string;
}

/** An assumption. */
export interface TmAssumption {
  id: string;
  statement: string;
}

/** Threat model content, schema `threat_model.v1` (§ 16.1). */
export interface ThreatModelContent {
  application: TmApplication;
  assets: TmAsset[];
  trust_boundaries: TmTrustBoundary[];
  entry_surfaces: TmEntrySurface[];
  roles: TmRole[];
  attacker_profiles: TmAttackerProfile[];
  security_controls: TmSecurityControl[];
  not_a_vulnerability: TmNotAVulnerability[];
  assumptions: TmAssumption[];
}

/** A version in `threat_models.versions`. */
export interface ThreatModelVersionSummary {
  id: Uuid;
  version_no: number;
  status: ThreatModelStatus;
  origin: ThreatModelOrigin;
  generated_by_scan_id: Uuid | null;
  decided_by: UserRef | null;
  decided_at: Timestamp | null;
  created_at: Timestamp;
}

/** A threat model version with content. */
export interface ThreatModelVersion {
  id: Uuid;
  project_id: Uuid;
  version_no: number;
  status: ThreatModelStatus;
  origin: ThreatModelOrigin;
  content: ThreatModelContent;
  content_hash: string;
  base_version_id: Uuid | null;
  generated_by_scan_id: Uuid | null;
  decided_by: UserRef | null;
  decided_at: Timestamp | null;
  decision_note: string | null;
  /** The threat list (§ 36.5); empty when the version has none. */
  threats: TmThreat[];
  /** Origin `profile` only: the profile version it was built from. */
  profile_version_id: Uuid | null;
  /** Origin `profile` only. */
  preliminary_fill: PreliminaryFill | null;
  created_at: Timestamp;
}

/** One threat of a threat list (`threat_list.v1`); untrusted text, rendered as text only. */
export interface TmThreat {
  id: string;
  title: string;
  cwe: string[];
  /** 1 = most likely. */
  rank: number;
  tech: string[];
  origin: TmThreatOrigin;
}

/** `threat_models.get`: the approved version by default. */
export interface ThreatModelGetParams {
  project_id: Uuid;
  version_id?: Uuid | null;
}

/** `threat_models.diff`. */
export interface ThreatModelDiffParams {
  project_id: Uuid;
  from: Uuid;
  to: Uuid;
}

/** One item-level change (by item id). */
export interface TmItemChange {
  section: TmSection;
  item_id: string;
  change: TmChangeKind;
  before: unknown | null;
  after: unknown | null;
}

/** Structural diff between two versions. */
export interface ThreatModelDiff {
  from: Uuid;
  to: Uuid;
  changes: TmItemChange[];
}

/** `threat_models.approve` (project admin); may carry edited content (validated). */
export interface ApproveThreatModelParams {
  id: Uuid;
  content?: ThreatModelContent | null;
  note?: string | null;
}

/** `threat_models.reject` (project admin). */
export interface RejectThreatModelParams {
  id: Uuid;
  note: string;
}

/** `threat_models.edit`: creates a new approved version. */
export interface EditThreatModelParams {
  project_id: Uuid;
  base_version_id?: Uuid | null;
  content: ThreatModelContent;
  note?: string | null;
}

/** A typed change request operation (§ 16.3). */
export interface TmPatchOp {
  op: TmPatchKind;
  section: TmSection;
  item_id: string | null;
  item: unknown | null;
}

/** A resolver's proposed threat model change. */
export interface ThreatModelChangeRequest {
  id: Uuid;
  project_id: Uuid;
  finding_id: Uuid | null;
  base_version_id: Uuid;
  patch: TmPatchOp[];
  reason: string;
  requested_by: UserRef | null;
  status: ChangeRequestStatus;
  decided_by: UserRef | null;
  decided_at: Timestamp | null;
  decision_note: string | null;
  result_version_id: Uuid | null;
  created_at: Timestamp;
}

/** `threat_models.change_requests.list`. */
export interface ChangeRequestListQuery {
  project_id: Uuid;
  status?: ChangeRequestStatus | null;
}

/** `threat_models.change_requests.create` (resolver). */
export interface CreateChangeRequestParams {
  project_id: Uuid;
  finding_id?: Uuid | null;
  patch: TmPatchOp[];
  reason: string;
}

/** `threat_models.change_requests.decide` (project admin). */
export interface DecideChangeRequestParams {
  id: Uuid;
  approve: boolean;
  note?: string | null;
}

/** `verdict_cache.invalidate` result. */
export interface VerdictCacheInvalidated {
  deleted: number;
}

// --- Targeted scan: check packs and check states (§ 36.4, ADR 0048) ---------------------------

/** A text in both UI languages (pack and check titles come from our own pack files). */
export interface LocalText {
  en: string;
  cs: string;
}
/** Kind of a profile signal of a pack's `applies_when`. */
export type PackSignalKind = "tech" | "category" | "entry";
export const PACK_SIGNAL_KIND_VALUES: readonly PackSignalKind[] = [
  "tech",
  "category",
  "entry",
] as const;
/** How a check works. */
export type CheckKind = "rule" | "question" | "both";
export const CHECK_KIND_VALUES: readonly CheckKind[] = ["rule", "question", "both"] as const;
/** State of one check in a scan; `pending` and `running` only while the scan runs. */
export type CheckState =
  | "pending"
  | "running"
  | "passed"
  | "finding"
  | "not_applicable"
  | "not_run";
export const CHECK_STATE_VALUES: readonly CheckState[] = [
  "pending",
  "running",
  "passed",
  "finding",
  "not_applicable",
  "not_run",
] as const;
/** Why a check is `not_applicable` (first four) or `not_run` (the rest). */
export type CheckReason =
  | "condition_not_met"
  | "superseded"
  | "nothing_selected"
  | "no_matching_files"
  | "budget"
  | "time"
  | "models_out_of_rotation"
  | "task_failed"
  | "analyser_failed"
  | "cancelled";
export const CHECK_REASON_VALUES: readonly CheckReason[] = [
  "condition_not_met",
  "superseded",
  "nothing_selected",
  "no_matching_files",
  "budget",
  "time",
  "models_out_of_rotation",
  "task_failed",
  "analyser_failed",
  "cancelled",
] as const;
/** Which threat model ordered the questions of a targeted scan. */
export type TargetedThreatModel = "approved" | "preliminary" | "none";
export const TARGETED_THREAT_MODEL_VALUES: readonly TargetedThreatModel[] = [
  "approved",
  "preliminary",
  "none",
] as const;
/** Whether the project has a model-free profile layer the preview could use. */
export type PreviewProfileState = "ready" | "missing";
export const PREVIEW_PROFILE_STATE_VALUES: readonly PreviewProfileState[] = [
  "ready",
  "missing",
] as const;

/** A profile signal that made a pack apply. */
export interface PackSignalMatch {
  /** `tech:express`. */
  signal: string;
  kind: PackSignalKind;
  /** Technology or category name, or the entry point kind. */
  label: string;
  /** First evidence path, untrusted text. */
  evidence: string | null;
}

/** A detected technology no applying pack names (D22). */
export interface UncoveredTech {
  id: string;
  name: string;
  category: TechCategory;
}

/** The profile the preview was computed from. */
export interface PreviewProfile {
  state: PreviewProfileState;
  version_id: Uuid | null;
  computed_at: Timestamp | null;
}

/** Cost range in micro-USD. */
export interface CostRange {
  low_micros: number;
  high_micros: number;
}

/** One pack that applies, as the start dialog shows it. */
export interface PackPreview {
  id: string;
  version: number;
  title: LocalText;
  summary: LocalText;
  because: PackSignalMatch[];
  checks: number;
  question_checks: number;
  not_applicable: number;
  units_selected: number;
}

/** `scans.targeted_preview` params (resolver). */
export interface TargetedPreviewQuery {
  project_id: Uuid;
}

/** `scans.targeted_preview`: what a targeted scan would run now and whether it can start. */
export interface TargetedPreview {
  project_id: Uuid;
  available: boolean;
  /** Incl. `no_pack_applies`. */
  reason: ScanUnavailableReason | null;
  group: AgentGroup | null;
  retry_after_seconds: number | null;
  profile: PreviewProfile;
  packs: PackPreview[];
  not_covered: UncoveredTech[];
  checks_total: number;
  rule_checks: number;
  question_checks: number;
  question_tasks: number;
  /** `null` when a needed model has no price or the profile is missing. */
  estimate: CostRange | null;
  ceiling_micros: number;
  threat_model: TargetedThreatModel;
}

/** Counts of check states (`pending` includes `running`). */
export interface CheckTotals {
  passed: number;
  finding: number;
  not_applicable: number;
  not_run: number;
  pending: number;
}

/** A finding linked to a check. */
export interface CheckFindingRef {
  finding_id: Uuid;
  number: number;
  title: string;
  severity: Severity;
  outcome: FindingOutcome;
  file: string;
  line: number | null;
}

/** One check of a scan. */
export interface ScanCheck {
  id: string;
  title: LocalText;
  kind: CheckKind;
  cwe: string[];
  severity_hint: Severity;
  state: CheckState;
  reason: CheckReason | null;
  superseded_by: string | null;
  incomplete: boolean;
  units_selected: number | null;
  units_checked: number | null;
  units_over_cap: number;
  rule_hits: number | null;
  refuted: number;
  findings: CheckFindingRef[];
  threat_ids: string[];
  cost_micros: number;
}

/** One pack of a scan. */
export interface ScanPack {
  id: string;
  version: number;
  title: LocalText;
  because: PackSignalMatch[];
  totals: CheckTotals;
  checks: ScanCheck[];
}

/** `scans.checks` params (member). */
export interface ScanChecksQuery {
  scan_id: Uuid;
}

/** `scans.checks`: packs and check states of a scan; empty packs for other kinds. */
export interface ScanChecks {
  scan_id: Uuid;
  packs: ScanPack[];
  not_covered: UncoveredTech[];
  totals: CheckTotals;
  threat_model: TargetedThreatModel;
  /** English sentence the UI may show as is. */
  statement: string;
}
