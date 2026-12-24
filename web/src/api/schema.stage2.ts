// Runtime description of `types.stage2.ts`, merged into `schema.ts` (same checks as stage 1).

import type { MethodName } from "./methods";
import type { OnboardingBase } from "./schema.onboarding";
import {
  type AnySchema,
  arrayOf,
  bool,
  enumOf,
  json,
  nul,
  num,
  obj,
  opt,
  optNul,
  page,
  req,
  type Schema,
  str,
} from "./schema-dsl";
import type * as T from "./types";
import type * as S from "./types.stage2";

/** Stage-1 schemas the stage-2 types refer to. */
export interface CommonSchemas {
  UserRef: Schema<T.UserRef>;
  OkResponse: Schema<T.OkResponse>;
  IdParams: Schema<T.IdParams>;
  NoParams: Schema<Record<string, never> | undefined>;
  ProjectIdParams: Schema<T.ProjectIdParams>;
}

export function stage2Schemas(c: CommonSchemas, o: OnboardingBase) {
  const LlmConnectorKind = enumOf("LlmConnectorKind", [
    "openai_compat",
    "anthropic",
    "ollama",
    "systemone",
  ]);
  const ConnectorTestStatus = enumOf("ConnectorTestStatus", ["untested", "ok", "failed"]);
  const PriceSource = enumOf("PriceSource", ["manual", "openrouter", "catalogue", "self_hosted"]);
  const LlmErrorClass = enumOf("LlmErrorClass", [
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
  ]);
  const HealthState = enumOf("HealthState", ["healthy", "out_soft", "out_hard", "trial"]);
  const HealthCause = enumOf("HealthCause", ["model", "connector"]);
  const HealthBackVia = enumOf("HealthBackVia", ["trial", "admin"]);
  const EvaluationDepth = enumOf("EvaluationDepth", ["quick", "deep"]);
  const SuitabilityGap = enumOf("SuitabilityGap", [
    "no_tools",
    "budget_exhausted",
    "cancelled",
    "provider_failed",
    "not_measured",
  ]);
  const SuitabilityWarning = enumOf("SuitabilityWarning", [
    "context_too_small",
    "output_too_small",
  ]);
  const EvaluationStatus = enumOf("EvaluationStatus", [
    "none",
    "waiting_for_price",
    "queued",
    "running",
    "evaluated",
    "not_evaluated",
    "outdated",
  ]);
  const EvaluationReason = enumOf("EvaluationReason", [
    "provider_refused",
    "provider_failed",
    "budget_exhausted",
    "cancelled",
    "no_applicable_group",
    "internal_error",
    "decision_model",
  ]);
  const DecisionSource = enumOf("DecisionSource", ["connector", "catalogue", "provider", "manual"]);
  const ModelRole = enumOf("ModelRole", ["primary", "backup_1", "backup_2"]);
  const ModelSwitchKind = enumOf("ModelSwitchKind", [
    "switched",
    "restored",
    "group_exhausted",
    "decision_fixed_rule",
  ]);
  const UsageRole = enumOf("UsageRole", ["primary", "backup_1", "backup_2", "ensemble", "other"]);
  const AgentGroup = enumOf("AgentGroup", [
    "mapping",
    "planner",
    "first_pass",
    "hunters",
    "critic",
    "reporter",
    "test_writer",
    "decision",
  ]);
  const DecisionEngine = enumOf("DecisionEngine", ["systemone", "structured_llm"]);
  const DecisionMode = enumOf("DecisionMode", ["off", "shadow", "active"]);
  const ProjectDecisionMode = enumOf("ProjectDecisionMode", ["inherit", "off", "shadow", "active"]);
  const CommandMode = enumOf("CommandMode", ["auto", "skip", "custom"]);
  const SubmoduleMode = enumOf("SubmoduleMode", ["list", "fetch_github"]);
  const RegistryKind = enumOf("RegistryKind", ["npm", "go_proxy"]);
  const ScanErrorCode = enumOf("ScanErrorCode", [
    "repository_not_public",
    "repository_visibility_unknown",
    "repository_not_accessible",
    "repository_too_large",
    "clone_failed",
    "index_failed",
    "no_usable_models",
    "internal",
    "commit_unavailable",
  ]);
  const SubmoduleStatus = enumOf("SubmoduleStatus", [
    "fetched",
    "not_fetched",
    "other_host",
    "not_accessible",
    "fetch_failed",
    "nested",
    "too_large",
  ]);
  const ScanKind = enumOf("ScanKind", ["full", "reverify", "quick", "tools_only", "targeted"]);
  const ScanUnavailableReason = enumOf("ScanUnavailableReason", [
    "no_connector",
    "no_usable_models",
    "models_out_of_rotation",
    "project_not_ready",
    "repository_not_accessible",
    "cap_reached",
    "scan_active",
    "not_allowed",
    "no_pack_applies",
  ]);
  const ScanContinueReason = enumOf("ScanContinueReason", [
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
  ]);
  const ScanTrigger = enumOf("ScanTrigger", ["manual", "schedule", "bench", "reverify", "auto"]);
  const ScanStatus = enumOf("ScanStatus", [
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
  ]);
  const ScanPhase = enumOf("ScanPhase", [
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
  ]);
  const PhaseStatus = enumOf("PhaseStatus", ["pending", "running", "done", "failed", "skipped"]);
  const PartialReason = enumOf("PartialReason", [
    "budget_exhausted",
    "token_limit",
    "time_limit",
    "tasks_failed",
    "llm_unreachable",
    "llm_refused",
  ]);
  const TaskKind = enumOf("TaskKind", [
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
  ]);
  const TaskStatus = enumOf("TaskStatus", [
    "queued",
    "running",
    "done",
    "failed",
    "skipped_budget",
    "skipped_time",
    "cancelled",
  ]);
  const AgentClass = enumOf("AgentClass", [
    "injection",
    "authz",
    "secrets_crypto",
    "dependencies",
    "configuration",
    "business_logic",
  ]);
  const LlmCallOutcome = enumOf("LlmCallOutcome", [
    "ok",
    "retryable_error",
    "error",
    "schema_invalid",
    "refused",
    "context_overflow",
    "budget_denied",
    "cancelled",
  ]);
  const CostSource = enumOf("CostSource", ["computed", "provider", "unpriced"]);
  const AnalyserTool = enumOf("AnalyserTool", [
    "semgrep",
    "gitleaks",
    "trivy",
    "gosec",
    "osv_scanner",
  ]);
  const AnalyserRunStatus = enumOf("AnalyserRunStatus", [
    "running",
    "done",
    "failed",
    "timeout",
    "skipped",
  ]);
  const HitDisposition = enumOf("HitDisposition", [
    "pending",
    "used_in_candidate",
    "dismissed_by_hunter",
    "not_reviewed",
  ]);
  const CoverageReason = enumOf("CoverageReason", [
    "budget",
    "time_limit",
    "task_failed",
    "cancelled",
    "too_large",
  ]);
  const CandidateStatus = enumOf("CandidateStatus", [
    "pending",
    "merged",
    "verified",
    "rejected",
    "unverified_budget",
    "unverified_time",
  ]);
  const FindingState = enumOf("FindingState", [
    "new",
    "confirmed",
    "fixed",
    "false_positive",
    "accepted_risk",
  ]);
  const FindingOutcome = enumOf("FindingOutcome", [
    "exploitable",
    "protected",
    "needs_review",
    "unverified",
  ]);
  const SeveritySource = enumOf("SeveritySource", ["rule", "tool"]);
  const FindingScope = enumOf("FindingScope", ["counted", "unverified", "all"]);
  const NeedsReviewReason = enumOf("NeedsReviewReason", [
    "critic_undecided",
    "iteration_limit",
    "conflicting_ensemble",
    "verification_failed",
    "context_too_large",
  ]);
  const VerificationLevel = enumOf("VerificationLevel", [
    "code_only",
    "critic",
    "isolated_test",
    "live",
  ]);
  const Severity = enumOf("Severity", ["info", "low", "medium", "high", "critical"]);
  const FindingEventKind = enumOf("FindingEventKind", [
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
  ]);
  const EventActorKind = enumOf("EventActorKind", ["user", "system"]);
  const EvidenceRole = enumOf("EvidenceRole", [
    "source",
    "step",
    "sink",
    "control",
    "config",
    "test",
  ]);
  const ControlKind = enumOf("ControlKind", [
    "input_validation",
    "authorization",
    "authentication",
    "framework_protection",
    "configuration",
    "network",
    "other",
  ]);
  const ControlStatus = enumOf("ControlStatus", ["present", "gone"]);
  const OverrideStatus = enumOf("OverrideStatus", [
    "pending",
    "approved",
    "rejected",
    "expired",
    "withdrawn",
  ]);
  const TestFramework = enumOf("TestFramework", [
    "vitest",
    "jest",
    "mocha",
    "node_test",
    "go_test",
  ]);
  const TestRunPurpose = enumOf("TestRunPurpose", ["confirm", "fix_check"]);
  const TestRunResult = enumOf("TestRunResult", [
    "demonstrated",
    "not_demonstrated",
    "error",
    "timeout",
    "build_failed",
  ]);
  const ReviewAction = enumOf("ReviewAction", ["confirm", "false_positive", "reverify"]);
  const FindingSort = enumOf("FindingSort", ["severity", "newest", "oldest", "path", "number"]);
  const Reachability = enumOf("Reachability", ["network", "adjacent", "local", "physical"]);
  const AttackComplexity = enumOf("AttackComplexity", ["low", "high"]);
  const AttackRequirements = enumOf("AttackRequirements", ["none", "present"]);
  const PrivilegesRequired = enumOf("PrivilegesRequired", ["none", "user", "privileged"]);
  const UserInteraction = enumOf("UserInteraction", ["none", "passive", "active"]);
  const ImpactLevel = enumOf("ImpactLevel", ["none", "low", "high"]);
  const SensitiveData = enumOf("SensitiveData", ["none", "sensitive", "highly_sensitive"]);
  const AttackerControl = enumOf("AttackerControl", ["full", "partial", "none"]);
  const ThreatModelStatus = enumOf("ThreatModelStatus", [
    "draft",
    "proposed",
    "approved",
    "rejected",
    "superseded",
  ]);
  const ThreatModelOrigin = enumOf("ThreatModelOrigin", [
    "mapping",
    "admin_edit",
    "change_request",
    "profile",
  ]);
  const TmThreatOrigin = enumOf("TmThreatOrigin", ["rule", "model"]);
  const PreliminaryFill = enumOf("PreliminaryFill", ["rules", "rules_and_model"]);
  const PackSignalKind = enumOf("PackSignalKind", ["tech", "category", "entry"]);
  const CheckKind = enumOf("CheckKind", ["rule", "question", "both"]);
  const CheckState = enumOf("CheckState", [
    "pending",
    "running",
    "passed",
    "finding",
    "not_applicable",
    "not_run",
  ]);
  const CheckReason = enumOf("CheckReason", [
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
  ]);
  const TargetedThreatModel = enumOf("TargetedThreatModel", ["approved", "preliminary", "none"]);
  const PreviewProfileState = enumOf("PreviewProfileState", ["ready", "missing"]);
  const ChangeRequestStatus = enumOf("ChangeRequestStatus", [
    "pending",
    "approved",
    "rejected",
    "stale",
  ]);
  const TmSensitivity = enumOf("TmSensitivity", ["sensitive", "highly_sensitive"]);
  const TmExposure = enumOf("TmExposure", ["internet", "internal", "local"]);
  const TmSection = enumOf("TmSection", [
    "application",
    "assets",
    "trust_boundaries",
    "entry_surfaces",
    "roles",
    "attacker_profiles",
    "security_controls",
    "not_a_vulnerability",
    "assumptions",
  ]);
  const TmPatchKind = enumOf("TmPatchKind", ["add", "update", "remove"]);
  const TmChangeKind = enumOf("TmChangeKind", ["added", "removed", "changed"]);
  const ConnectorHealth = obj("ConnectorHealth", {
    state: req(HealthState),
    out_count: req(num),
    reason_class: nul(LlmErrorClass),
    reason_http_status: nul(num),
    reason_message: nul(str),
    out_since: nul(str),
    out_until: nul(str),
    back_via: nul(HealthBackVia),
    back_at: nul(str),
    back_by: nul(c.UserRef),
  });
  const ModelHealth = obj("ModelHealth", {
    state: req(HealthState),
    cause: nul(HealthCause),
    soft_failures: req(num),
    out_count: req(num),
    reason_class: nul(LlmErrorClass),
    reason_http_status: nul(num),
    reason_message: nul(str),
    out_since: nul(str),
    out_until: nul(str),
    back_via: nul(HealthBackVia),
    back_at: nul(str),
    back_by: nul(c.UserRef),
  });
  const GroupEvaluation = obj("GroupEvaluation", {
    agent_group: req(AgentGroup),
    aptitude: req(num),
    median_latency_ms: nul(num),
  });
  const GroupSuitability = obj("GroupSuitability", {
    agent_group: req(AgentGroup),
    score: nul(num),
    gap: nul(SuitabilityGap),
    warnings: req(arrayOf(SuitabilityWarning)),
    cases: req(num),
    answered: req(num),
    missed: req(num),
    false_alarms: req(num),
    median_latency_ms: nul(num),
  });
  const ModelSuitability = obj("ModelSuitability", {
    run_id: req(str),
    measured_at: req(str),
    outdated: req(bool),
    groups: req(arrayOf(GroupSuitability)),
  });
  const ModelEvaluation = obj("ModelEvaluation", {
    status: req(EvaluationStatus),
    reason: nul(EvaluationReason),
    error_class: nul(LlmErrorClass),
    waiting_for_provider: req(bool),
    waiting_for_scan: nul(str),
    score: nul(num),
    groups: req(arrayOf(GroupEvaluation)),
    suitability: nul(ModelSuitability),
    depth: nul(EvaluationDepth),
    run_id: nul(str),
    version: nul(num),
    decision_version: nul(num),
    evaluated_at: nul(str),
    requested_at: nul(str),
    ceiling_micros: nul(num),
  });
  const ModelSwitch = obj("ModelSwitch", {
    at: req(str),
    agent_group: req(AgentGroup),
    kind: req(ModelSwitchKind),
    from_model_id: nul(str),
    from_model_name: nul(str),
    from_role: nul(ModelRole),
    to_model_id: nul(str),
    to_model_name: nul(str),
    to_role: nul(ModelRole),
    error_class: nul(LlmErrorClass),
    http_status: nul(num),
    cause: nul(HealthCause),
    out_until: nul(str),
  });
  const LlmCallFailure = obj("LlmCallFailure", {
    error_class: req(LlmErrorClass),
    http_status: nul(num),
    model_name: req(str),
    message: nul(str),
    at: req(str),
  });
  const LlmConnector = obj("LlmConnector", {
    id: req(str),
    name: req(str),
    kind: req(LlmConnectorKind),
    base_url: req(str),
    key_hint: nul(str),
    allow_private_network: req(bool),
    systemone_path: nul(str),
    anthropic_version: nul(str),
    timeout_secs: req(num),
    max_concurrency: req(num),
    max_models: nul(num),
    last_test_status: req(ConnectorTestStatus),
    last_test_details: nul(json),
    last_tested_at: nul(str),
    enabled: req(bool),
    model_count: req(num),
    last_failure: nul(LlmCallFailure),
    failure_cleared_at: nul(str),
    health: req(ConnectorHealth),
    created_by: nul(c.UserRef),
    created_at: req(str),
    updated_at: req(str),
  });
  const CreateLlmConnectorRequest = obj("CreateLlmConnectorRequest", {
    name: req(str),
    kind: req(LlmConnectorKind),
    base_url: req(str),
    key: optNul(str),
    allow_private_network: opt(bool),
    systemone_path: optNul(str),
    anthropic_version: optNul(str),
    timeout_secs: optNul(num),
    max_concurrency: optNul(num),
    max_models: optNul(num),
    enabled: opt(bool),
  });
  const UpdateLlmConnectorRequest = obj("UpdateLlmConnectorRequest", {
    name: opt(str),
    kind: opt(LlmConnectorKind),
    base_url: opt(str),
    key: optNul(str),
    allow_private_network: opt(bool),
    systemone_path: optNul(str),
    anthropic_version: optNul(str),
    timeout_secs: opt(num),
    max_concurrency: opt(num),
    max_models: optNul(num),
    enabled: opt(bool),
  });
  const UpdateLlmConnectorParams = obj("UpdateLlmConnectorParams", {
    id: req(str),
    patch: req(UpdateLlmConnectorRequest),
  });
  const JobAccepted = obj("JobAccepted", {
    job_id: req(str),
  });
  const LlmModel = obj("LlmModel", {
    id: req(str),
    connector_id: req(str),
    model_name: req(str),
    display_name: req(str),
    context_tokens: req(num),
    supports_tools: req(bool),
    supports_json_schema: req(bool),
    supports_sampling_params: req(bool),
    supports_seed: req(bool),
    price_input: nul(num),
    price_output: nul(num),
    price_cache_read: nul(num),
    price_cache_write: nul(num),
    price_source: req(PriceSource),
    price_updated_at: nul(str),
    price_as_of: nul(str),
    param_sources: req(o.ParamSources),
    catalogue_entry: nul(str),
    catalogue_version: nul(str),
    family: nul(str),
    tier: nul(o.ModelTier),
    tier_source: nul(o.TierSource),
    enabled: req(bool),
    weights_digest: nul(str),
    marked_decision: req(bool),
    decision_source: nul(DecisionSource),
    health: req(ModelHealth),
    evaluation: req(ModelEvaluation),
    created_at: req(str),
    updated_at: req(str),
  });
  const LlmModelListQuery = obj("LlmModelListQuery", {
    connector_id: req(str),
  });
  const ConnectorIdParams = obj("ConnectorIdParams", {
    connector_id: req(str),
  });
  const CreateLlmModelRequest = obj("CreateLlmModelRequest", {
    connector_id: req(str),
    model_name: req(str),
    display_name: optNul(str),
    context_tokens: req(num),
    supports_tools: req(bool),
    supports_json_schema: req(bool),
    supports_sampling_params: req(bool),
    supports_seed: req(bool),
    price_input: optNul(num),
    price_output: optNul(num),
    price_cache_read: optNul(num),
    price_cache_write: optNul(num),
    enabled: opt(bool),
    weights_digest: optNul(str),
  });
  const UpdateLlmModelRequest = obj("UpdateLlmModelRequest", {
    display_name: opt(str),
    context_tokens: opt(num),
    supports_tools: opt(bool),
    supports_json_schema: opt(bool),
    supports_sampling_params: opt(bool),
    supports_seed: opt(bool),
    price_input: optNul(num),
    price_output: optNul(num),
    price_cache_read: optNul(num),
    price_cache_write: optNul(num),
    enabled: opt(bool),
    weights_digest: optNul(str),
    marked_decision: opt(bool),
  });
  const UpdateLlmModelParams = obj("UpdateLlmModelParams", {
    id: req(str),
    patch: req(UpdateLlmModelRequest),
  });
  const ModelRef = obj("ModelRef", {
    id: req(str),
    connector_id: req(str),
    connector_name: req(str),
    model_name: req(str),
    display_name: req(str),
    usable: req(bool),
  });
  const AgentGroupConfig = obj("AgentGroupConfig", {
    id: req(str),
    project_id: nul(str),
    agent_group: req(AgentGroup),
    primary: req(ModelRef),
    backups: req(arrayOf(ModelRef)),
    ensemble_models: req(arrayOf(ModelRef)),
    max_iterations: req(num),
    decision_engine: nul(DecisionEngine),
    updated_by: nul(c.UserRef),
    updated_at: req(str),
  });
  const ResolvedAgentGroup = obj("ResolvedAgentGroup", {
    agent_group: req(AgentGroup),
    source: req(str),
    config: nul(AgentGroupConfig),
    problems: req(arrayOf(str)),
  });
  const AgentConfigsQuery = obj("AgentConfigsQuery", {
    project_id: optNul(str),
  });
  const AgentConfigsResponse = obj("AgentConfigsResponse", {
    global: req(arrayOf(AgentGroupConfig)),
    project_overrides: req(arrayOf(AgentGroupConfig)),
    resolved: req(arrayOf(ResolvedAgentGroup)),
  });
  const PutAgentConfigParams = obj("PutAgentConfigParams", {
    project_id: optNul(str),
    agent_group: req(AgentGroup),
    primary_model_id: req(str),
    backup_model_ids: opt(arrayOf(str)),
    ensemble_models: opt(arrayOf(str)),
    max_iterations: optNul(num),
    decision_engine: optNul(DecisionEngine),
  });
  const DeleteAgentOverrideParams = obj("DeleteAgentOverrideParams", {
    project_id: req(str),
    agent_group: req(AgentGroup),
  });
  const ScanSettings = obj("ScanSettings", {
    cost_ceiling_micros: req(num),
    token_ceiling: nul(num),
    wall_clock_limit_secs: req(num),
    critic_reserve_pct: req(num),
    reverify_ceiling_micros: req(num),
    isolated_tests_default: req(bool),
    egress_hosts: req(arrayOf(str)),
    llm_debug_log_days: req(num),
    carry_over_first: req(bool),
    decision_mode_default: req(DecisionMode),
    manual_scans_per_day: req(num),
    reverify_per_day: req(num),
    tools_only_scans_per_day: req(num),
    profile_ceiling_micros: req(num),
    targeted_cost_ceiling_micros: nul(num),
    auto_first_scan: req(bool),
    updated_by: nul(c.UserRef),
    updated_at: req(str),
  });
  const UpdateScanSettingsRequest = obj("UpdateScanSettingsRequest", {
    cost_ceiling_micros: opt(num),
    token_ceiling: optNul(num),
    wall_clock_limit_secs: opt(num),
    critic_reserve_pct: opt(num),
    reverify_ceiling_micros: opt(num),
    isolated_tests_default: opt(bool),
    egress_hosts: opt(arrayOf(str)),
    llm_debug_log_days: opt(num),
    carry_over_first: opt(bool),
    decision_mode_default: opt(DecisionMode),
    manual_scans_per_day: opt(num),
    reverify_per_day: opt(num),
    tools_only_scans_per_day: opt(num),
    profile_ceiling_micros: opt(num),
    targeted_cost_ceiling_micros: optNul(num),
    auto_first_scan: opt(bool),
  });
  const ProjectScanConfigAdmin = obj("ProjectScanConfigAdmin", {
    install_command: nul(str),
    build_command: nul(str),
    extra_egress_hosts: req(arrayOf(str)),
  });
  const EffectiveScanConfig = obj("EffectiveScanConfig", {
    branch: req(str),
    cost_ceiling_micros: req(num),
    token_ceiling: nul(num),
    wall_clock_limit_secs: req(num),
    isolated_tests: req(bool),
    decision_mode: req(DecisionMode),
    manual_scans_per_day: req(num),
    reverify_per_day: req(num),
    tools_only_scans_per_day: req(num),
    profile_ceiling_micros: req(num),
    targeted_cost_ceiling_micros: req(num),
  });
  const ProjectScanConfig = obj("ProjectScanConfig", {
    project_id: req(str),
    branch: nul(str),
    cost_ceiling_micros: nul(num),
    token_ceiling: nul(num),
    wall_clock_limit_secs: nul(num),
    isolated_tests: nul(bool),
    decision_mode: req(ProjectDecisionMode),
    install_mode: req(CommandMode),
    build_mode: req(CommandMode),
    ignore_install_scripts: req(bool),
    deprioritised_paths: req(arrayOf(str)),
    manual_scans_per_day: nul(num),
    reverify_per_day: nul(num),
    tools_only_scans_per_day: nul(num),
    profile_ceiling_micros: nul(num),
    targeted_cost_ceiling_micros: nul(num),
    submodules: req(SubmoduleMode),
    admin: nul(ProjectScanConfigAdmin),
    effective: req(EffectiveScanConfig),
    decision_gate_passed: req(bool),
    updated_by: nul(c.UserRef),
    updated_at: nul(str),
  });
  const UpdateProjectScanConfigRequest = obj("UpdateProjectScanConfigRequest", {
    branch: optNul(str),
    cost_ceiling_micros: optNul(num),
    token_ceiling: optNul(num),
    wall_clock_limit_secs: optNul(num),
    isolated_tests: optNul(bool),
    decision_mode: opt(ProjectDecisionMode),
    install_mode: opt(CommandMode),
    install_command: optNul(str),
    build_mode: opt(CommandMode),
    build_command: optNul(str),
    ignore_install_scripts: opt(bool),
    extra_egress_hosts: opt(arrayOf(str)),
    deprioritised_paths: opt(arrayOf(str)),
    manual_scans_per_day: optNul(num),
    reverify_per_day: optNul(num),
    tools_only_scans_per_day: optNul(num),
    profile_ceiling_micros: optNul(num),
    targeted_cost_ceiling_micros: optNul(num),
    submodules: opt(SubmoduleMode),
  });
  const UpdateProjectScanConfigParams = obj("UpdateProjectScanConfigParams", {
    project_id: req(str),
    patch: req(UpdateProjectScanConfigRequest),
  });
  const ProjectRegistry = obj("ProjectRegistry", {
    id: req(str),
    project_id: req(str),
    kind: req(RegistryKind),
    url: req(str),
    scope: nul(str),
    token_hint: nul(str),
    updated_by: nul(c.UserRef),
    updated_at: req(str),
  });
  const PutRegistryParams = obj("PutRegistryParams", {
    project_id: req(str),
    id: optNul(str),
    kind: req(RegistryKind),
    url: req(str),
    scope: optNul(str),
    token: optNul(str),
  });
  const ScanSubmodule = obj("ScanSubmodule", {
    path: req(str),
    url_host: nul(str),
    repo: nul(str),
    commit_sha: nul(str),
    status: req(SubmoduleStatus),
  });
  const ScanSchedule = obj("ScanSchedule", {
    id: req(str),
    project_id: req(str),
    cron: req(str),
    time_zone: req(str),
    branch: nul(str),
    kind: req(ScanKind),
    enabled: req(bool),
    next_run_at: nul(str),
    last_run_at: nul(str),
    last_scan_id: nul(str),
    next_runs: req(arrayOf(str)),
    created_by: nul(c.UserRef),
    created_at: req(str),
    updated_at: req(str),
  });
  const PutScheduleParams = obj("PutScheduleParams", {
    project_id: req(str),
    id: optNul(str),
    cron: req(str),
    time_zone: optNul(str),
    branch: optNul(str),
    kind: optNul(ScanKind),
    enabled: opt(bool),
  });
  const ScanBudget = obj("ScanBudget", {
    cost_ceiling_micros: req(num),
    token_ceiling: nul(num),
    cost_spent_micros: req(num),
    cost_reserved_micros: req(num),
    tokens_in: req(num),
    tokens_out: req(num),
    cost_incomplete: req(bool),
  });
  const ScanContinuation = obj("ScanContinuation", {
    scan_id: req(str),
    kind: req(ScanKind),
    available: req(bool),
    reason: nul(ScanContinueReason),
    group: nul(AgentGroup),
    retry_after_seconds: nul(num),
    used_today: req(num),
    daily_cap: nul(num),
    continuable_until: nul(str),
  });
  const ContinueScanParams = obj("ContinueScanParams", {
    scan_id: req(str),
  });
  const ScanChainLink = obj("ScanChainLink", {
    id: req(str),
    status: req(ScanStatus),
    partial_reasons: req(arrayOf(PartialReason)),
    created_at: req(str),
    finished_at: nul(str),
  });
  const ScanChainTotals = obj("ScanChainTotals", {
    cost_spent_micros: req(num),
    cost_incomplete: req(bool),
    tokens_in: req(num),
    tokens_out: req(num),
    llm_calls: req(num),
    duration_seconds: req(num),
    findings_new: req(num),
  });
  const ScanChain = obj("ScanChain", {
    root_scan_id: req(str),
    links: req(arrayOf(ScanChainLink)),
    totals: req(ScanChainTotals),
  });
  const ScanListItem = obj("ScanListItem", {
    id: req(str),
    project_id: req(str),
    kind: req(ScanKind),
    trigger: req(ScanTrigger),
    requested_by: nul(c.UserRef),
    branch: req(str),
    commit_sha: nul(str),
    status: req(ScanStatus),
    phase: req(ScanPhase),
    partial_reasons: req(arrayOf(PartialReason)),
    budget: req(ScanBudget),
    findings_delta: nul(json),
    threat_model_unapproved: req(bool),
    continues_scan_id: nul(str),
    continued_by_scan_id: nul(str),
    continuation: nul(ScanContinuation),
    created_at: req(str),
    started_at: nul(str),
    finished_at: nul(str),
  });
  const ScanPhaseInfo = obj("ScanPhaseInfo", {
    phase: req(ScanPhase),
    status: req(PhaseStatus),
    started_at: nul(str),
    finished_at: nul(str),
    detail: req(json),
  });
  const LlmRefusal = obj("LlmRefusal", {
    connector_id: req(str),
    model_id: nul(str),
    model_name: nul(str),
    error_class: req(LlmErrorClass),
  });
  const LlmWaitsFor = enumOf("LlmWaitsFor", ["scan", "evaluation"]);
  const ScanLlmWait = obj("ScanLlmWait", {
    waits_for: req(LlmWaitsFor),
    project_id: nul(str),
    since: req(str),
  });
  const Scan = obj("Scan", {
    id: req(str),
    project_id: req(str),
    kind: req(ScanKind),
    target_finding_id: nul(str),
    trigger: req(ScanTrigger),
    requested_by: nul(c.UserRef),
    schedule_id: nul(str),
    branch: req(str),
    commit_sha: nul(str),
    status: req(ScanStatus),
    phase: req(ScanPhase),
    partial_reasons: req(arrayOf(PartialReason)),
    error: nul(str),
    error_code: nul(ScanErrorCode),
    cancel_requested_at: nul(str),
    cancel_requested_by: nul(c.UserRef),
    budget: req(ScanBudget),
    phases: req(arrayOf(ScanPhaseInfo)),
    submodules: req(arrayOf(ScanSubmodule)),
    threat_model_version_id: nul(str),
    threat_model_unapproved: req(bool),
    config_snapshot: req(json),
    estimate: nul(json),
    summary: nul(json),
    llm_refusals: req(arrayOf(LlmRefusal)),
    model_switches: req(arrayOf(ModelSwitch)),
    llm_wait: nul(ScanLlmWait),
    continues_scan_id: nul(str),
    continued_by_scan_id: nul(str),
    chain: nul(ScanChain),
    continuation: nul(ScanContinuation),
    created_at: req(str),
    started_at: nul(str),
    finished_at: nul(str),
  });
  const ScanListQuery = obj("ScanListQuery", {
    project_id: req(str),
    status: optNul(ScanStatus),
    before: optNul(str),
    limit: optNul(num),
  });
  const ScanListResponse = obj("ScanListResponse", {
    items: req(arrayOf(ScanListItem)),
    next_before: nul(str),
  });
  const StartScanParams = obj("StartScanParams", {
    project_id: req(str),
    kind: optNul(ScanKind),
  });
  const ScanAvailabilityQuery = obj("ScanAvailabilityQuery", {
    project_id: req(str),
  });
  const ScanKindAvailability = obj("ScanKindAvailability", {
    kind: req(ScanKind),
    available: req(bool),
    reason: nul(ScanUnavailableReason),
    group: nul(AgentGroup),
    retry_after_seconds: nul(num),
    used_today: req(num),
    daily_cap: nul(num),
    needs_model: req(bool),
  });
  const ScanAvailability = obj("ScanAvailability", {
    project_id: req(str),
    kinds: req(arrayOf(ScanKindAvailability)),
    continuable: nul(ScanContinuation),
  });
  const LocalText = obj("LocalText", { en: req(str), cs: req(str) });
  const PackSignalMatch = obj("PackSignalMatch", {
    signal: req(str),
    kind: req(PackSignalKind),
    label: req(str),
    evidence: nul(str),
  });
  const UncoveredTech = obj("UncoveredTech", {
    id: req(str),
    name: req(str),
    category: req(o.TechCategory),
  });
  const PreviewProfile = obj("PreviewProfile", {
    state: req(PreviewProfileState),
    version_id: nul(str),
    computed_at: nul(str),
  });
  const CostRange = obj("CostRange", { low_micros: req(num), high_micros: req(num) });
  const PackPreview = obj("PackPreview", {
    id: req(str),
    version: req(num),
    title: req(LocalText),
    summary: req(LocalText),
    because: req(arrayOf(PackSignalMatch)),
    checks: req(num),
    question_checks: req(num),
    not_applicable: req(num),
    units_selected: req(num),
  });
  const TargetedPreviewQuery = obj("TargetedPreviewQuery", { project_id: req(str) });
  const TargetedPreview = obj("TargetedPreview", {
    project_id: req(str),
    available: req(bool),
    reason: nul(ScanUnavailableReason),
    group: nul(AgentGroup),
    retry_after_seconds: nul(num),
    profile: req(PreviewProfile),
    packs: req(arrayOf(PackPreview)),
    not_covered: req(arrayOf(UncoveredTech)),
    checks_total: req(num),
    rule_checks: req(num),
    question_checks: req(num),
    question_tasks: req(num),
    estimate: nul(CostRange),
    ceiling_micros: req(num),
    threat_model: req(TargetedThreatModel),
  });
  const CheckTotals = obj("CheckTotals", {
    passed: req(num),
    finding: req(num),
    not_applicable: req(num),
    not_run: req(num),
    pending: req(num),
  });
  const CheckFindingRef = obj("CheckFindingRef", {
    finding_id: req(str),
    number: req(num),
    title: req(str),
    severity: req(Severity),
    outcome: req(FindingOutcome),
    file: req(str),
    line: nul(num),
  });
  const ScanCheck = obj("ScanCheck", {
    id: req(str),
    title: req(LocalText),
    kind: req(CheckKind),
    cwe: req(arrayOf(str)),
    severity_hint: req(Severity),
    state: req(CheckState),
    reason: nul(CheckReason),
    superseded_by: nul(str),
    incomplete: req(bool),
    units_selected: nul(num),
    units_checked: nul(num),
    units_over_cap: req(num),
    rule_hits: nul(num),
    refuted: req(num),
    findings: req(arrayOf(CheckFindingRef)),
    threat_ids: req(arrayOf(str)),
    cost_micros: req(num),
  });
  const ScanPack = obj("ScanPack", {
    id: req(str),
    version: req(num),
    title: req(LocalText),
    because: req(arrayOf(PackSignalMatch)),
    totals: req(CheckTotals),
    checks: req(arrayOf(ScanCheck)),
  });
  const ScanChecksQuery = obj("ScanChecksQuery", { scan_id: req(str) });
  const ScanChecks = obj("ScanChecks", {
    scan_id: req(str),
    packs: req(arrayOf(ScanPack)),
    not_covered: req(arrayOf(UncoveredTech)),
    totals: req(CheckTotals),
    threat_model: req(TargetedThreatModel),
    statement: req(str),
  });
  const ScanCoverageQuery = obj("ScanCoverageQuery", {
    scan_id: req(str),
    path_prefix: optNul(str),
    gaps_only: opt(bool),
    page: optNul(num),
    per_page: optNul(num),
  });
  const CoverageNode = obj("CoverageNode", {
    path: req(str),
    kind: req(str),
    units: req(num),
    units_complete: req(num),
    gaps: req(num),
    reasons: req(arrayOf(CoverageReason)),
    tier: nul(num),
  });
  const ScanCoverageResponse = obj("ScanCoverageResponse", {
    items: req(arrayOf(CoverageNode)),
    page: req(num),
    per_page: req(num),
    total: req(num),
    submodules: req(arrayOf(str)),
    parse_failures: req(arrayOf(str)),
  });
  const ScanItemsQuery = obj("ScanItemsQuery", {
    scan_id: req(str),
    statuses: opt(arrayOf(CandidateStatus)),
    page: optNul(num),
    per_page: optNul(num),
  });
  const Candidate = obj("Candidate", {
    id: req(str),
    scan_id: req(str),
    agent_class: req(AgentClass),
    cwe: req(str),
    title: req(str),
    file_path: req(str),
    symbol: nul(str),
    start_line: nul(num),
    end_line: nul(num),
    claim: req(str),
    status: req(CandidateStatus),
    finding_id: nul(str),
    created_at: req(str),
  });
  const AnalyserHitsQuery = obj("AnalyserHitsQuery", {
    scan_id: req(str),
    tool: optNul(AnalyserTool),
    disposition: optNul(HitDisposition),
    page: optNul(num),
    per_page: optNul(num),
  });
  const AnalyserHitInfo = obj("AnalyserHitInfo", {
    id: req(num),
    tool: req(AnalyserTool),
    rule_id: req(str),
    file_path: req(str),
    start_line: nul(num),
    end_line: nul(num),
    tool_severity: nul(str),
    message: req(str),
    cwe: req(arrayOf(str)),
    package: nul(str),
    package_version: nul(str),
    advisory_id: nul(str),
    disposition: req(HitDisposition),
  });
  const UsageRow = obj("UsageRow", {
    agent_group: req(AgentGroup),
    model_name: req(str),
    role: req(UsageRole),
    tasks: req(num),
    calls: req(num),
    input_tokens: req(num),
    output_tokens: req(num),
    cost_micros: req(num),
    failed_calls: req(num),
  });
  const CallFailureRow = obj("CallFailureRow", {
    agent_group: req(AgentGroup),
    model_name: req(str),
    error_class: nul(LlmErrorClass),
    http_status: nul(num),
    calls: req(num),
    last_at: req(str),
    message: nul(str),
  });
  const ScanUsage = obj("ScanUsage", {
    scan_id: req(str),
    rows: req(arrayOf(UsageRow)),
    budget: req(ScanBudget),
    failures: req(arrayOf(CallFailureRow)),
  });
  const LlmCallsQuery = obj("LlmCallsQuery", {
    scan_id: req(str),
    before_id: optNul(num),
    limit: optNul(num),
  });
  const LlmCallInfo = obj("LlmCallInfo", {
    id: req(num),
    task_id: nul(str),
    agent_group: req(AgentGroup),
    model_name: req(str),
    prompt_id: req(str),
    prompt_version: req(str),
    attempt: req(num),
    outcome: req(LlmCallOutcome),
    error_class: nul(LlmErrorClass),
    http_status: nul(num),
    error_message: nul(str),
    input_tokens: nul(num),
    output_tokens: nul(num),
    cost_micros: req(num),
    cost_source: req(CostSource),
    temperature_applied: req(bool),
    seed_applied: req(bool),
    latency_ms: req(num),
    has_payload: req(bool),
    chain_position: nul(num),
    trial: req(bool),
    created_at: req(str),
  });
  const LlmCallsResponse = obj("LlmCallsResponse", {
    items: req(arrayOf(LlmCallInfo)),
    next_before_id: nul(num),
  });
  const LlmPayloadParams = obj("LlmPayloadParams", {
    call_id: req(num),
  });
  const LlmPayload = obj("LlmPayload", {
    call_id: req(num),
    request: nul(json),
    response: nul(json),
    expires_at: req(str),
  });
  const FactReachability = obj("FactReachability", {
    value: req(Reachability),
    reason: req(str),
  });
  const FactAttackComplexity = obj("FactAttackComplexity", {
    value: req(AttackComplexity),
    reason: req(str),
  });
  const FactAttackRequirements = obj("FactAttackRequirements", {
    value: req(AttackRequirements),
    reason: req(str),
  });
  const FactPrivilegesRequired = obj("FactPrivilegesRequired", {
    value: req(PrivilegesRequired),
    reason: req(str),
  });
  const FactUserInteraction = obj("FactUserInteraction", {
    value: req(UserInteraction),
    reason: req(str),
  });
  const FactImpact = obj("FactImpact", {
    value: req(ImpactLevel),
    reason: req(str),
  });
  const FactSensitiveData = obj("FactSensitiveData", {
    value: req(SensitiveData),
    reason: req(str),
    asset_id: nul(str),
  });
  const FindingFacts = obj("FindingFacts", {
    reachability: req(FactReachability),
    attack_complexity: req(FactAttackComplexity),
    attack_requirements: req(FactAttackRequirements),
    privileges_required: req(FactPrivilegesRequired),
    user_interaction: req(FactUserInteraction),
    confidentiality: req(FactImpact),
    integrity: req(FactImpact),
    availability: req(FactImpact),
    subsequent_confidentiality: req(FactImpact),
    subsequent_integrity: req(FactImpact),
    subsequent_availability: req(FactImpact),
    sensitive_data: req(FactSensitiveData),
  });
  const PathStep = obj("PathStep", {
    file: req(str),
    line: nul(num),
    note: req(str),
  });
  const PathBreak = obj("PathBreak", {
    file: req(str),
    line: nul(num),
    why: req(str),
  });
  const ExploitPath = obj("ExploitPath", {
    entry_point: nul(str),
    steps: req(arrayOf(PathStep)),
    sink: nul(PathStep),
    attacker_control: req(AttackerControl),
    path_broken_at: nul(PathBreak),
  });
  const FindingEvidence = obj("FindingEvidence", {
    id: req(str),
    role: req(EvidenceRole),
    file_path: nul(str),
    start_line: nul(num),
    end_line: nul(num),
    commit_sha: nul(str),
    excerpt: req(str),
    note: nul(str),
    position: req(num),
  });
  const ProtectingControl = obj("ProtectingControl", {
    id: req(str),
    kind: req(ControlKind),
    file_path: nul(str),
    symbol: nul(str),
    description: req(str),
    status: req(ControlStatus),
  });
  const SeverityOverride = obj("SeverityOverride", {
    id: req(str),
    finding_id: req(str),
    proposed_severity: req(Severity),
    reason: req(str),
    requested_by: nul(c.UserRef),
    status: req(OverrideStatus),
    decided_by: nul(c.UserRef),
    decided_at: nul(str),
    decision_note: nul(str),
    created_at: req(str),
  });
  const FindingTestSummary = obj("FindingTestSummary", {
    framework: req(TestFramework),
    last_result: nul(TestRunResult),
    runs: req(num),
  });
  const SeverityEstimate = obj("SeverityEstimate", {
    tool: req(AnalyserTool),
    rule_id: req(str),
    label: nul(str),
    cvss_score: nul(num),
  });
  const SeverityCounts = obj("SeverityCounts", {
    critical: req(num),
    high: req(num),
    medium: req(num),
    low: req(num),
    info: req(num),
    total: req(num),
  });
  const FindingCountsQuery = obj("FindingCountsQuery", {
    project_id: req(str),
  });
  const FindingCounts = obj("FindingCounts", {
    project_id: req(str),
    open: req(SeverityCounts),
    protected: req(num),
    needs_review: req(num),
    not_model_verified: req(num),
    unverified: req(SeverityCounts),
  });
  const FindingListItem = obj("FindingListItem", {
    id: req(str),
    number: req(num),
    title: req(str),
    agent_class: req(AgentClass),
    cwe: req(str),
    file_path: req(str),
    submodule_path: nul(str),
    symbol: nul(str),
    state: req(FindingState),
    is_regression: req(bool),
    outcome: req(FindingOutcome),
    needs_review_reason: nul(NeedsReviewReason),
    level: req(VerificationLevel),
    severity: req(Severity),
    computed_severity: req(Severity),
    severity_source: req(SeveritySource),
    counted: req(bool),
    override_active: req(bool),
    assignee: nul(c.UserRef),
    changed_since_decision: req(bool),
    review_date: nul(str),
    threat_model_unapproved: req(bool),
    updated_at: req(str),
  });
  const FindingListQuery = obj("FindingListQuery", {
    project_id: req(str),
    states: opt(arrayOf(FindingState)),
    outcomes: opt(arrayOf(FindingOutcome)),
    severities: opt(arrayOf(Severity)),
    levels: opt(arrayOf(VerificationLevel)),
    classes: opt(arrayOf(AgentClass)),
    regression: optNul(bool),
    scope: optNul(FindingScope),
    assignee_id: optNul(str),
    changed_since_decision: optNul(bool),
    review_due: optNul(bool),
    path_prefix: optNul(str),
    q: optNul(str),
    sort: optNul(FindingSort),
    page: optNul(num),
    per_page: optNul(num),
  });
  const FindingGetParams = obj("FindingGetParams", {
    id: optNul(str),
    project_id: optNul(str),
    number: optNul(num),
  });
  const Finding = obj("Finding", {
    id: req(str),
    project_id: req(str),
    number: req(num),
    fingerprint: req(str),
    agent_class: req(AgentClass),
    cwe: req(str),
    cwe_class: req(str),
    title: req(str),
    file_path: req(str),
    submodule_path: nul(str),
    symbol: nul(str),
    start_line: nul(num),
    end_line: nul(num),
    entry_points: req(arrayOf(str)),
    state: req(FindingState),
    is_regression: req(bool),
    outcome: req(FindingOutcome),
    needs_review_reason: nul(NeedsReviewReason),
    needs_review_note: nul(str),
    level: req(VerificationLevel),
    severity: req(Severity),
    computed_severity: req(Severity),
    severity_rule_version: req(num),
    severity_source: req(SeveritySource),
    severity_estimate: nul(SeverityEstimate),
    counted: req(bool),
    active_override: nul(SeverityOverride),
    pending_override: nul(SeverityOverride),
    facts: nul(FindingFacts),
    cvss_vector: nul(str),
    cvss_score: nul(num),
    exploit_path: nul(ExploitPath),
    description: nul(str),
    impact: nul(str),
    fix_proposal: nul(str),
    report_language: nul(str),
    accepted_risk_reason: nul(str),
    review_date: nul(str),
    false_positive_reason: nul(str),
    assignee: nul(c.UserRef),
    changed_since_decision: req(bool),
    evidence: req(arrayOf(FindingEvidence)),
    controls: req(arrayOf(ProtectingControl)),
    test: nul(FindingTestSummary),
    first_seen_scan_id: req(str),
    last_seen_scan_id: req(str),
    last_verified_scan_id: nul(str),
    threat_model_unapproved: req(bool),
    state_changed_by: nul(c.UserRef),
    state_changed_at: req(str),
    created_at: req(str),
    updated_at: req(str),
  });
  const FindingHistoryQuery = obj("FindingHistoryQuery", {
    id: req(str),
    before_id: optNul(num),
    limit: optNul(num),
  });
  const FindingEvent = obj("FindingEvent", {
    id: req(num),
    kind: req(FindingEventKind),
    scan_id: nul(str),
    actor_kind: req(EventActorKind),
    actor: nul(c.UserRef),
    data: req(json),
    occurred_at: req(str),
  });
  const FindingHistoryResponse = obj("FindingHistoryResponse", {
    items: req(arrayOf(FindingEvent)),
    next_before_id: nul(num),
  });
  const FindingComment = obj("FindingComment", {
    id: req(str),
    finding_id: req(str),
    author: nul(c.UserRef),
    body: req(str),
    created_at: req(str),
    edited_at: nul(str),
  });
  const CreateFindingCommentParams = obj("CreateFindingCommentParams", {
    id: req(str),
    body: req(str),
  });
  const SetFindingStateParams = obj("SetFindingStateParams", {
    id: req(str),
    state: req(FindingState),
    reason: optNul(str),
    review_date: optNul(str),
  });
  const AssignFindingParams = obj("AssignFindingParams", {
    id: req(str),
    assignee_id: optNul(str),
  });
  const ResolveReviewParams = obj("ResolveReviewParams", {
    id: req(str),
    action: req(ReviewAction),
    note: optNul(str),
  });
  const ReverifyParams = obj("ReverifyParams", {
    id: req(str),
    note: optNul(str),
  });
  const ProposeSeverityParams = obj("ProposeSeverityParams", {
    id: req(str),
    severity: req(Severity),
    reason: req(str),
  });
  const DecideSeverityParams = obj("DecideSeverityParams", {
    request_id: req(str),
    approve: req(bool),
    note: optNul(str),
  });
  const FindingTestRun = obj("FindingTestRun", {
    id: req(str),
    scan_id: req(str),
    purpose: req(TestRunPurpose),
    result: req(TestRunResult),
    exit_code: nul(num),
    output_tail: nul(str),
    duration_ms: nul(num),
    created_at: req(str),
  });
  const FindingTest = obj("FindingTest", {
    id: req(str),
    framework: req(TestFramework),
    file_path: req(str),
    code: req(str),
    target_package: nul(str),
    created_scan_id: req(str),
    review: req(json),
    created_at: req(str),
  });
  const FindingTestResponse = obj("FindingTestResponse", {
    test: nul(FindingTest),
    runs: req(arrayOf(FindingTestRun)),
  });
  const TmApplication = obj("TmApplication", {
    type: req(str),
    purpose: req(str),
  });
  const TmAsset = obj("TmAsset", {
    id: req(str),
    name: req(str),
    data_classes: req(arrayOf(str)),
    sensitivity: req(TmSensitivity),
  });
  const TmTrustBoundary = obj("TmTrustBoundary", {
    id: req(str),
    description: req(str),
  });
  const TmEntrySurface = obj("TmEntrySurface", {
    id: req(str),
    kind: req(str),
    description: req(str),
    exposure: req(TmExposure),
  });
  const TmRole = obj("TmRole", {
    id: req(str),
    name: req(str),
    privileged: req(bool),
  });
  const TmAttackerProfile = obj("TmAttackerProfile", {
    id: req(str),
    position: req(str),
    capabilities: req(arrayOf(str)),
    cannot: req(arrayOf(str)),
    entry_via: req(arrayOf(str)),
  });
  const TmSecurityControl = obj("TmSecurityControl", {
    id: req(str),
    kind: req(str),
    description: req(str),
    where: req(str),
  });
  const TmNotAVulnerability = obj("TmNotAVulnerability", {
    id: req(str),
    statement: req(str),
    scope: req(str),
  });
  const TmAssumption = obj("TmAssumption", {
    id: req(str),
    statement: req(str),
  });
  const ThreatModelContent = obj("ThreatModelContent", {
    application: req(TmApplication),
    assets: req(arrayOf(TmAsset)),
    trust_boundaries: req(arrayOf(TmTrustBoundary)),
    entry_surfaces: req(arrayOf(TmEntrySurface)),
    roles: req(arrayOf(TmRole)),
    attacker_profiles: req(arrayOf(TmAttackerProfile)),
    security_controls: req(arrayOf(TmSecurityControl)),
    not_a_vulnerability: req(arrayOf(TmNotAVulnerability)),
    assumptions: req(arrayOf(TmAssumption)),
  });
  const ThreatModelVersionSummary = obj("ThreatModelVersionSummary", {
    id: req(str),
    version_no: req(num),
    status: req(ThreatModelStatus),
    origin: req(ThreatModelOrigin),
    generated_by_scan_id: nul(str),
    decided_by: nul(c.UserRef),
    decided_at: nul(str),
    created_at: req(str),
  });
  const TmThreat = obj("TmThreat", {
    id: req(str),
    title: req(str),
    cwe: req(arrayOf(str)),
    rank: req(num),
    tech: req(arrayOf(str)),
    origin: req(TmThreatOrigin),
  });
  const ThreatModelVersion = obj("ThreatModelVersion", {
    id: req(str),
    project_id: req(str),
    version_no: req(num),
    status: req(ThreatModelStatus),
    origin: req(ThreatModelOrigin),
    content: req(ThreatModelContent),
    content_hash: req(str),
    base_version_id: nul(str),
    generated_by_scan_id: nul(str),
    decided_by: nul(c.UserRef),
    decided_at: nul(str),
    decision_note: nul(str),
    threats: req(arrayOf(TmThreat)),
    profile_version_id: nul(str),
    preliminary_fill: nul(PreliminaryFill),
    created_at: req(str),
  });
  const ThreatModelGetParams = obj("ThreatModelGetParams", {
    project_id: req(str),
    version_id: optNul(str),
  });
  const ThreatModelDiffParams = obj("ThreatModelDiffParams", {
    project_id: req(str),
    from: req(str),
    to: req(str),
  });
  const TmItemChange = obj("TmItemChange", {
    section: req(TmSection),
    item_id: req(str),
    change: req(TmChangeKind),
    before: nul(json),
    after: nul(json),
  });
  const ThreatModelDiff = obj("ThreatModelDiff", {
    from: req(str),
    to: req(str),
    changes: req(arrayOf(TmItemChange)),
  });
  const ApproveThreatModelParams = obj("ApproveThreatModelParams", {
    id: req(str),
    content: optNul(ThreatModelContent),
    note: optNul(str),
  });
  const RejectThreatModelParams = obj("RejectThreatModelParams", {
    id: req(str),
    note: req(str),
  });
  const EditThreatModelParams = obj("EditThreatModelParams", {
    project_id: req(str),
    base_version_id: optNul(str),
    content: req(ThreatModelContent),
    note: optNul(str),
  });
  const TmPatchOp = obj("TmPatchOp", {
    op: req(TmPatchKind),
    section: req(TmSection),
    item_id: nul(str),
    item: nul(json),
  });
  const ThreatModelChangeRequest = obj("ThreatModelChangeRequest", {
    id: req(str),
    project_id: req(str),
    finding_id: nul(str),
    base_version_id: req(str),
    patch: req(arrayOf(TmPatchOp)),
    reason: req(str),
    requested_by: nul(c.UserRef),
    status: req(ChangeRequestStatus),
    decided_by: nul(c.UserRef),
    decided_at: nul(str),
    decision_note: nul(str),
    result_version_id: nul(str),
    created_at: req(str),
  });
  const ChangeRequestListQuery = obj("ChangeRequestListQuery", {
    project_id: req(str),
    status: optNul(ChangeRequestStatus),
  });
  const CreateChangeRequestParams = obj("CreateChangeRequestParams", {
    project_id: req(str),
    finding_id: optNul(str),
    patch: req(arrayOf(TmPatchOp)),
    reason: req(str),
  });
  const DecideChangeRequestParams = obj("DecideChangeRequestParams", {
    id: req(str),
    approve: req(bool),
    note: optNul(str),
  });
  const VerdictCacheInvalidated = obj("VerdictCacheInvalidated", {
    deleted: req(num),
  });
  const AnalyserHitInfoPage = page(AnalyserHitInfo);
  const CandidatePage = page(Candidate);
  const FindingListItemPage = page(FindingListItem);
  const enums: readonly AnySchema[] = [
    TmThreatOrigin,
    PreliminaryFill,
    PackSignalKind,
    CheckKind,
    CheckState,
    CheckReason,
    TargetedThreatModel,
    PreviewProfileState,
    LlmConnectorKind,
    ConnectorTestStatus,
    PriceSource,
    LlmErrorClass,
    HealthState,
    HealthCause,
    HealthBackVia,
    EvaluationDepth,
    SuitabilityGap,
    SuitabilityWarning,
    EvaluationStatus,
    EvaluationReason,
    DecisionSource,
    ModelRole,
    ModelSwitchKind,
    LlmWaitsFor,
    UsageRole,
    AgentGroup,
    DecisionEngine,
    DecisionMode,
    ProjectDecisionMode,
    CommandMode,
    SubmoduleMode,
    RegistryKind,
    ScanErrorCode,
    SubmoduleStatus,
    ScanKind,
    ScanUnavailableReason,
    ScanContinueReason,
    ScanTrigger,
    ScanStatus,
    ScanPhase,
    PhaseStatus,
    PartialReason,
    TaskKind,
    TaskStatus,
    AgentClass,
    LlmCallOutcome,
    CostSource,
    AnalyserTool,
    AnalyserRunStatus,
    HitDisposition,
    CoverageReason,
    CandidateStatus,
    FindingState,
    FindingOutcome,
    SeveritySource,
    FindingScope,
    NeedsReviewReason,
    VerificationLevel,
    Severity,
    FindingEventKind,
    EventActorKind,
    EvidenceRole,
    ControlKind,
    ControlStatus,
    OverrideStatus,
    TestFramework,
    TestRunPurpose,
    TestRunResult,
    ReviewAction,
    FindingSort,
    Reachability,
    AttackComplexity,
    AttackRequirements,
    PrivilegesRequired,
    UserInteraction,
    ImpactLevel,
    SensitiveData,
    AttackerControl,
    ThreatModelStatus,
    ThreatModelOrigin,
    ChangeRequestStatus,
    TmSensitivity,
    TmExposure,
    TmSection,
    TmPatchKind,
    TmChangeKind,
  ];
  const types = {
    LlmConnector,
    ConnectorHealth,
    ModelHealth,
    GroupEvaluation,
    GroupSuitability,
    ModelSuitability,
    ModelEvaluation,
    ModelSwitch,
    ScanLlmWait,
    LlmCallFailure,
    LlmRefusal,
    CallFailureRow,
    CreateLlmConnectorRequest,
    UpdateLlmConnectorRequest,
    UpdateLlmConnectorParams,
    JobAccepted,
    LlmModel,
    LlmModelListQuery,
    ConnectorIdParams,
    CreateLlmModelRequest,
    UpdateLlmModelRequest,
    UpdateLlmModelParams,
    ModelRef,
    AgentGroupConfig,
    ResolvedAgentGroup,
    AgentConfigsQuery,
    AgentConfigsResponse,
    PutAgentConfigParams,
    DeleteAgentOverrideParams,
    ScanSettings,
    UpdateScanSettingsRequest,
    ProjectScanConfigAdmin,
    EffectiveScanConfig,
    ProjectScanConfig,
    UpdateProjectScanConfigRequest,
    UpdateProjectScanConfigParams,
    ProjectRegistry,
    PutRegistryParams,
    ScanSubmodule,
    ScanSchedule,
    PutScheduleParams,
    ScanBudget,
    ScanListItem,
    ScanPhaseInfo,
    Scan,
    ScanListQuery,
    ScanListResponse,
    StartScanParams,
    ScanAvailabilityQuery,
    ScanKindAvailability,
    ScanAvailability,
    ScanContinuation,
    ContinueScanParams,
    ScanChainLink,
    ScanChainTotals,
    ScanChain,
    LocalText,
    PackSignalMatch,
    UncoveredTech,
    PreviewProfile,
    CostRange,
    PackPreview,
    TargetedPreviewQuery,
    TargetedPreview,
    CheckTotals,
    CheckFindingRef,
    ScanCheck,
    ScanPack,
    ScanChecksQuery,
    ScanChecks,
    TmThreat,
    ScanCoverageQuery,
    CoverageNode,
    ScanCoverageResponse,
    ScanItemsQuery,
    Candidate,
    AnalyserHitsQuery,
    AnalyserHitInfo,
    UsageRow,
    ScanUsage,
    LlmCallsQuery,
    LlmCallInfo,
    LlmCallsResponse,
    LlmPayloadParams,
    LlmPayload,
    FactReachability,
    FactAttackComplexity,
    FactAttackRequirements,
    FactPrivilegesRequired,
    FactUserInteraction,
    FactImpact,
    FactSensitiveData,
    FindingFacts,
    PathStep,
    PathBreak,
    ExploitPath,
    FindingEvidence,
    ProtectingControl,
    SeverityOverride,
    FindingTestSummary,
    FindingListItem,
    FindingListQuery,
    SeverityEstimate,
    SeverityCounts,
    FindingCountsQuery,
    FindingCounts,
    FindingGetParams,
    Finding,
    FindingHistoryQuery,
    FindingEvent,
    FindingHistoryResponse,
    FindingComment,
    CreateFindingCommentParams,
    SetFindingStateParams,
    AssignFindingParams,
    ResolveReviewParams,
    ReverifyParams,
    ProposeSeverityParams,
    DecideSeverityParams,
    FindingTestRun,
    FindingTest,
    FindingTestResponse,
    TmApplication,
    TmAsset,
    TmTrustBoundary,
    TmEntrySurface,
    TmRole,
    TmAttackerProfile,
    TmSecurityControl,
    TmNotAVulnerability,
    TmAssumption,
    ThreatModelContent,
    ThreatModelVersionSummary,
    ThreatModelVersion,
    ThreatModelGetParams,
    ThreatModelDiffParams,
    TmItemChange,
    ThreatModelDiff,
    ApproveThreatModelParams,
    RejectThreatModelParams,
    EditThreatModelParams,
    TmPatchOp,
    ThreatModelChangeRequest,
    ChangeRequestListQuery,
    CreateChangeRequestParams,
    DecideChangeRequestParams,
    VerdictCacheInvalidated,
    "Page<AnalyserHitInfo>": AnalyserHitInfoPage,
    "Page<Candidate>": CandidatePage,
    "Page<FindingListItem>": FindingListItemPage,
  } as const;
  const m = <P, R>(params: Schema<P>, result: Schema<R>) => ({ params, result });
  const methods = {
    "llm_connectors.list": m(c.NoParams, arrayOf(LlmConnector)),
    "llm_connectors.get": m(c.IdParams, LlmConnector),
    "llm_connectors.create": m(CreateLlmConnectorRequest, LlmConnector),
    "llm_connectors.update": m(UpdateLlmConnectorParams, LlmConnector),
    "llm_connectors.delete": m(c.IdParams, c.OkResponse),
    "llm_connectors.test": m(c.IdParams, JobAccepted),
    "llm_models.list": m(LlmModelListQuery, arrayOf(LlmModel)),
    "llm_models.create": m(CreateLlmModelRequest, LlmModel),
    "llm_models.update": m(UpdateLlmModelParams, LlmModel),
    "llm_models.delete": m(c.IdParams, c.OkResponse),
    "llm_models.import_prices": m(ConnectorIdParams, JobAccepted),
    "agent_configs.get": m(AgentConfigsQuery, AgentConfigsResponse),
    "agent_configs.put": m(PutAgentConfigParams, AgentGroupConfig),
    "agent_configs.delete_override": m(DeleteAgentOverrideParams, c.OkResponse),
    "scan_settings.get": m(c.NoParams, ScanSettings),
    "scan_settings.put": m(UpdateScanSettingsRequest, ScanSettings),
    "projects.scan_config.get": m(c.ProjectIdParams, ProjectScanConfig),
    "projects.scan_config.put": m(UpdateProjectScanConfigParams, ProjectScanConfig),
    "projects.registries.list": m(c.ProjectIdParams, arrayOf(ProjectRegistry)),
    "projects.registries.put": m(PutRegistryParams, ProjectRegistry),
    "projects.registries.delete": m(c.IdParams, c.OkResponse),
    "projects.schedules.list": m(c.ProjectIdParams, arrayOf(ScanSchedule)),
    "projects.schedules.put": m(PutScheduleParams, ScanSchedule),
    "projects.schedules.delete": m(c.IdParams, c.OkResponse),
    "scans.list": m(ScanListQuery, ScanListResponse),
    "scans.get": m(c.IdParams, Scan),
    "scans.start": m(StartScanParams, Scan),
    "scans.availability": m(ScanAvailabilityQuery, ScanAvailability),
    "scans.cancel": m(c.IdParams, Scan),
    "scans.continue": m(ContinueScanParams, Scan),
    "scans.coverage": m(ScanCoverageQuery, ScanCoverageResponse),
    "scans.candidates": m(ScanItemsQuery, CandidatePage),
    "scans.analyser_hits": m(AnalyserHitsQuery, AnalyserHitInfoPage),
    "scans.usage": m(c.IdParams, ScanUsage),
    "scans.llm_calls": m(LlmCallsQuery, LlmCallsResponse),
    "scans.llm_payload.get": m(LlmPayloadParams, LlmPayload),
    "scans.targeted_preview": m(TargetedPreviewQuery, TargetedPreview),
    "scans.checks": m(ScanChecksQuery, ScanChecks),
    "findings.list": m(FindingListQuery, FindingListItemPage),
    "findings.counts": m(FindingCountsQuery, FindingCounts),
    "findings.get": m(FindingGetParams, Finding),
    "findings.history": m(FindingHistoryQuery, FindingHistoryResponse),
    "findings.comments.list": m(c.IdParams, arrayOf(FindingComment)),
    "findings.comments.create": m(CreateFindingCommentParams, FindingComment),
    "findings.set_state": m(SetFindingStateParams, Finding),
    "findings.assign": m(AssignFindingParams, Finding),
    "findings.resolve_review": m(ResolveReviewParams, Finding),
    "findings.reverify": m(ReverifyParams, Scan),
    "findings.severity.propose": m(ProposeSeverityParams, SeverityOverride),
    "findings.severity.decide": m(DecideSeverityParams, SeverityOverride),
    "findings.severity.withdraw": m(c.IdParams, SeverityOverride),
    "findings.test.get": m(c.IdParams, FindingTestResponse),
    "threat_models.get": m(ThreatModelGetParams, ThreatModelVersion),
    "threat_models.versions": m(c.ProjectIdParams, arrayOf(ThreatModelVersionSummary)),
    "threat_models.diff": m(ThreatModelDiffParams, ThreatModelDiff),
    "threat_models.approve": m(ApproveThreatModelParams, ThreatModelVersion),
    "threat_models.reject": m(RejectThreatModelParams, ThreatModelVersion),
    "threat_models.edit": m(EditThreatModelParams, ThreatModelVersion),
    "threat_models.change_requests.list": m(
      ChangeRequestListQuery,
      arrayOf(ThreatModelChangeRequest),
    ),
    "threat_models.change_requests.create": m(CreateChangeRequestParams, ThreatModelChangeRequest),
    "threat_models.change_requests.decide": m(DecideChangeRequestParams, ThreatModelChangeRequest),
    "verdict_cache.invalidate": m(c.ProjectIdParams, VerdictCacheInvalidated),
  } satisfies Partial<Record<MethodName, { params: AnySchema; result: AnySchema }>>;
  // Stage-2 schemas the onboarding descriptions refer to (`schema.onboarding.ts`).
  const refs = {
    AgentGroup,
    AgentClass,
    ModelRef,
    LlmModel,
    JobAccepted,
    AgentConfigsResponse,
    LlmErrorClass,
    PriceSource,
    ModelRole,
    DecisionSource,
    ModelHealth,
    ModelEvaluation,
    EvaluationDepth,
    ConnectorHealth,
    LlmConnector,
    ScanKind,
    LlmWaitsFor,
  };
  return { enums, types, methods, refs };
}

/** TypeScript types the stage-2 descriptions must equal (see `_TypeChecks` in `schema.ts`). */
export type Stage2Mirror = {
  LlmConnector: S.LlmConnector;
  ConnectorHealth: S.ConnectorHealth;
  ModelHealth: S.ModelHealth;
  GroupEvaluation: S.GroupEvaluation;
  GroupSuitability: S.GroupSuitability;
  ModelSuitability: S.ModelSuitability;
  ModelEvaluation: S.ModelEvaluation;
  ModelSwitch: S.ModelSwitch;
  ScanLlmWait: S.ScanLlmWait;
  LlmCallFailure: S.LlmCallFailure;
  LlmRefusal: S.LlmRefusal;
  CallFailureRow: S.CallFailureRow;
  CreateLlmConnectorRequest: S.CreateLlmConnectorRequest;
  UpdateLlmConnectorRequest: S.UpdateLlmConnectorRequest;
  UpdateLlmConnectorParams: S.UpdateLlmConnectorParams;
  JobAccepted: S.JobAccepted;
  LlmModel: S.LlmModel;
  LlmModelListQuery: S.LlmModelListQuery;
  ConnectorIdParams: S.ConnectorIdParams;
  CreateLlmModelRequest: S.CreateLlmModelRequest;
  UpdateLlmModelRequest: S.UpdateLlmModelRequest;
  UpdateLlmModelParams: S.UpdateLlmModelParams;
  ModelRef: S.ModelRef;
  AgentGroupConfig: S.AgentGroupConfig;
  ResolvedAgentGroup: S.ResolvedAgentGroup;
  AgentConfigsQuery: S.AgentConfigsQuery;
  AgentConfigsResponse: S.AgentConfigsResponse;
  PutAgentConfigParams: S.PutAgentConfigParams;
  DeleteAgentOverrideParams: S.DeleteAgentOverrideParams;
  ScanSettings: S.ScanSettings;
  UpdateScanSettingsRequest: S.UpdateScanSettingsRequest;
  ProjectScanConfigAdmin: S.ProjectScanConfigAdmin;
  EffectiveScanConfig: S.EffectiveScanConfig;
  ProjectScanConfig: S.ProjectScanConfig;
  UpdateProjectScanConfigRequest: S.UpdateProjectScanConfigRequest;
  UpdateProjectScanConfigParams: S.UpdateProjectScanConfigParams;
  ProjectRegistry: S.ProjectRegistry;
  PutRegistryParams: S.PutRegistryParams;
  ScanSubmodule: S.ScanSubmodule;
  ScanSchedule: S.ScanSchedule;
  PutScheduleParams: S.PutScheduleParams;
  ScanBudget: S.ScanBudget;
  ScanListItem: S.ScanListItem;
  ScanPhaseInfo: S.ScanPhaseInfo;
  Scan: S.Scan;
  ScanListQuery: S.ScanListQuery;
  ScanListResponse: S.ScanListResponse;
  StartScanParams: S.StartScanParams;
  ScanAvailabilityQuery: S.ScanAvailabilityQuery;
  ScanKindAvailability: S.ScanKindAvailability;
  ScanAvailability: S.ScanAvailability;
  ScanContinuation: S.ScanContinuation;
  ContinueScanParams: S.ContinueScanParams;
  ScanChainLink: S.ScanChainLink;
  ScanChainTotals: S.ScanChainTotals;
  ScanChain: S.ScanChain;
  LocalText: S.LocalText;
  PackSignalMatch: S.PackSignalMatch;
  UncoveredTech: S.UncoveredTech;
  PreviewProfile: S.PreviewProfile;
  CostRange: S.CostRange;
  PackPreview: S.PackPreview;
  TargetedPreviewQuery: S.TargetedPreviewQuery;
  TargetedPreview: S.TargetedPreview;
  CheckTotals: S.CheckTotals;
  CheckFindingRef: S.CheckFindingRef;
  ScanCheck: S.ScanCheck;
  ScanPack: S.ScanPack;
  ScanChecksQuery: S.ScanChecksQuery;
  ScanChecks: S.ScanChecks;
  TmThreat: S.TmThreat;
  ScanCoverageQuery: S.ScanCoverageQuery;
  CoverageNode: S.CoverageNode;
  ScanCoverageResponse: S.ScanCoverageResponse;
  ScanItemsQuery: S.ScanItemsQuery;
  Candidate: S.Candidate;
  AnalyserHitsQuery: S.AnalyserHitsQuery;
  AnalyserHitInfo: S.AnalyserHitInfo;
  UsageRow: S.UsageRow;
  ScanUsage: S.ScanUsage;
  LlmCallsQuery: S.LlmCallsQuery;
  LlmCallInfo: S.LlmCallInfo;
  LlmCallsResponse: S.LlmCallsResponse;
  LlmPayloadParams: S.LlmPayloadParams;
  LlmPayload: S.LlmPayload;
  FactReachability: S.FactReachability;
  FactAttackComplexity: S.FactAttackComplexity;
  FactAttackRequirements: S.FactAttackRequirements;
  FactPrivilegesRequired: S.FactPrivilegesRequired;
  FactUserInteraction: S.FactUserInteraction;
  FactImpact: S.FactImpact;
  FactSensitiveData: S.FactSensitiveData;
  FindingFacts: S.FindingFacts;
  PathStep: S.PathStep;
  PathBreak: S.PathBreak;
  ExploitPath: S.ExploitPath;
  FindingEvidence: S.FindingEvidence;
  ProtectingControl: S.ProtectingControl;
  SeverityOverride: S.SeverityOverride;
  FindingTestSummary: S.FindingTestSummary;
  FindingListItem: S.FindingListItem;
  FindingListQuery: S.FindingListQuery;
  SeverityEstimate: S.SeverityEstimate;
  SeverityCounts: S.SeverityCounts;
  FindingCountsQuery: S.FindingCountsQuery;
  FindingCounts: S.FindingCounts;
  FindingGetParams: S.FindingGetParams;
  Finding: S.Finding;
  FindingHistoryQuery: S.FindingHistoryQuery;
  FindingEvent: S.FindingEvent;
  FindingHistoryResponse: S.FindingHistoryResponse;
  FindingComment: S.FindingComment;
  CreateFindingCommentParams: S.CreateFindingCommentParams;
  SetFindingStateParams: S.SetFindingStateParams;
  AssignFindingParams: S.AssignFindingParams;
  ResolveReviewParams: S.ResolveReviewParams;
  ReverifyParams: S.ReverifyParams;
  ProposeSeverityParams: S.ProposeSeverityParams;
  DecideSeverityParams: S.DecideSeverityParams;
  FindingTestRun: S.FindingTestRun;
  FindingTest: S.FindingTest;
  FindingTestResponse: S.FindingTestResponse;
  TmApplication: S.TmApplication;
  TmAsset: S.TmAsset;
  TmTrustBoundary: S.TmTrustBoundary;
  TmEntrySurface: S.TmEntrySurface;
  TmRole: S.TmRole;
  TmAttackerProfile: S.TmAttackerProfile;
  TmSecurityControl: S.TmSecurityControl;
  TmNotAVulnerability: S.TmNotAVulnerability;
  TmAssumption: S.TmAssumption;
  ThreatModelContent: S.ThreatModelContent;
  ThreatModelVersionSummary: S.ThreatModelVersionSummary;
  ThreatModelVersion: S.ThreatModelVersion;
  ThreatModelGetParams: S.ThreatModelGetParams;
  ThreatModelDiffParams: S.ThreatModelDiffParams;
  TmItemChange: S.TmItemChange;
  ThreatModelDiff: S.ThreatModelDiff;
  ApproveThreatModelParams: S.ApproveThreatModelParams;
  RejectThreatModelParams: S.RejectThreatModelParams;
  EditThreatModelParams: S.EditThreatModelParams;
  TmPatchOp: S.TmPatchOp;
  ThreatModelChangeRequest: S.ThreatModelChangeRequest;
  ChangeRequestListQuery: S.ChangeRequestListQuery;
  CreateChangeRequestParams: S.CreateChangeRequestParams;
  DecideChangeRequestParams: S.DecideChangeRequestParams;
  VerdictCacheInvalidated: S.VerdictCacheInvalidated;
  "Page<AnalyserHitInfo>": T.Page<S.AnalyserHitInfo>;
  "Page<Candidate>": T.Page<S.Candidate>;
  "Page<FindingListItem>": T.Page<S.FindingListItem>;
};
