// Runtime description of `types.onboarding.ts` (LLM settings and project profile, § 30, § 31,
// § 34), merged into `schema.ts`. Only tests import this module.

import {
  type AnySchema,
  arrayOf,
  bool,
  enumOf,
  nul,
  num,
  obj,
  opt,
  optNul,
  req,
  type Schema,
  str,
} from "./schema-dsl";
import type * as T from "./types";
import type * as O from "./types.onboarding";
import type * as S from "./types.stage2";

/** Enums and objects the stage-2 `LlmModel` refers to (built first, no dependencies). */
export function onboardingBaseSchemas() {
  const ParamSource = enumOf("ParamSource", [
    "manual",
    "provider",
    "catalogue",
    "estimate",
    "default",
  ]);
  const ModelTier = enumOf("ModelTier", ["frontier", "strong", "efficient", "small", "decision"]);
  const TierSource = enumOf("TierSource", ["catalogue", "estimate", "manual"]);
  const ParamSources = obj("ParamSources", {
    context_tokens: req(ParamSource),
    supports_tools: req(ParamSource),
    supports_json_schema: req(ParamSource),
    supports_sampling_params: req(ParamSource),
    supports_seed: req(ParamSource),
    prices: req(ParamSource),
  });
  // Also used by the targeted scan's `UncoveredTech` (schema.stage2.ts).
  const TechCategory = enumOf("TechCategory", [
    "language",
    "runtime",
    "web_framework",
    "frontend_framework",
    "api_style",
    "orm",
    "database_driver",
    "datastore",
    "auth",
    "validation",
    "templating",
    "queue",
    "cloud_sdk",
    "container",
    "orchestration",
    "ci",
    "iac",
    "test_framework",
    "package_manager",
    "build_tool",
  ]);
  return { ParamSource, ModelTier, TierSource, ParamSources, TechCategory };
}
export type OnboardingBase = ReturnType<typeof onboardingBaseSchemas>;

/** Stage-1 and stage-2 schemas the onboarding types refer to. */
export interface OnboardingDeps {
  ScanKind: Schema<S.ScanKind>;
  LlmWaitsFor: Schema<S.LlmWaitsFor>;
  UserRef: Schema<T.UserRef>;
  OkResponse: Schema<T.OkResponse>;
  IdParams: Schema<T.IdParams>;
  NoParams: Schema<Record<string, never> | undefined>;
  ProjectIdParams: Schema<T.ProjectIdParams>;
  AgentGroup: Schema<S.AgentGroup>;
  AgentClass: Schema<S.AgentClass>;
  ModelRef: Schema<S.ModelRef>;
  LlmModel: Schema<S.LlmModel>;
  JobAccepted: Schema<S.JobAccepted>;
  AgentConfigsResponse: Schema<S.AgentConfigsResponse>;
  LlmErrorClass: Schema<S.LlmErrorClass>;
  PriceSource: Schema<S.PriceSource>;
  ModelRole: Schema<S.ModelRole>;
  DecisionSource: Schema<S.DecisionSource>;
  ModelHealth: Schema<S.ModelHealth>;
  ModelEvaluation: Schema<S.ModelEvaluation>;
  EvaluationDepth: Schema<S.EvaluationDepth>;
  ConnectorHealth: Schema<S.ConnectorHealth>;
  LlmConnector: Schema<S.LlmConnector>;
}

export function onboardingSchemas(c: OnboardingDeps, b: OnboardingBase) {
  const ModelListStatus = enumOf("ModelListStatus", ["never", "ok", "failed"]);
  const ModelListError = enumOf("ModelListError", [
    "blocked_by_network_policy",
    "timeout",
    "unavailable",
    "rate_limited",
    "unauthorised",
    "not_found",
    "rejected",
    "malformed",
    "error",
  ]);
  const ProbeRunStatus = enumOf("ProbeRunStatus", [
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
  ]);
  const ProbeOutcome = enumOf("ProbeOutcome", [
    "passed",
    "failed",
    "schema_invalid",
    "refused",
    "error",
    "not_run",
    "skipped_budget",
    "skipped_capability",
    "cancelled",
  ]);
  const ProbeModelState = enumOf("ProbeModelState", [
    "waiting",
    "in_progress",
    "measured",
    "refused",
    "not_run",
    "skipped_budget",
    "cancelled",
  ]);
  const ProposalStatus = enumOf("ProposalStatus", [
    "queued",
    "running",
    "ready",
    "failed",
    "applied",
    "superseded",
    "cancelled",
  ]);
  const ProbeOrigin = enumOf("ProbeOrigin", ["manual", "auto"]);
  const ProposalOrigin = enumOf("ProposalOrigin", ["admin", "auto"]);
  const RankMethod = enumOf("RankMethod", ["rule", "referee"]);
  const SeatReason = enumOf("SeatReason", [
    "best_score",
    "other_provider",
    "next_best",
    "hand_picked",
  ]);
  const DecisionModelWarning = enumOf("DecisionModelWarning", ["not_a_decision_model"]);
  const EvaluateRefusalReason = enumOf("EvaluateRefusalReason", [
    "unpriced",
    "disabled",
    "already_queued",
    "running",
    "decision_model",
  ]);
  const ExclusionReason = enumOf("ExclusionReason", [
    "disabled",
    "connector_disabled",
    "unpriced",
    "no_tools",
    "context_too_small",
    "output_too_small",
    "decision_engine_only",
    "probe_schema_failed",
    "out_of_rotation",
  ]);
  const ProposalReason = enumOf("ProposalReason", [
    "probe_score_high",
    "probe_score_low",
    "not_probed",
    "tier_fits",
    "tier_below_need",
    "tier_above_need",
    "tier_estimated",
    "cheap",
    "expensive",
    "large_context",
    "fast",
    "slow",
    "different_family_from_hunters",
    "other_provider_backup",
    "referee_fit",
    "referee_no_fit",
    "referee_unanswered",
    "probe_not_run",
    "out_soft_now",
    "thorough_score",
    "quick_score_only",
  ]);
  const ProposalWarning = enumOf("ProposalWarning", [
    "no_candidate",
    "one_backup",
    "no_backup",
    "backups_same_provider",
    "same_family_as_hunters",
    "unpriced_ignored",
    "referee_failed_rule_used",
    "nothing_probed",
  ]);
  const ImportSkipReason = enumOf("ImportSkipReason", [
    "already_imported",
    "not_listed",
    "invalid",
  ]);
  const ProfileModelStatus = enumOf("ProfileModelStatus", [
    "none",
    "queued",
    "running",
    "complete",
    "partial",
    "failed",
    "skipped_no_model",
    "skipped_zero_budget",
    "deferred_daily_limit",
    "cancelled",
  ]);
  const ProfileRunStatus = enumOf("ProfileRunStatus", [
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
  ]);
  const ProfileRunTrigger = enumOf("ProfileRunTrigger", ["auto", "manual"]);
  const TechConfidence = enumOf("TechConfidence", ["strong", "declared", "used"]);
  const TechEvidenceKind = enumOf("TechEvidenceKind", [
    "manifest_dependency",
    "lockfile",
    "file_present",
    "entry_point",
    "import",
    "marker",
    "config_file",
    "language",
  ]);
  const MapNodeKind = enumOf("MapNodeKind", [
    "module",
    "group",
    "external_service",
    "datastore",
    "client",
    "app",
    "package",
  ]);
  const MapLayer = enumOf("MapLayer", [
    "client",
    "entry",
    "service",
    "shared",
    "data_access",
    "datastore",
    "external",
  ]);
  const MapEdgeKind = enumOf("MapEdgeKind", [
    "import",
    "call",
    "uses_service",
    "uses_datastore",
    "serves",
  ]);
  const ProfileWaitingFor = enumOf("ProfileWaitingFor", [
    "project_not_ready",
    "first_scan",
    "no_scan",
  ]);

  // --- LLM setup ---
  const LocalizedText = obj("LocalizedText", { en: req(str), cs: req(str) });
  const RoleNeeds = obj("RoleNeeds", {
    tools: req(bool),
    min_context_tokens: req(num),
    min_output_tokens: req(num),
    preferred_tiers: req(arrayOf(b.ModelTier)),
    decision_engine_allowed: req(bool),
    optional: req(bool),
  });
  const AgentRole = obj("AgentRole", {
    agent_group: req(c.AgentGroup),
    title: req(LocalizedText),
    summary: req(LocalizedText),
    needs: req(RoleNeeds),
  });
  const ModelPrices = obj("ModelPrices", {
    input: nul(num),
    output: nul(num),
    cache_read: nul(num),
    cache_write: nul(num),
  });
  const CatalogueMatch = obj("CatalogueMatch", {
    entry: req(str),
    family: req(str),
    tier: req(b.ModelTier),
    open_weights: req(bool),
    price_as_of: nul(str),
  });
  const ProviderModel = obj("ProviderModel", {
    model_name: req(str),
    display_name: nul(str),
    context_tokens: nul(num),
    max_output_tokens: nul(num),
    supports_tools: nul(bool),
    supports_json_schema: nul(bool),
    prices: nul(ModelPrices),
    effective_prices: nul(ModelPrices),
    price_source: nul(c.PriceSource),
    price_as_of: nul(str),
    catalogue: nul(CatalogueMatch),
    imported_model_id: nul(str),
    suggested_for: req(arrayOf(c.AgentGroup)),
  });
  const ProviderModelsQuery = obj("ProviderModelsQuery", {
    connector_id: req(str),
    search: optNul(str),
    suggested_only: opt(bool),
    offset: optNul(num),
    limit: optNul(num),
  });
  const ProviderModelList = obj("ProviderModelList", {
    connector_id: req(str),
    status: req(ModelListStatus),
    error: nul(ModelListError),
    fetched_at: nul(str),
    total: req(num),
    truncated: req(bool),
    models: req(arrayOf(ProviderModel)),
  });
  const ImportModelItem = obj("ImportModelItem", {
    model_name: req(str),
    enabled: optNul(bool),
  });
  const ImportModelsParams = obj("ImportModelsParams", {
    connector_id: req(str),
    models: req(arrayOf(ImportModelItem)),
    self_hosted_zero_price: optNul(bool),
  });
  const ImportSkipped = obj("ImportSkipped", {
    model_name: req(str),
    reason: req(ImportSkipReason),
  });
  const ImportModelsResult = obj("ImportModelsResult", {
    imported: req(arrayOf(c.LlmModel)),
    skipped: req(arrayOf(ImportSkipped)),
    evaluation_queued: req(num),
  });
  const ProbeCheck = obj("ProbeCheck", { check: req(str), passed: req(bool) });
  const ProbeResult = obj("ProbeResult", {
    model_id: req(str),
    agent_group: req(c.AgentGroup),
    task_id: req(str),
    outcome: req(ProbeOutcome),
    score: req(num),
    error_class: nul(c.LlmErrorClass),
    latency_ms: nul(num),
    cost_micros: req(num),
    checks: req(arrayOf(ProbeCheck)),
  });
  const ModelAptitude = obj("ModelAptitude", {
    model_id: req(str),
    agent_group: req(c.AgentGroup),
    score: req(num),
    tasks: req(num),
    passed: req(num),
    median_latency_ms: nul(num),
    cost_micros: req(num),
    run_id: req(str),
    measured_at: req(str),
  });
  const ProbeModelSummary = obj("ProbeModelSummary", {
    model_id: req(str),
    state: req(ProbeModelState),
    planned_tasks: req(num),
    ran_tasks: req(num),
    not_run_tasks: req(num),
    skipped_tasks: req(num),
    error_class: nul(c.LlmErrorClass),
    http_status: nul(num),
    error_message: nul(str),
  });
  const ProbeRun = obj("ProbeRun", {
    id: req(str),
    status: req(ProbeRunStatus),
    origin: req(ProbeOrigin),
    depth: req(c.EvaluationDepth),
    model_ids: req(arrayOf(str)),
    groups: req(arrayOf(c.AgentGroup)),
    probe_version: req(num),
    decision_version: nul(num),
    cost_ceiling_micros: req(num),
    cost_spent_micros: req(num),
    cost_reserved_micros: req(num),
    tokens_in: req(num),
    tokens_out: req(num),
    cost_incomplete: req(bool),
    partial_reasons: req(arrayOf(str)),
    error: nul(str),
    cancel_requested: req(bool),
    requested_by: nul(c.UserRef),
    created_at: req(str),
    started_at: nul(str),
    finished_at: nul(str),
    results: req(arrayOf(ProbeResult)),
    aptitude: req(arrayOf(ModelAptitude)),
    models: req(arrayOf(ProbeModelSummary)),
  });
  const CandidateFacts = obj("CandidateFacts", {
    tier: nul(b.ModelTier),
    tier_source: nul(b.TierSource),
    family: nul(str),
    price_input: nul(num),
    price_output: nul(num),
    context_tokens: req(num),
    max_output_tokens: nul(num),
    supports_tools: req(bool),
    supports_json_schema: req(bool),
    aptitude: nul(num),
    suitability: nul(num),
    median_latency_ms: nul(num),
  });
  const ProposalCandidate = obj("ProposalCandidate", {
    model: req(c.ModelRef),
    rank: nul(num),
    rule_score: req(num),
    referee_permille: nul(num),
    excluded: nul(ExclusionReason),
    reasons: req(arrayOf(ProposalReason)),
    facts: req(CandidateFacts),
  });
  const ProposedSeat = obj("ProposedSeat", {
    role: req(c.ModelRole),
    model: req(c.ModelRef),
    headline: req(SeatReason),
    reasons: req(arrayOf(ProposalReason)),
    score: req(num),
  });
  const GroupProposal = obj("GroupProposal", {
    agent_group: req(c.AgentGroup),
    primary: nul(ProposedSeat),
    backups: req(arrayOf(ProposedSeat)),
    candidates: req(arrayOf(ProposalCandidate)),
    warnings: req(arrayOf(ProposalWarning)),
    better: req(bool),
  });
  const AssignmentProposal = obj("AssignmentProposal", {
    id: req(str),
    status: req(ProposalStatus),
    origin: req(ProposalOrigin),
    method: req(RankMethod),
    method_applied: nul(RankMethod),
    referee_model: nul(c.ModelRef),
    rank_rule_version: req(num),
    catalogue_version: req(str),
    cost_ceiling_micros: req(num),
    cost_spent_micros: req(num),
    error: nul(str),
    legacy: req(bool),
    groups: req(arrayOf(GroupProposal)),
    better_groups: req(arrayOf(c.AgentGroup)),
    requested_by: nul(c.UserRef),
    created_at: req(str),
    finished_at: nul(str),
    applied_by: nul(c.UserRef),
    applied_at: nul(str),
  });
  const ProposeAssignmentParams = obj("ProposeAssignmentParams", {
    use_referee: opt(bool),
    groups: opt(arrayOf(c.AgentGroup)),
  });
  const AssignmentGetParams = obj("AssignmentGetParams", {
    proposal_id: optNul(str),
  });
  const AssignmentGetResult = obj("AssignmentGetResult", {
    proposal: nul(AssignmentProposal),
  });
  const ApplyAssignmentGroup = obj("ApplyAssignmentGroup", {
    agent_group: req(c.AgentGroup),
    primary_model_id: req(str),
    backup_model_ids: opt(arrayOf(str)),
  });
  const ApplyAssignmentParams = obj("ApplyAssignmentParams", {
    proposal_id: req(str),
    groups: req(arrayOf(ApplyAssignmentGroup)),
  });
  const DiscardAssignmentParams = obj("DiscardAssignmentParams", {
    proposal_id: req(str),
  });
  const RemovalReason = enumOf("RemovalReason", [
    "provider_disabled",
    "provider_deleted",
    "model_deleted",
    "insufficient_credit",
    "auth",
    "model_not_found",
  ]);
  const AssignmentPlace = enumOf("AssignmentPlace", [
    "primary",
    "backup_1",
    "backup_2",
    "ensemble",
  ]);
  const AssignmentRemoval = obj("AssignmentRemoval", {
    id: req(str),
    agent_group: req(c.AgentGroup),
    place: req(AssignmentPlace),
    model_id: nul(str),
    model_name: req(str),
    connector_id: nul(str),
    connector_name: req(str),
    reason: req(RemovalReason),
    removed_at: req(str),
    removed_by: nul(c.UserRef),
  });
  const AssignmentRemovals = obj("AssignmentRemovals", {
    removals: req(arrayOf(AssignmentRemoval)),
  });
  const LlmWork = enumOf("LlmWork", ["scan", "evaluation", "profile", "proposal"]);
  const LlmActivityModel = obj("LlmActivityModel", {
    model_id: req(str),
    model_name: req(str),
    provider_name: req(str),
    provider_max_models: nul(num),
    work: req(LlmWork),
    agent_group: req(c.AgentGroup),
    scan_id: nul(str),
    scan_kind: nul(c.ScanKind),
    project_id: nul(str),
    project_name: nul(str),
    since: req(str),
    active_calls: req(num),
    waiting_calls: req(num),
    done: nul(num),
    total: nul(num),
  });
  const LlmActivityQueued = obj("LlmActivityQueued", {
    work: req(LlmWork),
    model_name: nul(str),
    scan_id: nul(str),
    scan_kind: nul(c.ScanKind),
    project_id: nul(str),
    project_name: nul(str),
    waits_for: req(c.LlmWaitsFor),
    since: req(str),
  });
  const LlmActivity = obj("LlmActivity", {
    models: req(arrayOf(LlmActivityModel)),
    queue: req(arrayOf(LlmActivityQueued)),
  });
  const EvaluationCounts = obj("EvaluationCounts", {
    none: req(num),
    waiting_for_price: req(num),
    queued: req(num),
    running: req(num),
    evaluated: req(num),
    not_evaluated: req(num),
    outdated: req(num),
    missing: req(num),
  });
  const DecisionModelSummary = obj("DecisionModelSummary", {
    model: nul(c.ModelRef),
    decision_source: nul(c.DecisionSource),
    health: nul(c.ModelHealth),
    evaluation: nul(c.ModelEvaluation),
    warning: nul(DecisionModelWarning),
  });
  const LlmSettings = obj("LlmSettings", {
    auto_evaluate: req(bool),
    evaluation_ceiling_micros: req(num),
    deep_evaluation_ceiling_micros: req(num),
    deep_evaluation_cases: req(num),
    ceiling_min_micros: req(num),
    ceiling_max_micros: req(num),
    roles: req(arrayOf(AgentRole)),
    catalogue_version: req(str),
    probe_version: req(num),
    decision_probe_version: req(num),
    rank_rule_version: req(num),
    counts: req(EvaluationCounts),
    evaluation_spent_30d_micros: req(num),
    better_proposal_id: nul(str),
    decision_model: req(DecisionModelSummary),
    configured_groups: req(arrayOf(c.AgentGroup)),
    updated_by: nul(c.UserRef),
    updated_at: req(str),
  });
  const UpdateLlmSettingsParams = obj("UpdateLlmSettingsParams", {
    auto_evaluate: optNul(bool),
    evaluation_ceiling_micros: optNul(num),
  });
  const EvaluateModelsParams = obj("EvaluateModelsParams", {
    model_ids: req(arrayOf(str)),
    ceiling_micros: optNul(num),
    depth: optNul(c.EvaluationDepth),
  });
  const EvaluateRefusal = obj("EvaluateRefusal", {
    model_id: req(str),
    reason: req(EvaluateRefusalReason),
  });
  const EvaluateModelsResult = obj("EvaluateModelsResult", {
    queued: req(arrayOf(str)),
    refused: req(arrayOf(EvaluateRefusal)),
  });
  const EvaluateMissingResult = obj("EvaluateMissingResult", {
    queued: req(num),
    ceiling_total_micros: req(num),
  });
  const EvaluationCancelParams = obj("EvaluationCancelParams", {
    model_id: req(str),
  });
  const SetDecisionModelParams = obj("SetDecisionModelParams", {
    model_id: optNul(str),
  });

  // --- profile ---
  const TechEvidence = obj("TechEvidence", {
    kind: req(TechEvidenceKind),
    path: nul(str),
    detail: nul(str),
  });
  const Technology = obj("Technology", {
    id: req(str),
    name: req(str),
    category: req(b.TechCategory),
    confidence: req(TechConfidence),
    version: nul(str),
    evidence: req(arrayOf(TechEvidence)),
  });
  const LanguageStat = obj("LanguageStat", {
    language: req(str),
    files: req(num),
    lines: req(num),
  });
  const KindCount = obj("KindCount", { kind: req(str), count: req(num) });
  const ProfileStats = obj("ProfileStats", {
    files: req(num),
    units: req(num),
    lines: req(num),
    languages: req(arrayOf(LanguageStat)),
    entry_points: req(num),
    entry_points_by_kind: req(arrayOf(KindCount)),
    sinks_by_kind: req(arrayOf(KindCount)),
    test_files: req(num),
    vendored_files: req(num),
    generated_files: req(num),
    library_mode: req(bool),
    manifests_missing: req(bool),
  });
  const MapNode = obj("MapNode", {
    id: req(str),
    kind: req(MapNodeKind),
    label: req(str),
    path: nul(str),
    parent: nul(str),
    language: nul(str),
    files: req(num),
    units: req(num),
    entry_points: req(num),
    sinks: req(num),
    tech: req(arrayOf(str)),
    layer: nul(MapLayer),
    hub: req(bool),
    used_by: req(num),
  });
  const MapEdge = obj("MapEdge", {
    from: req(str),
    to: req(str),
    kind: req(MapEdgeKind),
    weight: req(num),
    kinds: req(arrayOf(MapEdgeKind)),
    both_ways: req(bool),
  });
  const MapRoute = obj("MapRoute", {
    node: req(str),
    kind: req(str),
    method: nul(str),
    route: nul(str),
    framework: nul(str),
  });
  const MapOmitted = obj("MapOmitted", { nodes: req(num), edges: req(num), routes: req(num) });
  const ArchitectureMap = obj("ArchitectureMap", {
    version: req(num),
    collapsed: req(bool),
    nodes: req(arrayOf(MapNode)),
    edges: req(arrayOf(MapEdge)),
    routes: req(arrayOf(MapRoute)),
    omitted: req(MapOmitted),
  });
  const ModuleDescription = obj("ModuleDescription", {
    node_id: req(str),
    name: req(str),
    description: req(str),
  });
  const FocusArea = obj("FocusArea", {
    title: req(str),
    reason: req(str),
    node_ids: req(arrayOf(str)),
    classes: req(arrayOf(c.AgentClass)),
    priority: req(num),
  });
  const ProfileModelLayer = obj("ProfileModelLayer", {
    summary: req(str),
    modules: req(arrayOf(ModuleDescription)),
    focus_areas: req(arrayOf(FocusArea)),
    model_name: req(str),
    generated_at: req(str),
    stale: req(bool),
    partial: req(bool),
  });
  const ProfileRunInfo = obj("ProfileRunInfo", {
    id: req(str),
    status: req(ProfileRunStatus),
    trigger: req(ProfileRunTrigger),
    model_name: nul(str),
    cost_ceiling_micros: req(num),
    cost_spent_micros: req(num),
    tokens_in: req(num),
    tokens_out: req(num),
    cost_incomplete: req(bool),
    partial_reasons: req(arrayOf(str)),
    created_at: req(str),
    finished_at: nul(str),
  });
  const ProjectProfile = obj("ProjectProfile", {
    id: req(str),
    project_id: req(str),
    version_no: req(num),
    commit_sha: req(str),
    source_scan_id: nul(str),
    detector_version: req(num),
    technologies: req(arrayOf(Technology)),
    stats: req(ProfileStats),
    architecture_map: req(ArchitectureMap),
    model_status: req(ProfileModelStatus),
    model_layer: nul(ProfileModelLayer),
    last_run: nul(ProfileRunInfo),
    next_model_run_after: nul(str),
    effective_ceiling_micros: req(num),
    created_at: req(str),
  });
  const ProfileResponse = obj("ProfileResponse", {
    profile: nul(ProjectProfile),
    waiting_for: nul(ProfileWaitingFor),
  });
  const ProfileGetParams = obj("ProfileGetParams", {
    project_id: req(str),
    version_id: optNul(str),
  });
  const ProfileVersionSummary = obj("ProfileVersionSummary", {
    id: req(str),
    version_no: req(num),
    commit_sha: req(str),
    model_status: req(ProfileModelStatus),
    technologies: req(num),
    created_at: req(str),
  });
  const RefreshProfileParams = obj("RefreshProfileParams", {
    project_id: req(str),
    model_layer: optNul(bool),
  });

  const enums: readonly AnySchema[] = [
    LlmWork,
    b.ParamSource,
    b.ModelTier,
    b.TierSource,
    ModelListStatus,
    ModelListError,
    ProbeRunStatus,
    ProbeOutcome,
    ProbeModelState,
    ProposalStatus,
    ProbeOrigin,
    ProposalOrigin,
    RemovalReason,
    AssignmentPlace,
    RankMethod,
    SeatReason,
    DecisionModelWarning,
    EvaluateRefusalReason,
    ExclusionReason,
    ProposalReason,
    ProposalWarning,
    ImportSkipReason,
    ProfileModelStatus,
    ProfileRunStatus,
    ProfileRunTrigger,
    b.TechCategory,
    TechConfidence,
    TechEvidenceKind,
    MapNodeKind,
    MapLayer,
    MapEdgeKind,
    ProfileWaitingFor,
  ];

  const types = {
    ParamSources: b.ParamSources,
    LocalizedText,
    RoleNeeds,
    AgentRole,
    ModelPrices,
    CatalogueMatch,
    ProviderModel,
    ProviderModelsQuery,
    ProviderModelList,
    ImportModelItem,
    ImportModelsParams,
    ImportSkipped,
    ImportModelsResult,
    ProbeCheck,
    ProbeResult,
    ModelAptitude,
    ProbeModelSummary,
    ProbeRun,
    CandidateFacts,
    ProposalCandidate,
    ProposedSeat,
    GroupProposal,
    AssignmentProposal,
    ProposeAssignmentParams,
    AssignmentGetParams,
    AssignmentGetResult,
    ApplyAssignmentGroup,
    ApplyAssignmentParams,
    DiscardAssignmentParams,
    AssignmentRemoval,
    AssignmentRemovals,
    LlmActivityModel,
    LlmActivityQueued,
    LlmActivity,
    EvaluationCounts,
    DecisionModelSummary,
    LlmSettings,
    UpdateLlmSettingsParams,
    EvaluateModelsParams,
    EvaluateRefusal,
    EvaluateModelsResult,
    EvaluateMissingResult,
    EvaluationCancelParams,
    SetDecisionModelParams,
    TechEvidence,
    Technology,
    LanguageStat,
    KindCount,
    ProfileStats,
    MapNode,
    MapEdge,
    MapRoute,
    MapOmitted,
    ArchitectureMap,
    ModuleDescription,
    FocusArea,
    ProfileModelLayer,
    ProfileRunInfo,
    ProjectProfile,
    ProfileResponse,
    ProfileGetParams,
    ProfileVersionSummary,
    RefreshProfileParams,
  } as const;

  const m = <P, R>(params: Schema<P>, result: Schema<R>) => ({ params, result });
  const methods = {
    "llm_connectors.list_models": m(c.IdParams, c.JobAccepted),
    "llm_connectors.provider_models": m(ProviderModelsQuery, ProviderModelList),
    "llm_models.import": m(ImportModelsParams, ImportModelsResult),
    "llm_probe.get": m(c.IdParams, ProbeRun),
    "llm_connectors.put_back": m(c.IdParams, c.ConnectorHealth),
    "llm_connectors.clear_failure": m(c.IdParams, c.LlmConnector),
    "llm_models.put_back": m(c.IdParams, c.ModelHealth),
    "llm_models.evaluate": m(EvaluateModelsParams, EvaluateModelsResult),
    "llm_models.evaluate_missing": m(c.NoParams, EvaluateMissingResult),
    "llm_models.evaluation_cancel": m(EvaluationCancelParams, c.ModelEvaluation),
    "llm_activity.get": m(c.NoParams, LlmActivity),
    "llm_settings.get": m(c.NoParams, LlmSettings),
    "llm_settings.update": m(UpdateLlmSettingsParams, LlmSettings),
    "llm_assignment.propose": m(ProposeAssignmentParams, AssignmentProposal),
    "llm_assignment.get": m(AssignmentGetParams, AssignmentGetResult),
    "llm_assignment.apply": m(ApplyAssignmentParams, c.AgentConfigsResponse),
    "llm_assignment.discard": m(DiscardAssignmentParams, AssignmentProposal),
    "llm_assignment.removals": m(c.NoParams, AssignmentRemovals),
    "llm_decision_model.set": m(SetDecisionModelParams, DecisionModelSummary),
    "projects.profile.get": m(ProfileGetParams, ProfileResponse),
    "projects.profile.versions": m(c.ProjectIdParams, arrayOf(ProfileVersionSummary)),
    "projects.profile.refresh": m(RefreshProfileParams, c.JobAccepted),
    "projects.profile.cancel": m(c.ProjectIdParams, c.OkResponse),
  } as const;

  return { enums, types, methods };
}

/** TypeScript types the onboarding descriptions must equal (see `_TypeChecks` in `schema.ts`). */
export type OnboardingMirror = {
  ParamSources: O.ParamSources;
  LocalizedText: O.LocalizedText;
  RoleNeeds: O.RoleNeeds;
  AgentRole: O.AgentRole;
  ModelPrices: O.ModelPrices;
  CatalogueMatch: O.CatalogueMatch;
  ProviderModel: O.ProviderModel;
  ProviderModelsQuery: O.ProviderModelsQuery;
  ProviderModelList: O.ProviderModelList;
  ImportModelItem: O.ImportModelItem;
  ImportModelsParams: O.ImportModelsParams;
  ImportSkipped: O.ImportSkipped;
  ImportModelsResult: O.ImportModelsResult;
  ProbeCheck: O.ProbeCheck;
  ProbeResult: O.ProbeResult;
  ModelAptitude: O.ModelAptitude;
  ProbeModelSummary: O.ProbeModelSummary;
  ProbeRun: O.ProbeRun;
  CandidateFacts: O.CandidateFacts;
  ProposalCandidate: O.ProposalCandidate;
  ProposedSeat: O.ProposedSeat;
  GroupProposal: O.GroupProposal;
  AssignmentProposal: O.AssignmentProposal;
  ProposeAssignmentParams: O.ProposeAssignmentParams;
  AssignmentGetParams: O.AssignmentGetParams;
  AssignmentGetResult: O.AssignmentGetResult;
  ApplyAssignmentGroup: O.ApplyAssignmentGroup;
  ApplyAssignmentParams: O.ApplyAssignmentParams;
  DiscardAssignmentParams: O.DiscardAssignmentParams;
  AssignmentRemoval: O.AssignmentRemoval;
  AssignmentRemovals: O.AssignmentRemovals;
  LlmActivityModel: O.LlmActivityModel;
  LlmActivityQueued: O.LlmActivityQueued;
  LlmActivity: O.LlmActivity;
  EvaluationCounts: O.EvaluationCounts;
  DecisionModelSummary: O.DecisionModelSummary;
  LlmSettings: O.LlmSettings;
  UpdateLlmSettingsParams: O.UpdateLlmSettingsParams;
  EvaluateModelsParams: O.EvaluateModelsParams;
  EvaluateRefusal: O.EvaluateRefusal;
  EvaluateModelsResult: O.EvaluateModelsResult;
  EvaluateMissingResult: O.EvaluateMissingResult;
  EvaluationCancelParams: O.EvaluationCancelParams;
  SetDecisionModelParams: O.SetDecisionModelParams;
  TechEvidence: O.TechEvidence;
  Technology: O.Technology;
  LanguageStat: O.LanguageStat;
  KindCount: O.KindCount;
  ProfileStats: O.ProfileStats;
  MapNode: O.MapNode;
  MapEdge: O.MapEdge;
  MapRoute: O.MapRoute;
  MapOmitted: O.MapOmitted;
  ArchitectureMap: O.ArchitectureMap;
  ModuleDescription: O.ModuleDescription;
  FocusArea: O.FocusArea;
  ProfileModelLayer: O.ProfileModelLayer;
  ProfileRunInfo: O.ProfileRunInfo;
  ProjectProfile: O.ProjectProfile;
  ProfileResponse: O.ProfileResponse;
  ProfileGetParams: O.ProfileGetParams;
  ProfileVersionSummary: O.ProfileVersionSummary;
  RefreshProfileParams: O.RefreshProfileParams;
};
