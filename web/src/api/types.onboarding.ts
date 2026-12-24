// Wire types of the LLM settings (evaluation, assignment, decision model) and the project profile
// (docs/design/stage2.md § 30, § 31, § 34):
// mirror of `crates/api-types/src/llm_setup.rs`, `profile.rs` and the tier/source enums of
// `llm.rs`. `tests/wire-contract.test.ts` checks it against the backend fixture.
//
// Provider texts (model names, display names), repository texts (paths, package names, routes)
// and model output (profile summary, module descriptions, focus areas) are untrusted: render
// them as text only.

import type { Timestamp, UserRef, Uuid } from "./types";
import type {
  AgentClass,
  AgentGroup,
  DecisionSource,
  EvaluationDepth,
  LlmErrorClass,
  LlmModel,
  LlmWaitsFor,
  ModelEvaluation,
  ModelHealth,
  ModelRef,
  ModelRole,
  PriceSource,
  ScanKind,
} from "./types.stage2";

// --- enums ------------------------------------------------------------------------------------

/** Where one model parameter came from (§ 30.4). */
export type ParamSource = "manual" | "provider" | "catalogue" | "estimate" | "default";
/** Capability tier of a model (§ 30.5); `decision` = a decision-model engine. */
export type ModelTier = "frontier" | "strong" | "efficient" | "small" | "decision";
/** Where a model's tier came from. */
export type TierSource = "catalogue" | "estimate" | "manual";
export type ModelListStatus = "never" | "ok" | "failed";
export type ModelListError =
  | "blocked_by_network_policy"
  | "timeout"
  | "unavailable"
  | "rate_limited"
  | "unauthorised"
  | "not_found"
  | "rejected"
  | "malformed"
  | "error";
export type ProbeRunStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled";
export type ProbeOutcome =
  | "passed"
  | "failed"
  | "schema_invalid"
  | "refused"
  | "error"
  | "not_run"
  | "skipped_budget"
  | "skipped_capability"
  | "cancelled";
/** How far the probe got with one model (§ 33.5); only `measured` gives an aptitude. */
export type ProbeModelState =
  | "waiting"
  | "in_progress"
  | "measured"
  | "refused"
  | "not_run"
  | "skipped_budget"
  | "cancelled";
export type ProposalStatus =
  | "queued"
  | "running"
  | "ready"
  | "failed"
  | "applied"
  | "superseded"
  | "cancelled";
/** Who started a probe run (§ 34.12): an admin or the automatic evaluation. */
export type ProbeOrigin = "manual" | "auto";
/** Who asked for an assignment proposal (§ 34.13). */
export type ProposalOrigin = "admin" | "auto";
export type RankMethod = "rule" | "referee";
export type ExclusionReason =
  | "disabled"
  | "connector_disabled"
  | "unpriced"
  | "no_tools"
  | "context_too_small"
  | "output_too_small"
  | "decision_engine_only"
  | "probe_schema_failed"
  | "out_of_rotation";
export type ProposalReason =
  | "probe_score_high"
  | "probe_score_low"
  | "not_probed"
  | "tier_fits"
  | "tier_below_need"
  | "tier_above_need"
  | "tier_estimated"
  | "cheap"
  | "expensive"
  | "large_context"
  | "fast"
  | "slow"
  | "different_family_from_hunters"
  | "other_provider_backup"
  | "referee_fit"
  | "referee_no_fit"
  | "referee_unanswered"
  | "probe_not_run"
  | "out_soft_now"
  | "thorough_score"
  | "quick_score_only";
export type ProposalWarning =
  | "no_candidate"
  | "one_backup"
  | "no_backup"
  | "backups_same_provider"
  | "same_family_as_hunters"
  | "unpriced_ignored"
  | "referee_failed_rule_used"
  | "nothing_probed";
/** The headline reason of one proposed seat (§ 34.13). */
export type SeatReason = "best_score" | "other_provider" | "next_best" | "hand_picked";
/** Why the decision model is flagged (§ 34.14). */
export type DecisionModelWarning = "not_a_decision_model";
/** Why `llm_models.evaluate` did not queue a model (§ 34.12). */
export type EvaluateRefusalReason =
  | "unpriced"
  | "disabled"
  | "already_queued"
  | "running"
  | "decision_model";
export type ImportSkipReason = "already_imported" | "not_listed" | "invalid";

export type ProfileModelStatus =
  | "none"
  | "queued"
  | "running"
  | "complete"
  | "partial"
  | "failed"
  | "skipped_no_model"
  | "skipped_zero_budget"
  | "deferred_daily_limit"
  | "cancelled";
export type ProfileRunStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled";
export type ProfileRunTrigger = "auto" | "manual";
export type TechCategory =
  | "language"
  | "runtime"
  | "web_framework"
  | "frontend_framework"
  | "api_style"
  | "orm"
  | "database_driver"
  | "datastore"
  | "auth"
  | "validation"
  | "templating"
  | "queue"
  | "cloud_sdk"
  | "container"
  | "orchestration"
  | "ci"
  | "iac"
  | "test_framework"
  | "package_manager"
  | "build_tool";
export type TechConfidence = "strong" | "declared" | "used";
export type TechEvidenceKind =
  | "manifest_dependency"
  | "lockfile"
  | "file_present"
  | "entry_point"
  | "import"
  | "marker"
  | "config_file"
  | "language";
export type MapNodeKind =
  | "module"
  | "group"
  | "external_service"
  | "datastore"
  | "client"
  | "app"
  | "package";
/** Layer of a map node, top to bottom (`architecture_map.v2`, § 35.3). */
export type MapLayer =
  | "client"
  | "entry"
  | "service"
  | "shared"
  | "data_access"
  | "datastore"
  | "external";
export type MapEdgeKind = "import" | "call" | "uses_service" | "uses_datastore" | "serves";
export type ProfileWaitingFor = "project_not_ready" | "first_scan" | "no_scan";

// --- LLM setup --------------------------------------------------------------------------------

/** Source of each parameter of a model. */
export interface ParamSources {
  context_tokens: ParamSource;
  supports_tools: ParamSource;
  supports_json_schema: ParamSource;
  supports_sampling_params: ParamSource;
  supports_seed: ParamSource;
  prices: ParamSource;
}

/** Fixed product text in both UI languages. */
export interface LocalizedText {
  en: string;
  cs: string;
}

/** What a group needs from a model (§ 30.6). */
export interface RoleNeeds {
  tools: boolean;
  min_context_tokens: number;
  min_output_tokens: number;
  preferred_tiers: ModelTier[];
  decision_engine_allowed: boolean;
  optional: boolean;
}

/** Fixed description of one agent group (§ 30.6). */
export interface AgentRole {
  agent_group: AgentGroup;
  title: LocalizedText;
  summary: LocalizedText;
  needs: RoleNeeds;
}

/** Micro-USD per million tokens; `null` = unknown. */
export interface ModelPrices {
  input: number | null;
  output: number | null;
  cache_read: number | null;
  cache_write: number | null;
}

export interface CatalogueMatch {
  entry: string;
  family: string;
  tier: ModelTier;
  open_weights: boolean;
  price_as_of: string | null;
}

/** One model of a provider's list (`display_name` is provider text). */
export interface ProviderModel {
  model_name: string;
  display_name: string | null;
  context_tokens: number | null;
  max_output_tokens: number | null;
  supports_tools: boolean | null;
  supports_json_schema: boolean | null;
  prices: ModelPrices | null;
  /** The prices an import would set (provider, else catalogue); `null` when unknown (§ 33.10). */
  effective_prices: ModelPrices | null;
  /** `openrouter` or `catalogue`; `null` with `effective_prices`. */
  price_source: PriceSource | null;
  /** `YYYY-MM-DD` of catalogue prices (only with `price_source = catalogue`). */
  price_as_of: string | null;
  catalogue: CatalogueMatch | null;
  imported_model_id: Uuid | null;
  suggested_for: AgentGroup[];
}

export interface ProviderModelsQuery {
  connector_id: Uuid;
  search?: string | null;
  suggested_only?: boolean;
  offset?: number | null;
  limit?: number | null;
}

export interface ProviderModelList {
  connector_id: Uuid;
  status: ModelListStatus;
  error: ModelListError | null;
  fetched_at: Timestamp | null;
  total: number;
  truncated: boolean;
  models: ProviderModel[];
}

export interface ImportModelItem {
  model_name: string;
  enabled?: boolean | null;
}

export interface ImportModelsParams {
  connector_id: Uuid;
  models: ImportModelItem[];
  /** Default: `true` for an Ollama connector, `false` otherwise (§ 34.11). */
  self_hosted_zero_price?: boolean | null;
}

export interface ImportSkipped {
  model_name: string;
  reason: ImportSkipReason;
}

export interface ImportModelsResult {
  imported: LlmModel[];
  skipped: ImportSkipped[];
  /** Imported models queued for automatic evaluation (§ 34.12). */
  evaluation_queued: number;
}

export interface ProbeCheck {
  check: string;
  passed: boolean;
}

export interface ProbeResult {
  model_id: Uuid;
  agent_group: AgentGroup;
  task_id: string;
  outcome: ProbeOutcome;
  /** Always 0 for `not_run` (not a measurement). */
  score: number;
  /** `not_run` only: why the call produced no model answer. */
  error_class: LlmErrorClass | null;
  latency_ms: number | null;
  cost_micros: number;
  checks: ProbeCheck[];
}

/** One model's progress and outcome in a probe run (§ 33.5), decided by the server. */
export interface ProbeModelSummary {
  model_id: Uuid;
  state: ProbeModelState;
  /** Result rows planned for this model (one per group and task). */
  planned_tasks: number;
  ran_tasks: number;
  not_run_tasks: number;
  skipped_tasks: number;
  error_class: LlmErrorClass | null;
  http_status: number | null;
  /** Sanitised provider message (admin-only data). Plain text. */
  error_message: string | null;
}

export interface ModelAptitude {
  model_id: Uuid;
  agent_group: AgentGroup;
  score: number;
  tasks: number;
  passed: number;
  median_latency_ms: number | null;
  cost_micros: number;
  run_id: Uuid;
  measured_at: Timestamp;
}

export interface ProbeRun {
  id: Uuid;
  status: ProbeRunStatus;
  origin: ProbeOrigin;
  depth: EvaluationDepth;
  model_ids: Uuid[];
  groups: AgentGroup[];
  probe_version: number;
  /** Version of the decision task set when the run measured decision ability (§ 34.14). */
  decision_version: number | null;
  cost_ceiling_micros: number;
  cost_spent_micros: number;
  cost_reserved_micros: number;
  tokens_in: number;
  tokens_out: number;
  cost_incomplete: boolean;
  partial_reasons: string[];
  error: string | null;
  cancel_requested: boolean;
  requested_by: UserRef | null;
  created_at: Timestamp;
  started_at: Timestamp | null;
  finished_at: Timestamp | null;
  results: ProbeResult[];
  /** Only models with at least one task that ran. */
  aptitude: ModelAptitude[];
  /** One entry per model of `model_ids`, in that order. */
  models: ProbeModelSummary[];
}

/** The facts a candidate was ranked on (§ 30.8). */
export interface CandidateFacts {
  tier: ModelTier | null;
  tier_source: TierSource | null;
  family: string | null;
  price_input: number | null;
  price_output: number | null;
  context_tokens: number;
  max_output_tokens: number | null;
  supports_tools: boolean;
  supports_json_schema: boolean;
  aptitude: number | null;
  /** Score of the thorough evaluation for this agent (§ 38). */
  suitability: number | null;
  median_latency_ms: number | null;
}

export interface ProposalCandidate {
  model: ModelRef;
  rank: number | null;
  rule_score: number;
  referee_permille: number | null;
  excluded: ExclusionReason | null;
  reasons: ProposalReason[];
  facts: CandidateFacts;
}

/** One seat of a group in a proposal (§ 34.13). */
export interface ProposedSeat {
  role: ModelRole;
  model: ModelRef;
  headline: SeatReason;
  reasons: ProposalReason[];
  score: number;
}

export interface GroupProposal {
  agent_group: AgentGroup;
  primary: ProposedSeat | null;
  /** At most two, in order. */
  backups: ProposedSeat[];
  candidates: ProposalCandidate[];
  warnings: ProposalWarning[];
  /** The proposal is better than the current assignment of this group (§ 34.13). */
  better: boolean;
}

/** `llm_assignment.get` / `.propose` (§ 34.13; was `LlmSetupProposal`). */
export interface AssignmentProposal {
  id: Uuid;
  status: ProposalStatus;
  origin: ProposalOrigin;
  method: RankMethod;
  method_applied: RankMethod | null;
  referee_model: ModelRef | null;
  rank_rule_version: number;
  catalogue_version: string;
  cost_ceiling_micros: number;
  cost_spent_micros: number;
  error: string | null;
  /** Ranked by the retired wizard (content `llm_setup_proposal.v1`): read only. */
  legacy: boolean;
  groups: GroupProposal[];
  better_groups: AgentGroup[];
  requested_by: UserRef | null;
  created_at: Timestamp;
  finished_at: Timestamp | null;
  applied_by: UserRef | null;
  applied_at: Timestamp | null;
}

export interface ProposeAssignmentParams {
  use_referee?: boolean;
  groups?: AgentGroup[];
}

export interface AssignmentGetParams {
  proposal_id?: Uuid | null;
}

/** `proposal = null` when no proposal exists and none was named. */
export interface AssignmentGetResult {
  proposal: AssignmentProposal | null;
}

export interface ApplyAssignmentGroup {
  agent_group: AgentGroup;
  primary_model_id: Uuid;
  backup_model_ids?: Uuid[];
}

export interface ApplyAssignmentParams {
  proposal_id: Uuid;
  groups: ApplyAssignmentGroup[];
}

export interface DiscardAssignmentParams {
  proposal_id: Uuid;
}

/** Why a model left a place of the global assignment: it is out for good (§ 34.29). */
export type RemovalReason =
  | "provider_disabled"
  | "provider_deleted"
  | "model_deleted"
  | "insufficient_credit"
  | "auth"
  | "model_not_found";
/** The place a removed model had in its group. */
export type AssignmentPlace = "primary" | "backup_1" | "backup_2" | "ensemble";

/** A place of the global assignment (or the global decision model) that lost its model and that
 * no person has written since (§ 34.29.2). Names are snapshots; ids are `null` once deleted;
 * `removed_by = null`: removed by the system. */
export interface AssignmentRemoval {
  id: Uuid;
  agent_group: AgentGroup;
  place: AssignmentPlace;
  model_id: Uuid | null;
  model_name: string;
  connector_id: Uuid | null;
  connector_name: string;
  reason: RemovalReason;
  removed_at: Timestamp;
  removed_by: UserRef | null;
}

/** `llm_assignment.removals`: the open removals, newest first, at most 200. */
export interface AssignmentRemovals {
  removals: AssignmentRemoval[];
}

/** What a model works on (§ 37). */
export type LlmWork = "scan" | "evaluation" | "profile" | "proposal";

/** One model at one kind of work; scan and project are `null` when the caller may not read them. */
export interface LlmActivityModel {
  model_id: Uuid;
  model_name: string;
  provider_name: string;
  provider_max_models: number | null;
  work: LlmWork;
  agent_group: AgentGroup;
  scan_id: Uuid | null;
  scan_kind: ScanKind | null;
  project_id: Uuid | null;
  project_name: string | null;
  since: Timestamp;
  active_calls: number;
  waiting_calls: number;
  done: number | null;
  total: number | null;
}

/** A scan or an evaluation that waits for a limited provider. */
export interface LlmActivityQueued {
  work: LlmWork;
  model_name: string | null;
  scan_id: Uuid | null;
  scan_kind: ScanKind | null;
  project_id: Uuid | null;
  project_name: string | null;
  waits_for: LlmWaitsFor;
  since: Timestamp;
}

/** `llm_activity.get`. */
export interface LlmActivity {
  models: LlmActivityModel[];
  queue: LlmActivityQueued[];
}

/** Models per evaluation state (§ 34.12); `missing` = enabled, priced and never evaluated. */
export interface EvaluationCounts {
  none: number;
  waiting_for_price: number;
  queued: number;
  running: number;
  evaluated: number;
  not_evaluated: number;
  outdated: number;
  missing: number;
}

/** The decision model of the instance (§ 34.14); every field `null` when none is set. */
export interface DecisionModelSummary {
  model: ModelRef | null;
  decision_source: DecisionSource | null;
  health: ModelHealth | null;
  evaluation: ModelEvaluation | null;
  warning: DecisionModelWarning | null;
}

/** `llm_settings.get` (§ 34.12; was `LlmSetupState`). */
export interface LlmSettings {
  auto_evaluate: boolean;
  evaluation_ceiling_micros: number;
  /** Default ceiling and number of cases of a thorough evaluation (§ 38). */
  deep_evaluation_ceiling_micros: number;
  deep_evaluation_cases: number;
  ceiling_min_micros: number;
  ceiling_max_micros: number;
  roles: AgentRole[];
  catalogue_version: string;
  probe_version: number;
  decision_probe_version: number;
  rank_rule_version: number;
  counts: EvaluationCounts;
  evaluation_spent_30d_micros: number;
  better_proposal_id: Uuid | null;
  decision_model: DecisionModelSummary;
  configured_groups: AgentGroup[];
  updated_by: UserRef | null;
  updated_at: Timestamp;
}

export interface UpdateLlmSettingsParams {
  auto_evaluate?: boolean | null;
  evaluation_ceiling_micros?: number | null;
}

export interface EvaluateModelsParams {
  model_ids: Uuid[];
  ceiling_micros?: number | null;
  /** Default `quick`. */
  depth?: EvaluationDepth | null;
}

export interface EvaluateRefusal {
  model_id: Uuid;
  reason: EvaluateRefusalReason;
}

export interface EvaluateModelsResult {
  queued: Uuid[];
  refused: EvaluateRefusal[];
}

export interface EvaluateMissingResult {
  queued: number;
  ceiling_total_micros: number;
}

export interface EvaluationCancelParams {
  model_id: Uuid;
}

/** `model_id = null` (or absent) clears the decision model. */
export interface SetDecisionModelParams {
  model_id?: Uuid | null;
}

// --- project profile --------------------------------------------------------------------------

export interface TechEvidence {
  kind: TechEvidenceKind;
  path: string | null;
  detail: string | null;
}

export interface Technology {
  id: string;
  name: string;
  category: TechCategory;
  confidence: TechConfidence;
  version: string | null;
  evidence: TechEvidence[];
}

export interface LanguageStat {
  language: string;
  files: number;
  lines: number;
}

export interface KindCount {
  kind: string;
  count: number;
}

export interface ProfileStats {
  files: number;
  units: number;
  lines: number;
  languages: LanguageStat[];
  entry_points: number;
  entry_points_by_kind: KindCount[];
  sinks_by_kind: KindCount[];
  test_files: number;
  vendored_files: number;
  generated_files: number;
  library_mode: boolean;
  manifests_missing: boolean;
}

export interface MapNode {
  id: string;
  kind: MapNodeKind;
  label: string;
  path: string | null;
  parent: string | null;
  language: string | null;
  files: number;
  units: number;
  entry_points: number;
  sinks: number;
  tech: string[];
  /** `architecture_map.v2` (§ 35.3); `null` in v1 maps. */
  layer: MapLayer | null;
  /** v2: a widely used module (rule in § 35.3); its incoming edges stay in `edges`, counted in `used_by`, and the map hides them until the hub or the other end is selected. */
  hub: boolean;
  /** v2: modules that use this node; 0 in v1 maps. */
  used_by: number;
}

/** v2 (§ 35.3): one edge per pair; `kinds` every kind seen, `both_ways` mutual dependency. */
export interface MapEdge {
  from: string;
  to: string;
  kind: MapEdgeKind;
  weight: number;
  kinds: MapEdgeKind[];
  both_ways: boolean;
}

export interface MapRoute {
  node: string;
  kind: string;
  method: string | null;
  route: string | null;
  framework: string | null;
}

export interface MapOmitted {
  nodes: number;
  edges: number;
  routes: number;
}

/** `architecture_map.v1` (§ 31.6). */
export interface ArchitectureMap {
  version: number;
  collapsed: boolean;
  nodes: MapNode[];
  edges: MapEdge[];
  routes: MapRoute[];
  omitted: MapOmitted;
}

export interface ModuleDescription {
  node_id: string;
  name: string;
  description: string;
}

export interface FocusArea {
  title: string;
  reason: string;
  node_ids: string[];
  classes: AgentClass[];
  priority: number;
}

/** `profile_model.v1` (§ 31.8): model output, text only. */
export interface ProfileModelLayer {
  summary: string;
  modules: ModuleDescription[];
  focus_areas: FocusArea[];
  model_name: string;
  generated_at: Timestamp;
  stale: boolean;
  partial: boolean;
}

export interface ProfileRunInfo {
  id: Uuid;
  status: ProfileRunStatus;
  trigger: ProfileRunTrigger;
  model_name: string | null;
  cost_ceiling_micros: number;
  cost_spent_micros: number;
  tokens_in: number;
  tokens_out: number;
  cost_incomplete: boolean;
  partial_reasons: string[];
  created_at: Timestamp;
  finished_at: Timestamp | null;
}

export interface ProjectProfile {
  id: Uuid;
  project_id: Uuid;
  version_no: number;
  commit_sha: string;
  source_scan_id: Uuid | null;
  detector_version: number;
  technologies: Technology[];
  stats: ProfileStats;
  architecture_map: ArchitectureMap;
  model_status: ProfileModelStatus;
  model_layer: ProfileModelLayer | null;
  last_run: ProfileRunInfo | null;
  next_model_run_after: Timestamp | null;
  effective_ceiling_micros: number;
  created_at: Timestamp;
}

export interface ProfileResponse {
  profile: ProjectProfile | null;
  waiting_for: ProfileWaitingFor | null;
}

export interface ProfileGetParams {
  project_id: Uuid;
  version_id?: Uuid | null;
}

export interface ProfileVersionSummary {
  id: Uuid;
  version_no: number;
  commit_sha: string;
  model_status: ProfileModelStatus;
  technologies: number;
  created_at: Timestamp;
}

export interface RefreshProfileParams {
  project_id: Uuid;
  model_layer?: boolean | null;
}
