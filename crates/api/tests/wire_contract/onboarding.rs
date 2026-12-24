//! Examples for the LLM settings (evaluation, assignment, decision model) and the project
//! profile (`docs/design/stage2.md` § 30, § 31, § 34): one fully populated value per DTO; see the parent module.

use super::*;

fn text() -> LocalizedText {
    LocalizedText {
        en: "x".into(),
        cs: "x".into(),
    }
}
pub(super) fn ex_scan_llm_wait() -> ScanLlmWait {
    ScanLlmWait {
        waits_for: LlmWaitsFor::Scan,
        project_id: Some(id(9)),
        since: ts(),
    }
}
fn ex_llm_activity_model() -> LlmActivityModel {
    LlmActivityModel {
        model_id: id(9),
        model_name: "x".into(),
        provider_name: "x".into(),
        provider_max_models: Some(1),
        work: LlmWork::Scan,
        agent_group: AgentGroup::Critic,
        scan_id: Some(id(9)),
        scan_kind: Some(ScanKind::Quick),
        project_id: Some(id(9)),
        project_name: Some("x".into()),
        since: ts(),
        active_calls: 1,
        waiting_calls: 1,
        done: Some(1),
        total: Some(1),
    }
}
fn ex_llm_activity_queued() -> LlmActivityQueued {
    LlmActivityQueued {
        work: LlmWork::Scan,
        model_name: Some("x".into()),
        scan_id: Some(id(9)),
        scan_kind: Some(ScanKind::Quick),
        project_id: Some(id(9)),
        project_name: Some("x".into()),
        waits_for: LlmWaitsFor::Scan,
        since: ts(),
    }
}
fn ex_llm_activity() -> LlmActivity {
    LlmActivity {
        models: vec![ex_llm_activity_model()],
        queue: vec![ex_llm_activity_queued()],
    }
}
fn ex_role_needs() -> RoleNeeds {
    RoleNeeds {
        tools: true,
        min_context_tokens: 1,
        min_output_tokens: 1,
        preferred_tiers: vec![ModelTier::Strong],
        decision_engine_allowed: true,
        optional: true,
    }
}
fn ex_agent_role() -> AgentRole {
    AgentRole {
        agent_group: AgentGroup::Critic,
        title: text(),
        summary: text(),
        needs: ex_role_needs(),
    }
}
fn ex_model_prices() -> ModelPrices {
    ModelPrices {
        input: Some(1),
        output: Some(1),
        cache_read: Some(1),
        cache_write: Some(1),
    }
}
fn ex_catalogue_match() -> CatalogueMatch {
    CatalogueMatch {
        entry: "x".into(),
        family: "x".into(),
        tier: ModelTier::Efficient,
        open_weights: true,
        price_as_of: Some("2026-12-01".into()),
    }
}
fn ex_provider_model() -> ProviderModel {
    ProviderModel {
        model_name: "x".into(),
        display_name: Some("x".into()),
        context_tokens: Some(1),
        max_output_tokens: Some(1),
        supports_tools: Some(true),
        supports_json_schema: Some(true),
        prices: Some(ex_model_prices()),
        effective_prices: Some(ex_model_prices()),
        price_source: Some(PriceSource::Catalogue),
        price_as_of: Some("2026-12-01".into()),
        catalogue: Some(ex_catalogue_match()),
        imported_model_id: Some(id(9)),
        suggested_for: vec![AgentGroup::Hunters],
    }
}
fn ex_provider_models_query() -> ProviderModelsQuery {
    ProviderModelsQuery {
        connector_id: id(9),
        search: Some("x".into()),
        suggested_only: true,
        offset: Some(0),
        limit: Some(1),
    }
}
fn ex_provider_model_list() -> ProviderModelList {
    ProviderModelList {
        connector_id: id(9),
        status: ModelListStatus::Failed,
        error: Some(ModelListError::Timeout),
        fetched_at: Some(ts()),
        total: 1,
        truncated: true,
        models: vec![ex_provider_model()],
    }
}
fn ex_import_model_item() -> ImportModelItem {
    ImportModelItem {
        model_name: "x".into(),
        enabled: Some(true),
    }
}
fn ex_import_models_params() -> ImportModelsParams {
    ImportModelsParams {
        connector_id: id(9),
        models: vec![ex_import_model_item()],
        self_hosted_zero_price: Some(true),
    }
}
fn ex_import_skipped() -> ImportSkipped {
    ImportSkipped {
        model_name: "x".into(),
        reason: ImportSkipReason::AlreadyImported,
    }
}
fn ex_import_models_result() -> ImportModelsResult {
    ImportModelsResult {
        imported: vec![stage2::ex_llm_model()],
        skipped: vec![ex_import_skipped()],
        evaluation_queued: 1,
    }
}
fn ex_probe_check() -> ProbeCheck {
    ProbeCheck {
        check: "x".into(),
        passed: true,
    }
}
fn ex_probe_result() -> ProbeResult {
    ProbeResult {
        model_id: id(9),
        agent_group: AgentGroup::Critic,
        task_id: "x".into(),
        outcome: ProbeOutcome::NotRun,
        score: 1,
        error_class: Some(LlmErrorClass::InsufficientCredit),
        latency_ms: Some(1),
        cost_micros: 1,
        checks: vec![ex_probe_check()],
    }
}
fn ex_model_aptitude() -> ModelAptitude {
    ModelAptitude {
        model_id: id(9),
        agent_group: AgentGroup::Critic,
        score: 1,
        tasks: 1,
        passed: 1,
        median_latency_ms: Some(1),
        cost_micros: 1,
        run_id: id(9),
        measured_at: ts(),
    }
}
fn ex_probe_run() -> ProbeRun {
    ProbeRun {
        id: id(9),
        status: ProbeRunStatus::Partial,
        origin: ProbeOrigin::Auto,
        depth: EvaluationDepth::Quick,
        model_ids: vec![id(9)],
        groups: vec![AgentGroup::Critic],
        probe_version: 1,
        decision_version: Some(1),
        cost_ceiling_micros: 1,
        cost_spent_micros: 1,
        cost_reserved_micros: 1,
        tokens_in: 1,
        tokens_out: 1,
        cost_incomplete: true,
        partial_reasons: vec!["budget_exhausted".into()],
        error: Some("x".into()),
        cancel_requested: true,
        requested_by: Some(user_ref()),
        created_at: ts(),
        started_at: Some(ts()),
        finished_at: Some(ts()),
        results: vec![ex_probe_result()],
        aptitude: vec![ex_model_aptitude()],
        models: vec![ex_probe_model_summary()],
    }
}
fn ex_probe_model_summary() -> ProbeModelSummary {
    ProbeModelSummary {
        model_id: id(9),
        state: ProbeModelState::Refused,
        planned_tasks: 1,
        ran_tasks: 1,
        not_run_tasks: 1,
        skipped_tasks: 1,
        error_class: Some(LlmErrorClass::InsufficientCredit),
        http_status: Some(402),
        error_message: Some("x".into()),
    }
}
fn ex_candidate_facts() -> CandidateFacts {
    CandidateFacts {
        tier: Some(ModelTier::Strong),
        tier_source: Some(TierSource::Estimate),
        family: Some("x".into()),
        price_input: Some(1),
        price_output: Some(1),
        context_tokens: 1,
        max_output_tokens: Some(1),
        supports_tools: true,
        supports_json_schema: true,
        aptitude: Some(1),
        suitability: Some(1),
        median_latency_ms: Some(1),
    }
}
fn ex_proposal_candidate() -> ProposalCandidate {
    ProposalCandidate {
        model: stage2::ex_model_ref(),
        rank: Some(1),
        rule_score: 1,
        referee_permille: Some(1),
        excluded: Some(ExclusionReason::NoTools),
        reasons: vec![ProposalReason::TierFits],
        facts: ex_candidate_facts(),
    }
}
fn ex_proposed_seat() -> ProposedSeat {
    ProposedSeat {
        role: ModelRole::Backup1,
        model: stage2::ex_model_ref(),
        headline: SeatReason::OtherProvider,
        reasons: vec![ProposalReason::OtherProviderBackup],
        score: 1,
    }
}
fn ex_group_proposal() -> GroupProposal {
    GroupProposal {
        agent_group: AgentGroup::Critic,
        primary: Some(ex_proposed_seat()),
        backups: vec![ex_proposed_seat()],
        candidates: vec![ex_proposal_candidate()],
        warnings: vec![ProposalWarning::OneBackup],
        better: true,
    }
}
fn ex_assignment_proposal() -> AssignmentProposal {
    AssignmentProposal {
        id: id(9),
        status: ProposalStatus::Ready,
        origin: ProposalOrigin::Auto,
        method: RankMethod::Referee,
        method_applied: Some(RankMethod::Rule),
        referee_model: Some(stage2::ex_model_ref()),
        rank_rule_version: 2,
        catalogue_version: "2026-12-20".into(),
        cost_ceiling_micros: 1,
        cost_spent_micros: 1,
        error: Some("x".into()),
        legacy: true,
        groups: vec![ex_group_proposal()],
        better_groups: vec![AgentGroup::Critic],
        requested_by: Some(user_ref()),
        created_at: ts(),
        finished_at: Some(ts()),
        applied_by: Some(user_ref()),
        applied_at: Some(ts()),
    }
}
fn ex_propose_assignment_params() -> ProposeAssignmentParams {
    ProposeAssignmentParams {
        use_referee: true,
        groups: vec![AgentGroup::Critic],
    }
}
fn ex_assignment_get_params() -> AssignmentGetParams {
    AssignmentGetParams {
        proposal_id: Some(id(9)),
    }
}
fn ex_assignment_get_result() -> AssignmentGetResult {
    AssignmentGetResult {
        proposal: Some(ex_assignment_proposal()),
    }
}
fn ex_apply_assignment_group() -> ApplyAssignmentGroup {
    ApplyAssignmentGroup {
        agent_group: AgentGroup::Critic,
        primary_model_id: id(9),
        backup_model_ids: vec![id(8)],
    }
}
fn ex_apply_assignment_params() -> ApplyAssignmentParams {
    ApplyAssignmentParams {
        proposal_id: id(9),
        groups: vec![ex_apply_assignment_group()],
    }
}
fn ex_discard_assignment_params() -> DiscardAssignmentParams {
    DiscardAssignmentParams { proposal_id: id(9) }
}
fn ex_assignment_removal() -> AssignmentRemoval {
    AssignmentRemoval {
        id: id(9),
        agent_group: AgentGroup::Hunters,
        place: AssignmentPlace::Backup1,
        model_id: Some(id(9)),
        model_name: "x".into(),
        connector_id: Some(id(9)),
        connector_name: "x".into(),
        reason: RemovalReason::InsufficientCredit,
        removed_at: ts(),
        removed_by: Some(user_ref()),
    }
}
fn ex_assignment_removals() -> AssignmentRemovals {
    AssignmentRemovals {
        removals: vec![ex_assignment_removal()],
    }
}
fn ex_evaluation_counts() -> EvaluationCounts {
    EvaluationCounts {
        none: 1,
        waiting_for_price: 1,
        queued: 1,
        running: 1,
        evaluated: 1,
        not_evaluated: 1,
        outdated: 1,
        missing: 1,
    }
}
fn ex_decision_model_summary() -> DecisionModelSummary {
    DecisionModelSummary {
        model: Some(stage2::ex_model_ref()),
        decision_source: Some(DecisionSource::Catalogue),
        health: Some(stage2::ex_model_health()),
        evaluation: Some(stage2::ex_model_evaluation()),
        warning: Some(DecisionModelWarning::NotADecisionModel),
    }
}
fn ex_llm_settings() -> LlmSettings {
    LlmSettings {
        auto_evaluate: true,
        evaluation_ceiling_micros: 500_000,
        deep_evaluation_ceiling_micros: 2_000_000,
        deep_evaluation_cases: 25,
        ceiling_min_micros: 50_000,
        ceiling_max_micros: 5_000_000,
        roles: vec![ex_agent_role()],
        catalogue_version: "2026-12-20".into(),
        probe_version: 1,
        decision_probe_version: 1,
        rank_rule_version: 2,
        counts: ex_evaluation_counts(),
        evaluation_spent_30d_micros: 1,
        better_proposal_id: Some(id(9)),
        decision_model: ex_decision_model_summary(),
        configured_groups: vec![AgentGroup::Critic],
        updated_by: Some(user_ref()),
        updated_at: ts(),
    }
}
fn ex_update_llm_settings_params() -> UpdateLlmSettingsParams {
    UpdateLlmSettingsParams {
        auto_evaluate: Some(false),
        evaluation_ceiling_micros: Some(500_000),
    }
}
fn ex_evaluate_models_params() -> EvaluateModelsParams {
    EvaluateModelsParams {
        model_ids: vec![id(9)],
        ceiling_micros: Some(500_000),
        depth: Some(EvaluationDepth::Deep),
    }
}
fn ex_evaluate_refusal() -> EvaluateRefusal {
    EvaluateRefusal {
        model_id: id(9),
        reason: EvaluateRefusalReason::Unpriced,
    }
}
fn ex_evaluate_models_result() -> EvaluateModelsResult {
    EvaluateModelsResult {
        queued: vec![id(9)],
        refused: vec![ex_evaluate_refusal()],
    }
}
fn ex_evaluate_missing_result() -> EvaluateMissingResult {
    EvaluateMissingResult {
        queued: 1,
        ceiling_total_micros: 1,
    }
}
fn ex_evaluation_cancel_params() -> EvaluationCancelParams {
    EvaluationCancelParams { model_id: id(9) }
}
fn ex_set_decision_model_params() -> SetDecisionModelParams {
    SetDecisionModelParams {
        model_id: Some(id(9)),
    }
}

// --- profile ----------------------------------------------------------------------------------

fn ex_tech_evidence() -> TechEvidence {
    TechEvidence {
        kind: TechEvidenceKind::ManifestDependency,
        path: Some("x".into()),
        detail: Some("x".into()),
    }
}
fn ex_technology() -> Technology {
    Technology {
        id: "x".into(),
        name: "x".into(),
        category: TechCategory::WebFramework,
        confidence: TechConfidence::Strong,
        version: Some("x".into()),
        evidence: vec![ex_tech_evidence()],
    }
}
fn ex_language_stat() -> LanguageStat {
    LanguageStat {
        language: "x".into(),
        files: 1,
        lines: 1,
    }
}
fn ex_kind_count() -> KindCount {
    KindCount {
        kind: "x".into(),
        count: 1,
    }
}
fn ex_profile_stats() -> ProfileStats {
    ProfileStats {
        files: 1,
        units: 1,
        lines: 1,
        languages: vec![ex_language_stat()],
        entry_points: 1,
        entry_points_by_kind: vec![ex_kind_count()],
        sinks_by_kind: vec![ex_kind_count()],
        test_files: 1,
        vendored_files: 1,
        generated_files: 1,
        library_mode: true,
        manifests_missing: true,
    }
}
fn ex_map_node() -> MapNode {
    MapNode {
        id: "x".into(),
        kind: MapNodeKind::Module,
        label: "x".into(),
        path: Some("x".into()),
        parent: Some("x".into()),
        language: Some("x".into()),
        files: 1,
        units: 1,
        entry_points: 1,
        sinks: 1,
        tech: vec!["x".into()],
        layer: Some(MapLayer::Service),
        hub: true,
        used_by: 1,
    }
}
fn ex_map_edge() -> MapEdge {
    MapEdge {
        from: "x".into(),
        to: "x".into(),
        kind: MapEdgeKind::Import,
        weight: 1,
        kinds: vec![MapEdgeKind::Import],
        both_ways: true,
    }
}
fn ex_map_route() -> MapRoute {
    MapRoute {
        node: "x".into(),
        kind: "x".into(),
        method: Some("x".into()),
        route: Some("x".into()),
        framework: Some("x".into()),
    }
}
fn ex_map_omitted() -> MapOmitted {
    MapOmitted {
        nodes: 1,
        edges: 1,
        routes: 1,
    }
}
fn ex_architecture_map() -> ArchitectureMap {
    ArchitectureMap {
        version: 1,
        collapsed: true,
        nodes: vec![ex_map_node()],
        edges: vec![ex_map_edge()],
        routes: vec![ex_map_route()],
        omitted: ex_map_omitted(),
    }
}
fn ex_module_description() -> ModuleDescription {
    ModuleDescription {
        node_id: "x".into(),
        name: "x".into(),
        description: "x".into(),
    }
}
fn ex_focus_area() -> FocusArea {
    FocusArea {
        title: "x".into(),
        reason: "x".into(),
        node_ids: vec!["x".into()],
        classes: vec![AgentClass::Injection],
        priority: 1,
    }
}
fn ex_profile_model_layer() -> ProfileModelLayer {
    ProfileModelLayer {
        summary: "x".into(),
        modules: vec![ex_module_description()],
        focus_areas: vec![ex_focus_area()],
        model_name: "x".into(),
        generated_at: ts(),
        stale: true,
        partial: true,
    }
}
fn ex_profile_run_info() -> ProfileRunInfo {
    ProfileRunInfo {
        id: id(9),
        status: ProfileRunStatus::Completed,
        trigger: ProfileRunTrigger::Auto,
        model_name: Some("x".into()),
        cost_ceiling_micros: 1,
        cost_spent_micros: 1,
        tokens_in: 1,
        tokens_out: 1,
        cost_incomplete: true,
        partial_reasons: vec!["budget_exhausted".into()],
        created_at: ts(),
        finished_at: Some(ts()),
    }
}
fn ex_project_profile() -> ProjectProfile {
    ProjectProfile {
        id: id(9),
        project_id: id(9),
        version_no: 1,
        commit_sha: "x".into(),
        source_scan_id: Some(id(9)),
        detector_version: 1,
        technologies: vec![ex_technology()],
        stats: ex_profile_stats(),
        architecture_map: ex_architecture_map(),
        model_status: ProfileModelStatus::Complete,
        model_layer: Some(ex_profile_model_layer()),
        last_run: Some(ex_profile_run_info()),
        next_model_run_after: Some(ts()),
        effective_ceiling_micros: 1,
        created_at: ts(),
    }
}
fn ex_profile_response() -> ProfileResponse {
    ProfileResponse {
        profile: Some(ex_project_profile()),
        waiting_for: Some(ProfileWaitingFor::FirstScan),
    }
}
fn ex_profile_get_params() -> ProfileGetParams {
    ProfileGetParams {
        project_id: id(9),
        version_id: Some(id(9)),
    }
}
fn ex_profile_version_summary() -> ProfileVersionSummary {
    ProfileVersionSummary {
        id: id(9),
        version_no: 1,
        commit_sha: "x".into(),
        model_status: ProfileModelStatus::Partial,
        technologies: 1,
        created_at: ts(),
    }
}
fn ex_refresh_profile_params() -> RefreshProfileParams {
    RefreshProfileParams {
        project_id: id(9),
        model_layer: Some(true),
    }
}

pub(super) fn enums() -> BTreeMap<String, Vec<Value>> {
    let mut all = BTreeMap::new();
    all.extend(enum_values!(ParamSource {
        Manual,
        Provider,
        Catalogue,
        Estimate,
        Default
    }));
    all.extend(enum_values!(ModelTier {
        Frontier,
        Strong,
        Efficient,
        Small,
        Decision
    }));
    all.extend(enum_values!(TierSource {
        Catalogue,
        Estimate,
        Manual
    }));
    all.extend(enum_values!(ModelListStatus { Never, Ok, Failed }));
    all.extend(enum_values!(ModelListError {
        BlockedByNetworkPolicy,
        Timeout,
        Unavailable,
        RateLimited,
        Unauthorised,
        NotFound,
        Rejected,
        Malformed,
        Error
    }));
    all.extend(enum_values!(ProbeRunStatus {
        Queued,
        Running,
        Completed,
        Partial,
        Failed,
        Cancelled
    }));
    all.extend(enum_values!(ProbeOutcome {
        Passed,
        Failed,
        SchemaInvalid,
        Refused,
        Error,
        NotRun,
        SkippedBudget,
        SkippedCapability,
        Cancelled
    }));
    all.extend(enum_values!(ProbeModelState {
        Waiting,
        InProgress,
        Measured,
        Refused,
        NotRun,
        SkippedBudget,
        Cancelled
    }));
    all.extend(enum_values!(ProposalStatus {
        Queued,
        Running,
        Ready,
        Failed,
        Applied,
        Superseded,
        Cancelled
    }));
    all.extend(enum_values!(RemovalReason {
        ProviderDisabled,
        ProviderDeleted,
        ModelDeleted,
        InsufficientCredit,
        Auth,
        ModelNotFound
    }));
    all.extend(enum_values!(LlmWork {
        Scan,
        Evaluation,
        Profile,
        Proposal
    }));
    all.extend(enum_values!(LlmWaitsFor { Scan, Evaluation }));
    all.extend(enum_values!(AssignmentPlace {
        Primary,
        Backup1,
        Backup2,
        Ensemble
    }));
    all.extend(enum_values!(ProbeOrigin { Manual, Auto }));
    all.extend(enum_values!(ProposalOrigin { Admin, Auto }));
    all.extend(enum_values!(RankMethod { Rule, Referee }));
    all.extend(enum_values!(SeatReason {
        BestScore,
        OtherProvider,
        NextBest,
        HandPicked
    }));
    all.extend(enum_values!(DecisionModelWarning { NotADecisionModel }));
    all.extend(enum_values!(EvaluateRefusalReason {
        Unpriced,
        Disabled,
        AlreadyQueued,
        Running,
        DecisionModel
    }));
    all.extend(enum_values!(ExclusionReason {
        Disabled,
        ConnectorDisabled,
        Unpriced,
        NoTools,
        ContextTooSmall,
        OutputTooSmall,
        DecisionEngineOnly,
        ProbeSchemaFailed,
        OutOfRotation
    }));
    all.extend(enum_values!(ProposalReason {
        ProbeScoreHigh,
        ProbeScoreLow,
        NotProbed,
        TierFits,
        TierBelowNeed,
        TierAboveNeed,
        TierEstimated,
        Cheap,
        Expensive,
        LargeContext,
        Fast,
        Slow,
        DifferentFamilyFromHunters,
        OtherProviderBackup,
        RefereeFit,
        RefereeNoFit,
        RefereeUnanswered,
        ProbeNotRun,
        OutSoftNow,
        ThoroughScore,
        QuickScoreOnly
    }));
    all.extend(enum_values!(ProposalWarning {
        NoCandidate,
        OneBackup,
        NoBackup,
        BackupsSameProvider,
        SameFamilyAsHunters,
        UnpricedIgnored,
        RefereeFailedRuleUsed,
        NothingProbed
    }));
    all.extend(enum_values!(ImportSkipReason {
        AlreadyImported,
        NotListed,
        Invalid
    }));
    all.extend(enum_values!(ProfileModelStatus {
        None,
        Queued,
        Running,
        Complete,
        Partial,
        Failed,
        SkippedNoModel,
        SkippedZeroBudget,
        DeferredDailyLimit,
        Cancelled
    }));
    all.extend(enum_values!(ProfileRunStatus {
        Queued,
        Running,
        Completed,
        Partial,
        Failed,
        Cancelled
    }));
    all.extend(enum_values!(ProfileRunTrigger { Auto, Manual }));
    all.extend(enum_values!(TechCategory {
        Language,
        Runtime,
        WebFramework,
        FrontendFramework,
        ApiStyle,
        Orm,
        DatabaseDriver,
        Datastore,
        Auth,
        Validation,
        Templating,
        Queue,
        CloudSdk,
        Container,
        Orchestration,
        Ci,
        Iac,
        TestFramework,
        PackageManager,
        BuildTool
    }));
    all.extend(enum_values!(TechConfidence {
        Strong,
        Declared,
        Used
    }));
    all.extend(enum_values!(TechEvidenceKind {
        ManifestDependency,
        Lockfile,
        FilePresent,
        EntryPoint,
        Import,
        Marker,
        ConfigFile,
        Language
    }));
    all.extend(enum_values!(MapNodeKind {
        Module,
        Group,
        ExternalService,
        Datastore,
        Client,
        App,
        Package
    }));
    all.extend(enum_values!(MapLayer {
        Client,
        Entry,
        Service,
        Shared,
        DataAccess,
        Datastore,
        External
    }));
    all.extend(enum_values!(MapEdgeKind {
        Import,
        Call,
        UsesService,
        UsesDatastore,
        Serves
    }));
    all.extend(enum_values!(ProfileWaitingFor {
        ProjectNotReady,
        FirstScan,
        NoScan
    }));
    all
}

pub(super) fn add_types(c: &mut Contract) {
    use Dir::{Request as Rq, Response as Rs};
    c.add("ParamSources", Rs, ParamSources::default());
    c.add("LocalizedText", Rs, text());
    c.add("RoleNeeds", Rs, ex_role_needs());
    c.add("AgentRole", Rs, ex_agent_role());
    c.add("ModelPrices", Rs, ex_model_prices());
    c.add("CatalogueMatch", Rs, ex_catalogue_match());
    c.add("ProviderModel", Rs, ex_provider_model());
    c.add("ProviderModelsQuery", Rq, ex_provider_models_query());
    c.add("ProviderModelList", Rs, ex_provider_model_list());
    c.add("ImportModelItem", Rq, ex_import_model_item());
    c.add("ImportModelsParams", Rq, ex_import_models_params());
    c.add("ImportSkipped", Rs, ex_import_skipped());
    c.add("ImportModelsResult", Rs, ex_import_models_result());
    c.add("ProbeCheck", Rs, ex_probe_check());
    c.add("ProbeResult", Rs, ex_probe_result());
    c.add("ModelAptitude", Rs, ex_model_aptitude());
    c.add("ProbeRun", Rs, ex_probe_run());
    c.add("ProbeModelSummary", Rs, ex_probe_model_summary());
    c.add("CandidateFacts", Rs, ex_candidate_facts());
    c.add("ProposalCandidate", Rs, ex_proposal_candidate());
    c.add("ProposedSeat", Rs, ex_proposed_seat());
    c.add("GroupProposal", Rs, ex_group_proposal());
    c.add("AssignmentProposal", Rs, ex_assignment_proposal());
    c.add(
        "ProposeAssignmentParams",
        Rq,
        ex_propose_assignment_params(),
    );
    c.add("AssignmentGetParams", Rq, ex_assignment_get_params());
    c.add("AssignmentGetResult", Rs, ex_assignment_get_result());
    c.add("ApplyAssignmentGroup", Rq, ex_apply_assignment_group());
    c.add("ApplyAssignmentParams", Rq, ex_apply_assignment_params());
    c.add(
        "DiscardAssignmentParams",
        Rq,
        ex_discard_assignment_params(),
    );
    c.add("AssignmentRemoval", Rs, ex_assignment_removal());
    c.add("AssignmentRemovals", Rs, ex_assignment_removals());
    c.add("LlmActivityModel", Rs, ex_llm_activity_model());
    c.add("LlmActivityQueued", Rs, ex_llm_activity_queued());
    c.add("LlmActivity", Rs, ex_llm_activity());
    c.add("ScanLlmWait", Rs, ex_scan_llm_wait());
    c.add("EvaluationCounts", Rs, ex_evaluation_counts());
    c.add("DecisionModelSummary", Rs, ex_decision_model_summary());
    c.add("LlmSettings", Rs, ex_llm_settings());
    c.add(
        "UpdateLlmSettingsParams",
        Rq,
        ex_update_llm_settings_params(),
    );
    c.add("EvaluateModelsParams", Rq, ex_evaluate_models_params());
    c.add("EvaluateRefusal", Rs, ex_evaluate_refusal());
    c.add("EvaluateModelsResult", Rs, ex_evaluate_models_result());
    c.add("EvaluateMissingResult", Rs, ex_evaluate_missing_result());
    c.add("EvaluationCancelParams", Rq, ex_evaluation_cancel_params());
    c.add("SetDecisionModelParams", Rq, ex_set_decision_model_params());
    c.add("TechEvidence", Rs, ex_tech_evidence());
    c.add("Technology", Rs, ex_technology());
    c.add("LanguageStat", Rs, ex_language_stat());
    c.add("KindCount", Rs, ex_kind_count());
    c.add("ProfileStats", Rs, ex_profile_stats());
    c.add("MapNode", Rs, ex_map_node());
    c.add("MapEdge", Rs, ex_map_edge());
    c.add("MapRoute", Rs, ex_map_route());
    c.add("MapOmitted", Rs, ex_map_omitted());
    c.add("ArchitectureMap", Rs, ex_architecture_map());
    c.add("ModuleDescription", Rs, ex_module_description());
    c.add("FocusArea", Rs, ex_focus_area());
    c.add("ProfileModelLayer", Rs, ex_profile_model_layer());
    c.add("ProfileRunInfo", Rs, ex_profile_run_info());
    c.add("ProjectProfile", Rs, ex_project_profile());
    c.add("ProfileResponse", Rs, ex_profile_response());
    c.add("ProfileGetParams", Rq, ex_profile_get_params());
    c.add("ProfileVersionSummary", Rs, ex_profile_version_summary());
    c.add("RefreshProfileParams", Rq, ex_refresh_profile_params());
}
