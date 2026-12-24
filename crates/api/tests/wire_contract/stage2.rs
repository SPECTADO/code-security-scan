//! Stage-2 examples for the wire contract (one fully populated value per DTO; see the parent module).

use super::*;

pub(super) fn ex_llm_connector() -> LlmConnector {
    LlmConnector {
        id: id(9),
        name: "x".into(),
        kind: LlmConnectorKind::OpenaiCompat,
        base_url: "x".into(),
        key_hint: Some("x".into()),
        allow_private_network: true,
        systemone_path: Some("x".into()),
        anthropic_version: Some("x".into()),
        timeout_secs: 1,
        max_concurrency: 1,
        max_models: Some(1),
        last_test_status: ConnectorTestStatus::Untested,
        last_test_details: Some(json!({"k": 1})),
        last_tested_at: Some(ts()),
        enabled: true,
        model_count: 1,
        last_failure: Some(ex_llm_call_failure()),
        failure_cleared_at: Some(ts()),
        health: ex_connector_health(),
        created_by: Some(user_ref()),
        created_at: ts(),
        updated_at: ts(),
    }
}
pub(super) fn ex_connector_health() -> ConnectorHealth {
    ConnectorHealth {
        state: HealthState::OutHard,
        out_count: 1,
        reason_class: Some(LlmErrorClass::InsufficientCredit),
        reason_http_status: Some(402),
        reason_message: Some("x".into()),
        out_since: Some(ts()),
        out_until: Some(ts()),
        back_via: Some(HealthBackVia::Admin),
        back_at: Some(ts()),
        back_by: Some(user_ref()),
    }
}
pub(super) fn ex_model_health() -> ModelHealth {
    ModelHealth {
        state: HealthState::OutSoft,
        cause: Some(HealthCause::Model),
        soft_failures: 1,
        out_count: 1,
        reason_class: Some(LlmErrorClass::RateLimited),
        reason_http_status: Some(429),
        reason_message: Some("x".into()),
        out_since: Some(ts()),
        out_until: Some(ts()),
        back_via: Some(HealthBackVia::Trial),
        back_at: Some(ts()),
        back_by: Some(user_ref()),
    }
}
pub(super) fn ex_group_evaluation() -> GroupEvaluation {
    GroupEvaluation {
        agent_group: AgentGroup::Critic,
        aptitude: 1,
        median_latency_ms: Some(1),
    }
}
pub(super) fn ex_group_suitability() -> GroupSuitability {
    GroupSuitability {
        agent_group: AgentGroup::Critic,
        score: Some(1),
        gap: Some(SuitabilityGap::NoTools),
        warnings: vec![SuitabilityWarning::ContextTooSmall],
        cases: 1,
        answered: 1,
        missed: 1,
        false_alarms: 1,
        median_latency_ms: Some(1),
    }
}
pub(super) fn ex_model_suitability() -> ModelSuitability {
    ModelSuitability {
        run_id: id(9),
        measured_at: ts(),
        outdated: true,
        groups: vec![ex_group_suitability()],
    }
}
pub(super) fn ex_model_evaluation() -> ModelEvaluation {
    ModelEvaluation {
        status: EvaluationStatus::NotEvaluated,
        reason: Some(EvaluationReason::ProviderRefused),
        error_class: Some(LlmErrorClass::InsufficientCredit),
        waiting_for_provider: true,
        waiting_for_scan: Some("x".into()),
        score: Some(1),
        groups: vec![ex_group_evaluation()],
        suitability: Some(ex_model_suitability()),
        depth: Some(EvaluationDepth::Quick),
        run_id: Some(id(9)),
        version: Some(1),
        decision_version: Some(1),
        evaluated_at: Some(ts()),
        requested_at: Some(ts()),
        ceiling_micros: Some(500_000),
    }
}
pub(super) fn ex_model_switch() -> ModelSwitch {
    ModelSwitch {
        at: ts(),
        agent_group: AgentGroup::Hunters,
        kind: ModelSwitchKind::Switched,
        from_model_id: Some(id(9)),
        from_model_name: Some("x".into()),
        from_role: Some(ModelRole::Primary),
        to_model_id: Some(id(8)),
        to_model_name: Some("x".into()),
        to_role: Some(ModelRole::Backup1),
        error_class: Some(LlmErrorClass::RateLimited),
        http_status: Some(429),
        cause: Some(HealthCause::Model),
        out_until: Some(ts()),
    }
}
pub(super) fn ex_llm_call_failure() -> LlmCallFailure {
    LlmCallFailure {
        error_class: LlmErrorClass::InsufficientCredit,
        http_status: Some(402),
        model_name: "x".into(),
        message: Some("x".into()),
        at: ts(),
    }
}
pub(super) fn ex_create_llm_connector_request() -> CreateLlmConnectorRequest {
    CreateLlmConnectorRequest {
        name: "x".into(),
        kind: LlmConnectorKind::OpenaiCompat,
        base_url: "x".into(),
        key: Some("x".into()),
        allow_private_network: true,
        systemone_path: Some("x".into()),
        anthropic_version: Some("x".into()),
        timeout_secs: Some(1),
        max_concurrency: Some(1),
        max_models: Some(Some(1)),
        enabled: true,
    }
}
pub(super) fn ex_update_llm_connector_request() -> UpdateLlmConnectorRequest {
    UpdateLlmConnectorRequest {
        name: Some("x".into()),
        kind: Some(LlmConnectorKind::OpenaiCompat),
        base_url: Some("x".into()),
        key: Some(Some("x".into())),
        allow_private_network: Some(true),
        systemone_path: Some(Some("x".into())),
        anthropic_version: Some(Some("x".into())),
        timeout_secs: Some(1),
        max_concurrency: Some(1),
        max_models: Some(Some(1)),
        enabled: Some(true),
    }
}
pub(super) fn ex_update_llm_connector_params() -> UpdateLlmConnectorParams {
    UpdateLlmConnectorParams {
        id: id(9),
        patch: ex_update_llm_connector_request(),
    }
}
pub(super) fn ex_job_accepted() -> JobAccepted {
    JobAccepted { job_id: id(9) }
}
pub(super) fn ex_llm_model() -> LlmModel {
    LlmModel {
        id: id(9),
        connector_id: id(9),
        model_name: "x".into(),
        display_name: "x".into(),
        context_tokens: 1,
        supports_tools: true,
        supports_json_schema: true,
        supports_sampling_params: true,
        supports_seed: true,
        price_input: Some(1),
        price_output: Some(1),
        price_cache_read: Some(1),
        price_cache_write: Some(1),
        price_source: PriceSource::Manual,
        price_updated_at: Some(ts()),
        price_as_of: Some("2026-12-01".into()),
        param_sources: ParamSources::default(),
        catalogue_entry: Some("x".into()),
        catalogue_version: Some("x".into()),
        family: Some("x".into()),
        tier: Some(ModelTier::Strong),
        tier_source: Some(TierSource::Catalogue),
        enabled: true,
        weights_digest: Some("x".into()),
        marked_decision: true,
        decision_source: Some(DecisionSource::Manual),
        health: ex_model_health(),
        evaluation: ex_model_evaluation(),
        created_at: ts(),
        updated_at: ts(),
    }
}
pub(super) fn ex_llm_model_list_query() -> LlmModelListQuery {
    LlmModelListQuery {
        connector_id: id(9),
    }
}
pub(super) fn ex_connector_id_params() -> ConnectorIdParams {
    ConnectorIdParams {
        connector_id: id(9),
    }
}
pub(super) fn ex_create_llm_model_request() -> CreateLlmModelRequest {
    CreateLlmModelRequest {
        connector_id: id(9),
        model_name: "x".into(),
        display_name: Some("x".into()),
        context_tokens: 1,
        supports_tools: true,
        supports_json_schema: true,
        supports_sampling_params: true,
        supports_seed: true,
        price_input: Some(1),
        price_output: Some(1),
        price_cache_read: Some(1),
        price_cache_write: Some(1),
        enabled: true,
        weights_digest: Some("x".into()),
    }
}
pub(super) fn ex_update_llm_model_request() -> UpdateLlmModelRequest {
    UpdateLlmModelRequest {
        display_name: Some("x".into()),
        context_tokens: Some(1),
        supports_tools: Some(true),
        supports_json_schema: Some(true),
        supports_sampling_params: Some(true),
        supports_seed: Some(true),
        price_input: Some(Some(1)),
        price_output: Some(Some(1)),
        price_cache_read: Some(Some(1)),
        price_cache_write: Some(Some(1)),
        enabled: Some(true),
        weights_digest: Some(Some("x".into())),
        marked_decision: Some(true),
    }
}
pub(super) fn ex_update_llm_model_params() -> UpdateLlmModelParams {
    UpdateLlmModelParams {
        id: id(9),
        patch: ex_update_llm_model_request(),
    }
}
pub(super) fn ex_model_ref() -> ModelRef {
    ModelRef {
        id: id(9),
        connector_id: id(9),
        connector_name: "x".into(),
        model_name: "x".into(),
        display_name: "x".into(),
        usable: true,
    }
}
pub(super) fn ex_agent_group_config() -> AgentGroupConfig {
    AgentGroupConfig {
        id: id(9),
        project_id: Some(id(9)),
        agent_group: AgentGroup::Mapping,
        primary: ex_model_ref(),
        backups: vec![ex_model_ref()],
        ensemble_models: vec![ex_model_ref()],
        max_iterations: 1,
        decision_engine: Some(DecisionEngine::Systemone),
        updated_by: Some(user_ref()),
        updated_at: ts(),
    }
}
pub(super) fn ex_resolved_agent_group() -> ResolvedAgentGroup {
    ResolvedAgentGroup {
        agent_group: AgentGroup::Mapping,
        source: "x".into(),
        config: Some(ex_agent_group_config()),
        problems: vec!["x".into()],
    }
}
pub(super) fn ex_agent_configs_query() -> AgentConfigsQuery {
    AgentConfigsQuery {
        project_id: Some(id(9)),
    }
}
pub(super) fn ex_agent_configs_response() -> AgentConfigsResponse {
    AgentConfigsResponse {
        global: vec![ex_agent_group_config()],
        project_overrides: vec![ex_agent_group_config()],
        resolved: vec![ex_resolved_agent_group()],
    }
}
pub(super) fn ex_put_agent_config_params() -> PutAgentConfigParams {
    PutAgentConfigParams {
        project_id: Some(id(9)),
        agent_group: AgentGroup::Mapping,
        primary_model_id: id(9),
        backup_model_ids: vec![id(8)],
        ensemble_models: vec![id(9)],
        max_iterations: Some(1),
        decision_engine: Some(DecisionEngine::Systemone),
    }
}
pub(super) fn ex_delete_agent_override_params() -> DeleteAgentOverrideParams {
    DeleteAgentOverrideParams {
        project_id: id(9),
        agent_group: AgentGroup::Mapping,
    }
}
pub(super) fn ex_scan_settings() -> ScanSettings {
    ScanSettings {
        cost_ceiling_micros: 1,
        token_ceiling: Some(1),
        wall_clock_limit_secs: 1,
        critic_reserve_pct: 1,
        reverify_ceiling_micros: 1,
        isolated_tests_default: true,
        egress_hosts: vec!["x".into()],
        llm_debug_log_days: 1,
        carry_over_first: true,
        decision_mode_default: DecisionMode::Off,
        manual_scans_per_day: 1,
        reverify_per_day: 1,
        tools_only_scans_per_day: 1,
        profile_ceiling_micros: 1,
        targeted_cost_ceiling_micros: Some(1),
        auto_first_scan: true,
        updated_by: Some(user_ref()),
        updated_at: ts(),
    }
}
pub(super) fn ex_update_scan_settings_request() -> UpdateScanSettingsRequest {
    UpdateScanSettingsRequest {
        cost_ceiling_micros: Some(1),
        token_ceiling: Some(Some(1)),
        wall_clock_limit_secs: Some(1),
        critic_reserve_pct: Some(1),
        reverify_ceiling_micros: Some(1),
        isolated_tests_default: Some(true),
        egress_hosts: Some(vec!["x".into()]),
        llm_debug_log_days: Some(1),
        carry_over_first: Some(true),
        decision_mode_default: Some(DecisionMode::Off),
        manual_scans_per_day: Some(1),
        reverify_per_day: Some(1),
        tools_only_scans_per_day: Some(1),
        profile_ceiling_micros: Some(1),
        targeted_cost_ceiling_micros: Some(Some(1)),
        auto_first_scan: Some(true),
    }
}
pub(super) fn ex_project_scan_config_admin() -> ProjectScanConfigAdmin {
    ProjectScanConfigAdmin {
        install_command: Some("x".into()),
        build_command: Some("x".into()),
        extra_egress_hosts: vec!["x".into()],
    }
}
pub(super) fn ex_effective_scan_config() -> EffectiveScanConfig {
    EffectiveScanConfig {
        branch: "x".into(),
        cost_ceiling_micros: 1,
        token_ceiling: Some(1),
        wall_clock_limit_secs: 1,
        isolated_tests: true,
        decision_mode: DecisionMode::Off,
        manual_scans_per_day: 1,
        reverify_per_day: 1,
        tools_only_scans_per_day: 1,
        profile_ceiling_micros: 1,
        targeted_cost_ceiling_micros: 1,
    }
}
pub(super) fn ex_project_scan_config() -> ProjectScanConfig {
    ProjectScanConfig {
        project_id: id(9),
        branch: Some("x".into()),
        cost_ceiling_micros: Some(1),
        token_ceiling: Some(1),
        wall_clock_limit_secs: Some(1),
        isolated_tests: Some(true),
        decision_mode: ProjectDecisionMode::Inherit,
        install_mode: CommandMode::Auto,
        build_mode: CommandMode::Auto,
        ignore_install_scripts: true,
        deprioritised_paths: vec!["x".into()],
        manual_scans_per_day: Some(1),
        reverify_per_day: Some(1),
        tools_only_scans_per_day: Some(1),
        profile_ceiling_micros: Some(1),
        targeted_cost_ceiling_micros: Some(1),
        submodules: SubmoduleMode::List,
        admin: Some(ex_project_scan_config_admin()),
        effective: ex_effective_scan_config(),
        decision_gate_passed: true,
        updated_by: Some(user_ref()),
        updated_at: Some(ts()),
    }
}
pub(super) fn ex_update_project_scan_config_request() -> UpdateProjectScanConfigRequest {
    UpdateProjectScanConfigRequest {
        branch: Some(Some("x".into())),
        cost_ceiling_micros: Some(Some(1)),
        token_ceiling: Some(Some(1)),
        wall_clock_limit_secs: Some(Some(1)),
        isolated_tests: Some(Some(true)),
        decision_mode: Some(ProjectDecisionMode::Inherit),
        install_mode: Some(CommandMode::Auto),
        install_command: Some(Some("x".into())),
        build_mode: Some(CommandMode::Auto),
        build_command: Some(Some("x".into())),
        ignore_install_scripts: Some(true),
        extra_egress_hosts: Some(vec!["x".into()]),
        deprioritised_paths: Some(vec!["x".into()]),
        manual_scans_per_day: Some(Some(1)),
        reverify_per_day: Some(Some(1)),
        tools_only_scans_per_day: Some(Some(1)),
        profile_ceiling_micros: Some(Some(1)),
        targeted_cost_ceiling_micros: Some(Some(1)),
        submodules: Some(SubmoduleMode::FetchGithub),
    }
}
pub(super) fn ex_update_project_scan_config_params() -> UpdateProjectScanConfigParams {
    UpdateProjectScanConfigParams {
        project_id: id(9),
        patch: ex_update_project_scan_config_request(),
    }
}
pub(super) fn ex_project_registry() -> ProjectRegistry {
    ProjectRegistry {
        id: id(9),
        project_id: id(9),
        kind: RegistryKind::Npm,
        url: "x".into(),
        scope: Some("x".into()),
        token_hint: Some("x".into()),
        updated_by: Some(user_ref()),
        updated_at: ts(),
    }
}
pub(super) fn ex_put_registry_params() -> PutRegistryParams {
    PutRegistryParams {
        project_id: id(9),
        id: Some(id(9)),
        kind: RegistryKind::Npm,
        url: "x".into(),
        scope: Some("x".into()),
        token: Some(Some("x".into())),
    }
}
pub(super) fn ex_scan_submodule() -> ScanSubmodule {
    ScanSubmodule {
        path: "x".into(),
        url_host: Some("x".into()),
        repo: Some("x".into()),
        commit_sha: Some("x".into()),
        status: SubmoduleStatus::Fetched,
    }
}
pub(super) fn ex_scan_schedule() -> ScanSchedule {
    ScanSchedule {
        id: id(9),
        project_id: id(9),
        cron: "x".into(),
        time_zone: "x".into(),
        branch: Some("x".into()),
        kind: ScanKind::Quick,
        enabled: true,
        next_run_at: Some(ts()),
        last_run_at: Some(ts()),
        last_scan_id: Some(id(9)),
        next_runs: vec![ts()],
        created_by: Some(user_ref()),
        created_at: ts(),
        updated_at: ts(),
    }
}
pub(super) fn ex_put_schedule_params() -> PutScheduleParams {
    PutScheduleParams {
        project_id: id(9),
        id: Some(id(9)),
        cron: "x".into(),
        time_zone: Some("x".into()),
        branch: Some("x".into()),
        kind: Some(ScanKind::Quick),
        enabled: true,
    }
}
pub(super) fn ex_scan_budget() -> ScanBudget {
    ScanBudget {
        cost_ceiling_micros: 1,
        token_ceiling: Some(1),
        cost_spent_micros: 1,
        cost_reserved_micros: 1,
        tokens_in: 1,
        tokens_out: 1,
        cost_incomplete: true,
    }
}
pub(super) fn ex_scan_list_item() -> ScanListItem {
    ScanListItem {
        id: id(9),
        project_id: id(9),
        kind: ScanKind::Full,
        trigger: ScanTrigger::Manual,
        requested_by: Some(user_ref()),
        branch: "x".into(),
        commit_sha: Some("x".into()),
        status: ScanStatus::Queued,
        phase: ScanPhase::Queued,
        partial_reasons: vec![PartialReason::BudgetExhausted],
        budget: ex_scan_budget(),
        findings_delta: Some(json!({"k": 1})),
        threat_model_unapproved: true,
        continues_scan_id: Some(id(9)),
        continued_by_scan_id: Some(id(9)),
        continuation: Some(ex_scan_continuation()),
        created_at: ts(),
        started_at: Some(ts()),
        finished_at: Some(ts()),
    }
}
pub(super) fn ex_scan_continuation() -> ScanContinuation {
    ScanContinuation {
        scan_id: id(9),
        kind: ScanKind::Full,
        available: false,
        reason: Some(ScanContinueReason::NoUsableModels),
        group: Some(AgentGroup::Critic),
        retry_after_seconds: Some(1),
        used_today: 1,
        daily_cap: Some(1),
        continuable_until: Some(ts()),
    }
}
pub(super) fn ex_scan_chain_link() -> ScanChainLink {
    ScanChainLink {
        id: id(9),
        status: ScanStatus::Partial,
        partial_reasons: vec![PartialReason::BudgetExhausted],
        created_at: ts(),
        finished_at: Some(ts()),
    }
}
pub(super) fn ex_scan_chain_totals() -> ScanChainTotals {
    ScanChainTotals {
        cost_spent_micros: 1,
        cost_incomplete: true,
        tokens_in: 1,
        tokens_out: 1,
        llm_calls: 1,
        duration_seconds: 1,
        findings_new: 1,
    }
}
pub(super) fn ex_scan_chain() -> ScanChain {
    ScanChain {
        root_scan_id: id(9),
        links: vec![ex_scan_chain_link()],
        totals: ex_scan_chain_totals(),
    }
}
pub(super) fn ex_scan_phase_info() -> ScanPhaseInfo {
    ScanPhaseInfo {
        phase: ScanPhase::Queued,
        status: PhaseStatus::Pending,
        started_at: Some(ts()),
        finished_at: Some(ts()),
        detail: json!({"k": 1}),
    }
}
pub(super) fn ex_scan() -> Scan {
    Scan {
        id: id(9),
        project_id: id(9),
        kind: ScanKind::Full,
        target_finding_id: Some(id(9)),
        trigger: ScanTrigger::Manual,
        requested_by: Some(user_ref()),
        schedule_id: Some(id(9)),
        branch: "x".into(),
        commit_sha: Some("x".into()),
        status: ScanStatus::Queued,
        phase: ScanPhase::Queued,
        partial_reasons: vec![PartialReason::BudgetExhausted],
        error: Some("x".into()),
        error_code: Some(ScanErrorCode::RepositoryNotPublic),
        cancel_requested_at: Some(ts()),
        cancel_requested_by: Some(user_ref()),
        budget: ex_scan_budget(),
        phases: vec![ex_scan_phase_info()],
        submodules: vec![ex_scan_submodule()],
        threat_model_version_id: Some(id(9)),
        threat_model_unapproved: true,
        config_snapshot: json!({"k": 1}),
        estimate: Some(json!({"k": 1})),
        summary: Some(json!({"k": 1})),
        llm_refusals: vec![ex_llm_refusal()],
        model_switches: vec![ex_model_switch()],
        llm_wait: Some(super::onboarding::ex_scan_llm_wait()),
        continues_scan_id: Some(id(9)),
        continued_by_scan_id: Some(id(9)),
        chain: Some(ex_scan_chain()),
        continuation: Some(ex_scan_continuation()),
        created_at: ts(),
        started_at: Some(ts()),
        finished_at: Some(ts()),
    }
}
pub(super) fn ex_scan_list_query() -> ScanListQuery {
    ScanListQuery {
        project_id: id(9),
        status: Some(ScanStatus::Queued),
        before: Some(ts()),
        limit: Some(1),
    }
}
pub(super) fn ex_scan_list_response() -> ScanListResponse {
    ScanListResponse {
        items: vec![ex_scan_list_item()],
        next_before: Some(ts()),
    }
}
pub(super) fn ex_start_scan_params() -> StartScanParams {
    StartScanParams {
        project_id: id(9),
        kind: Some(ScanKind::Quick),
    }
}
pub(super) fn ex_scan_coverage_query() -> ScanCoverageQuery {
    ScanCoverageQuery {
        scan_id: id(9),
        path_prefix: Some("x".into()),
        gaps_only: true,
        page: Some(1),
        per_page: Some(1),
    }
}
pub(super) fn ex_coverage_node() -> CoverageNode {
    CoverageNode {
        path: "x".into(),
        kind: "x".into(),
        units: 1,
        units_complete: 1,
        gaps: 1,
        reasons: vec![CoverageReason::Budget],
        tier: Some(1),
    }
}
pub(super) fn ex_scan_coverage_response() -> ScanCoverageResponse {
    ScanCoverageResponse {
        items: vec![ex_coverage_node()],
        page: 1,
        per_page: 1,
        total: 1,
        submodules: vec!["x".into()],
        parse_failures: vec!["x".into()],
    }
}
pub(super) fn ex_scan_items_query() -> ScanItemsQuery {
    ScanItemsQuery {
        scan_id: id(9),
        statuses: vec![CandidateStatus::Rejected],
        page: Some(1),
        per_page: Some(1),
    }
}
pub(super) fn ex_candidate() -> Candidate {
    Candidate {
        id: id(9),
        scan_id: id(9),
        agent_class: AgentClass::Injection,
        cwe: "x".into(),
        title: "x".into(),
        file_path: "x".into(),
        symbol: Some("x".into()),
        start_line: Some(1),
        end_line: Some(1),
        claim: "x".into(),
        status: CandidateStatus::Pending,
        finding_id: Some(id(9)),
        created_at: ts(),
    }
}
pub(super) fn ex_analyser_hits_query() -> AnalyserHitsQuery {
    AnalyserHitsQuery {
        scan_id: id(9),
        tool: Some(AnalyserTool::Semgrep),
        disposition: Some(HitDisposition::Pending),
        page: Some(1),
        per_page: Some(1),
    }
}
pub(super) fn ex_analyser_hit_info() -> AnalyserHitInfo {
    AnalyserHitInfo {
        id: 1,
        tool: AnalyserTool::Semgrep,
        rule_id: "x".into(),
        file_path: "x".into(),
        start_line: Some(1),
        end_line: Some(1),
        tool_severity: Some("x".into()),
        message: "x".into(),
        cwe: vec!["x".into()],
        package: Some("x".into()),
        package_version: Some("x".into()),
        advisory_id: Some("x".into()),
        disposition: HitDisposition::Pending,
    }
}
pub(super) fn ex_usage_row() -> UsageRow {
    UsageRow {
        agent_group: AgentGroup::Mapping,
        model_name: "x".into(),
        role: UsageRole::Backup1,
        tasks: 1,
        calls: 1,
        input_tokens: 1,
        output_tokens: 1,
        cost_micros: 1,
        failed_calls: 1,
    }
}
pub(super) fn ex_call_failure_row() -> CallFailureRow {
    CallFailureRow {
        agent_group: AgentGroup::Hunters,
        model_name: "x".into(),
        error_class: Some(LlmErrorClass::InsufficientCredit),
        http_status: Some(402),
        calls: 1,
        last_at: ts(),
        message: Some("x".into()),
    }
}
pub(super) fn ex_llm_refusal() -> LlmRefusal {
    LlmRefusal {
        connector_id: id(9),
        model_id: Some(id(9)),
        model_name: Some("x".into()),
        error_class: LlmErrorClass::ModelNotFound,
    }
}
pub(super) fn ex_scan_usage() -> ScanUsage {
    ScanUsage {
        scan_id: id(9),
        rows: vec![ex_usage_row()],
        budget: ex_scan_budget(),
        failures: vec![ex_call_failure_row()],
    }
}
pub(super) fn ex_llm_calls_query() -> LlmCallsQuery {
    LlmCallsQuery {
        scan_id: id(9),
        before_id: Some(1),
        limit: Some(1),
    }
}
pub(super) fn ex_llm_call_info() -> LlmCallInfo {
    LlmCallInfo {
        id: 1,
        task_id: Some(id(9)),
        agent_group: AgentGroup::Mapping,
        model_name: "x".into(),
        prompt_id: "x".into(),
        prompt_version: "x".into(),
        attempt: 1,
        outcome: LlmCallOutcome::Ok,
        error_class: Some(LlmErrorClass::Auth),
        http_status: Some(401),
        error_message: Some("x".into()),
        input_tokens: Some(1),
        output_tokens: Some(1),
        cost_micros: 1,
        cost_source: CostSource::Computed,
        temperature_applied: true,
        seed_applied: true,
        latency_ms: 1,
        has_payload: true,
        chain_position: Some(1),
        trial: true,
        created_at: ts(),
    }
}
pub(super) fn ex_llm_calls_response() -> LlmCallsResponse {
    LlmCallsResponse {
        items: vec![ex_llm_call_info()],
        next_before_id: Some(1),
    }
}
pub(super) fn ex_llm_payload_params() -> LlmPayloadParams {
    LlmPayloadParams { call_id: 1 }
}
pub(super) fn ex_llm_payload() -> LlmPayload {
    LlmPayload {
        call_id: 1,
        request: Some(json!({"k": 1})),
        response: Some(json!({"k": 1})),
        expires_at: ts(),
    }
}
pub(super) fn ex_fact_reachability() -> FactReachability {
    FactReachability {
        value: Reachability::Network,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_attack_complexity() -> FactAttackComplexity {
    FactAttackComplexity {
        value: AttackComplexity::Low,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_attack_requirements() -> FactAttackRequirements {
    FactAttackRequirements {
        value: AttackRequirements::None,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_privileges_required() -> FactPrivilegesRequired {
    FactPrivilegesRequired {
        value: PrivilegesRequired::None,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_user_interaction() -> FactUserInteraction {
    FactUserInteraction {
        value: UserInteraction::None,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_impact() -> FactImpact {
    FactImpact {
        value: ImpactLevel::None,
        reason: "x".into(),
    }
}
pub(super) fn ex_fact_sensitive_data() -> FactSensitiveData {
    FactSensitiveData {
        value: SensitiveData::None,
        reason: "x".into(),
        asset_id: Some("x".into()),
    }
}
pub(super) fn ex_finding_facts() -> FindingFacts {
    FindingFacts {
        reachability: ex_fact_reachability(),
        attack_complexity: ex_fact_attack_complexity(),
        attack_requirements: ex_fact_attack_requirements(),
        privileges_required: ex_fact_privileges_required(),
        user_interaction: ex_fact_user_interaction(),
        confidentiality: ex_fact_impact(),
        integrity: ex_fact_impact(),
        availability: ex_fact_impact(),
        subsequent_confidentiality: ex_fact_impact(),
        subsequent_integrity: ex_fact_impact(),
        subsequent_availability: ex_fact_impact(),
        sensitive_data: ex_fact_sensitive_data(),
    }
}
pub(super) fn ex_path_step() -> PathStep {
    PathStep {
        file: "x".into(),
        line: Some(1),
        note: "x".into(),
    }
}
pub(super) fn ex_path_break() -> PathBreak {
    PathBreak {
        file: "x".into(),
        line: Some(1),
        why: "x".into(),
    }
}
pub(super) fn ex_exploit_path() -> ExploitPath {
    ExploitPath {
        entry_point: Some("x".into()),
        steps: vec![ex_path_step()],
        sink: Some(ex_path_step()),
        attacker_control: AttackerControl::Full,
        path_broken_at: Some(ex_path_break()),
    }
}
pub(super) fn ex_finding_evidence() -> FindingEvidence {
    FindingEvidence {
        id: id(9),
        role: EvidenceRole::Source,
        file_path: Some("x".into()),
        start_line: Some(1),
        end_line: Some(1),
        commit_sha: Some("x".into()),
        excerpt: "x".into(),
        note: Some("x".into()),
        position: 1,
    }
}
pub(super) fn ex_protecting_control() -> ProtectingControl {
    ProtectingControl {
        id: id(9),
        kind: ControlKind::InputValidation,
        file_path: Some("x".into()),
        symbol: Some("x".into()),
        description: "x".into(),
        status: ControlStatus::Present,
    }
}
pub(super) fn ex_severity_override() -> SeverityOverride {
    SeverityOverride {
        id: id(9),
        finding_id: id(9),
        proposed_severity: Severity::Info,
        reason: "x".into(),
        requested_by: Some(user_ref()),
        status: OverrideStatus::Pending,
        decided_by: Some(user_ref()),
        decided_at: Some(ts()),
        decision_note: Some("x".into()),
        created_at: ts(),
    }
}
pub(super) fn ex_finding_test_summary() -> FindingTestSummary {
    FindingTestSummary {
        framework: TestFramework::Vitest,
        last_result: Some(TestRunResult::Demonstrated),
        runs: 1,
    }
}
pub(super) fn ex_severity_estimate() -> SeverityEstimate {
    SeverityEstimate {
        tool: AnalyserTool::Trivy,
        rule_id: "x".into(),
        label: Some("x".into()),
        cvss_score: Some(1.5),
    }
}
pub(super) fn ex_severity_counts() -> SeverityCounts {
    SeverityCounts {
        critical: 1,
        high: 1,
        medium: 1,
        low: 1,
        info: 1,
        total: 5,
    }
}
pub(super) fn ex_finding_counts() -> FindingCounts {
    FindingCounts {
        project_id: id(9),
        open: ex_severity_counts(),
        protected: 1,
        needs_review: 1,
        not_model_verified: 1,
        unverified: ex_severity_counts(),
    }
}
pub(super) fn ex_scan_kind_availability() -> ScanKindAvailability {
    ScanKindAvailability {
        kind: ScanKind::ToolsOnly,
        available: false,
        reason: Some(ScanUnavailableReason::NoUsableModels),
        group: Some(AgentGroup::Critic),
        retry_after_seconds: Some(1),
        used_today: 1,
        daily_cap: Some(1),
        needs_model: true,
    }
}
pub(super) fn ex_finding_list_item() -> FindingListItem {
    FindingListItem {
        id: id(9),
        number: 1,
        title: "x".into(),
        agent_class: AgentClass::Injection,
        cwe: "x".into(),
        file_path: "x".into(),
        submodule_path: Some("x".into()),
        symbol: Some("x".into()),
        state: FindingState::New,
        is_regression: true,
        outcome: FindingOutcome::Exploitable,
        needs_review_reason: Some(NeedsReviewReason::CriticUndecided),
        level: VerificationLevel::CodeOnly,
        severity: Severity::Info,
        computed_severity: Severity::Info,
        severity_source: SeveritySource::Tool,
        counted: true,
        override_active: true,
        assignee: Some(user_ref()),
        changed_since_decision: true,
        review_date: Some("x".into()),
        threat_model_unapproved: true,
        updated_at: ts(),
    }
}
pub(super) fn ex_finding_list_query() -> FindingListQuery {
    FindingListQuery {
        project_id: id(9),
        states: vec![FindingState::New],
        outcomes: vec![FindingOutcome::Exploitable],
        severities: vec![Severity::Info],
        levels: vec![VerificationLevel::CodeOnly],
        classes: vec![AgentClass::Injection],
        regression: Some(true),
        scope: Some(FindingScope::Unverified),
        assignee_id: Some(id(9)),
        changed_since_decision: Some(true),
        review_due: Some(true),
        path_prefix: Some("x".into()),
        q: Some("x".into()),
        sort: Some(FindingSort::Severity),
        page: Some(1),
        per_page: Some(1),
    }
}
pub(super) fn ex_finding_get_params() -> FindingGetParams {
    FindingGetParams {
        id: Some(id(9)),
        project_id: Some(id(9)),
        number: Some(1),
    }
}
pub(super) fn ex_finding() -> Finding {
    Finding {
        id: id(9),
        project_id: id(9),
        number: 1,
        fingerprint: "x".into(),
        agent_class: AgentClass::Injection,
        cwe: "x".into(),
        cwe_class: "x".into(),
        title: "x".into(),
        file_path: "x".into(),
        submodule_path: Some("x".into()),
        symbol: Some("x".into()),
        start_line: Some(1),
        end_line: Some(1),
        entry_points: vec!["x".into()],
        state: FindingState::New,
        is_regression: true,
        outcome: FindingOutcome::Exploitable,
        needs_review_reason: Some(NeedsReviewReason::CriticUndecided),
        needs_review_note: Some("x".into()),
        level: VerificationLevel::CodeOnly,
        severity: Severity::Info,
        computed_severity: Severity::Info,
        severity_rule_version: 1,
        severity_source: SeveritySource::Tool,
        severity_estimate: Some(ex_severity_estimate()),
        counted: true,
        active_override: Some(ex_severity_override()),
        pending_override: Some(ex_severity_override()),
        facts: Some(ex_finding_facts()),
        cvss_vector: Some("x".into()),
        cvss_score: Some(7.5),
        exploit_path: Some(ex_exploit_path()),
        description: Some("x".into()),
        impact: Some("x".into()),
        fix_proposal: Some("x".into()),
        report_language: Some("x".into()),
        accepted_risk_reason: Some("x".into()),
        review_date: Some("x".into()),
        false_positive_reason: Some("x".into()),
        assignee: Some(user_ref()),
        changed_since_decision: true,
        evidence: vec![ex_finding_evidence()],
        controls: vec![ex_protecting_control()],
        test: Some(ex_finding_test_summary()),
        first_seen_scan_id: id(9),
        last_seen_scan_id: id(9),
        last_verified_scan_id: Some(id(9)),
        threat_model_unapproved: true,
        state_changed_by: Some(user_ref()),
        state_changed_at: ts(),
        created_at: ts(),
        updated_at: ts(),
    }
}
pub(super) fn ex_finding_history_query() -> FindingHistoryQuery {
    FindingHistoryQuery {
        id: id(9),
        before_id: Some(1),
        limit: Some(1),
    }
}
pub(super) fn ex_finding_event() -> FindingEvent {
    FindingEvent {
        id: 1,
        kind: FindingEventKind::Created,
        scan_id: Some(id(9)),
        actor_kind: EventActorKind::User,
        actor: Some(user_ref()),
        data: json!({"k": 1}),
        occurred_at: ts(),
    }
}
pub(super) fn ex_finding_history_response() -> FindingHistoryResponse {
    FindingHistoryResponse {
        items: vec![ex_finding_event()],
        next_before_id: Some(1),
    }
}
pub(super) fn ex_finding_comment() -> FindingComment {
    FindingComment {
        id: id(9),
        finding_id: id(9),
        author: Some(user_ref()),
        body: "x".into(),
        created_at: ts(),
        edited_at: Some(ts()),
    }
}
pub(super) fn ex_create_finding_comment_params() -> CreateFindingCommentParams {
    CreateFindingCommentParams {
        id: id(9),
        body: "x".into(),
    }
}
pub(super) fn ex_set_finding_state_params() -> SetFindingStateParams {
    SetFindingStateParams {
        id: id(9),
        state: FindingState::New,
        reason: Some("x".into()),
        review_date: Some("x".into()),
    }
}
pub(super) fn ex_assign_finding_params() -> AssignFindingParams {
    AssignFindingParams {
        id: id(9),
        assignee_id: Some(id(9)),
    }
}
pub(super) fn ex_resolve_review_params() -> ResolveReviewParams {
    ResolveReviewParams {
        id: id(9),
        action: ReviewAction::Confirm,
        note: Some("x".into()),
    }
}
pub(super) fn ex_reverify_params() -> ReverifyParams {
    ReverifyParams {
        id: id(9),
        note: Some("x".into()),
    }
}
pub(super) fn ex_propose_severity_params() -> ProposeSeverityParams {
    ProposeSeverityParams {
        id: id(9),
        severity: Severity::Info,
        reason: "x".into(),
    }
}
pub(super) fn ex_decide_severity_params() -> DecideSeverityParams {
    DecideSeverityParams {
        request_id: id(9),
        approve: true,
        note: Some("x".into()),
    }
}
pub(super) fn ex_finding_test_run() -> FindingTestRun {
    FindingTestRun {
        id: id(9),
        scan_id: id(9),
        purpose: TestRunPurpose::Confirm,
        result: TestRunResult::Demonstrated,
        exit_code: Some(1),
        output_tail: Some("x".into()),
        duration_ms: Some(1),
        created_at: ts(),
    }
}
pub(super) fn ex_finding_test() -> FindingTest {
    FindingTest {
        id: id(9),
        framework: TestFramework::Vitest,
        file_path: "x".into(),
        code: "x".into(),
        target_package: Some("x".into()),
        created_scan_id: id(9),
        review: json!({"k": 1}),
        created_at: ts(),
    }
}
pub(super) fn ex_finding_test_response() -> FindingTestResponse {
    FindingTestResponse {
        test: Some(ex_finding_test()),
        runs: vec![ex_finding_test_run()],
    }
}
pub(super) fn ex_tm_application() -> TmApplication {
    TmApplication {
        r#type: "x".into(),
        purpose: "x".into(),
    }
}
pub(super) fn ex_tm_asset() -> TmAsset {
    TmAsset {
        id: "x".into(),
        name: "x".into(),
        data_classes: vec!["x".into()],
        sensitivity: TmSensitivity::Sensitive,
    }
}
pub(super) fn ex_tm_trust_boundary() -> TmTrustBoundary {
    TmTrustBoundary {
        id: "x".into(),
        description: "x".into(),
    }
}
pub(super) fn ex_tm_entry_surface() -> TmEntrySurface {
    TmEntrySurface {
        id: "x".into(),
        kind: "x".into(),
        description: "x".into(),
        exposure: TmExposure::Internet,
    }
}
pub(super) fn ex_tm_role() -> TmRole {
    TmRole {
        id: "x".into(),
        name: "x".into(),
        privileged: true,
    }
}
pub(super) fn ex_tm_attacker_profile() -> TmAttackerProfile {
    TmAttackerProfile {
        id: "x".into(),
        position: "x".into(),
        capabilities: vec!["x".into()],
        cannot: vec!["x".into()],
        entry_via: vec!["x".into()],
    }
}
pub(super) fn ex_tm_security_control() -> TmSecurityControl {
    TmSecurityControl {
        id: "x".into(),
        kind: "x".into(),
        description: "x".into(),
        r#where: "x".into(),
    }
}
pub(super) fn ex_tm_not_a_vulnerability() -> TmNotAVulnerability {
    TmNotAVulnerability {
        id: "x".into(),
        statement: "x".into(),
        scope: "x".into(),
    }
}
pub(super) fn ex_tm_assumption() -> TmAssumption {
    TmAssumption {
        id: "x".into(),
        statement: "x".into(),
    }
}
pub(super) fn ex_threat_model_content() -> ThreatModelContent {
    ThreatModelContent {
        application: ex_tm_application(),
        assets: vec![ex_tm_asset()],
        trust_boundaries: vec![ex_tm_trust_boundary()],
        entry_surfaces: vec![ex_tm_entry_surface()],
        roles: vec![ex_tm_role()],
        attacker_profiles: vec![ex_tm_attacker_profile()],
        security_controls: vec![ex_tm_security_control()],
        not_a_vulnerability: vec![ex_tm_not_a_vulnerability()],
        assumptions: vec![ex_tm_assumption()],
    }
}
pub(super) fn ex_threat_model_version_summary() -> ThreatModelVersionSummary {
    ThreatModelVersionSummary {
        id: id(9),
        version_no: 1,
        status: ThreatModelStatus::Draft,
        origin: ThreatModelOrigin::Mapping,
        generated_by_scan_id: Some(id(9)),
        decided_by: Some(user_ref()),
        decided_at: Some(ts()),
        created_at: ts(),
    }
}
pub(super) fn ex_threat_model_version() -> ThreatModelVersion {
    ThreatModelVersion {
        id: id(9),
        project_id: id(9),
        version_no: 1,
        status: ThreatModelStatus::Draft,
        origin: ThreatModelOrigin::Mapping,
        content: ex_threat_model_content(),
        content_hash: "x".into(),
        base_version_id: Some(id(9)),
        generated_by_scan_id: Some(id(9)),
        decided_by: Some(user_ref()),
        decided_at: Some(ts()),
        decision_note: Some("x".into()),
        threats: vec![ex_tm_threat()],
        profile_version_id: Some(id(9)),
        preliminary_fill: Some(PreliminaryFill::RulesAndModel),
        created_at: ts(),
    }
}
pub(super) fn ex_tm_threat() -> TmThreat {
    TmThreat {
        id: "t-sqli".into(),
        title: "SQL built from request values".into(),
        cwe: vec!["CWE-89".into()],
        rank: 1,
        tech: vec!["express".into()],
        origin: TmThreatOrigin::Rule,
    }
}
pub(super) fn ex_pack_signal_match() -> PackSignalMatch {
    PackSignalMatch {
        signal: "tech:express".into(),
        kind: PackSignalKind::Tech,
        label: "Express".into(),
        evidence: Some("package.json".into()),
    }
}
pub(super) fn ex_uncovered_tech() -> UncoveredTech {
    UncoveredTech {
        id: "vue".into(),
        name: "Vue".into(),
        category: api_types::profile::TechCategory::FrontendFramework,
    }
}
pub(super) fn ex_local_text() -> LocalText {
    LocalText {
        en: "Express".into(),
        cs: "Express".into(),
    }
}
pub(super) fn ex_pack_preview() -> PackPreview {
    PackPreview {
        id: "express".into(),
        version: 1,
        title: ex_local_text(),
        summary: ex_local_text(),
        because: vec![ex_pack_signal_match()],
        checks: 18,
        question_checks: 10,
        not_applicable: 1,
        units_selected: 12,
    }
}
pub(super) fn ex_targeted_preview() -> TargetedPreview {
    TargetedPreview {
        project_id: id(9),
        available: false,
        reason: Some(ScanUnavailableReason::NoPackApplies),
        group: Some(AgentGroup::Hunters),
        retry_after_seconds: Some(1),
        profile: PreviewProfile {
            state: PreviewProfileState::Ready,
            version_id: Some(id(9)),
            computed_at: Some(ts()),
        },
        packs: vec![ex_pack_preview()],
        not_covered: vec![ex_uncovered_tech()],
        checks_total: 18,
        rule_checks: 9,
        question_checks: 10,
        question_tasks: 14,
        estimate: Some(CostRange {
            low_micros: 400_000,
            high_micros: 1_100_000,
        }),
        ceiling_micros: 10_000_000,
        threat_model: TargetedThreatModel::Preliminary,
    }
}
pub(super) fn ex_check_totals() -> CheckTotals {
    CheckTotals {
        passed: 1,
        finding: 1,
        not_applicable: 1,
        not_run: 1,
        pending: 1,
    }
}
pub(super) fn ex_check_finding_ref() -> CheckFindingRef {
    CheckFindingRef {
        finding_id: id(9),
        number: 7,
        title: "x".into(),
        severity: Severity::High,
        outcome: FindingOutcome::Exploitable,
        file: "src/files.js".into(),
        line: Some(12),
    }
}
pub(super) fn ex_scan_check() -> ScanCheck {
    ScanCheck {
        id: "express.send-file-path".into(),
        title: ex_local_text(),
        kind: CheckKind::Both,
        cwe: vec!["CWE-22".into()],
        severity_hint: Severity::High,
        state: CheckState::NotRun,
        reason: Some(CheckReason::Budget),
        superseded_by: Some("x".into()),
        incomplete: true,
        units_selected: Some(9),
        units_checked: Some(8),
        units_over_cap: 1,
        rule_hits: Some(1),
        refuted: 1,
        findings: vec![ex_check_finding_ref()],
        threat_ids: vec!["t-path".into()],
        cost_micros: 1,
    }
}
pub(super) fn ex_scan_pack() -> ScanPack {
    ScanPack {
        id: "express".into(),
        version: 1,
        title: ex_local_text(),
        because: vec![ex_pack_signal_match()],
        totals: ex_check_totals(),
        checks: vec![ex_scan_check()],
    }
}
pub(super) fn ex_scan_checks() -> ScanChecks {
    ScanChecks {
        scan_id: id(9),
        packs: vec![ex_scan_pack()],
        not_covered: vec![ex_uncovered_tech()],
        totals: ex_check_totals(),
        threat_model: TargetedThreatModel::Approved,
        statement: "x".into(),
    }
}
pub(super) fn ex_threat_model_get_params() -> ThreatModelGetParams {
    ThreatModelGetParams {
        project_id: id(9),
        version_id: Some(id(9)),
    }
}
pub(super) fn ex_threat_model_diff_params() -> ThreatModelDiffParams {
    ThreatModelDiffParams {
        project_id: id(9),
        from: id(9),
        to: id(9),
    }
}
pub(super) fn ex_tm_item_change() -> TmItemChange {
    TmItemChange {
        section: TmSection::Application,
        item_id: "x".into(),
        change: TmChangeKind::Added,
        before: Some(json!({"k": 1})),
        after: Some(json!({"k": 1})),
    }
}
pub(super) fn ex_threat_model_diff() -> ThreatModelDiff {
    ThreatModelDiff {
        from: id(9),
        to: id(9),
        changes: vec![ex_tm_item_change()],
    }
}
pub(super) fn ex_approve_threat_model_params() -> ApproveThreatModelParams {
    ApproveThreatModelParams {
        id: id(9),
        content: Some(ex_threat_model_content()),
        note: Some("x".into()),
    }
}
pub(super) fn ex_reject_threat_model_params() -> RejectThreatModelParams {
    RejectThreatModelParams {
        id: id(9),
        note: "x".into(),
    }
}
pub(super) fn ex_edit_threat_model_params() -> EditThreatModelParams {
    EditThreatModelParams {
        project_id: id(9),
        base_version_id: Some(id(9)),
        content: ex_threat_model_content(),
        note: Some("x".into()),
    }
}
pub(super) fn ex_tm_patch_op() -> TmPatchOp {
    TmPatchOp {
        op: TmPatchKind::Add,
        section: TmSection::Application,
        item_id: Some("x".into()),
        item: Some(json!({"k": 1})),
    }
}
pub(super) fn ex_threat_model_change_request() -> ThreatModelChangeRequest {
    ThreatModelChangeRequest {
        id: id(9),
        project_id: id(9),
        finding_id: Some(id(9)),
        base_version_id: id(9),
        patch: vec![ex_tm_patch_op()],
        reason: "x".into(),
        requested_by: Some(user_ref()),
        status: ChangeRequestStatus::Pending,
        decided_by: Some(user_ref()),
        decided_at: Some(ts()),
        decision_note: Some("x".into()),
        result_version_id: Some(id(9)),
        created_at: ts(),
    }
}
pub(super) fn ex_change_request_list_query() -> ChangeRequestListQuery {
    ChangeRequestListQuery {
        project_id: id(9),
        status: Some(ChangeRequestStatus::Pending),
    }
}
pub(super) fn ex_create_change_request_params() -> CreateChangeRequestParams {
    CreateChangeRequestParams {
        project_id: id(9),
        finding_id: Some(id(9)),
        patch: vec![ex_tm_patch_op()],
        reason: "x".into(),
    }
}
pub(super) fn ex_decide_change_request_params() -> DecideChangeRequestParams {
    DecideChangeRequestParams {
        id: id(9),
        approve: true,
        note: Some("x".into()),
    }
}
pub(super) fn ex_verdict_cache_invalidated() -> VerdictCacheInvalidated {
    VerdictCacheInvalidated { deleted: 1 }
}

pub(super) fn enums() -> BTreeMap<String, Vec<Value>> {
    let mut all = BTreeMap::new();
    all.extend(enum_values!(LlmConnectorKind {
        OpenaiCompat,
        Anthropic,
        Ollama,
        Systemone
    }));
    all.extend(enum_values!(ConnectorTestStatus {
        Untested,
        Ok,
        Failed
    }));
    all.extend(enum_values!(PriceSource {
        Manual,
        Openrouter,
        Catalogue,
        SelfHosted
    }));
    all.extend(enum_values!(LlmErrorClass {
        InsufficientCredit,
        Auth,
        ModelNotFound,
        BadRequest,
        RateLimited,
        ContextOverflow,
        Timeout,
        Connection,
        ServerError,
        MalformedResponse,
        ContentPolicy,
        BlockedByNetworkPolicy,
        Other
    }));
    all.extend(enum_values!(HealthState {
        Healthy,
        OutSoft,
        OutHard,
        Trial
    }));
    all.extend(enum_values!(HealthCause { Model, Connector }));
    all.extend(enum_values!(HealthBackVia { Trial, Admin }));
    all.extend(enum_values!(EvaluationStatus {
        NotStarted,
        WaitingForPrice,
        Queued,
        Running,
        Evaluated,
        NotEvaluated,
        Outdated
    }));
    all.extend(enum_values!(EvaluationDepth { Quick, Deep }));
    all.extend(enum_values!(SuitabilityGap {
        NoTools,
        BudgetExhausted,
        Cancelled,
        ProviderFailed,
        NotMeasured
    }));
    all.extend(enum_values!(SuitabilityWarning {
        ContextTooSmall,
        OutputTooSmall
    }));
    all.extend(enum_values!(EvaluationReason {
        ProviderRefused,
        ProviderFailed,
        BudgetExhausted,
        Cancelled,
        NoApplicableGroup,
        InternalError,
        DecisionModel
    }));
    all.extend(enum_values!(DecisionSource {
        Connector,
        Catalogue,
        Provider,
        Manual
    }));
    all.extend(enum_values!(ModelRole {
        Primary,
        Backup1,
        Backup2
    }));
    all.extend(enum_values!(ModelSwitchKind {
        Switched,
        Restored,
        GroupExhausted,
        DecisionFixedRule
    }));
    all.extend(enum_values!(UsageRole {
        Primary,
        Backup1,
        Backup2,
        Ensemble,
        Other
    }));
    all.extend(enum_values!(AgentGroup {
        Mapping,
        Planner,
        FirstPass,
        Hunters,
        Critic,
        Reporter,
        TestWriter,
        Decision
    }));
    all.extend(enum_values!(DecisionEngine {
        Systemone,
        StructuredLlm
    }));
    all.extend(enum_values!(DecisionMode {
        Off,
        Shadow,
        Active
    }));
    all.extend(enum_values!(ProjectDecisionMode {
        Inherit,
        Off,
        Shadow,
        Active
    }));
    all.extend(enum_values!(CommandMode { Auto, Skip, Custom }));
    all.extend(enum_values!(SubmoduleMode { List, FetchGithub }));
    all.extend(enum_values!(RegistryKind { Npm, GoProxy }));
    all.extend(enum_values!(ScanErrorCode {
        RepositoryNotPublic,
        RepositoryVisibilityUnknown,
        RepositoryNotAccessible,
        RepositoryTooLarge,
        CloneFailed,
        IndexFailed,
        NoUsableModels,
        Internal,
        CommitUnavailable
    }));
    all.extend(enum_values!(SubmoduleStatus {
        Fetched,
        NotFetched,
        OtherHost,
        NotAccessible,
        FetchFailed,
        Nested,
        TooLarge
    }));
    all.extend(enum_values!(ScanKind {
        Full,
        Reverify,
        Quick,
        ToolsOnly,
        Targeted
    }));
    all.extend(enum_values!(ScanUnavailableReason {
        NoConnector,
        NoUsableModels,
        ModelsOutOfRotation,
        ProjectNotReady,
        RepositoryNotAccessible,
        CapReached,
        ScanActive,
        NotAllowed,
        NoPackApplies
    }));
    all.extend(enum_values!(ScanContinueReason {
        NotAllowed,
        KindNotContinuable,
        NotUnfinished,
        NoUsableWork,
        AlreadyContinued,
        Superseded,
        TooOld,
        DataPruned,
        ProjectNotReady,
        RepositoryNotAccessible,
        CapReached,
        NoConnector,
        NoUsableModels,
        ModelsOutOfRotation,
        ScanActive
    }));
    all.extend(enum_values!(ScanTrigger {
        Manual,
        Schedule,
        Bench,
        Reverify,
        Auto
    }));
    all.extend(enum_values!(ScanStatus {
        Queued,
        Running,
        Completed,
        Partial,
        Failed,
        Cancelled
    }));
    all.extend(enum_values!(ScanPhase {
        Queued,
        Source,
        Sandbox,
        Prepare,
        Index,
        Analysers,
        Mapping,
        Plan,
        Hunt,
        Isotest,
        Report,
        Finalise,
        Cleanup,
        Done
    }));
    all.extend(enum_values!(PhaseStatus {
        Pending,
        Running,
        Done,
        Failed,
        Skipped
    }));
    all.extend(enum_values!(PartialReason {
        BudgetExhausted,
        TokenLimit,
        TimeLimit,
        TasksFailed,
        LlmUnreachable,
        LlmRefused
    }));
    all.extend(enum_values!(TaskKind {
        Mapping,
        Planner,
        FirstPass,
        Hunt,
        Critic,
        Reexamine,
        ControlRecheck,
        TestWrite,
        TestRun,
        Report
    }));
    all.extend(enum_values!(TaskStatus {
        Queued,
        Running,
        Done,
        Failed,
        SkippedBudget,
        SkippedTime,
        Cancelled
    }));
    all.extend(enum_values!(AgentClass {
        Injection,
        Authz,
        SecretsCrypto,
        Dependencies,
        Configuration,
        BusinessLogic
    }));
    all.extend(enum_values!(LlmCallOutcome {
        Ok,
        RetryableError,
        Error,
        SchemaInvalid,
        Refused,
        ContextOverflow,
        BudgetDenied,
        Cancelled
    }));
    all.extend(enum_values!(CostSource {
        Computed,
        Provider,
        Unpriced
    }));
    all.extend(enum_values!(AnalyserTool {
        Semgrep,
        Gitleaks,
        Trivy,
        Gosec,
        OsvScanner
    }));
    all.extend(enum_values!(AnalyserRunStatus {
        Running,
        Done,
        Failed,
        Timeout,
        Skipped
    }));
    all.extend(enum_values!(HitDisposition {
        Pending,
        UsedInCandidate,
        DismissedByHunter,
        NotReviewed
    }));
    all.extend(enum_values!(CoverageReason {
        Budget,
        TimeLimit,
        TaskFailed,
        Cancelled,
        TooLarge
    }));
    all.extend(enum_values!(CandidateStatus {
        Pending,
        Merged,
        Verified,
        Rejected,
        UnverifiedBudget,
        UnverifiedTime
    }));
    all.extend(enum_values!(FindingState {
        New,
        Confirmed,
        Fixed,
        FalsePositive,
        AcceptedRisk
    }));
    all.extend(enum_values!(FindingOutcome {
        Exploitable,
        Protected,
        NeedsReview,
        Unverified
    }));
    all.extend(enum_values!(SeveritySource { Rule, Tool }));
    all.extend(enum_values!(FindingScope {
        Counted,
        Unverified,
        All
    }));
    all.extend(enum_values!(NeedsReviewReason {
        CriticUndecided,
        IterationLimit,
        ConflictingEnsemble,
        VerificationFailed,
        ContextTooLarge
    }));
    all.extend(enum_values!(VerificationLevel {
        CodeOnly,
        Critic,
        IsolatedTest,
        Live
    }));
    all.extend(enum_values!(Severity {
        Info,
        Low,
        Medium,
        High,
        Critical
    }));
    all.extend(enum_values!(FindingEventKind {
        Created,
        Seen,
        StateChanged,
        OutcomeChanged,
        LevelChanged,
        SeverityChanged,
        OverrideProposed,
        OverrideApproved,
        OverrideRejected,
        OverrideExpired,
        OverrideWithdrawn,
        Reopened,
        Regression,
        Moved,
        ControlGone,
        Comment,
        Assigned,
        ReverifyRequested,
        TestAttached,
        FixContradicted
    }));
    all.extend(enum_values!(EventActorKind { User, System }));
    all.extend(enum_values!(EvidenceRole {
        Source,
        Step,
        Sink,
        Control,
        Config,
        Test
    }));
    all.extend(enum_values!(ControlKind {
        InputValidation,
        Authorization,
        Authentication,
        FrameworkProtection,
        Configuration,
        Network,
        Other
    }));
    all.extend(enum_values!(ControlStatus { Present, Gone }));
    all.extend(enum_values!(OverrideStatus {
        Pending,
        Approved,
        Rejected,
        Expired,
        Withdrawn
    }));
    all.extend(enum_values!(TestFramework {
        Vitest,
        Jest,
        Mocha,
        NodeTest,
        GoTest
    }));
    all.extend(enum_values!(TestRunPurpose { Confirm, FixCheck }));
    all.extend(enum_values!(TestRunResult {
        Demonstrated,
        NotDemonstrated,
        Error,
        Timeout,
        BuildFailed
    }));
    all.extend(enum_values!(ReviewAction {
        Confirm,
        FalsePositive,
        Reverify
    }));
    all.extend(enum_values!(FindingSort {
        Severity,
        Newest,
        Oldest,
        Path,
        Number
    }));
    all.extend(enum_values!(Reachability {
        Network,
        Adjacent,
        Local,
        Physical
    }));
    all.extend(enum_values!(AttackComplexity { Low, High }));
    all.extend(enum_values!(AttackRequirements { None, Present }));
    all.extend(enum_values!(PrivilegesRequired {
        None,
        User,
        Privileged
    }));
    all.extend(enum_values!(UserInteraction {
        None,
        Passive,
        Active
    }));
    all.extend(enum_values!(ImpactLevel { None, Low, High }));
    all.extend(enum_values!(SensitiveData {
        None,
        Sensitive,
        HighlySensitive
    }));
    all.extend(enum_values!(AttackerControl {
        Full,
        Partial,
        None
    }));
    all.extend(enum_values!(ThreatModelStatus {
        Draft,
        Proposed,
        Approved,
        Rejected,
        Superseded
    }));
    all.extend(enum_values!(ThreatModelOrigin {
        Mapping,
        AdminEdit,
        ChangeRequest,
        Profile
    }));
    all.extend(enum_values!(TmThreatOrigin { Rule, Model }));
    all.extend(enum_values!(PreliminaryFill {
        Rules,
        RulesAndModel
    }));
    all.extend(enum_values!(PackSignalKind {
        Tech,
        Category,
        Entry
    }));
    all.extend(enum_values!(CheckKind {
        Rule,
        Question,
        Both
    }));
    all.extend(enum_values!(CheckState {
        Pending,
        Running,
        Passed,
        Finding,
        NotApplicable,
        NotRun
    }));
    all.extend(enum_values!(CheckReason {
        ConditionNotMet,
        Superseded,
        NothingSelected,
        NoMatchingFiles,
        Budget,
        Time,
        ModelsOutOfRotation,
        TaskFailed,
        AnalyserFailed,
        Cancelled
    }));
    all.extend(enum_values!(TargetedThreatModel {
        Approved,
        Preliminary,
        None
    }));
    all.extend(enum_values!(PreviewProfileState { Ready, Missing }));
    all.extend(enum_values!(ChangeRequestStatus {
        Pending,
        Approved,
        Rejected,
        Stale
    }));
    all.extend(enum_values!(TmSensitivity {
        Sensitive,
        HighlySensitive
    }));
    all.extend(enum_values!(TmExposure {
        Internet,
        Internal,
        Local
    }));
    all.extend(enum_values!(TmSection {
        Application,
        Assets,
        TrustBoundaries,
        EntrySurfaces,
        Roles,
        AttackerProfiles,
        SecurityControls,
        NotAVulnerability,
        Assumptions
    }));
    all.extend(enum_values!(TmPatchKind {
        Add,
        Update,
        Remove
    }));
    all.extend(enum_values!(TmChangeKind {
        Added,
        Removed,
        Changed
    }));
    all
}

pub(super) fn add_types(c: &mut Contract) {
    c.add("LlmConnector", Dir::Response, ex_llm_connector());
    c.add("LlmCallFailure", Dir::Response, ex_llm_call_failure());
    c.add("ConnectorHealth", Dir::Response, ex_connector_health());
    c.add("ModelHealth", Dir::Response, ex_model_health());
    c.add("GroupEvaluation", Dir::Response, ex_group_evaluation());
    c.add("GroupSuitability", Dir::Response, ex_group_suitability());
    c.add("ModelSuitability", Dir::Response, ex_model_suitability());
    c.add("ModelEvaluation", Dir::Response, ex_model_evaluation());
    c.add("ModelSwitch", Dir::Response, ex_model_switch());
    c.add(
        "CreateLlmConnectorRequest",
        Dir::Request,
        ex_create_llm_connector_request(),
    );
    c.add(
        "UpdateLlmConnectorRequest",
        Dir::Request,
        ex_update_llm_connector_request(),
    );
    c.add(
        "UpdateLlmConnectorParams",
        Dir::Request,
        ex_update_llm_connector_params(),
    );
    c.add("JobAccepted", Dir::Response, ex_job_accepted());
    c.add("LlmModel", Dir::Response, ex_llm_model());
    c.add("LlmModelListQuery", Dir::Request, ex_llm_model_list_query());
    c.add("ConnectorIdParams", Dir::Request, ex_connector_id_params());
    c.add(
        "CreateLlmModelRequest",
        Dir::Request,
        ex_create_llm_model_request(),
    );
    c.add(
        "UpdateLlmModelRequest",
        Dir::Request,
        ex_update_llm_model_request(),
    );
    c.add(
        "UpdateLlmModelParams",
        Dir::Request,
        ex_update_llm_model_params(),
    );
    c.add("ModelRef", Dir::Response, ex_model_ref());
    c.add("AgentGroupConfig", Dir::Response, ex_agent_group_config());
    c.add(
        "ResolvedAgentGroup",
        Dir::Response,
        ex_resolved_agent_group(),
    );
    c.add("AgentConfigsQuery", Dir::Request, ex_agent_configs_query());
    c.add(
        "AgentConfigsResponse",
        Dir::Response,
        ex_agent_configs_response(),
    );
    c.add(
        "PutAgentConfigParams",
        Dir::Request,
        ex_put_agent_config_params(),
    );
    c.add(
        "DeleteAgentOverrideParams",
        Dir::Request,
        ex_delete_agent_override_params(),
    );
    c.add("ScanSettings", Dir::Response, ex_scan_settings());
    c.add(
        "UpdateScanSettingsRequest",
        Dir::Request,
        ex_update_scan_settings_request(),
    );
    c.add(
        "ProjectScanConfigAdmin",
        Dir::Response,
        ex_project_scan_config_admin(),
    );
    c.add(
        "EffectiveScanConfig",
        Dir::Response,
        ex_effective_scan_config(),
    );
    c.add("ProjectScanConfig", Dir::Response, ex_project_scan_config());
    c.add(
        "UpdateProjectScanConfigRequest",
        Dir::Request,
        ex_update_project_scan_config_request(),
    );
    c.add(
        "UpdateProjectScanConfigParams",
        Dir::Request,
        ex_update_project_scan_config_params(),
    );
    c.add("ProjectRegistry", Dir::Response, ex_project_registry());
    c.add("PutRegistryParams", Dir::Request, ex_put_registry_params());
    c.add("ScanSubmodule", Dir::Response, ex_scan_submodule());
    c.add("ScanSchedule", Dir::Response, ex_scan_schedule());
    c.add("PutScheduleParams", Dir::Request, ex_put_schedule_params());
    c.add("ScanBudget", Dir::Response, ex_scan_budget());
    c.add("ScanListItem", Dir::Response, ex_scan_list_item());
    c.add("ScanPhaseInfo", Dir::Response, ex_scan_phase_info());
    c.add("Scan", Dir::Response, ex_scan());
    c.add("ScanListQuery", Dir::Request, ex_scan_list_query());
    c.add("ScanListResponse", Dir::Response, ex_scan_list_response());
    c.add("StartScanParams", Dir::Request, ex_start_scan_params());
    c.add(
        "ScanAvailabilityQuery",
        Dir::Request,
        ScanAvailabilityQuery { project_id: id(9) },
    );
    c.add(
        "ScanKindAvailability",
        Dir::Response,
        ex_scan_kind_availability(),
    );
    c.add(
        "ScanAvailability",
        Dir::Response,
        ScanAvailability {
            project_id: id(9),
            kinds: vec![ex_scan_kind_availability()],
            continuable: Some(ex_scan_continuation()),
        },
    );
    c.add("ScanContinuation", Dir::Response, ex_scan_continuation());
    c.add(
        "ContinueScanParams",
        Dir::Request,
        ContinueScanParams { scan_id: id(9) },
    );
    c.add("ScanChainLink", Dir::Response, ex_scan_chain_link());
    c.add("ScanChainTotals", Dir::Response, ex_scan_chain_totals());
    c.add("ScanChain", Dir::Response, ex_scan_chain());
    c.add("LocalText", Dir::Response, ex_local_text());
    c.add("PackSignalMatch", Dir::Response, ex_pack_signal_match());
    c.add("UncoveredTech", Dir::Response, ex_uncovered_tech());
    c.add(
        "PreviewProfile",
        Dir::Response,
        ex_targeted_preview().profile,
    );
    c.add(
        "CostRange",
        Dir::Response,
        CostRange {
            low_micros: 1,
            high_micros: 2,
        },
    );
    c.add("PackPreview", Dir::Response, ex_pack_preview());
    c.add(
        "TargetedPreviewQuery",
        Dir::Request,
        TargetedPreviewQuery { project_id: id(9) },
    );
    c.add("TargetedPreview", Dir::Response, ex_targeted_preview());
    c.add("CheckTotals", Dir::Response, ex_check_totals());
    c.add("CheckFindingRef", Dir::Response, ex_check_finding_ref());
    c.add("ScanCheck", Dir::Response, ex_scan_check());
    c.add("ScanPack", Dir::Response, ex_scan_pack());
    c.add(
        "ScanChecksQuery",
        Dir::Request,
        ScanChecksQuery { scan_id: id(9) },
    );
    c.add("ScanChecks", Dir::Response, ex_scan_checks());
    c.add("TmThreat", Dir::Response, ex_tm_threat());
    c.add("ScanCoverageQuery", Dir::Request, ex_scan_coverage_query());
    c.add("CoverageNode", Dir::Response, ex_coverage_node());
    c.add(
        "ScanCoverageResponse",
        Dir::Response,
        ex_scan_coverage_response(),
    );
    c.add("ScanItemsQuery", Dir::Request, ex_scan_items_query());
    c.add("Candidate", Dir::Response, ex_candidate());
    c.add("AnalyserHitsQuery", Dir::Request, ex_analyser_hits_query());
    c.add("AnalyserHitInfo", Dir::Response, ex_analyser_hit_info());
    c.add("UsageRow", Dir::Response, ex_usage_row());
    c.add("ScanUsage", Dir::Response, ex_scan_usage());
    c.add("CallFailureRow", Dir::Response, ex_call_failure_row());
    c.add("LlmRefusal", Dir::Response, ex_llm_refusal());
    c.add("LlmCallsQuery", Dir::Request, ex_llm_calls_query());
    c.add("LlmCallInfo", Dir::Response, ex_llm_call_info());
    c.add("LlmCallsResponse", Dir::Response, ex_llm_calls_response());
    c.add("LlmPayloadParams", Dir::Request, ex_llm_payload_params());
    c.add("LlmPayload", Dir::Response, ex_llm_payload());
    c.add("FactReachability", Dir::Response, ex_fact_reachability());
    c.add(
        "FactAttackComplexity",
        Dir::Response,
        ex_fact_attack_complexity(),
    );
    c.add(
        "FactAttackRequirements",
        Dir::Response,
        ex_fact_attack_requirements(),
    );
    c.add(
        "FactPrivilegesRequired",
        Dir::Response,
        ex_fact_privileges_required(),
    );
    c.add(
        "FactUserInteraction",
        Dir::Response,
        ex_fact_user_interaction(),
    );
    c.add("FactImpact", Dir::Response, ex_fact_impact());
    c.add("FactSensitiveData", Dir::Response, ex_fact_sensitive_data());
    c.add("FindingFacts", Dir::Response, ex_finding_facts());
    c.add("PathStep", Dir::Response, ex_path_step());
    c.add("PathBreak", Dir::Response, ex_path_break());
    c.add("ExploitPath", Dir::Response, ex_exploit_path());
    c.add("FindingEvidence", Dir::Response, ex_finding_evidence());
    c.add("ProtectingControl", Dir::Response, ex_protecting_control());
    c.add("SeverityOverride", Dir::Response, ex_severity_override());
    c.add(
        "FindingTestSummary",
        Dir::Response,
        ex_finding_test_summary(),
    );
    c.add("FindingListItem", Dir::Response, ex_finding_list_item());
    c.add("FindingListQuery", Dir::Request, ex_finding_list_query());
    c.add("SeverityEstimate", Dir::Response, ex_severity_estimate());
    c.add("SeverityCounts", Dir::Response, ex_severity_counts());
    c.add("FindingCounts", Dir::Response, ex_finding_counts());
    c.add(
        "FindingCountsQuery",
        Dir::Request,
        FindingCountsQuery { project_id: id(9) },
    );
    c.add("FindingGetParams", Dir::Request, ex_finding_get_params());
    c.add("Finding", Dir::Response, ex_finding());
    c.add(
        "FindingHistoryQuery",
        Dir::Request,
        ex_finding_history_query(),
    );
    c.add("FindingEvent", Dir::Response, ex_finding_event());
    c.add(
        "FindingHistoryResponse",
        Dir::Response,
        ex_finding_history_response(),
    );
    c.add("FindingComment", Dir::Response, ex_finding_comment());
    c.add(
        "CreateFindingCommentParams",
        Dir::Request,
        ex_create_finding_comment_params(),
    );
    c.add(
        "SetFindingStateParams",
        Dir::Request,
        ex_set_finding_state_params(),
    );
    c.add(
        "AssignFindingParams",
        Dir::Request,
        ex_assign_finding_params(),
    );
    c.add(
        "ResolveReviewParams",
        Dir::Request,
        ex_resolve_review_params(),
    );
    c.add("ReverifyParams", Dir::Request, ex_reverify_params());
    c.add(
        "ProposeSeverityParams",
        Dir::Request,
        ex_propose_severity_params(),
    );
    c.add(
        "DecideSeverityParams",
        Dir::Request,
        ex_decide_severity_params(),
    );
    c.add("FindingTestRun", Dir::Response, ex_finding_test_run());
    c.add("FindingTest", Dir::Response, ex_finding_test());
    c.add(
        "FindingTestResponse",
        Dir::Response,
        ex_finding_test_response(),
    );
    c.add("TmApplication", Dir::Response, ex_tm_application());
    c.add("TmAsset", Dir::Response, ex_tm_asset());
    c.add("TmTrustBoundary", Dir::Response, ex_tm_trust_boundary());
    c.add("TmEntrySurface", Dir::Response, ex_tm_entry_surface());
    c.add("TmRole", Dir::Response, ex_tm_role());
    c.add("TmAttackerProfile", Dir::Response, ex_tm_attacker_profile());
    c.add("TmSecurityControl", Dir::Response, ex_tm_security_control());
    c.add(
        "TmNotAVulnerability",
        Dir::Response,
        ex_tm_not_a_vulnerability(),
    );
    c.add("TmAssumption", Dir::Response, ex_tm_assumption());
    c.add(
        "ThreatModelContent",
        Dir::Response,
        ex_threat_model_content(),
    );
    c.add(
        "ThreatModelVersionSummary",
        Dir::Response,
        ex_threat_model_version_summary(),
    );
    c.add(
        "ThreatModelVersion",
        Dir::Response,
        ex_threat_model_version(),
    );
    c.add(
        "ThreatModelGetParams",
        Dir::Request,
        ex_threat_model_get_params(),
    );
    c.add(
        "ThreatModelDiffParams",
        Dir::Request,
        ex_threat_model_diff_params(),
    );
    c.add("TmItemChange", Dir::Response, ex_tm_item_change());
    c.add("ThreatModelDiff", Dir::Response, ex_threat_model_diff());
    c.add(
        "ApproveThreatModelParams",
        Dir::Request,
        ex_approve_threat_model_params(),
    );
    c.add(
        "RejectThreatModelParams",
        Dir::Request,
        ex_reject_threat_model_params(),
    );
    c.add(
        "EditThreatModelParams",
        Dir::Request,
        ex_edit_threat_model_params(),
    );
    c.add("TmPatchOp", Dir::Response, ex_tm_patch_op());
    c.add(
        "ThreatModelChangeRequest",
        Dir::Response,
        ex_threat_model_change_request(),
    );
    c.add(
        "ChangeRequestListQuery",
        Dir::Request,
        ex_change_request_list_query(),
    );
    c.add(
        "CreateChangeRequestParams",
        Dir::Request,
        ex_create_change_request_params(),
    );
    c.add(
        "DecideChangeRequestParams",
        Dir::Request,
        ex_decide_change_request_params(),
    );
    c.add(
        "VerdictCacheInvalidated",
        Dir::Response,
        ex_verdict_cache_invalidated(),
    );
    c.add(
        "Page<AnalyserHitInfo>",
        Dir::Response,
        Page {
            items: vec![ex_analyser_hit_info()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
    c.add(
        "Page<Candidate>",
        Dir::Response,
        Page {
            items: vec![ex_candidate()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
    c.add(
        "Page<FindingListItem>",
        Dir::Response,
        Page {
            items: vec![ex_finding_list_item()],
            page: 1,
            per_page: 50,
            total: 1,
        },
    );
}
