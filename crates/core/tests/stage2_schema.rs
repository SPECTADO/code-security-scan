//! Stage-2 schema checks (`docs/design/stage2.md` § 3): every wire enum stored in a column has
//! exactly the strings the column's CHECK constraint allows. Needs `TEST_DATABASE_URL`.

use std::collections::BTreeSet;

use sqlx::PgPool;

macro_rules! e {
    ($ty:path, $table:literal, $column:literal) => {{
        use $ty as T;
        (
            stringify!($ty),
            $table,
            $column,
            T::ALL
                .iter()
                .map(|v| v.as_str().to_string())
                .collect::<BTreeSet<_>>(),
        )
    }};
}

/// The strings of the `col IN (...)` CHECK of `table.column`, as PostgreSQL stores it
/// (`col = ANY (ARRAY['a'::text, ...])`).
async fn check_values(pool: &PgPool, table: &str, column: &str) -> BTreeSet<String> {
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = $1::regclass AND contype = 'c'",
    )
    .bind(format!("public.{table}"))
    .fetch_all(pool)
    .await
    .unwrap();
    let needle = format!("{column} = ANY (ARRAY[");
    // The constraint about this column alone: `CHECK ((col = ANY ...))`, optionally nullable.
    let alone = [
        format!("CHECK (({needle}"),
        format!("CHECK ((({column} IS NULL) OR ({needle}"),
    ];
    let matching: Vec<&String> = defs
        .iter()
        .filter(|d| alone.iter().any(|a| d.starts_with(a.as_str())))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "{table}.{column}: CHECK constraints {defs:#?}"
    );
    let d = matching[0];
    let start = d
        .find(&format!("({needle}"))
        .or_else(|| d.find(&format!(" {needle}")))
        .unwrap()
        + needle.len()
        + 1;
    let end = start + d[start..].find("])").unwrap();
    d[start..end]
        .split(", ")
        .map(|s| s.trim_end_matches("::text").trim_matches('\'').to_string())
        .collect()
}

#[tokio::test]
async fn wire_enums_match_check_constraints() {
    let Some(url) = app_core::db::test_database_url() else {
        return;
    };
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    let cases = [
        e!(
            api_types::findings::ControlKind,
            "protecting_controls",
            "kind"
        ),
        e!(
            api_types::findings::ControlStatus,
            "protecting_controls",
            "status"
        ),
        e!(
            api_types::findings::EventActorKind,
            "finding_events",
            "actor_kind"
        ),
        e!(
            api_types::findings::EvidenceRole,
            "finding_evidence",
            "role"
        ),
        e!(
            api_types::findings::FindingEventKind,
            "finding_events",
            "kind"
        ),
        e!(api_types::findings::FindingOutcome, "findings", "outcome"),
        e!(api_types::findings::FindingState, "findings", "state"),
        e!(
            api_types::findings::NeedsReviewReason,
            "findings",
            "needs_review_reason"
        ),
        e!(
            api_types::findings::OverrideStatus,
            "severity_override_requests",
            "status"
        ),
        e!(api_types::findings::Severity, "findings", "severity"),
        e!(
            api_types::findings::Severity,
            "findings",
            "computed_severity"
        ),
        e!(
            api_types::findings::Severity,
            "severity_override_requests",
            "proposed_severity"
        ),
        e!(
            api_types::findings::TestFramework,
            "finding_tests",
            "framework"
        ),
        e!(
            api_types::findings::TestRunPurpose,
            "finding_test_runs",
            "purpose"
        ),
        e!(
            api_types::findings::TestRunResult,
            "finding_test_runs",
            "result"
        ),
        e!(api_types::findings::VerificationLevel, "findings", "level"),
        e!(
            api_types::llm::AgentGroup,
            "agent_group_configs",
            "agent_group"
        ),
        e!(api_types::llm::AgentGroup, "llm_calls", "agent_group"),
        e!(
            api_types::llm::ConnectorTestStatus,
            "llm_connectors",
            "last_test_status"
        ),
        e!(
            api_types::llm::DecisionEngine,
            "agent_group_configs",
            "decision_engine"
        ),
        e!(api_types::llm::LlmConnectorKind, "llm_connectors", "kind"),
        e!(api_types::llm::PriceSource, "llm_models", "price_source"),
        e!(app_core::domain::EdgeKind, "code_edges", "kind"),
        e!(app_core::domain::EntryPointKind, "entry_points", "kind"),
        e!(app_core::domain::FileTier, "code_files", "tier"),
        e!(app_core::domain::MarkerKind, "code_markers", "kind"),
        e!(app_core::domain::ParseStatus, "code_files", "parse_status"),
        e!(
            app_core::domain::ProjectSourceKind,
            "projects",
            "source_kind"
        ),
        e!(app_core::domain::UnitKind, "code_units", "kind"),
        e!(api_types::scans::AgentClass, "scan_tasks", "agent_class"),
        e!(api_types::scans::AgentClass, "candidates", "agent_class"),
        e!(api_types::scans::AgentClass, "findings", "agent_class"),
        e!(
            api_types::scans::AnalyserRunStatus,
            "analyser_runs",
            "status"
        ),
        e!(api_types::scans::AnalyserTool, "analyser_runs", "tool"),
        e!(api_types::scans::AnalyserTool, "analyser_hits", "tool"),
        e!(api_types::scans::CandidateStatus, "candidates", "status"),
        e!(api_types::scans::CostSource, "llm_calls", "cost_source"),
        e!(
            api_types::scans::CoverageReason,
            "scan_unit_coverage",
            "reason"
        ),
        e!(
            api_types::scans::HitDisposition,
            "analyser_hits",
            "disposition"
        ),
        e!(api_types::scans::LlmCallOutcome, "llm_calls", "outcome"),
        e!(api_types::scans::PhaseStatus, "scan_phases", "status"),
        e!(api_types::scans::ScanKind, "scans", "kind"),
        e!(api_types::scans::ScanPhase, "scans", "phase"),
        e!(api_types::scans::ScanStatus, "scans", "status"),
        e!(api_types::scans::ScanTrigger, "scans", "trigger"),
        e!(api_types::scans::TaskKind, "scan_tasks", "kind"),
        e!(api_types::scans::TaskStatus, "scan_tasks", "status"),
        e!(
            api_types::settings::CommandMode,
            "project_scan_configs",
            "install_mode"
        ),
        e!(
            api_types::settings::CommandMode,
            "project_scan_configs",
            "build_mode"
        ),
        e!(
            api_types::settings::DecisionMode,
            "scan_settings",
            "decision_mode_default"
        ),
        e!(
            api_types::settings::ProjectDecisionMode,
            "project_scan_configs",
            "decision_mode"
        ),
        // ADR 0038 D9, D12 and ADR 0039 (migration 20261220000008).
        e!(
            api_types::projects::RepoVisibility,
            "projects",
            "repo_visibility"
        ),
        e!(api_types::scans::ScanErrorCode, "scans", "error_code"),
        e!(
            api_types::scans::SubmoduleStatus,
            "scan_submodules",
            "status"
        ),
        e!(
            api_types::settings::SubmoduleMode,
            "project_scan_configs",
            "submodules"
        ),
        e!(
            api_types::settings::RegistryKind,
            "project_registries",
            "kind"
        ),
        e!(
            api_types::threat_models::ChangeRequestStatus,
            "threat_model_change_requests",
            "status"
        ),
        e!(
            api_types::threat_models::ThreatModelOrigin,
            "threat_model_versions",
            "origin"
        ),
        e!(
            api_types::threat_models::ThreatModelStatus,
            "threat_model_versions",
            "status"
        ),
    ];
    let mut problems = Vec::new();
    for (name, table, column, want) in cases {
        let got = check_values(&pool, table, column).await;
        if got != want {
            problems.push(format!(
                "{name} vs {table}.{column}: enum {want:?}, CHECK {got:?}"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
