//! Stage-2 domain types (`docs/design/stage2.md` § 2).
//!
//! The enumerations stored in `text` + `CHECK` columns and sent on the wire are defined once in
//! `api_types` (with [`api_types::wire_enum!`]: `ALL`, `as_str`, `parse`) and re-exported here,
//! so repositories, the worker and the API share one definition whose strings equal the
//! migration CHECK lists (checked against the database in `crates/core/tests/stage2_schema.rs`).
//! Internal enumerations that never reach the wire are defined in this module.

pub mod jobs;

pub use api_types::findings::{
    AttackComplexity, AttackRequirements, AttackerControl, ControlKind, ControlStatus,
    EventActorKind, EvidenceRole, FindingEventKind, FindingOutcome, FindingState, ImpactLevel,
    NeedsReviewReason, OverrideStatus, PrivilegesRequired, Reachability, ReviewAction,
    SensitiveData, Severity, SeveritySource, TestFramework, TestRunPurpose, TestRunResult,
    UserInteraction, VerificationLevel,
};
pub use api_types::llm::{
    AgentGroup, ConnectorTestStatus, DecisionEngine, DecisionSource, EvaluationDepth,
    EvaluationReason, EvaluationStatus, HealthBackVia, HealthCause, HealthState, LlmConnectorKind,
    LlmErrorClass, ModelRole, ModelTier, ParamSource, ParamSources, PriceSource, TierSource,
};
pub use api_types::llm_setup::{
    DecisionModelWarning, EvaluateRefusalReason, ExclusionReason, ImportSkipReason, ModelListError,
    ModelListStatus, ProbeModelState, ProbeOrigin, ProbeOutcome, ProbeRunStatus, ProposalOrigin,
    ProposalReason, ProposalStatus, ProposalWarning, RankMethod, SeatReason,
};
pub use api_types::profile::{
    MapEdgeKind, MapLayer, MapNodeKind, ProfileModelStatus, ProfileRunStatus, ProfileRunTrigger,
    TechCategory, TechConfidence, TechEvidenceKind,
};
pub use api_types::projects::{RepoAccessReason, RepoAccessState, RepoVisibility};
pub use api_types::scans::{
    AgentClass, AnalyserRunStatus, AnalyserTool, CandidateStatus, CostSource, CoverageReason,
    HitDisposition, LlmCallOutcome, PartialReason, PhaseStatus, ScanErrorCode, ScanKind, ScanPhase,
    ScanStatus, ScanTrigger, SubmoduleStatus, TaskKind, TaskStatus,
};
pub use api_types::scans::{
    CheckKind, CheckReason, CheckState, PackSignalKind, PreviewProfileState, TargetedThreatModel,
};
pub use api_types::scans::{ModelSwitchKind, UsageRole};
pub use api_types::settings::{
    CommandMode, DecisionMode, ProjectDecisionMode, RegistryKind, SubmoduleMode,
};
pub use api_types::threat_models::{
    ChangeRequestStatus, PreliminaryFill, ThreatModelOrigin, ThreatModelStatus, TmChangeKind,
    TmExposure, TmPatchKind, TmSection, TmSensitivity, TmThreatOrigin,
};

api_types::wire_enum! {
    /// Why an LLM call was made (`llm_calls.purpose`, § 30.12): a scan, or a run outside scans
    /// (aptitude probe, proposal judge, profile model layer) named by `llm_calls.run_id`.
    pub enum LlmCallPurpose {
        Scan => "scan",
        Probe => "probe",
        Judge => "judge",
        Profile => "profile",
    }
}

api_types::wire_enum! {
    /// Where a project's source comes from (`projects.source_kind`). Benchmark projects read
    /// `BENCH_APPS_DIR/<bench_app>` and carry a placeholder `repo_url` that is never cloned.
    pub enum ProjectSourceKind {
        Github => "github",
        BenchLocal => "bench_local",
    }
}

api_types::wire_enum! {
    /// Indexing tier of a file (§ 8.2).
    pub enum FileTier {
        Full => "full",
        Basic => "basic",
        Text => "text",
    }
}

api_types::wire_enum! {
    /// Parse result of one file (`code_files.parse_status`).
    pub enum ParseStatus {
        Ok => "ok",
        Partial => "partial",
        Failed => "failed",
        Skipped => "skipped",
    }
}

api_types::wire_enum! {
    /// Kind of a code unit (`code_units.kind`).
    pub enum UnitKind {
        Function => "function",
        Method => "method",
        Class => "class",
        Module => "module",
        File => "file",
    }
}

api_types::wire_enum! {
    /// Kind of a call-graph edge (`code_edges.kind`).
    pub enum EdgeKind {
        Call => "call",
        Dispatch => "dispatch",
        Import => "import",
        NameOnly => "name_only",
    }
}

api_types::wire_enum! {
    /// Kind of an entry point (`entry_points.kind`, § 8.3).
    pub enum EntryPointKind {
        HttpRoute => "http_route",
        Rpc => "rpc",
        Cli => "cli",
        MessageHandler => "message_handler",
        Scheduled => "scheduled",
        Main => "main",
        Serverless => "serverless",
        ExportedApi => "exported_api",
        ServerAction => "server_action",
    }
}

api_types::wire_enum! {
    /// Kind of an index marker (`code_markers.kind`).
    pub enum MarkerKind {
        Injection => "injection",
        Control => "control",
    }
}

/// Money: integer micro-USD (1 USD = 1,000,000), never floating point (§ 3).
pub type Micros = i64;

/// One US dollar in [`Micros`].
pub const MICROS_PER_USD: Micros = 1_000_000;

/// How many severity levels a `protected` finding is lowered (§ 12.3; decided by the user as
/// ADR 0038 D11: two levels, never below `low`). One constant, so the product decision
/// is a one-line change.
pub const PROTECTED_SEVERITY_DROP_LEVELS: usize = 2;

/// Bit of `class` in the `classes_planned` / `classes_done` masks of `scan_unit_coverage`
/// (bit 0 = `injection` ... bit 5 = `business_logic`, the order of [`AgentClass::ALL`]).
pub fn class_bit(class: AgentClass) -> i16 {
    let index = AgentClass::ALL
        .iter()
        .position(|c| *c == class)
        .expect("every class is in ALL");
    1 << index
}

/// The classes whose bits are set in `mask`.
pub fn classes_from_mask(mask: i16) -> Vec<AgentClass> {
    AgentClass::ALL
        .iter()
        .copied()
        .filter(|c| mask & class_bit(*c) != 0)
        .collect()
}

/// `severity` lowered by `levels`, never below `low` (`info` stays `info`).
pub fn lower_severity(severity: Severity, levels: usize) -> Severity {
    if severity == Severity::Info {
        return severity;
    }
    let i = Severity::ALL
        .iter()
        .position(|s| *s == severity)
        .expect("in ALL");
    let floor = Severity::ALL
        .iter()
        .position(|s| *s == Severity::Low)
        .expect("in ALL");
    Severity::ALL[i.saturating_sub(levels).max(floor)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_bits_are_distinct_and_fit_the_mask_column() {
        let all: i16 = AgentClass::ALL.iter().map(|c| class_bit(*c)).sum();
        assert_eq!(all, 63);
        assert_eq!(
            classes_from_mask(0b101),
            vec![AgentClass::Injection, AgentClass::SecretsCrypto]
        );
    }

    #[test]
    fn severity_order_and_protected_lowering() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        assert_eq!(
            lower_severity(Severity::Critical, PROTECTED_SEVERITY_DROP_LEVELS),
            Severity::Medium
        );
        // ADR 0038 D11: critical shows as medium, high as low, never below low.
        assert_eq!(
            lower_severity(Severity::High, PROTECTED_SEVERITY_DROP_LEVELS),
            Severity::Low
        );
        assert_eq!(lower_severity(Severity::Low, 2), Severity::Low);
        assert_eq!(lower_severity(Severity::Medium, 2), Severity::Low);
        assert_eq!(lower_severity(Severity::Info, 2), Severity::Info);
    }

    #[test]
    fn wire_strings_round_trip() {
        for k in ProjectSourceKind::ALL {
            assert_eq!(ProjectSourceKind::parse(k.as_str()), Some(*k));
        }
        assert_eq!(ScanPhase::parse("isotest"), Some(ScanPhase::Isotest));
        assert_eq!(ScanPhase::parse("nope"), None);
    }
}
