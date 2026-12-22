//! Agents and prompts (`docs/design/stage2.md` § 5, § 8-16; ADR 0035).
//!
//! The [`Agents`] trait has one typed input and output per task kind; the worker (WP5) calls
//! it. [`LlmAgents`] is the implementation (WP6): prompt registry ([`prompts`]), fencing of
//! untrusted text ([`fence`]), secret masking before any prompt is built ([`mask`]), read-only
//! snapshot tools ([`tools`], [`snapshot`]), the agent loop ([`runner`]) and one module per
//! task kind. [`Unimplemented`] remains for tests that need an agent that does nothing.

pub mod common;
pub mod critic;
pub mod fence;
pub mod first_pass;
pub mod hints;
pub mod hunt;
pub mod mapping;
pub mod markers;
pub mod mask;
pub mod planner;
pub mod probe;
pub mod profile;
pub mod profile_threats;
pub mod prompts;
pub mod report;
pub mod runner;
pub mod snapshot;
pub mod store;
pub mod test_writer;
pub mod tools;

use std::sync::Arc;

pub use runner::{AgentSettings, GroupLimits};
pub use store::{MemoryStore, PgStore, SnapshotStore};

use api_types::findings::{ControlKind, ExploitPath, FindingFacts};
use api_types::llm::AgentGroup;
use api_types::scans::AgentClass;
use api_types::threat_models::{ThreatModelContent, TmItemChange};
use app_core::NotImplemented;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Everything an agent task may use: the scan, the pristine snapshot on the worker, the index
/// snapshot, the language for reports, cancellation. The LLM client is passed by the caller.
#[derive(Debug, Clone)]
pub struct AgentContext {
    pub scan_id: Uuid,
    pub task_id: Option<Uuid>,
    /// Root of the worker's pristine clone (tools refuse paths outside it and symlinks).
    pub source_root: std::path::PathBuf,
    pub index_snapshot_id: Uuid,
    /// Approved threat model (or the scan's draft with suppressive parts withheld, § 5.4).
    pub threat_model: Option<ThreatModelContent>,
    pub threat_model_unapproved: bool,
    /// Output language of reports (`projects.output_language`).
    pub output_language: String,
    /// Fenced resolver context: false-positive and accepted-risk decisions with reasons.
    pub resolver_context: Vec<String>,
    pub cancel: CancellationToken,
}

/// A location in the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeLocation {
    pub file_path: String,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub unit_ref: Option<String>,
}

// --- Mapping (§ 6.1, § 16.2) ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MappingInput {
    /// Deterministic digest of the index (manifests, modules, entry points, sinks, README
    /// excerpts), capped at 30% of the Mapping model's context.
    pub digest: Value,
    pub approved: Option<ThreatModelContent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MappingOutput {
    pub app_map: Value,
    /// The draft: approved version plus evidence-backed item changes.
    pub draft: ThreatModelContent,
    pub changes: Vec<TmItemChange>,
    /// Entry points the agent promoted (unit refs); never removes any.
    pub promoted_entry_points: Vec<String>,
}

// --- Planner (§ 9) ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannerInput {
    pub app_map: Value,
    pub units_summary: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusinessFlow {
    pub name: String,
    pub unit_refs: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannerOutput {
    pub flows: Vec<BusinessFlow>,
}

// --- First pass (§ 10.2) ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirstPassInput {
    pub unit_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitRelevance {
    pub unit_ref: String,
    pub relevant_classes: Vec<AgentClass>,
    pub attacker_input_reaches: bool,
    /// Suspicion score 0-4 (§ 10.2); input to the priority score (§ 9.2).
    pub suspicion: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirstPassOutput {
    pub units: Vec<UnitRelevance>,
    /// Decision-layer answers when the layer ran (`shadow` or `active`, § 18), recorded in the
    /// task result; `None` when the layer is off or failed closed.
    pub decision: Option<Value>,
}

// --- Hunt (§ 10.3) ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntInput {
    pub class: AgentClass,
    pub entry_point: Option<String>,
    /// `business_logic` hunts: the Planner's flow (§ 9.3), passed fenced.
    pub flow: Option<BusinessFlow>,
    /// Primary target units (count for coverage) and context units.
    pub target_units: Vec<String>,
    pub context_units: Vec<String>,
    pub analyser_hit_ids: Vec<i64>,
    /// Untrusted hints from the project profile (§ 31.9, § 33.11), chosen when the plan is made
    /// and stored with the task, so a retry, another replica or a continuation sees the same.
    /// `None` without a profile, for quick scans and for tasks planned before hints existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_hints: Option<HuntProfileHints>,
    /// The question of a check pack when this hunt is a question task of a targeted scan
    /// (`docs/design/stage2.md` § 36.2, § 36.9.2). `None` for every other hunt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_check: Option<PackCheckQuestion>,
}

/// The question of one pack check, asked of the target units (§ 36.2 "Question checks"). Pack
/// files are our own, reviewed text; the code they are asked about is fenced as data, and the
/// question itself ends with the sentence that says so ([`app_core::packs::DATA_SENTENCE`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackCheckQuestion {
    /// `<pack-id>.<name>`.
    pub check_id: String,
    /// The English title of the check (it names the flaw).
    pub title: String,
    /// The check's CWE ids, main class first. A candidate with another CWE is dropped.
    pub cwe: Vec<String>,
    pub question: String,
    /// What counts as a finding, and what does not.
    pub finding: Vec<String>,
    pub not_finding: Vec<String>,
}

/// Most technologies in one hunt's profile hints (§ 33.11).
pub const MAX_HINT_TECHNOLOGIES: usize = 20;
/// Most focus areas in one hunt's profile hints.
pub const MAX_HINT_FOCUS_AREAS: usize = 3;
/// Upper bound of the rendered hints block in bytes (before fencing); entries beyond it are
/// dropped whole, lowest priority first.
pub const MAX_HINT_BYTES: usize = 4096;

/// Hints from the project profile for one hunt (§ 31.9, § 33.11). Repository-derived and
/// model-written text: rendered fenced and labelled as untrusted data. Hints may raise a
/// Hunter's attention; they never suppress, dismiss or lower a candidate, and no code path
/// filters, drops or ranks a candidate by them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntProfileHints {
    /// The profile version the hints come from (`project_profiles.id`, also in
    /// `config_snapshot.profile_id`).
    pub profile_id: uuid::Uuid,
    /// At most [`MAX_HINT_TECHNOLOGIES`], categories relevant to the hunt's class first.
    pub technologies: Vec<HintTechnology>,
    /// Focus areas whose nodes cover a target unit and whose classes include the hunt's class
    /// (or name none), at most [`MAX_HINT_FOCUS_AREAS`], highest priority first.
    pub focus_areas: Vec<HintFocusArea>,
}

/// A detected technology (`Technology` of the profile, reduced).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HintTechnology {
    /// Rule id, `[a-z0-9-]`.
    pub id: String,
    /// Product name from the rule file (not repository text), at most 60 characters.
    pub name: String,
    pub category: api_types::profile::TechCategory,
}

/// A focus area written by the profile's model layer (validated, § 31.8), reduced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HintFocusArea {
    /// At most 120 characters.
    pub title: String,
    /// At most 400 characters.
    pub reason: String,
    /// 1 (highest) to 3.
    pub priority: i16,
}

/// A Hunter's structured claim (becomes a `candidates` row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateClaim {
    pub cwe: String,
    pub title: String,
    pub location: CodeLocation,
    /// Source -> sink steps.
    pub path: Vec<CodeLocation>,
    pub claim: String,
    /// Conditions the exploit needs (§ 10.3 `preconditions`).
    pub preconditions: Vec<String>,
    pub confidence: Option<i16>,
    pub analyser_hit_ids: Vec<i64>,
}

/// An analyser hit a Hunter looked at and dismissed, with its reason (§ 10.3 `dismissed_hits`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissedHit {
    pub hit_id: i64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntOutput {
    pub candidates: Vec<CandidateClaim>,
    /// Analyser hits the Hunter looked at and dismissed.
    pub dismissed_hits: Vec<DismissedHit>,
}

// --- Critic, re-examination, control recheck (§ 11) ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticInput {
    pub claim: CandidateClaim,
    /// For a re-examination: the open finding.
    pub finding_id: Option<Uuid>,
    /// Fenced resolver note of a requested re-verification.
    pub resolver_note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Exploitable,
    Refuted,
    Protected,
    Undecided,
}

/// A protecting control named by the Critic (`protected` verdicts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlClaim {
    pub kind: ControlKind,
    pub file_path: String,
    pub symbol: Option<String>,
    pub description: String,
}

/// `critic_verdict.v1` (§ 11.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticOutput {
    pub verdict: Verdict,
    pub undecided_reason: Option<String>,
    pub note: Option<String>,
    pub exploit_path: Option<ExploitPath>,
    pub controls: Vec<ControlClaim>,
    pub facts: Option<FindingFacts>,
    /// Re-examination only.
    pub fixed: Option<bool>,
}

// --- Isolated test (§ 13) and report ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestWriteInput {
    pub finding_id: Uuid,
    pub framework_hint: Option<api_types::findings::TestFramework>,
    /// The retry (§ 13, one per finding): the failure output of the first attempt.
    pub previous_failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestWriteOutput {
    pub framework: api_types::findings::TestFramework,
    pub relative_dir: String,
    pub file_name: String,
    pub code: String,
    /// Static review result (code checks, then the Critic model).
    pub review: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportInput {
    pub finding_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportOutput {
    pub title: String,
    pub description: String,
    pub impact: String,
    pub fix_proposal: String,
    pub language: String,
}

/// Errors of an agent task. The worker maps them to task failures; the Critic treats every
/// failure fail-safe (`needs_review`, § 11.5).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum AgentError {
    #[error(transparent)]
    NotImplemented(#[from] NotImplemented),
    #[error(transparent)]
    Llm(#[from] llm::LlmError),
    #[error("iteration limit reached")]
    IterationLimit,
    #[error("cancelled")]
    Cancelled,
    #[error("tool error: {0}")]
    Tool(String),
}

/// One method per task kind. Implementations are stateless across calls; everything a call
/// needs arrives in the context, the input and the client.
#[async_trait::async_trait]
pub trait Agents: Send + Sync {
    async fn mapping(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: MappingInput,
    ) -> Result<MappingOutput, AgentError>;
    async fn planner(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: PlannerInput,
    ) -> Result<PlannerOutput, AgentError>;
    async fn first_pass(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: FirstPassInput,
    ) -> Result<FirstPassOutput, AgentError>;
    async fn hunt(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: HuntInput,
    ) -> Result<HuntOutput, AgentError>;
    /// New candidates, re-examination of open findings and control rechecks.
    async fn critic(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: CriticInput,
    ) -> Result<CriticOutput, AgentError>;
    async fn test_write(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: TestWriteInput,
    ) -> Result<TestWriteOutput, AgentError>;
    async fn report(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: ReportInput,
    ) -> Result<ReportOutput, AgentError>;
}

/// The agent group each task kind runs on.
pub fn group_of(kind: api_types::scans::TaskKind) -> Option<AgentGroup> {
    use api_types::scans::TaskKind as K;
    Some(match kind {
        K::Mapping => AgentGroup::Mapping,
        K::Planner => AgentGroup::Planner,
        K::FirstPass => AgentGroup::FirstPass,
        K::Hunt => AgentGroup::Hunters,
        K::Critic | K::Reexamine | K::ControlRecheck => AgentGroup::Critic,
        K::TestWrite => AgentGroup::TestWriter,
        K::Report => AgentGroup::Reporter,
        K::TestRun => return None,
    })
}

/// The implementation of [`Agents`] over an LLM client (one per scan: the settings carry the
/// limits of the scan's resolved groups, see [`AgentSettings::from_groups`]).
#[derive(Clone)]
pub struct LlmAgents {
    pub store: Arc<dyn SnapshotStore>,
    pub settings: AgentSettings,
}

impl LlmAgents {
    pub fn new(store: Arc<dyn SnapshotStore>, settings: AgentSettings) -> Self {
        Self { store, settings }
    }
}

#[async_trait::async_trait]
impl Agents for LlmAgents {
    async fn mapping(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: MappingInput,
    ) -> Result<MappingOutput, AgentError> {
        mapping::mapping(self, cx, llm, input).await
    }

    async fn planner(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: PlannerInput,
    ) -> Result<PlannerOutput, AgentError> {
        planner::planner(self, cx, llm, input).await
    }

    async fn first_pass(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: FirstPassInput,
    ) -> Result<FirstPassOutput, AgentError> {
        first_pass::first_pass(self, cx, llm, input).await
    }

    async fn hunt(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: HuntInput,
    ) -> Result<HuntOutput, AgentError> {
        hunt::hunt(self, cx, llm, input).await
    }

    async fn critic(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: CriticInput,
    ) -> Result<CriticOutput, AgentError> {
        critic::critic(self, cx, llm, input).await
    }

    async fn test_write(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: TestWriteInput,
    ) -> Result<TestWriteOutput, AgentError> {
        test_writer::test_write(self, cx, llm, input).await
    }

    async fn report(
        &self,
        cx: &AgentContext,
        llm: &llm::LlmClient,
        input: ReportInput,
    ) -> Result<ReportOutput, AgentError> {
        report::report(self, cx, llm, input).await
    }
}

/// An implementation whose every call answers `NotImplemented` (tests of the worker that must
/// not reach an agent).
#[derive(Debug, Clone, Copy, Default)]
pub struct Unimplemented;

macro_rules! unimplemented_agent {
    ($($name:ident: $input:ty => $output:ty;)*) => {
        #[async_trait::async_trait]
        impl Agents for Unimplemented {
            $(
                async fn $name(&self, _cx: &AgentContext, _llm: &llm::LlmClient, _input: $input) -> Result<$output, AgentError> {
                    Err(NotImplemented::new("WP6", concat!("agents::Agents::", stringify!($name))).into())
                }
            )*
        }
    };
}

unimplemented_agent! {
    mapping: MappingInput => MappingOutput;
    planner: PlannerInput => PlannerOutput;
    first_pass: FirstPassInput => FirstPassOutput;
    hunt: HuntInput => HuntOutput;
    critic: CriticInput => CriticOutput;
    test_write: TestWriteInput => TestWriteOutput;
    report: ReportInput => ReportOutput;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_llm_task_kind_has_a_group() {
        for k in api_types::scans::TaskKind::ALL {
            assert_eq!(
                group_of(*k).is_none(),
                *k == api_types::scans::TaskKind::TestRun
            );
        }
    }
}
