//! What the LLMs do now (`docs/design/stage2.md` § 37, ADR 0059): `llm_activity.get`.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::llm::AgentGroup;
use crate::scans::ScanKind;

crate::wire_enum! {
    /// What a model works on: a scan, a model evaluation, a project profile or the comparison
    /// of models for an assignment proposal.
    pub enum LlmWork {
        Scan => "scan",
        Evaluation => "evaluation",
        Profile => "profile",
        Proposal => "proposal",
    }
}

crate::wire_enum! {
    /// What waiting work waits for.
    pub enum LlmWaitsFor {
        Scan => "scan",
        Evaluation => "evaluation",
    }
}

/// One model at one kind of work. A model with several kinds of work has several entries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmActivityModel {
    pub model_id: uuid::Uuid,
    pub model_name: String,
    pub provider_name: String,
    /// The provider's limit of models at the same time; `null` = none.
    pub provider_max_models: Option<i32>,
    pub work: LlmWork,
    pub agent_group: AgentGroup,
    /// `null` when the work is not a scan or the caller may not read its project; the same holds
    /// for the next three.
    pub scan_id: Option<uuid::Uuid>,
    pub scan_kind: Option<ScanKind>,
    pub project_id: Option<uuid::Uuid>,
    pub project_name: Option<String>,
    /// Since when the model works without a switch.
    #[serde(with = "time::serde::rfc3339")]
    pub since: Timestamp,
    pub active_calls: i32,
    pub waiting_calls: i32,
    /// Finished and planned steps of this work; both `null` when not known.
    pub done: Option<i32>,
    pub total: Option<i32>,
}

/// A scan or an evaluation that has not started because of a provider's limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmActivityQueued {
    pub work: LlmWork,
    /// Evaluations only.
    pub model_name: Option<String>,
    /// Scans only; `null` when the caller may not read the project (also the next three).
    pub scan_id: Option<uuid::Uuid>,
    pub scan_kind: Option<ScanKind>,
    pub project_id: Option<uuid::Uuid>,
    pub project_name: Option<String>,
    pub waits_for: LlmWaitsFor,
    #[serde(with = "time::serde::rfc3339")]
    pub since: Timestamp,
}

/// `llm_activity.get` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmActivity {
    pub models: Vec<LlmActivityModel>,
    pub queue: Vec<LlmActivityQueued>,
}

/// Why a queued scan has not started (`Scan.llm_wait`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanLlmWait {
    pub waits_for: LlmWaitsFor,
    /// The project of the scan that goes first.
    pub project_id: Option<uuid::Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub since: Timestamp,
}
