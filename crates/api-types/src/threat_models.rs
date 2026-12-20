//! Threat model versions (content schema `threat_model.v1`), diffs and change requests
//! (docs/design/stage2.md § 3.7, § 16, § 21.1).
//!
//! The TypeScript mirror is `web/src/api/types.stage2.ts`; the wire contract test
//! (`crates/api/tests/wire_contract.rs`) keeps both in step.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::UserRef;

crate::wire_enum! {
    /// Status of a threat model version (D2).
    pub enum ThreatModelStatus {
        Draft => "draft",
        Proposed => "proposed",
        Approved => "approved",
        Rejected => "rejected",
        Superseded => "superseded",
    }
}

crate::wire_enum! {
    /// Where a threat model version came from.
    pub enum ThreatModelOrigin {
        Mapping => "mapping",
        AdminEdit => "admin_edit",
        ChangeRequest => "change_request",
    }
}

crate::wire_enum! {
    /// Status of a threat model change request (§ 16.3).
    pub enum ChangeRequestStatus {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        Stale => "stale",
    }
}

crate::wire_enum! {
    /// Asset sensitivity.
    pub enum TmSensitivity {
        Sensitive => "sensitive",
        HighlySensitive => "highly_sensitive",
    }
}

crate::wire_enum! {
    /// Exposure of an entry surface.
    pub enum TmExposure {
        Internet => "internet",
        Internal => "internal",
        Local => "local",
    }
}

crate::wire_enum! {
    /// A list section of the threat model content.
    pub enum TmSection {
        Application => "application",
        Assets => "assets",
        TrustBoundaries => "trust_boundaries",
        EntrySurfaces => "entry_surfaces",
        Roles => "roles",
        AttackerProfiles => "attacker_profiles",
        SecurityControls => "security_controls",
        NotAVulnerability => "not_a_vulnerability",
        Assumptions => "assumptions",
    }
}

crate::wire_enum! {
    /// Operation of a change request patch.
    pub enum TmPatchKind {
        Add => "add",
        Update => "update",
        Remove => "remove",
    }
}

crate::wire_enum! {
    /// Kind of a structural diff entry.
    pub enum TmChangeKind {
        Added => "added",
        Removed => "removed",
        Changed => "changed",
    }
}

/// What the application is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmApplication {
    pub r#type: String,
    pub purpose: String,
}

/// An asset worth protecting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmAsset {
    pub id: String,
    pub name: String,
    pub data_classes: Vec<String>,
    pub sensitivity: TmSensitivity,
}

/// A trust boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmTrustBoundary {
    pub id: String,
    pub description: String,
}

/// An entry surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmEntrySurface {
    pub id: String,
    pub kind: String,
    pub description: String,
    pub exposure: TmExposure,
}

/// A user role.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmRole {
    pub id: String,
    pub name: String,
    pub privileged: bool,
}

/// An attacker profile the Critic plays.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmAttackerProfile {
    pub id: String,
    pub position: String,
    pub capabilities: Vec<String>,
    pub cannot: Vec<String>,
    pub entry_via: Vec<String>,
}

/// A security control of the application.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmSecurityControl {
    pub id: String,
    pub kind: String,
    pub description: String,
    pub r#where: String,
}

/// A statement of what is not a vulnerability here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmNotAVulnerability {
    pub id: String,
    pub statement: String,
    pub scope: String,
}

/// An assumption.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmAssumption {
    pub id: String,
    pub statement: String,
}

/// Threat model content, schema `threat_model.v1` (§ 16.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelContent {
    pub application: TmApplication,
    pub assets: Vec<TmAsset>,
    pub trust_boundaries: Vec<TmTrustBoundary>,
    pub entry_surfaces: Vec<TmEntrySurface>,
    pub roles: Vec<TmRole>,
    pub attacker_profiles: Vec<TmAttackerProfile>,
    pub security_controls: Vec<TmSecurityControl>,
    pub not_a_vulnerability: Vec<TmNotAVulnerability>,
    pub assumptions: Vec<TmAssumption>,
}

/// A version in `threat_models.versions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelVersionSummary {
    pub id: uuid::Uuid,
    pub version_no: i32,
    pub status: ThreatModelStatus,
    pub origin: ThreatModelOrigin,
    pub generated_by_scan_id: Option<uuid::Uuid>,
    pub decided_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// A threat model version with content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelVersion {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub version_no: i32,
    pub status: ThreatModelStatus,
    pub origin: ThreatModelOrigin,
    pub content: ThreatModelContent,
    pub content_hash: String,
    pub base_version_id: Option<uuid::Uuid>,
    pub generated_by_scan_id: Option<uuid::Uuid>,
    pub decided_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<Timestamp>,
    pub decision_note: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `threat_models.get`: the approved version by default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelGetParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub version_id: Option<uuid::Uuid>,
}

/// `threat_models.diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelDiffParams {
    pub project_id: uuid::Uuid,
    pub from: uuid::Uuid,
    pub to: uuid::Uuid,
}

/// One item-level change (by item id).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmItemChange {
    pub section: TmSection,
    pub item_id: String,
    pub change: TmChangeKind,
    pub before: Option<serde_json::Value>,
    pub after: Option<serde_json::Value>,
}

/// Structural diff between two versions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelDiff {
    pub from: uuid::Uuid,
    pub to: uuid::Uuid,
    pub changes: Vec<TmItemChange>,
}

/// `threat_models.approve` (project admin); may carry edited content (validated).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApproveThreatModelParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub content: Option<ThreatModelContent>,
    #[serde(default)]
    pub note: Option<String>,
}

/// `threat_models.reject` (project admin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RejectThreatModelParams {
    pub id: uuid::Uuid,
    pub note: String,
}

/// `threat_models.edit`: creates a new approved version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditThreatModelParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub base_version_id: Option<uuid::Uuid>,
    pub content: ThreatModelContent,
    #[serde(default)]
    pub note: Option<String>,
}

/// A typed change request operation (§ 16.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TmPatchOp {
    pub op: TmPatchKind,
    pub section: TmSection,
    pub item_id: Option<String>,
    pub item: Option<serde_json::Value>,
}

/// A resolver's proposed threat model change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreatModelChangeRequest {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub finding_id: Option<uuid::Uuid>,
    pub base_version_id: uuid::Uuid,
    pub patch: Vec<TmPatchOp>,
    pub reason: String,
    pub requested_by: Option<UserRef>,
    pub status: ChangeRequestStatus,
    pub decided_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<Timestamp>,
    pub decision_note: Option<String>,
    pub result_version_id: Option<uuid::Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `threat_models.change_requests.list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeRequestListQuery {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub status: Option<ChangeRequestStatus>,
}

/// `threat_models.change_requests.create` (resolver).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateChangeRequestParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub finding_id: Option<uuid::Uuid>,
    pub patch: Vec<TmPatchOp>,
    pub reason: String,
}

/// `threat_models.change_requests.decide` (project admin).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecideChangeRequestParams {
    pub id: uuid::Uuid,
    pub approve: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// `verdict_cache.invalidate` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerdictCacheInvalidated {
    pub deleted: i64,
}
