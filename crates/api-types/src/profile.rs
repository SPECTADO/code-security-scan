//! Project profile: technologies, statistics, the architecture map and the optional model layer
//! (`docs/design/stage2.md` § 31, ADR 0045). Every member of the project may read it.
//!
//! Paths, package names, routes and versions come from the repository and the model layer is
//! model output: all of it is untrusted text, rendered as text only. Technology ids, names and
//! categories come from the detection rules in this repository.
//!
//! The TypeScript mirror is `web/src/api/types.onboarding.ts`.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::scans::AgentClass;

crate::wire_enum! {
    /// State of a profile version's model layer (§ 31.8).
    pub enum ProfileModelStatus {
        None => "none",
        Queued => "queued",
        Running => "running",
        Complete => "complete",
        Partial => "partial",
        Failed => "failed",
        SkippedNoModel => "skipped_no_model",
        SkippedZeroBudget => "skipped_zero_budget",
        DeferredDailyLimit => "deferred_daily_limit",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// Status of a model-layer run (§ 31.8).
    pub enum ProfileRunStatus {
        Queued => "queued",
        Running => "running",
        Completed => "completed",
        Partial => "partial",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

crate::wire_enum! {
    /// What started a model-layer run.
    pub enum ProfileRunTrigger {
        Auto => "auto",
        Manual => "manual",
    }
}

crate::wire_enum! {
    /// Category of a detected technology (§ 31.5).
    pub enum TechCategory {
        Language => "language",
        Runtime => "runtime",
        WebFramework => "web_framework",
        FrontendFramework => "frontend_framework",
        ApiStyle => "api_style",
        Orm => "orm",
        DatabaseDriver => "database_driver",
        Datastore => "datastore",
        Auth => "auth",
        Validation => "validation",
        Templating => "templating",
        Queue => "queue",
        CloudSdk => "cloud_sdk",
        Container => "container",
        Orchestration => "orchestration",
        Ci => "ci",
        Iac => "iac",
        TestFramework => "test_framework",
        PackageManager => "package_manager",
        BuildTool => "build_tool",
    }
}

crate::wire_enum! {
    /// How sure a detection is (§ 31.5): declared in a manifest and used in the code, declared
    /// only, or seen in the code (index) only.
    pub enum TechConfidence {
        Strong => "strong",
        Declared => "declared",
        Used => "used",
    }
}

crate::wire_enum! {
    /// Kind of evidence behind a detection (§ 31.5).
    pub enum TechEvidenceKind {
        ManifestDependency => "manifest_dependency",
        Lockfile => "lockfile",
        FilePresent => "file_present",
        EntryPoint => "entry_point",
        Import => "import",
        Marker => "marker",
        ConfigFile => "config_file",
        Language => "language",
    }
}

crate::wire_enum! {
    /// Kind of an architecture map node (§ 31.6). `architecture_map.v2` (§ 35.3) adds `app`
    /// (a deployable application of a monorepo, `app:<path>`) and `package` (a shared package
    /// or library, `pkg:<path>`).
    pub enum MapNodeKind {
        Module => "module",
        Group => "group",
        ExternalService => "external_service",
        Datastore => "datastore",
        Client => "client",
        App => "app",
        Package => "package",
    }
}

crate::wire_enum! {
    /// Layer of a map node, top to bottom (`architecture_map.v2`, § 35.3): clients, entry
    /// points (modules with routes or handlers), services (other application code), shared
    /// code (packages used by several modules), data access (modules that talk to a
    /// datastore), datastores, outside services.
    pub enum MapLayer {
        Client => "client",
        Entry => "entry",
        Service => "service",
        Shared => "shared",
        DataAccess => "data_access",
        Datastore => "datastore",
        External => "external",
    }
}

crate::wire_enum! {
    /// Kind of an architecture map edge (§ 31.6).
    pub enum MapEdgeKind {
        Import => "import",
        Call => "call",
        UsesService => "uses_service",
        UsesDatastore => "uses_datastore",
        Serves => "serves",
    }
}

crate::wire_enum! {
    /// What the profile waits for when there is none yet (§ 31.13).
    pub enum ProfileWaitingFor {
        ProjectNotReady => "project_not_ready",
        FirstScan => "first_scan",
        NoScan => "no_scan",
    }
}

/// One piece of evidence for a detected technology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechEvidence {
    pub kind: TechEvidenceKind,
    /// Repository-relative path (untrusted text, at most 1024 bytes).
    pub path: Option<String>,
    /// E.g. the dependency name or the entry-point framework (untrusted text, at most 200).
    pub detail: Option<String>,
}

/// A detected technology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technology {
    /// Rule id from `crates/worker/data/profile_rules.toml`, e.g. `express`, `prisma`, `gin`.
    pub id: String,
    pub name: String,
    pub category: TechCategory,
    pub confidence: TechConfidence,
    /// Version range or version from a manifest (untrusted text, at most 64).
    pub version: Option<String>,
    /// At most 5.
    pub evidence: Vec<TechEvidence>,
}

/// Files and lines of one language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageStat {
    pub language: String,
    pub files: i32,
    pub lines: i64,
}

/// A count per kind (entry points by kind, sinks by kind).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindCount {
    pub kind: String,
    pub count: i32,
}

/// Statistics of the profiled snapshot (§ 31.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileStats {
    pub files: i32,
    pub units: i32,
    pub lines: i64,
    pub languages: Vec<LanguageStat>,
    pub entry_points: i32,
    pub entry_points_by_kind: Vec<KindCount>,
    pub sinks_by_kind: Vec<KindCount>,
    pub test_files: i32,
    pub vendored_files: i32,
    pub generated_files: i32,
    /// No entry point found in a full-tier project (§ 8.2).
    pub library_mode: bool,
    /// The snapshot predates manifest collection: manifest-based detections are missing.
    pub manifests_missing: bool,
}

/// A node of the architecture map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapNode {
    /// Stable within the version: `m:<path>`, `g:<path>`, `svc:<id>`, `db:<id>`, `client:<id>`.
    pub id: String,
    pub kind: MapNodeKind,
    /// Path or detected name (untrusted text, at most 200).
    pub label: String,
    pub path: Option<String>,
    /// Enclosing `group` node, if any.
    pub parent: Option<String>,
    pub language: Option<String>,
    pub files: i32,
    pub units: i32,
    pub entry_points: i32,
    pub sinks: i32,
    /// Technology ids seen in this node.
    pub tech: Vec<String>,
    /// `architecture_map.v2` (§ 35.3): the node's layer; absent in v1 maps.
    #[serde(default)]
    pub layer: Option<MapLayer>,
    /// `architecture_map.v2`: a widely used module (at least 6 users through imports or calls,
    /// and either more than 30 % of all modules or at least 40 % of the modules of its own
    /// top-level container). Its incoming edges stay in `edges`; the web hides them until the
    /// hub or the other end is selected.
    #[serde(default)]
    pub hub: bool,
    /// `architecture_map.v2`: modules that use this node (all incoming module edges); 0 in v1
    /// maps.
    #[serde(default)]
    pub used_by: i32,
}

/// An aggregated edge between two nodes. In `architecture_map.v2` (§ 35.3) there is one edge
/// per pair of nodes: `kind` is the heaviest kind, `kinds` every kind seen, `weight` the sum of
/// both directions and `both_ways` whether the pair also depends the other way round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEdge {
    pub from: String,
    pub to: String,
    pub kind: MapEdgeKind,
    pub weight: i32,
    /// `architecture_map.v2`: every kind of the pair; empty in v1 maps.
    #[serde(default)]
    pub kinds: Vec<MapEdgeKind>,
    /// `architecture_map.v2`: `to` also depends on `from`.
    #[serde(default)]
    pub both_ways: bool,
}

/// An HTTP route (or other entry point) attached to a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRoute {
    pub node: String,
    /// `http_route`, `rpc`, `cli`, ... (§ 3.5 entry point kinds).
    pub kind: String,
    pub method: Option<String>,
    /// Untrusted text, at most 300.
    pub route: Option<String>,
    pub framework: Option<String>,
}

/// What the caps left out (§ 31.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapOmitted {
    pub nodes: i32,
    pub edges: i32,
    pub routes: i32,
}

/// The architecture map (`architecture_map.v1`, § 31.6; `v2` from § 35.3 with layers,
/// applications and packages, hubs and one edge per pair), drawn by the web. A stored v1 map
/// still reads: the v2 fields take their defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureMap {
    pub version: i16,
    /// Small modules were folded into groups to stay within the caps.
    pub collapsed: bool,
    pub nodes: Vec<MapNode>,
    pub edges: Vec<MapEdge>,
    pub routes: Vec<MapRoute>,
    pub omitted: MapOmitted,
}

/// A model-written name and description of one map node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDescription {
    pub node_id: String,
    /// At most 60 characters.
    pub name: String,
    /// At most 300 characters.
    pub description: String,
}

/// An area scans should focus on (model output; raises priorities only, § 31.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusArea {
    /// At most 120 characters.
    pub title: String,
    /// At most 400 characters.
    pub reason: String,
    pub node_ids: Vec<String>,
    pub classes: Vec<AgentClass>,
    /// 1 (highest) ..= 3.
    pub priority: i16,
}

/// The model layer of a profile (`profile_model.v1`, § 31.8). Model output: text only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileModelLayer {
    /// At most 1200 characters.
    pub summary: String,
    pub modules: Vec<ModuleDescription>,
    pub focus_areas: Vec<FocusArea>,
    pub model_name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: Timestamp,
    /// Carried unchanged from an earlier version (the code changed since).
    pub stale: bool,
    /// The run ended before every part was described.
    pub partial: bool,
}

/// A model-layer run (cost visible to members like scan usage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRunInfo {
    pub id: uuid::Uuid,
    pub status: ProfileRunStatus,
    pub trigger: ProfileRunTrigger,
    pub model_name: Option<String>,
    pub cost_ceiling_micros: i64,
    pub cost_spent_micros: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
    pub partial_reasons: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<Timestamp>,
}

/// One profile version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectProfile {
    pub id: uuid::Uuid,
    pub project_id: uuid::Uuid,
    pub version_no: i32,
    pub commit_sha: String,
    pub source_scan_id: Option<uuid::Uuid>,
    pub detector_version: i16,
    pub technologies: Vec<Technology>,
    pub stats: ProfileStats,
    pub architecture_map: ArchitectureMap,
    pub model_status: ProfileModelStatus,
    pub model_layer: Option<ProfileModelLayer>,
    pub last_run: Option<ProfileRunInfo>,
    /// Earliest time the model layer may run again (at most once a day, § 31.8).
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_model_run_after: Option<Timestamp>,
    /// The ceiling the next model-layer run would get (0 = off).
    pub effective_ceiling_micros: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `projects.profile.get` result: the profile, or what it waits for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileResponse {
    pub profile: Option<ProjectProfile>,
    pub waiting_for: Option<ProfileWaitingFor>,
}

/// `projects.profile.get` params: the latest version unless `version_id` is given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileGetParams {
    pub project_id: uuid::Uuid,
    #[serde(default)]
    pub version_id: Option<uuid::Uuid>,
}

/// A profile version in the version list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileVersionSummary {
    pub id: uuid::Uuid,
    pub version_no: i32,
    pub commit_sha: String,
    pub model_status: ProfileModelStatus,
    pub technologies: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `projects.profile.refresh` params (project admin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshProfileParams {
    pub project_id: uuid::Uuid,
    /// Also run the model layer when the rules allow it (§ 31.8). Default `true`.
    #[serde(default)]
    pub model_layer: Option<bool>,
}
