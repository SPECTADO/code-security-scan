//! Project profile domain logic (`docs/design/stage2.md` § 31, ADR 0045): manifest facts and
//! technology detection (§ 31.5), the code fingerprint (§ 31.4), the architecture map builder
//! (§ 31.6) and the statistics (§ 31.7). Pure functions over validated index records and
//! manifest facts, no I/O; the worker collects the facts and stores the result.

pub mod detect;
pub mod hierarchy;
pub mod manifest;
pub mod map;
pub mod rules;
pub mod stats;

use api_types::profile::{ArchitectureMap, ProfileStats, Technology};

use crate::repo::index::SnapshotGraph;

/// Version of the detection rules and the map builder (§ 31.4); a change creates a new profile
/// version even for unchanged code. 2: `architecture_map.v2` (§ 35.10), so the next profile run
/// of every project rebuilds its map even when the code is unchanged.
pub const DETECTOR_VERSION: i16 = 2;
/// Version of the architecture map JSON (`architecture_map.v2`, § 35.3 and § 35.10). Stored v1
/// maps stay readable (the v2 fields default) and the web groups them itself until the next
/// profile run replaces them.
pub const MAP_VERSION: i16 = 2;
/// Caps of the architecture map (§ 31.6).
pub const MAP_MAX_MODULE_NODES: usize = 60;
pub const MAP_MAX_OTHER_NODES: usize = 30;
pub const MAP_MAX_EDGES: usize = 200;
pub const MAP_MAX_ROUTES: usize = 300;
/// The model layer runs at most once per project in this many seconds (§ 31.8).
pub const MODEL_LAYER_MIN_INTERVAL_SECS: i64 = 24 * 3600;
/// Profile versions kept per project (older ones are pruned by `maintenance.prune`).
pub const VERSIONS_KEPT: i64 = 20;

/// The model-free layer of one snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelFree {
    pub code_fingerprint: String,
    pub technologies: Vec<Technology>,
    pub stats: ProfileStats,
    pub architecture_map: ArchitectureMap,
}

/// Detection, map, statistics and fingerprint of a snapshot.
pub fn build(
    rules: &rules::RuleSet,
    g: &SnapshotGraph,
    manifests: Option<&manifest::ManifestFacts>,
) -> ModelFree {
    let det = detect::detect(rules, g, manifests);
    let architecture_map = map::build_map(rules, g, &det);
    ModelFree {
        code_fingerprint: stats::fingerprint(g, manifests),
        stats: stats::stats(g, manifests.is_none()),
        technologies: det.technologies,
        architecture_map,
    }
}
