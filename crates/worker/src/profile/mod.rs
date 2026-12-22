//! Project profile (`docs/design/stage2.md` § 31, ADR 0045) on the worker:
//!
//! - [`collect`]: manifest facts from the pristine source copy in `scan.index`;
//! - [`build`]: `profile.build`, the model-free layer (detection, map, statistics, fingerprint)
//!   and the model-layer decision;
//! - [`describe`]: `profile.describe`, the model layer within the run's ceiling;
//! - [`prelim`]: the preliminary threat model made from the profile (ADR 0050);
//! - [`auto_scan`]: `project.auto_scan`, the automatic tools-only scan when a project becomes
//!   ready.
//!
//! The rules (`data/profile_rules.toml`) are embedded at build time and parsed once.

pub mod auto_scan;
pub mod build;
pub mod collect;
pub mod describe;
pub mod prelim;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use app_core::domain::jobs as k;
use app_core::profile::rules::RuleSet;

use crate::handlers::JobHandler;
use crate::scan::models::{DbModelProvider, ModelProvider};

/// The embedded detection rules.
pub const RULES_SRC: &str = include_str!("../../data/profile_rules.toml");

/// The parsed rules (validated by a test; a broken file is a build defect).
pub fn rules() -> &'static RuleSet {
    static R: OnceLock<RuleSet> = OnceLock::new();
    R.get_or_init(|| RuleSet::parse(RULES_SRC).unwrap_or_else(|e| panic!("profile rules: {e}")))
}

/// Adds the profile job handlers to the stage-2 registry. The model layer resolves models over
/// the database with its own provider (the scan's provider counts scan resolutions).
pub fn register(
    m: &mut HashMap<&'static str, Arc<dyn JobHandler>>,
    env: &Arc<crate::scan::ScanEnv>,
    stack: &llm::StackAddresses,
) {
    let models: Arc<dyn ModelProvider> = Arc::new(DbModelProvider {
        keyring: env.keyring.clone(),
        stack: stack.clone(),
        lookup: None,
    });
    register_with(m, env, models);
}

/// [`register`] with an explicit model provider (tests).
pub fn register_with(
    m: &mut HashMap<&'static str, Arc<dyn JobHandler>>,
    env: &Arc<crate::scan::ScanEnv>,
    models: Arc<dyn ModelProvider>,
) {
    m.insert(
        k::PROFILE_BUILD,
        Arc::new(build::BuildJob {
            pool: env.pool.clone(),
            models: models.clone(),
        }),
    );
    m.insert(
        k::PROFILE_DESCRIBE,
        Arc::new(describe::DescribeJob {
            pool: env.pool.clone(),
            models,
        }),
    );
    m.insert(
        k::PROJECT_AUTO_SCAN,
        Arc::new(auto_scan::AutoScanJob {
            pool: env.pool.clone(),
        }),
    );
}

/// Size cap of the profile hints a full scan passes to Mapping (bytes of JSON).
pub const HINTS_MAX_BYTES: usize = 24 * 1024;

/// The latest profile of the project as Mapping hints (§ 31.9): technologies (id, name,
/// category, confidence), statistics, the map's module list (with descriptions when the model
/// layer has them) and the focus areas. `None` without a profile.
pub async fn scan_hints(
    pool: &sqlx::PgPool,
    project_id: uuid::Uuid,
) -> anyhow::Result<Option<(uuid::Uuid, serde_json::Value)>> {
    use api_types::profile::{ArchitectureMap, MapNodeKind, ProfileModelLayer, Technology};
    use serde_json::json;
    let Some(p) = app_core::repo::profiles::latest_of(pool, project_id).await? else {
        return Ok(None);
    };
    let techs: Vec<Technology> = serde_json::from_value(p.technologies.clone()).unwrap_or_default();
    let map: Option<ArchitectureMap> = serde_json::from_value(p.architecture_map.clone()).ok();
    let layer: Option<ProfileModelLayer> = p
        .model_layer
        .clone()
        .and_then(|l| serde_json::from_value(l).ok());
    let describe = |id: &str| {
        layer
            .as_ref()
            .and_then(|l| l.modules.iter().find(|m| m.node_id == id))
            .map(|m| format!("{}: {}", m.name, m.description))
    };
    let mut modules: Vec<serde_json::Value> = map
        .iter()
        .flat_map(|m| m.nodes.iter())
        .filter(|n| matches!(n.kind, MapNodeKind::Module | MapNodeKind::Group))
        .map(|n| {
            json!({
                "id": n.id, "path": n.path, "units": n.units,
                "entry_points": n.entry_points, "tech": n.tech, "description": describe(&n.id),
            })
        })
        .collect();
    modules.sort_by_key(|m| std::cmp::Reverse(m["units"].as_i64().unwrap_or(0)));
    let mut hints = json!({
        "profile_version": p.version_no,
        "technologies": techs.iter().map(|t| json!({
            "id": t.id, "name": t.name, "category": t.category, "confidence": t.confidence,
        })).collect::<Vec<_>>(),
        "stats": p.stats,
        "modules": modules,
        "focus_areas": layer.as_ref().map(|l| l.focus_areas.clone()).unwrap_or_default(),
        "model_layer_stale": layer.as_ref().map(|l| l.stale),
    });
    // Keep within the cap: drop the smallest modules first.
    while hints.to_string().len() > HINTS_MAX_BYTES && !modules.is_empty() {
        modules.pop();
        hints["modules"] = json!(modules);
    }
    Ok(Some((p.id, hints)))
}

/// Focus areas of the profile version a full scan recorded (`config_snapshot.profile_id`,
/// § 31.9), resolved to map node ids, for the plan's priority raise.
#[derive(Debug, Clone, Default)]
pub struct FocusIndex {
    node_ids: std::collections::BTreeSet<String>,
    areas: Vec<(
        std::collections::BTreeSet<String>,
        Vec<api_types::scans::AgentClass>,
    )>,
}

impl FocusIndex {
    /// Loads the focus areas of `profile_id` (none when the version or its model layer is gone).
    pub async fn load(pool: &sqlx::PgPool, profile_id: uuid::Uuid) -> anyhow::Result<Self> {
        use api_types::profile::{ArchitectureMap, ProfileModelLayer};
        let Some(p) = app_core::repo::profiles::by_id(pool, profile_id).await? else {
            return Ok(Self::default());
        };
        let map: Option<ArchitectureMap> = serde_json::from_value(p.architecture_map).ok();
        let layer: Option<ProfileModelLayer> =
            p.model_layer.and_then(|l| serde_json::from_value(l).ok());
        Ok(Self::new(map.as_ref(), layer.as_ref()))
    }

    pub fn new(
        map: Option<&api_types::profile::ArchitectureMap>,
        layer: Option<&api_types::profile::ProfileModelLayer>,
    ) -> Self {
        let node_ids = map
            .map(|m| m.nodes.iter().map(|n| n.id.clone()).collect())
            .unwrap_or_default();
        let areas = layer
            .map(|l| {
                l.focus_areas
                    .iter()
                    .map(|f| (f.node_ids.iter().cloned().collect(), f.classes.clone()))
                    .collect()
            })
            .unwrap_or_default();
        Self { node_ids, areas }
    }

    pub fn is_empty(&self) -> bool {
        self.areas.is_empty()
    }

    /// Whether a unit in module directory `dir` lies under a focus area for `class`.
    pub fn raises(&self, class: api_types::scans::AgentClass, dir: &str) -> bool {
        if self.areas.is_empty() {
            return false;
        }
        let ids: std::collections::BTreeSet<&str> =
            self.node_ids.iter().map(String::as_str).collect();
        let Some(node) = app_core::profile::map::node_for_dir(&ids, dir) else {
            return false;
        };
        self.areas
            .iter()
            .any(|(nodes, classes)| classes.contains(&class) && nodes.contains(&node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::domain::TechCategory;

    #[test]
    fn the_embedded_rules_parse_and_cover_the_required_technologies() {
        let r = rules();
        for id in [
            "express",
            "fastify",
            "nestjs",
            "nextjs",
            "koa",
            "hono",
            "prisma",
            "typeorm",
            "drizzle",
            "sequelize",
            "mongoose",
            "knex",
            "gin",
            "echo",
            "chi",
            "fiber",
            "gorilla-mux",
            "net-http",
            "gorm",
            "sqlc",
            "ent",
            "pgx",
            "database-sql",
            "postgresql",
            "mysql",
            "sqlite",
            "mongodb",
            "redis",
            "passport",
            "nextauth",
            "jsonwebtoken",
            "jose",
            "express-session",
            "bcrypt",
            "argon2",
            "golang-jwt",
            "oauth2-go",
            "casbin",
            "zod",
            "joi",
            "yup",
            "class-validator",
            "go-validator",
            "graphql",
            "apollo",
            "gqlgen",
            "grpc",
            "docker",
            "docker-compose",
            "kubernetes",
            "helm",
            "terraform",
            "github-actions",
            "gitlab-ci",
            "circleci",
            "jenkins",
            "azure-pipelines",
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "go-modules",
            "cargo",
            "typescript",
            "javascript",
            "go",
        ] {
            assert!(r.get(id).is_some(), "missing rule {id}");
        }
        let cats = r.by_category();
        assert!(cats.contains_key(&TechCategory::Datastore));
    }
}
