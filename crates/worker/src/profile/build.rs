//! `profile.build` (`docs/design/stage2.md` § 31.3, § 31.4, § 31.8): reads a snapshot's index
//! records and manifest facts (no clone, no sandbox), computes the model-free layer, inserts a
//! new version when the fingerprint or detector version changed, and decides on the model layer.

use std::sync::Arc;

use anyhow::Context as _;
use app_core::domain::jobs::{self as k, ProfileBuildJob};
use app_core::domain::{AgentGroup, ProfileModelStatus, ProfileRunTrigger};
use app_core::jobs::Job;
use app_core::profile::manifest::ManifestFacts;
use app_core::profile::{self, DETECTOR_VERSION, MODEL_LAYER_MIN_INTERVAL_SECS};
use app_core::repo::index as repo_index;
use app_core::repo::profiles::{self, NewProfile, NewRun, ProfileRow};
use app_core::repo::{projects, settings};
use serde_json::{Value, json};
use sqlx::{Connection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};
use crate::scan::models::ModelProvider;

pub struct BuildJob {
    pub pool: PgPool,
    pub models: Arc<dyn ModelProvider>,
}

#[async_trait::async_trait]
impl JobHandler for BuildJob {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<Value>> {
        let p: ProfileBuildJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        let r = build(
            &self.pool,
            self.models.as_ref(),
            &p,
            OffsetDateTime::now_utc(),
        )
        .await?;
        Ok(Some(r))
    }
}

/// Publishes `project.profile.updated`.
pub async fn publish_updated(
    pool: &PgPool,
    project_id: Uuid,
    profile_id: Uuid,
) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    app_core::events::publish(
        &mut conn,
        api_types::ws::stage2_events::PROJECT_PROFILE_UPDATED,
        Some(project_id),
        json!({ "profile_id": profile_id }),
    )
    .await?;
    Ok(())
}

/// The model-free layer of a snapshot (CPU work off the async threads).
pub async fn model_free(pool: &PgPool, snapshot_id: Uuid) -> anyhow::Result<profile::ModelFree> {
    let graph = repo_index::graph(pool, snapshot_id).await?;
    let facts: Option<ManifestFacts> = repo_index::manifests(pool, snapshot_id)
        .await?
        .and_then(|v| serde_json::from_value(v).ok());
    Ok(
        tokio::task::spawn_blocking(move || profile::build(super::rules(), &graph, facts.as_ref()))
            .await?,
    )
}

/// The job body; returns the job result.
pub async fn build(
    pool: &PgPool,
    models: &dyn ModelProvider,
    p: &ProfileBuildJob,
    now: OffsetDateTime,
) -> anyhow::Result<Value> {
    if projects::find_active(pool, p.project_id).await?.is_none() {
        return Ok(json!({"skipped": "project_not_found"}));
    }
    let source = match profiles::build_source(pool, p.project_id, p.scan_id).await? {
        Some(s) => s,
        None if p.scan_id.is_some() => {
            match profiles::build_source(pool, p.project_id, None).await? {
                Some(s) => s,
                None => return Ok(json!({"skipped": "no_snapshot"})),
            }
        }
        None => return Ok(json!({"skipped": "no_snapshot"})),
    };
    let mf = model_free(pool, source.snapshot_id).await?;
    let new = NewProfile {
        project_id: p.project_id,
        source_scan_id: Some(source.scan_id),
        index_snapshot_id: Some(source.snapshot_id),
        commit_sha: source.commit_sha.clone(),
        code_fingerprint: mf.code_fingerprint.clone(),
        detector_version: DETECTOR_VERSION,
        technologies: serde_json::to_value(&mf.technologies)?,
        stats: serde_json::to_value(&mf.stats)?,
        architecture_map: serde_json::to_value(&mf.architecture_map)?,
    };
    let mut conn = pool.acquire().await?;
    let created = profiles::insert_if_changed(&mut conn, &new).await?;
    drop(conn);
    let (row, was_created) = match created {
        Some(row) => {
            publish_updated(pool, p.project_id, row.id).await?;
            (row, true)
        }
        None => {
            let mut conn = pool.acquire().await?;
            let row = profiles::latest(&mut conn, p.project_id)
                .await?
                .context("profile vanished")?;
            (row, false)
        }
    };
    // The preliminary threat model (ADR 0050): rules only, no cost. A failure never fails the job.
    if let Err(e) = super::prelim::ensure(pool, &row).await {
        tracing::warn!(error = %e, project_id = %p.project_id, "preliminary threat model not made");
    }
    // A new version decides when `model_layer`; an unchanged one only on a manual refresh.
    let decide_now = p.model_layer && (was_created || p.trigger == ProfileRunTrigger::Manual);
    let status = if decide_now {
        Some(decide(pool, models, &row, p.trigger, p.requested_by, now).await?)
    } else {
        None
    };
    Ok(json!({
        "profile_id": row.id,
        "version_no": row.version_no,
        "created": was_created,
        "model_status": status.map(|s| s.as_str()),
    }))
}

/// The model-layer decision of § 31.8 for `row` (the latest version). Sets the version's
/// `model_status`; creates a queued run and enqueues `profile.describe` when one is due.
pub async fn decide(
    pool: &PgPool,
    models: &dyn ModelProvider,
    row: &ProfileRow,
    trigger: ProfileRunTrigger,
    requested_by: Option<Uuid>,
    now: OffsetDateTime,
) -> anyhow::Result<ProfileModelStatus> {
    let has_model = models
        .snapshot(pool, row.project_id)
        .await?
        .has(AgentGroup::FirstPass);
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if projects::lock_active(&mut tx, row.project_id)
        .await?
        .is_none()
    {
        return Ok(row.model_status);
    }
    let latest = profiles::latest(&mut tx, row.project_id).await?;
    if latest.as_ref().map(|l| l.id) != Some(row.id) {
        // A newer version exists; it decides for itself.
        return Ok(row.model_status);
    }
    let status = if let Some(active) = profiles::active_run(&mut tx, row.project_id).await? {
        if active.profile_id == row.id {
            row.model_status
        } else {
            ProfileModelStatus::Queued
        }
    } else if !has_model {
        ProfileModelStatus::SkippedNoModel
    } else {
        let eff = settings::effective(&mut tx, row.project_id).await?;
        let window = time::Duration::seconds(MODEL_LAYER_MIN_INTERVAL_SECS);
        let last = profiles::last_run_start(&mut tx, row.project_id).await?;
        if eff.profile_ceiling_micros <= 0 {
            ProfileModelStatus::SkippedZeroBudget
        } else if last.is_some_and(|l| l + window > now) {
            ProfileModelStatus::DeferredDailyLimit
        } else {
            let run = profiles::create_run(
                &mut tx,
                &NewRun {
                    project_id: row.project_id,
                    profile_id: row.id,
                    trigger,
                    requested_by,
                    cost_ceiling_micros: eff.profile_ceiling_micros,
                },
            )
            .await?;
            match run {
                Some(id) => {
                    app_core::jobs::enqueue(&mut *tx, &k::run_job(k::PROFILE_DESCRIBE, id)).await?;
                    ProfileModelStatus::Queued
                }
                None => ProfileModelStatus::Queued,
            }
        }
    };
    let changed = status != row.model_status;
    if changed {
        profiles::set_model_status(&mut tx, row.id, status).await?;
    }
    tx.commit().await?;
    if changed {
        publish_updated(pool, row.project_id, row.id).await?;
    }
    Ok(status)
}

/// `next_model_run_after` of § 31.8: the end of the window counted from the last run's start,
/// when that is still in the future.
pub fn next_model_run_after(
    last_start: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let t = last_start? + time::Duration::seconds(MODEL_LAYER_MIN_INTERVAL_SECS);
    (t > now).then_some(t)
}

#[cfg(test)]
mod tests {
    //! Detection and map building on small fixture trees, indexed by the real indexer and
    //! collected by the real manifest walker (no database).

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use api_types::profile::{MapEdgeKind, MapNodeKind, Technology};
    use app_core::domain::TechConfidence;
    use app_core::repo::index::SnapshotGraph;

    fn tree(files: &[(&str, &str)]) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("css-profile-fx-{}", uuid::Uuid::new_v4().simple()));
        for (p, c) in files {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        }
        root
    }

    fn profile_of(root: &Path) -> app_core::profile::ModelFree {
        let mut out = Vec::new();
        indexer::index_tree(root, &mut out).expect("index fixture");
        let data = crate::scan::index::parse_output(&out).expect("valid index output");
        let g = SnapshotGraph {
            files: data.files,
            units: data.units,
            edges: data.edges,
            entry_points: data.entry_points,
            sinks: data.sinks,
            markers: data.markers,
        };
        let facts = super::super::collect::collect(root);
        app_core::profile::build(super::super::rules(), &g, Some(&facts))
    }

    fn by_id(t: &[Technology]) -> BTreeMap<&str, &Technology> {
        t.iter().map(|t| (t.id.as_str(), t)).collect()
    }

    const PACKAGE_JSON: &str = r#"{
  "name": "shop",
  "scripts": {"dev": "next dev", "start": "node dist/server.js"},
  "dependencies": {
    "express": "4.21.2", "@prisma/client": "6.1.0", "next": "15.1.0", "react": "19.0.0",
    "jsonwebtoken": "9.0.2", "zod": "3.24.1"
  },
  "devDependencies": {"prisma": "6.1.0", "jest": "29.7.0", "typescript": "5.7.2"}
}"#;

    const SERVER_TS: &str = r#"import express from "express";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const app = express();

app.get("/users/:id", async (req, res) => {
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = " + req.params.id);
  res.json(rows);
});

app.post("/orders", async (req, res) => {
  const order = await prisma.order.create({ data: req.body });
  res.json(order);
});

app.listen(3000);
"#;

    #[test]
    fn detects_express_prisma_and_nextjs_in_a_typescript_tree() {
        let root = tree(&[
            ("package.json", PACKAGE_JSON),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
            (
                "prisma/schema.prisma",
                "datasource db {\n  provider = \"postgresql\"\n  url = env(\"DATABASE_URL\")\n}\n",
            ),
            ("src/server.ts", SERVER_TS),
            (
                "app/page.tsx",
                "export default function Page() { return <main>Shop</main>; }\n",
            ),
            (
                "next.config.js",
                "module.exports = { reactStrictMode: true };\n",
            ),
            (
                "Dockerfile",
                "FROM node:20-alpine\nCOPY . .\nCMD [\"node\", \"dist/server.js\"]\n",
            ),
            ("compose.yml", "services:\n  db:\n    image: postgres:16\n"),
            (".github/workflows/ci.yml", "on: push\njobs: {}\n"),
            (".env", "DATABASE_URL=postgres://user:pw@db/shop\n"),
        ]);
        let p = profile_of(&root);
        let t = by_id(&p.technologies);
        for id in [
            "express",
            "prisma",
            "nextjs",
            "react",
            "jsonwebtoken",
            "zod",
            "jest",
            "postgresql",
            "docker",
            "docker-compose",
            "github-actions",
            "pnpm",
            "typescript",
            "nodejs",
        ] {
            assert!(t.contains_key(id), "missing {id}: {:?}", t.keys());
        }
        assert_eq!(
            t["express"].confidence,
            TechConfidence::Strong,
            "{:?}",
            t["express"]
        );
        assert_eq!(t["express"].version.as_deref(), Some("4.21.2"));
        assert_eq!(
            t["prisma"].confidence,
            TechConfidence::Strong,
            "{:?}",
            t["prisma"]
        );
        assert!(
            t["nextjs"]
                .evidence
                .iter()
                .any(|e| e.path.as_deref() == Some("next.config.js"))
        );
        // The .env file is never read: no evidence points at it.
        assert!(
            p.technologies
                .iter()
                .flat_map(|t| t.evidence.iter())
                .all(|e| e.path.as_deref() != Some(".env"))
        );
        // Map: the server module with its routes, HTTP clients and the database.
        let m = &p.architecture_map;
        let src = m
            .nodes
            .iter()
            .find(|n| n.id == "m:src")
            .expect("src module");
        assert_eq!(src.kind, MapNodeKind::Module);
        assert!(src.tech.contains(&"express".to_string()));
        assert!(
            m.routes
                .iter()
                .any(|r| r.route.as_deref() == Some("/users/:id"))
        );
        assert!(m.nodes.iter().any(|n| n.id == "db:postgresql"));
        assert!(
            m.edges
                .iter()
                .any(|e| e.kind == MapEdgeKind::Serves && e.to == "m:src")
        );
        assert!(
            m.edges
                .iter()
                .any(|e| e.kind == MapEdgeKind::UsesDatastore && e.from == "m:src"),
            "{:?}",
            m.edges
        );
        assert!(!p.stats.manifests_missing);
        assert!(!p.stats.library_mode);
        std::fs::remove_dir_all(&root).unwrap();
    }

    const GO_MOD: &str = "module example.com/shop\n\ngo 1.23\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.12\n\tgorm.io/driver/postgres v1.5.9\n)\n";

    const MAIN_GO: &str = r#"package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type Item struct {
	ID   string
	Name string
}

func getItem(c *gin.Context) {
	id := c.Param("id")
	var it Item
	db.Where("id = " + id).First(&it)
	c.JSON(200, it)
}

func main() {
	r := gin.Default()
	r.GET("/items/:id", getItem)
	r.Run()
}
"#;

    #[test]
    fn detects_gin_and_gorm_in_a_go_tree() {
        let root = tree(&[
            ("go.mod", GO_MOD),
            ("go.sum", "github.com/gin-gonic/gin v1.10.0 h1:x\n"),
            ("main.go", MAIN_GO),
        ]);
        let p = profile_of(&root);
        let t = by_id(&p.technologies);
        for id in ["gin", "gorm", "go-modules", "go"] {
            assert!(t.contains_key(id), "missing {id}: {:?}", t.keys());
        }
        assert_eq!(
            t["gin"].confidence,
            TechConfidence::Strong,
            "{:?}",
            t["gin"]
        );
        assert_eq!(t["gin"].version.as_deref(), Some("v1.10.0"));
        assert_eq!(
            t["gorm"].confidence,
            TechConfidence::Strong,
            "{:?}",
            t["gorm"]
        );
        assert!(
            p.architecture_map
                .routes
                .iter()
                .any(|r| r.route.as_deref() == Some("/items/:id"))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_fingerprint_ignores_docs_and_tests_but_not_code() {
        let base = [("go.mod", GO_MOD), ("main.go", MAIN_GO)];
        let a = tree(&base);
        let b = tree(&[
            ("go.mod", GO_MOD),
            ("main.go", MAIN_GO),
            ("README.md", "# Shop\n"),
            (
                "main_test.go",
                "package main\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n",
            ),
        ]);
        let c = tree(&[
            ("go.mod", GO_MOD),
            ("main.go", &MAIN_GO.replace("200", "201")),
        ]);
        let (pa, pb, pc) = (profile_of(&a), profile_of(&b), profile_of(&c));
        assert_eq!(pa.code_fingerprint, pb.code_fingerprint);
        assert_ne!(pa.code_fingerprint, pc.code_fingerprint);
        for r in [a, b, c] {
            std::fs::remove_dir_all(&r).unwrap();
        }
    }

    #[test]
    fn next_run_is_the_end_of_the_daily_window() {
        let now = time::OffsetDateTime::now_utc();
        assert_eq!(super::next_model_run_after(None, now), None);
        assert_eq!(
            super::next_model_run_after(Some(now - time::Duration::hours(25)), now),
            None
        );
        let t = super::next_model_run_after(Some(now - time::Duration::hours(1)), now).unwrap();
        assert_eq!(t, now + time::Duration::hours(23));
    }
}
