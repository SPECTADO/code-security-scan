//! The upgrade to migration `20261222000019` (`docs/design/stage2.md` § 36.9.1, ADR 0048,
//! ADR 0050) on a database seeded at `20261222000018`: a project with its own full-scan ceiling,
//! an approved and a proposed threat model version from before, a full scan marked
//! `threat_model_unapproved`, a quick scan with a candidate, and a quick schedule. After the
//! upgrade the old rows read as before through the repositories, the targeted ceiling is half of
//! the effective full-scan ceiling until an admin sets one, the old threat model versions have no
//! threat list (so the targeted order lookup finds none), a profile draft can be written, and a
//! targeted scan with its plan, pack and check rows can be stored. Needs `TEST_DATABASE_URL`.

use app_core::repo::{settings, threat_models};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before § 36.
const BEFORE: i64 = 20261222000018;
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        let name = format!("tsu_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(url.as_str())
            .await
            .expect("connect");
        app_core::db::MIGRATOR
            .run_to(BEFORE, &pool)
            .await
            .expect("migrate to 18");
        Some(Self {
            admin_url,
            name,
            pool,
        })
    }

    async fn drop_db(self) {
        self.pool.close().await;
        let mut admin = PgConnection::connect(&self.admin_url)
            .await
            .expect("connect");
        admin
            .execute(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            )))
            .await
            .expect("drop database");
    }
}

async fn scan(p: &PgPool, project: Uuid, kind: &str, marked: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, status, kind, cost_ceiling_micros, \
           threat_model_unapproved) \
         VALUES ($1, 'manual', 'main', 'completed', $2, 1000000, $3) RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(marked)
    .fetch_one(p)
    .await
    .unwrap()
}

#[tokio::test]
async fn old_rows_read_as_before_and_targeted_rows_can_be_stored() {
    let Some(db) = Db::create().await else {
        return;
    };
    let p = &db.pool;
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ('shop', 'shop', 'https://github.com/acme/shop') RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_scan_configs (project_id, cost_ceiling_micros) VALUES ($1, 8000000)",
    )
    .bind(project)
    .execute(p)
    .await
    .unwrap();
    let approved: Uuid = sqlx::query_scalar(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash) VALUES ($1, 1, 'approved', 'mapping', '{}', $2) RETURNING id",
    )
    .bind(project)
    .bind(H64)
    .fetch_one(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash) VALUES ($1, 2, 'proposed', 'mapping', '{}', $2)",
    )
    .bind(project)
    .bind(H64)
    .execute(p)
    .await
    .unwrap();
    let full = scan(p, project, "full", true).await;
    let quick = scan(p, project, "quick", false).await;
    sqlx::query(
        "INSERT INTO scan_schedules (project_id, cron, kind) VALUES ($1, '0 3 * * *', 'quick')",
    )
    .bind(project)
    .execute(p)
    .await
    .unwrap();

    app_core::db::MIGRATOR.run(p).await.expect("upgrade");

    // Settings: no targeted ceiling stored; the effective one is half of the project's full
    // ceiling.
    let global = settings::get(p).await.unwrap();
    assert_eq!(global.targeted_cost_ceiling_micros, None);
    let eff = {
        let mut c = p.acquire().await.unwrap();
        settings::effective(&mut c, project).await.unwrap()
    };
    assert_eq!(eff.cost_ceiling_micros, 8_000_000);
    assert_eq!(eff.targeted_cost_ceiling_micros, 4_000_000);

    // Threat models: the old versions read as before, with no threat list and no profile link;
    // the order lookup of a targeted scan finds none, and the full-scan lookup is unchanged.
    let a = threat_models::approved(p, project)
        .await
        .unwrap()
        .expect("approved");
    assert_eq!(a.id, approved);
    assert!(a.threat_list().is_empty());
    assert!(a.profile_version_id.is_none() && a.preliminary_fill.is_none());
    assert!(
        threat_models::ordering_threats(p, project)
            .await
            .unwrap()
            .is_none()
    );

    // The old marked full scan stays valid; a targeted scan can never be marked.
    let (kind, marked): (String, bool) =
        sqlx::query_as("SELECT kind, threat_model_unapproved FROM scans WHERE id = $1")
            .bind(full)
            .fetch_one(p)
            .await
            .unwrap();
    assert_eq!((kind.as_str(), marked), ("full", true));
    let refused = sqlx::query(
        "INSERT INTO scans (project_id, trigger, branch, status, kind, cost_ceiling_micros, \
           threat_model_unapproved) \
         VALUES ($1, 'manual', 'main', 'completed', 'targeted', 1000000, true)",
    )
    .bind(project)
    .execute(p)
    .await;
    assert!(refused.is_err(), "a marked targeted scan was stored");

    // A targeted scan with its plan, a pack, a check and a schedule of the new kind.
    let targeted = scan(p, project, "targeted", false).await;
    sqlx::query(
        "INSERT INTO scan_target_plans (scan_id, profile_computed, threat_model, packs_digest, \
           not_covered) VALUES ($1, true, 'none', $2, '[]')",
    )
    .bind(targeted)
    .bind(H64)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scan_packs (scan_id, pack_id, pack_version, position, title, because) \
         VALUES ($1, 'express', 1, 0, '{\"en\": \"Express\", \"cs\": \"Express\"}', '[]')",
    )
    .bind(targeted)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scan_checks (scan_id, pack_id, check_id, position, kind, title, cwe, \
           agent_class, severity_hint, rule_ids, state) \
         VALUES ($1, 'express', 'express.rate-limit', 0, 'question', \
           '{\"en\": \"No rate limit\", \"cs\": \"Bez limitu\"}', '{CWE-307}', 'authz', 'high', \
           '{}', 'pending')",
    )
    .bind(targeted)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scan_schedules (project_id, cron, kind) \
         VALUES ($1, '0 4 * * *', 'targeted')",
    )
    .bind(project)
    .execute(p)
    .await
    .unwrap();
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM scan_schedules WHERE project_id = $1 ORDER BY cron")
            .bind(project)
            .fetch_all(p)
            .await
            .unwrap();
    assert_eq!(kinds, vec!["quick".to_owned(), "targeted".to_owned()]);
    let quick_kind: String = sqlx::query_scalar("SELECT kind FROM scans WHERE id = $1")
        .bind(quick)
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(quick_kind, "quick");

    // A profile draft can sit next to the decided versions only when none is approved or
    // proposed (the repository's rule); the schema accepts its shape.
    sqlx::query(
        "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, \
           content_hash, threats, preliminary_fill) \
         VALUES ($1, 3, 'draft', 'profile', '{}', $2, '[]', 'rules')",
    )
    .bind(project)
    .bind(H64)
    .execute(p)
    .await
    .unwrap();

    // Deleting the targeted scan removes its rows.
    sqlx::query("DELETE FROM scans WHERE id = $1")
        .bind(targeted)
        .execute(p)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM scan_target_plans) + (SELECT count(*) FROM scan_packs) \
              + (SELECT count(*) FROM scan_checks)",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(left, 0);

    db.drop_db().await;
}
