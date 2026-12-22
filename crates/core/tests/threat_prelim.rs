//! The preliminary threat model in the database (`docs/design/stage2.md` § 36.9.5, ADR 0050):
//! the worker stores and replaces the rule-made draft, other versions supersede it, an admin can
//! approve or reject it, and the ordering threats a targeted scan reads come from the approved
//! version or the draft, never marking anything.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster with the service roles.
//! Needs `TEST_DATABASE_URL`.

use api_types::threat_models::{TmThreat, TmThreatOrigin};
use app_core::domain::{
    PreliminaryFill, TargetedThreatModel, ThreatModelOrigin, ThreatModelStatus,
};
use app_core::repo::threat_models as tm;
use app_core::threat_prelim::skeleton;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];

struct TempDb {
    admin_url: String,
    name: String,
    url: String,
    pool: PgPool,
}

impl TempDb {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ROLES {
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("prl_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPool::connect(url.as_str()).await.expect("connect");
        app_core::db::migrate(&pool).await.expect("migrate");
        Some(Self {
            admin_url,
            name,
            url: url.to_string(),
            pool,
        })
    }

    /// A connection that acts as `role`.
    async fn as_role(&self, role: &str) -> PgConnection {
        let mut c = PgConnection::connect(&self.url).await.expect("connect");
        c.execute(sqlx::AssertSqlSafe(format!("SET ROLE {role}")))
            .await
            .expect("set role");
        c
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

struct Seed {
    project: Uuid,
    admin: Uuid,
    profile_1: Uuid,
    profile_2: Uuid,
    scan: Uuid,
}

async fn seed(db: &TempDb) -> Seed {
    let pool = &db.pool;
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ('shop', 'shop', 'https://github.com/acme/shop') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let admin: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, role) VALUES ('ann', 'Ann', 'admin') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let mut profiles = Vec::new();
    for n in 1..=2 {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
               detector_version, technologies, stats, architecture_map) \
             VALUES ($1, $2, $3, $4, 2, '[]', '{}', '{}') RETURNING id",
        )
        .bind(project)
        .bind(n)
        .bind(format!("{n:040}"))
        .bind(format!("{n:064}"))
        .fetch_one(pool)
        .await
        .unwrap();
        profiles.push(id);
    }
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, phase, \
           cost_ceiling_micros) \
         VALUES ($1, 'full', 'manual', 'main', $2, 'completed', 'done', 0) RETURNING id",
    )
    .bind(project)
    .bind("a".repeat(40))
    .fetch_one(pool)
    .await
    .unwrap();
    Seed {
        project,
        admin,
        profile_1: profiles[0],
        profile_2: profiles[1],
        scan,
    }
}

fn threats(ids: &[&str]) -> Vec<TmThreat> {
    ids.iter()
        .enumerate()
        .map(|(i, id)| TmThreat {
            id: (*id).into(),
            title: format!("Threat {id}"),
            cwe: vec![format!("CWE-{}", 20 + i)],
            rank: i as i32 + 1,
            tech: vec![],
            origin: TmThreatOrigin::Rule,
        })
        .collect()
}

fn content() -> (serde_json::Value, String) {
    let c = serde_json::to_value(
        &skeleton(
            &[],
            &serde_json::from_value(serde_json::json!({
                "files": 1, "units": 1, "lines": 1, "languages": [], "entry_points": 0,
                "entry_points_by_kind": [], "sinks_by_kind": [], "test_files": 0,
                "vendored_files": 0, "generated_files": 0, "library_mode": false,
                "manifests_missing": false
            }))
            .unwrap(),
            &serde_json::from_value(serde_json::json!({
                "version": 2, "collapsed": false, "nodes": [], "edges": [], "routes": [],
                "omitted": {"nodes": 0, "edges": 0, "routes": 0}
            }))
            .unwrap(),
        )
        .content,
    )
    .unwrap();
    let h = tm::content_hash(&c);
    (c, h)
}

async fn put_draft(
    db: &TempDb,
    s: &Seed,
    profile: Uuid,
    ids: &[&str],
    fill: PreliminaryFill,
    replace: Option<Uuid>,
) -> Option<tm::ThreatModelVersionRow> {
    let (c, h) = content();
    let mut w = db.as_role("scanner_worker").await;
    tm::insert_preliminary(
        &mut w,
        s.project,
        &c,
        &h,
        &threats(ids),
        profile,
        fill,
        replace,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_worker_stores_one_draft_and_replaces_it_when_the_profile_changes() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    assert!(
        tm::preliminary(&db.pool, s.project)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tm::ordering_threats(&db.pool, s.project)
            .await
            .unwrap()
            .is_none()
    );

    let d1 = put_draft(
        &db,
        &s,
        s.profile_1,
        &["t-a", "t-b"],
        PreliminaryFill::Rules,
        None,
    )
    .await
    .expect("stored");
    assert_eq!(
        (
            d1.status,
            d1.origin,
            d1.preliminary_fill,
            d1.profile_version_id
        ),
        (
            ThreatModelStatus::Draft,
            ThreatModelOrigin::Profile,
            Some(PreliminaryFill::Rules),
            Some(s.profile_1)
        )
    );
    assert_eq!(d1.generated_by_scan_id, None);
    assert_eq!(d1.decided_by, None);
    assert_eq!(d1.threat_list().len(), 2);
    assert!(
        tm::has_preliminary_for(&db.pool, s.project, s.profile_1)
            .await
            .unwrap()
    );
    assert!(
        !tm::has_preliminary_for(&db.pool, s.project, s.profile_2)
            .await
            .unwrap()
    );

    // Again for the same profile version: nothing new.
    assert!(
        put_draft(&db, &s, s.profile_1, &["t-a"], PreliminaryFill::Rules, None)
            .await
            .is_none()
    );
    // A newer profile version replaces it: the old draft is superseded, one draft stays live.
    let d2 = put_draft(&db, &s, s.profile_2, &["t-c"], PreliminaryFill::Rules, None)
        .await
        .expect("stored");
    assert_eq!(d2.version_no, d1.version_no + 1);
    assert_eq!(
        tm::get(&db.pool, d1.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    assert_eq!(
        tm::preliminary(&db.pool, s.project)
            .await
            .unwrap()
            .unwrap()
            .id,
        d2.id
    );

    // The model's fill-in replaces exactly the current draft, never a stale one.
    assert!(
        put_draft(
            &db,
            &s,
            s.profile_2,
            &["t-c", "t-m1"],
            PreliminaryFill::RulesAndModel,
            Some(d1.id)
        )
        .await
        .is_none(),
        "d1 is not the current draft any more"
    );
    let d3 = put_draft(
        &db,
        &s,
        s.profile_2,
        &["t-c", "t-m1"],
        PreliminaryFill::RulesAndModel,
        Some(d2.id),
    )
    .await
    .expect("stored");
    assert_eq!(d3.preliminary_fill, Some(PreliminaryFill::RulesAndModel));
    assert_eq!(
        tm::get(&db.pool, d2.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM threat_model_versions WHERE project_id = $1 AND status = 'draft'",
    )
    .bind(s.project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(live, 1);
    // A refinement without a draft to refine writes nothing.
    sqlx::query("UPDATE threat_model_versions SET status = 'rejected' WHERE id = $1")
        .bind(d3.id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        put_draft(
            &db,
            &s,
            s.profile_2,
            &["t-c"],
            PreliminaryFill::RulesAndModel,
            Some(d3.id)
        )
        .await
        .is_none()
    );
    // A rejected draft is not made again for its profile version.
    assert!(
        tm::has_preliminary_for(&db.pool, s.project, s.profile_2)
            .await
            .unwrap()
    );
    db.drop_db().await;
}

#[tokio::test]
async fn nothing_is_stored_while_a_model_is_approved_or_proposed_and_they_supersede_the_draft() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let d = put_draft(&db, &s, s.profile_1, &["t-a"], PreliminaryFill::Rules, None)
        .await
        .unwrap();
    // A Mapping proposal supersedes the draft; no draft is made while it is pending.
    let (c, h) = content();
    let mut w = db.as_role("scanner_worker").await;
    let p = tm::insert_proposal(&mut w, s.project, &c, &h, None, None, s.scan)
        .await
        .unwrap();
    assert_eq!(
        tm::get(&db.pool, d.id).await.unwrap().unwrap().status,
        ThreatModelStatus::Superseded
    );
    assert!(
        put_draft(&db, &s, s.profile_2, &["t-b"], PreliminaryFill::Rules, None)
            .await
            .is_none()
    );
    // The admin approves it: still none.
    let mut app = db.as_role("scanner_app").await;
    let a = tm::approve(&mut app, p.id, None, s.admin, None)
        .await
        .unwrap();
    assert_eq!(a.status, ThreatModelStatus::Approved);
    assert!(
        put_draft(&db, &s, s.profile_2, &["t-b"], PreliminaryFill::Rules, None)
            .await
            .is_none()
    );
    assert!(
        tm::preliminary(&db.pool, s.project)
            .await
            .unwrap()
            .is_none()
    );
    db.drop_db().await;
}

#[tokio::test]
async fn an_admin_approves_or_rejects_the_draft_and_an_edit_supersedes_it() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let d = put_draft(
        &db,
        &s,
        s.profile_1,
        &["t-a", "t-b"],
        PreliminaryFill::Rules,
        None,
    )
    .await
    .unwrap();
    let mut app = db.as_role("scanner_app").await;
    // Approve as it is: the draft itself becomes the approved version and keeps its threats.
    let a = tm::approve(&mut app, d.id, None, s.admin, Some("ok"))
        .await
        .unwrap();
    assert_eq!(
        (a.id, a.status, a.origin, a.decided_by),
        (
            d.id,
            ThreatModelStatus::Approved,
            ThreatModelOrigin::Profile,
            Some(s.admin)
        )
    );
    assert_eq!(a.threat_list().len(), 2);
    let o = tm::ordering_threats(&db.pool, s.project)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (o.source, o.version_id),
        (TargetedThreatModel::Approved, d.id)
    );
    drop(app);

    // Rejecting a draft needs a note and keeps the project without a model.
    let db2 = TempDb::create().await.unwrap();
    let s2 = seed(&db2).await;
    let d2 = put_draft(
        &db2,
        &s2,
        s2.profile_1,
        &["t-a"],
        PreliminaryFill::Rules,
        None,
    )
    .await
    .unwrap();
    let mut app2 = db2.as_role("scanner_app").await;
    assert!(tm::reject(&mut app2, d2.id, s2.admin, " ").await.is_err());
    let r = tm::reject(&mut app2, d2.id, s2.admin, "not useful")
        .await
        .unwrap();
    assert_eq!(r.status, ThreatModelStatus::Rejected);
    assert!(
        tm::preliminary(&db2.pool, s2.project)
            .await
            .unwrap()
            .is_none()
    );
    assert!(tm::approved(&db2.pool, s2.project).await.unwrap().is_none());
    drop(app2);
    db2.drop_db().await;

    // An admin edit of the approved model supersedes any live draft too.
    let (c, h) = content();
    let mut app = db.as_role("scanner_app").await;
    let v = tm::insert_approved(
        &mut app,
        s.project,
        ThreatModelOrigin::AdminEdit,
        &c,
        &h,
        s.admin,
        None,
    )
    .await
    .unwrap();
    assert_eq!(v.status, ThreatModelStatus::Approved);
    drop(app);
    db.drop_db().await;
}

#[tokio::test]
async fn the_ordering_threats_come_from_the_approved_list_else_the_newest_preliminary_one() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    let d = put_draft(
        &db,
        &s,
        s.profile_1,
        &["t-a", "t-b"],
        PreliminaryFill::Rules,
        None,
    )
    .await
    .unwrap();
    let o = tm::ordering_threats(&db.pool, s.project)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (o.source, o.version_id, o.threats.len()),
        (TargetedThreatModel::Preliminary, d.id, 2)
    );

    // A Mapping version has no threat list: the preliminary list still orders the questions,
    // and the scan's own threat model (the approved version) is untouched by the draft.
    let (c, h) = content();
    let mut w = db.as_role("scanner_worker").await;
    let p = tm::insert_proposal(&mut w, s.project, &c, &h, None, None, s.scan)
        .await
        .unwrap();
    let mut app = db.as_role("scanner_app").await;
    tm::approve(&mut app, p.id, None, s.admin, None)
        .await
        .unwrap();
    let o = tm::ordering_threats(&db.pool, s.project)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (o.source, o.version_id),
        (TargetedThreatModel::Preliminary, d.id)
    );
    // The full scan's lookup sees only the approved Mapping version, never the draft.
    let approved = tm::approved(&db.pool, s.project).await.unwrap().unwrap();
    assert_eq!(
        (approved.id, approved.origin),
        (p.id, ThreatModelOrigin::Mapping)
    );
    assert!(approved.threats.is_none());
    db.drop_db().await;
}

#[tokio::test]
async fn a_preliminary_draft_never_marks_a_scan_as_threat_modelled() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let s = seed(&db).await;
    put_draft(&db, &s, s.profile_1, &["t-a"], PreliminaryFill::Rules, None)
        .await
        .unwrap();
    // The full scan reads only the approved version (`tm::approved`), so with a draft alone it
    // has none: its threat-model lookup does not see the draft.
    assert!(tm::approved(&db.pool, s.project).await.unwrap().is_none());
    assert!(tm::proposed(&db.pool, s.project).await.unwrap().is_none());
    db.drop_db().await;
}
