//! The database half of the targeted scan (`docs/design/stage2.md` § 36.9.1, ADR 0048, ADR 0050,
//! migration `20261222000019`):
//! - the CHECK value lists hold exactly the values of the Rust wire enums;
//! - a targeted scan is never marked `threat_model_unapproved` (D25);
//! - the worker inserts and supersedes a preliminary threat model draft (origin `profile`) and
//!   nothing more; at most one per project; a profile draft always has its threats;
//! - the check rows keep state, reason, `superseded_by` and unit counts consistent, and only the
//!   worker writes them.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster with the service roles.
//! Needs `TEST_DATABASE_URL`.

use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];
/// `as_role` without a role change.
const ADMIN: &str = "";
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct TempDb {
    admin_url: String,
    name: String,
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
        let name = format!("tgt_{}", Uuid::new_v4().simple());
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

/// Runs `sql` as `role` (empty: administrator) in its own transaction; `Err(SQLSTATE or constraint)` when refused.
async fn as_role(pool: &PgPool, role: &str, sql: &str, bind: Option<Uuid>) -> Result<u64, String> {
    let mut tx = pool.begin().await.unwrap();
    // An empty role runs as the test cluster's administrator (setup rows, owner-level deletes).
    if !role.is_empty() {
        tx.execute(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
            .await
            .unwrap();
    }
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
    if let Some(b) = bind {
        q = q.bind(b);
    }
    match q.execute(&mut *tx).await {
        Ok(r) => {
            tx.commit().await.unwrap();
            Ok(r.rows_affected())
        }
        Err(e) => {
            let why = app_core::error::constraint_name(&e)
                .map(str::to_owned)
                .or_else(|| {
                    e.as_database_error()
                        .and_then(|d| d.code())
                        .map(|c| c.into_owned())
                })
                .unwrap_or_else(|| e.to_string());
            tx.rollback().await.unwrap();
            Err(why)
        }
    }
}

/// The strings of the `col IN (...)` CHECK of `table.column`.
async fn check_values(pool: &PgPool, table: &str, column: &str) -> Vec<String> {
    let defs: Vec<String> = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c
          WHERE c.conrelid = $1::regclass AND c.contype = 'c'",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .unwrap();
    let needle = format!("{column} = ANY (ARRAY[");
    let def = defs
        .iter()
        .find(|d| {
            d.starts_with(&format!("CHECK (({needle}"))
                || d.starts_with(&format!("CHECK ((({column} IS NULL) OR ({needle}"))
        })
        .unwrap_or_else(|| panic!("{table}.{column}: CHECK constraints {defs:#?}"));
    let list = def
        .split(&needle)
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let mut values: Vec<String> = list
        .split(',')
        .map(|v| {
            v.trim()
                .trim_start_matches('\'')
                .split('\'')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    values.sort();
    values
}

fn sorted(v: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = v.iter().map(|s| (*s).to_owned()).collect();
    v.sort();
    v
}

async fn project(pool: &PgPool, slug: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) \
         VALUES ($1, $1, 'https://github.com/acme/shop') RETURNING id",
    )
    .bind(slug)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn names<T: Copy>(all: &[T], f: fn(T) -> &'static str) -> Vec<String> {
    let v: Vec<&str> = all.iter().map(|x| f(*x)).collect();
    sorted(&v)
}

#[tokio::test]
async fn check_lists_match_the_wire_enums() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    use api_types::{findings::Severity, scans, threat_models};
    assert_eq!(
        check_values(pool, "scans", "kind").await,
        names(scans::ScanKind::ALL, scans::ScanKind::as_str)
    );
    assert_eq!(
        check_values(pool, "scan_checks", "state").await,
        names(scans::CheckState::ALL, scans::CheckState::as_str)
    );
    assert_eq!(
        check_values(pool, "scan_checks", "reason").await,
        names(scans::CheckReason::ALL, scans::CheckReason::as_str)
    );
    assert_eq!(
        check_values(pool, "scan_checks", "kind").await,
        names(scans::CheckKind::ALL, scans::CheckKind::as_str)
    );
    assert_eq!(
        check_values(pool, "scan_checks", "agent_class").await,
        names(scans::AgentClass::ALL, scans::AgentClass::as_str)
    );
    let hints: Vec<&str> = Severity::ALL
        .iter()
        .filter(|s| **s != Severity::Info)
        .map(|s| s.as_str())
        .collect();
    assert_eq!(
        check_values(pool, "scan_checks", "severity_hint").await,
        sorted(&hints)
    );
    assert_eq!(
        check_values(pool, "scan_target_plans", "threat_model").await,
        names(
            scans::TargetedThreatModel::ALL,
            scans::TargetedThreatModel::as_str
        )
    );
    assert_eq!(
        check_values(pool, "threat_model_versions", "origin").await,
        names(
            threat_models::ThreatModelOrigin::ALL,
            threat_models::ThreatModelOrigin::as_str
        )
    );
    assert_eq!(
        check_values(pool, "threat_model_versions", "preliminary_fill").await,
        names(
            threat_models::PreliminaryFill::ALL,
            threat_models::PreliminaryFill::as_str
        )
    );
    // Schedules and benchmark runs accept every startable kind (not `reverify`).
    let startable = sorted(&["full", "quick", "tools_only", "targeted"]);
    assert_eq!(
        check_values(pool, "scan_schedules", "kind").await,
        startable
    );
    assert_eq!(
        check_values(pool, "bench_runs", "scan_kind").await,
        startable
    );
    db.drop_db().await;
}

#[tokio::test]
async fn a_targeted_scan_is_never_marked_unapproved() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let p = project(pool, "mark").await;
    let insert = |kind: &'static str| async move {
        as_role(
            pool,
            ADMIN,
            &format!(
                "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros, \
                   threat_model_unapproved) VALUES ($1, '{kind}', 'manual', 'main', 'failed', 1, true)"
            ),
            Some(p),
        )
        .await
    };
    assert_eq!(insert("quick").await, Ok(1));
    assert_eq!(
        insert("targeted").await,
        Err("scans_targeted_not_marked".into())
    );
    db.drop_db().await;
}

const DRAFT: &str = "INSERT INTO threat_model_versions \
    (project_id, version_no, status, origin, content, content_hash, threats, preliminary_fill) \
    VALUES ($1, {n}, '{status}', '{origin}', '{{}}', '{h}', {threats}, {fill})";

fn draft(n: i32, status: &str, origin: &str, threats: &str, fill: &str) -> String {
    DRAFT
        .replace("{n}", &n.to_string())
        .replace("{status}", status)
        .replace("{origin}", origin)
        .replace("{h}", H64)
        .replace("{threats}", threats)
        .replace("{fill}", fill)
        .replace("{{}}", "{}")
}

#[tokio::test]
async fn the_worker_writes_only_preliminary_drafts_and_supersedes_them() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let p = project(pool, "prelim").await;
    let w = |sql: String| async move { as_role(pool, "scanner_worker", &sql, Some(p)).await };

    // A profile draft without threats or without its fill is refused by the shape check.
    assert_eq!(
        w(draft(1, "draft", "profile", "NULL", "'rules'")).await,
        Err("threat_model_versions_profile_shape".into())
    );
    assert_eq!(
        w(draft(1, "draft", "profile", "'[]'", "NULL")).await,
        Err("threat_model_versions_profile_shape".into())
    );
    // Another origin may not carry a fill.
    assert_eq!(
        as_role(
            pool,
            ADMIN,
            &draft(1, "draft", "admin_edit", "NULL", "'rules'"),
            Some(p)
        )
        .await,
        Err("threat_model_versions_profile_shape".into())
    );
    // The worker may not insert other drafts or decided versions.
    assert_eq!(
        w(draft(1, "draft", "mapping", "NULL", "NULL")).await,
        Err("threat_model_versions_worker_guard".into())
    );
    assert_eq!(
        w(draft(1, "approved", "profile", "'[]'", "'rules'")).await,
        Err("threat_model_versions_worker_guard".into())
    );
    // One preliminary draft per project.
    assert_eq!(
        w(draft(1, "draft", "profile", "'[]'", "'rules'")).await,
        Ok(1)
    );
    assert_eq!(
        w(draft(2, "draft", "profile", "'[]'", "'rules_and_model'")).await,
        Err("tm_one_preliminary_uq".into())
    );
    // It may not approve or edit it, only supersede it.
    for sql in [
        "UPDATE threat_model_versions SET status = 'approved' WHERE project_id = $1",
        "UPDATE threat_model_versions SET threats = '[{\"id\":\"x\"}]' WHERE project_id = $1",
        "UPDATE threat_model_versions SET status = 'superseded', preliminary_fill = 'rules_and_model' \
         WHERE project_id = $1",
    ] {
        assert_eq!(
            w(sql.to_owned()).await,
            Err("threat_model_versions_worker_guard".into()),
            "{sql}"
        );
    }
    assert_eq!(
        w("UPDATE threat_model_versions SET status = 'superseded' WHERE project_id = $1".into())
            .await,
        Ok(1)
    );
    // After that a newer draft fits again; an approved version is still never touched.
    assert_eq!(
        w(draft(2, "draft", "profile", "'[]'", "'rules_and_model'")).await,
        Ok(1)
    );
    assert_eq!(
        as_role(
            pool,
            "scanner_app",
            "UPDATE threat_model_versions SET status = 'approved', decided_at = now() \
             WHERE project_id = $1 AND status = 'draft'",
            Some(p)
        )
        .await,
        Ok(1)
    );
    assert_eq!(
        w("UPDATE threat_model_versions SET status = 'superseded' \
           WHERE project_id = $1 AND status = 'approved'"
            .into())
        .await,
        Err("threat_model_versions_worker_guard".into())
    );
    db.drop_db().await;
}

#[tokio::test]
async fn check_rows_stay_consistent_and_only_the_worker_writes_them() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let p = project(pool, "checks").await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'targeted', 'manual', 'main', 'running', 1000) RETURNING id",
    )
    .bind(p)
    .fetch_one(pool)
    .await
    .unwrap();
    let w = |sql: String| async move { as_role(pool, "scanner_worker", &sql, Some(scan)).await };
    let plan = format!(
        "INSERT INTO scan_target_plans (scan_id, threat_model, packs_digest) \
         VALUES ($1, 'none', '{H64}')"
    );
    // The API reads plans but never writes them.
    assert_eq!(
        as_role(pool, "scanner_app", &plan, Some(scan)).await,
        Err("42501".into())
    );
    assert_eq!(w(plan).await, Ok(1));
    assert_eq!(
        w(format!(
            "UPDATE scan_target_plans SET threat_model = 'none', \
             threat_model_version_id = '{}' WHERE scan_id = $1",
            Uuid::new_v4()
        ))
        .await,
        // CHECK constraints run before the foreign key, so the random id never matters.
        Err("scan_target_plans_tm_fits".into())
    );
    assert_eq!(
        w(
            "INSERT INTO scan_packs (scan_id, pack_id, pack_version, position, title, because) \
           VALUES ($1, 'express', 1, 0, '{\"en\":\"Express\",\"cs\":\"Express\"}', '[]')"
                .into()
        )
        .await,
        Ok(1)
    );
    let check = |id: &str, kind: &str, rules: &str, extra_cols: &str, extra_vals: &str| {
        format!(
            "INSERT INTO scan_checks (scan_id, pack_id, check_id, position, kind, title, cwe, \
               agent_class, severity_hint, rule_ids{extra_cols}) \
             VALUES ($1, 'express', '{id}', (SELECT count(*) FROM scan_checks WHERE scan_id = $1), \
               '{kind}', '{{}}', ARRAY['CWE-22'], 'injection', 'high', {rules}{extra_vals})"
        )
    };
    let cases: [(String, Result<u64, String>); 9] = [
        (check("express.a", "rule", "ARRAY['r']", "", ""), Ok(1)),
        (
            check(
                "express.b",
                "question",
                "'{}'",
                ", units_selected, units_checked",
                ", 10, 4",
            ),
            Ok(1),
        ),
        (
            check("web-api.c", "rule", "ARRAY['r']", "", ""),
            Err("scan_checks_in_pack".into()),
        ),
        (
            check("express.d", "question", "ARRAY['r']", "", ""),
            Err("scan_checks_rule_rules".into()),
        ),
        (
            check(
                "express.e",
                "rule",
                "ARRAY['r']",
                ", state, reason",
                ", 'passed', 'budget'",
            ),
            Err("scan_checks_reason_fits".into()),
        ),
        (
            check(
                "express.f",
                "rule",
                "ARRAY['r']",
                ", state, reason",
                ", 'not_applicable', 'superseded'",
            ),
            Err("scan_checks_superseded_fits".into()),
        ),
        (
            check(
                "express.g",
                "rule",
                "ARRAY['r']",
                ", state, reason, superseded_by",
                ", 'not_applicable', 'superseded', 'web-api.g'",
            ),
            Ok(1),
        ),
        (
            check("express.h", "rule", "ARRAY['r']", ", incomplete", ", true"),
            Err("scan_checks_incomplete_fits".into()),
        ),
        (
            check(
                "express.i",
                "question",
                "'{}'",
                ", units_selected, units_checked",
                ", 2, 3",
            ),
            Err("scan_checks_units_fit".into()),
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(w(sql.clone()).await, want, "{sql}");
    }
    // The API reads check rows; it does not write them.
    assert_eq!(
        as_role(
            pool,
            "scanner_app",
            "UPDATE scan_checks SET state = 'passed' WHERE scan_id = $1",
            Some(scan)
        )
        .await,
        Err("42501".into())
    );
    assert_eq!(
        as_role(
            pool,
            "scanner_app",
            "SELECT 1 FROM scan_checks WHERE scan_id = $1",
            Some(scan)
        )
        .await,
        Ok(3)
    );
    // Deleting the scan removes its plan, packs and checks.
    assert_eq!(
        as_role(pool, ADMIN, "DELETE FROM scans WHERE id = $1", Some(scan)).await,
        Ok(1)
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_checks")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    db.drop_db().await;
}
