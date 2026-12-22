//! The database half of the repository access check and of permanently deleting an archived
//! project (`docs/design/stage2.md` § 35.4, ADR 0051, ADR 0052, migration `20261222000018`):
//! - the access columns hold exactly the values of `RepoAccessState` / `RepoAccessReason`, with
//!   a check time for every checked state and a reason only where it fits;
//! - the worker writes only the access columns of `projects` and the check columns of
//!   `github_credentials`; the API records manual checks, the worker prunes them;
//! - `scanner_app` can delete a project with scans, findings and LLM calls: the calls stay (spend
//!   totals unchanged) without their link to the scan or the project, the debug payloads go, and
//!   the same project can be created again; `llm_calls` stays append-only otherwise.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster with the service roles.
//! Needs `TEST_DATABASE_URL`.

use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];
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
        let name = format!("raa_{}", Uuid::new_v4().simple());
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

/// Runs `sql` as `role` in its own transaction; `Err(SQLSTATE or constraint)` when refused.
async fn as_role(pool: &PgPool, role: &str, sql: &str, bind: Option<Uuid>) -> Result<u64, String> {
    let mut tx = pool.begin().await.unwrap();
    tx.execute(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .await
        .unwrap();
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

#[tokio::test]
async fn access_columns_match_their_enums_and_invariants() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let states: Vec<&str> = api_types::projects::RepoAccessState::ALL
        .iter()
        .map(|s| s.as_str())
        .collect();
    let reasons: Vec<&str> = api_types::projects::RepoAccessReason::ALL
        .iter()
        .map(|s| s.as_str())
        .collect();
    assert_eq!(
        check_values(pool, "projects", "repo_access_state").await,
        sorted(&states)
    );
    assert_eq!(
        check_values(pool, "projects", "repo_access_reason").await,
        sorted(&reasons)
    );

    let p = project(pool, "inv").await;
    let fresh: (String, Option<time::OffsetDateTime>) = sqlx::query_as(
        "SELECT repo_access_state, repo_access_checked_at FROM projects WHERE id = $1",
    )
    .bind(p)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(fresh, ("unchecked".to_owned(), None));
    let refused =
        |sql: &'static str| async move { as_role(pool, "scanner_worker", sql, Some(p)).await };
    // A checked state needs its time; `unchecked` has none.
    assert_eq!(
        refused("UPDATE projects SET repo_access_state = 'ok' WHERE id = $1").await,
        Err("projects_repo_access_checked".into())
    );
    assert_eq!(
        refused("UPDATE projects SET repo_access_checked_at = now() WHERE id = $1").await,
        Err("projects_repo_access_checked".into())
    );
    // A reason only with the state it explains.
    for sql in [
        "UPDATE projects SET repo_access_state = 'repo_not_visible', repo_access_checked_at = now(), \
         repo_access_reason = 'token_expired' WHERE id = $1",
        "UPDATE projects SET repo_access_state = 'token_invalid', repo_access_checked_at = now(), \
         repo_access_reason = 'sso_required' WHERE id = $1",
        "UPDATE projects SET repo_access_state = 'ok', repo_access_checked_at = now(), \
         repo_access_reason = 'missing_permission_or_approval' WHERE id = $1",
    ] {
        assert_eq!(
            as_role(pool, "scanner_worker", sql, Some(p)).await,
            Err("projects_repo_access_reason_fits".into()),
            "{sql}"
        );
    }
    assert_eq!(
        refused(
            "UPDATE projects SET repo_access_state = 'repo_not_visible', \
             repo_access_checked_at = now(), repo_access_changed_at = now(), \
             repo_access_reason = 'sso_required', repo_access_http_status = 403 WHERE id = $1"
        )
        .await,
        Ok(1)
    );
    db.drop_db().await;
}

#[tokio::test]
async fn worker_writes_only_the_access_result_and_the_api_records_manual_checks() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let secret: Uuid = sqlx::query_scalar(
        "INSERT INTO secrets (purpose, key_id, ciphertext) \
         VALUES ('github_token', 'k1', decode(repeat('ab', 48), 'hex')) RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let cred: Uuid = sqlx::query_scalar(
        "INSERT INTO github_credentials (name, token_secret_id, token_hint) \
         VALUES ('ci', $1, 'abcd') RETURNING id",
    )
    .bind(secret)
    .fetch_one(pool)
    .await
    .unwrap();
    let p = project(pool, "grants").await;

    let w = |sql: &'static str, id: Uuid| async move {
        as_role(pool, "scanner_worker", sql, Some(id)).await
    };
    assert_eq!(
        w(
            "UPDATE projects SET repo_access_state = 'ok', repo_access_checked_at = now(), \
             repo_access_changed_at = now(), repo_access_http_status = 200, \
             repo_access_reason = NULL WHERE id = $1",
            p
        )
        .await,
        Ok(1)
    );
    assert_eq!(
        w("UPDATE projects SET name = 'renamed' WHERE id = $1", p).await,
        Err("42501".into())
    );
    assert_eq!(
        w(
            "UPDATE github_credentials SET check_status = 'ok', check_details = '{}', \
             last_checked_at = now(), reported_expires_at = now() + interval '30 days' WHERE id = $1",
            cred
        )
        .await,
        Ok(1)
    );
    for sql in [
        "UPDATE github_credentials SET name = 'other' WHERE id = $1",
        "UPDATE github_credentials SET expires_at = now() WHERE id = $1",
    ] {
        assert_eq!(w(sql, cred).await, Err("42501".into()), "{sql}");
    }

    // Manual checks: the API inserts and reads, never deletes; the worker prunes.
    let insert = "INSERT INTO repo_access_manual_checks (project_id) VALUES ($1)";
    assert_eq!(as_role(pool, "scanner_app", insert, Some(p)).await, Ok(1));
    assert_eq!(
        as_role(pool, "scanner_worker", insert, Some(p)).await,
        Err("42501".into())
    );
    let delete = "DELETE FROM repo_access_manual_checks WHERE project_id = $1";
    assert_eq!(
        as_role(pool, "scanner_app", delete, Some(p)).await,
        Err("42501".into())
    );
    assert_eq!(
        as_role(pool, "scanner_worker", delete, Some(p)).await,
        Ok(1)
    );
    db.drop_db().await;
}

#[tokio::test]
async fn deleting_a_project_keeps_llm_spend_without_the_link() {
    let Some(db) = TempDb::create().await else {
        return;
    };
    let pool = &db.pool;
    let p = project(pool, "doomed").await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'manual', 'main', 'completed', 1000000) RETURNING id",
    )
    .bind(p)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, file_path, \
           context_unit_refs, outcome, needs_review_reason, level, severity, computed_severity, \
           severity_rule_version, code_context_fingerprint, title, first_seen_scan_id, last_seen_scan_id) \
         VALUES ($1, 1, '0123456789abcdef0123456789abcdef', 'injection', 'CWE-89', 'sql_injection', \
           'src/db.ts', '{}', 'needs_review', 'critic_undecided', 'critic', 'high', 'high', 1, $2, \
           'SQL injection', $3, $3)",
    )
    .bind(p)
    .bind(H64)
    .bind(scan)
    .execute(pool)
    .await
    .unwrap();
    let scan_call: i64 = sqlx::query_scalar(
        "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
           prompt_hash, attempt, outcome, cost_micros, cost_source, temperature_applied, \
           seed_applied, latency_ms) \
         VALUES ($1, 'mapping', 'model-a', 'mapping.draft', '1.0', $2, 1, 'ok', 1500, 'computed', \
           true, false, 10) RETURNING id",
    )
    .bind(scan)
    .bind(H64)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_calls (purpose, project_id, run_id, agent_group, model_name, prompt_id, \
           prompt_version, prompt_hash, attempt, outcome, cost_micros, cost_source, \
           temperature_applied, seed_applied, latency_ms) \
         VALUES ('profile', $1, $2, 'mapping', 'model-a', 'profile.summary', '1.0', $3, 1, 'ok', \
           500, 'computed', true, false, 10)",
    )
    .bind(p)
    .bind(Uuid::new_v4())
    .bind(H64)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, response, expires_at) \
         VALUES ($1, '{\"source\": \"code\"}', '{}', now() + interval '1 day')",
    )
    .bind(scan_call)
    .execute(pool)
    .await
    .unwrap();
    let spend = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*), coalesce(sum(cost_micros), 0)::bigint FROM llm_calls",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    };
    let before = spend().await;
    assert_eq!(before, (2, 2000));

    // Nothing but a cascade may touch llm_calls: a direct unlink or delete is refused, even for
    // the owner.
    for sql in [
        "UPDATE llm_calls SET scan_id = NULL WHERE scan_id = $1",
        "DELETE FROM llm_calls WHERE scan_id = $1",
    ] {
        let err = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(scan)
            .execute(pool)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("append-only"), "{sql}: {err}");
    }

    // The API's delete (§ 35.2): the payloads of the project's calls, then the project.
    let mut tx = pool.begin().await.unwrap();
    tx.execute("SET LOCAL ROLE scanner_app").await.unwrap();
    sqlx::query(
        "DELETE FROM llm_call_payloads WHERE call_id IN (SELECT id FROM llm_calls \
          WHERE scan_id IN (SELECT id FROM scans WHERE project_id = $1) OR project_id = $1)",
    )
    .bind(p)
    .execute(&mut *tx)
    .await
    .expect("delete payloads");
    let n = sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(p)
        .execute(&mut *tx)
        .await
        .expect("delete the project")
        .rows_affected();
    assert_eq!(n, 1);
    tx.commit().await.unwrap();

    assert_eq!(spend().await, before, "spend totals are kept");
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM llm_calls WHERE scan_id IS NOT NULL OR project_id IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(linked, 0, "no call names the deleted scan or project");
    for (table, col) in [
        ("scans", "project_id"),
        ("findings", "project_id"),
        ("repo_access_manual_checks", "project_id"),
    ] {
        let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE {col} = $1"
        )))
        .bind(p)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(left, 0, "{table}");
    }
    let payloads: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_call_payloads")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(payloads, 0);

    // The slug, name and repository link are free again.
    project(pool, "doomed").await;
    db.drop_db().await;
}
