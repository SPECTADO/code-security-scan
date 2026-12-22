//! Stage-2 database privileges (`docs/design/stage2.md` § 3.9, § 29 WP1) and schema upgrade.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (a superuser
//! connection), creates the service roles when missing (`NOLOGIN`, cluster-wide, harmless on a
//! throwaway cluster), migrates and checks as `SET ROLE`:
//! - the effective privileges of `scanner_app` and `scanner_worker` on every table equal
//!   `deploy/tests/expected_privileges.json`;
//! - the grant lists of the latest grant migration and `deploy/postgres/db-roles.sh` are
//!   identical;
//! - the worker sees no TOTP secrets but the tokens a scan needs (RLS), cannot write an approved
//!   threat model or approve a proposal (trigger), and `finding_events` is append-only;
//! - secrets of LLM connectors and private registries never outlive their owner row;
//! - the worker writes only the visibility columns of `projects`;
//! - the stage-2 migrations apply on top of a populated stage-1 database and enqueue the
//!   visibility check of every existing project.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sqlx::{Connection, Executor, PgConnection, PgPool, Row};
use uuid::Uuid;

const EXPECTED: &str = include_str!("../../../deploy/tests/expected_privileges.json");
/// The latest migration that carries the complete grant list (each later one repeats it).
const MIGRATION: &str =
    include_str!("../../../migrations/20261222000021_assignment_removals_and_reset_error.sql");
const DB_ROLES: &str = include_str!("../../../deploy/postgres/db-roles.sh");
/// Last stage-1 migration.
const STAGE1_LAST: i64 = 20261219120000;
const ROLES: [&str; 3] = ["scanner_owner", "scanner_app", "scanner_worker"];
const H64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A fresh database with the service roles; dropped by [`TempDb::drop_db`].
struct TempDb {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl TempDb {
    async fn create(migrate_to: Option<i64>) -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ROLES {
            // Concurrent tests may race on CREATE ROLE: ignore duplicates.
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("priv_{}", Uuid::new_v4().simple());
        let sql = format!("CREATE DATABASE {name}");
        admin
            .execute(sqlx::AssertSqlSafe(sql))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPool::connect(url.as_str())
            .await
            .expect("connect temp db");
        match migrate_to {
            Some(v) => app_core::db::MIGRATOR
                .run_to(v, &pool)
                .await
                .expect("migrate to"),
            None => app_core::db::migrate(&pool).await.expect("migrate"),
        }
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
        let sql = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        admin
            .execute(sqlx::AssertSqlSafe(sql))
            .await
            .expect("drop database");
    }
}

/// `"SELECT, UPDATE (a, b)"` -> `{SELECT: None, UPDATE: Some({a, b})}`.
fn parse_privileges(s: &str) -> BTreeMap<String, Option<BTreeSet<String>>> {
    let mut out = BTreeMap::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let end_word = rest.find([',', ' ', '(']).unwrap_or(rest.len());
        let word = rest[..end_word].to_string();
        rest = rest[end_word..].trim_start();
        let cols = if let Some(r) = rest.strip_prefix('(') {
            let close = r.find(')').expect("closing parenthesis");
            let cols = r[..close]
                .split(',')
                .map(|c| c.trim().to_string())
                .collect();
            rest = r[close + 1..].trim_start();
            Some(cols)
        } else {
            None
        };
        out.insert(word, cols);
        rest = rest.trim_start_matches(',').trim_start();
    }
    out
}

async fn effective(
    pool: &PgPool,
    role: &str,
) -> BTreeMap<String, BTreeMap<String, Option<BTreeSet<String>>>> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for t in tables {
        let mut privs = BTreeMap::new();
        for p in [
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        ] {
            let whole: bool = sqlx::query_scalar("SELECT has_table_privilege($1, $2, $3)")
                .bind(role)
                .bind(format!("public.{t}"))
                .bind(p)
                .fetch_one(pool)
                .await
                .unwrap();
            if whole {
                privs.insert(p.to_string(), None);
                continue;
            }
            if matches!(p, "SELECT" | "INSERT" | "UPDATE" | "REFERENCES") {
                let cols: Vec<String> = sqlx::query_scalar(
                    "SELECT attname::text FROM pg_attribute WHERE attrelid = $2::regclass AND attnum > 0 \
                     AND NOT attisdropped AND has_column_privilege($1, $2::regclass, attnum, $3)",
                )
                .bind(role)
                .bind(format!("public.{t}"))
                .bind(p)
                .fetch_all(pool)
                .await
                .unwrap();
                if !cols.is_empty() {
                    privs.insert(p.to_string(), Some(cols.into_iter().collect()));
                }
            }
        }
        out.insert(t, privs);
    }
    out
}

#[tokio::test]
async fn service_role_privileges_match_the_expected_matrix() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let expected: Value = serde_json::from_str(EXPECTED).unwrap();
    let mut problems = Vec::new();
    for role in ["scanner_app", "scanner_worker"] {
        let want: BTreeMap<String, _> = expected[role]
            .as_object()
            .unwrap()
            .iter()
            .map(|(t, v)| (t.clone(), parse_privileges(v.as_str().unwrap())))
            .collect();
        let got = effective(&db.pool, role).await;
        let tables: BTreeSet<_> = want.keys().chain(got.keys()).cloned().collect();
        for t in tables {
            let (w, g) = (want.get(&t), got.get(&t));
            if w != g {
                problems.push(format!("{role} on {t}: expected {w:?}, got {g:?}"));
            }
        }
    }
    db.drop_db().await;
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The `(table, role, privileges)` rows between the grant markers.
fn grant_rows(text: &str, begin: &str) -> Vec<(String, String, String)> {
    let start = text
        .find(begin)
        .unwrap_or_else(|| panic!("marker {begin:?}"));
    let end = start + text[start..].find("-- END GRANTS").expect("end marker");
    text[start..end]
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let inner = l.strip_prefix("('")?;
            let inner = inner.trim_end_matches([',', ';']).strip_suffix("')")?;
            let parts: Vec<&str> = inner
                .split("',")
                .map(|p| p.trim().trim_start_matches('\''))
                .collect();
            assert_eq!(parts.len(), 3, "grant row {l:?}");
            Some((
                parts[0].to_string(),
                parts[1].to_string(),
                parts[2].to_string(),
            ))
        })
        .collect()
}

#[test]
fn migration_and_db_roles_grant_the_same() {
    let m = grant_rows(
        MIGRATION,
        "-- BEGIN GRANTS (identical in deploy/postgres/db-roles.sh)",
    );
    let d = grant_rows(
        DB_ROLES,
        "-- BEGIN GRANTS (identical in migrations/20261222000021_assignment_removals_and_reset_error.sql)",
    );
    assert!(m.len() > 40, "grant rows parsed: {}", m.len());
    assert_eq!(m, d);
    // Every table in the expected matrix that has privileges appears in the grant list.
    let expected: Value = serde_json::from_str(EXPECTED).unwrap();
    for role in ["scanner_app", "scanner_worker"] {
        for (t, v) in expected[role].as_object().unwrap() {
            let listed = m.iter().any(|(mt, mr, _)| mt == t && mr == role);
            assert_eq!(listed, !v.as_str().unwrap().is_empty(), "{role} on {t}");
        }
    }
}

/// A connection acting as `role`. It is detached from the pool, so the `SET ROLE` can never leak
/// into later queries on `pool` (which must keep running as the superuser that owns the
/// database); dropping it closes the connection.
async fn as_role(pool: &PgPool, role: &str) -> PgConnection {
    let mut c = pool.acquire().await.unwrap().detach();
    let sql = format!("SET ROLE {role}");
    c.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
    c
}

fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

async fn seed_project(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) VALUES ('p', 'P', 'https://github.com/acme/p') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn worker_sees_no_totp_secrets() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let ct = vec![7u8; 48];
    for purpose in ["totp_seed", "github_token", "llm_api_key", "registry_token"] {
        sqlx::query("INSERT INTO secrets (purpose, key_id, ciphertext) VALUES ($1, 'k1', $2)")
            .bind(purpose)
            .bind(&ct)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let mut w = as_role(&db.pool, "scanner_worker").await;
    let seen: Vec<String> = sqlx::query_scalar("SELECT purpose FROM secrets ORDER BY purpose")
        .fetch_all(&mut w)
        .await
        .unwrap();
    assert_eq!(seen, ["github_token", "llm_api_key", "registry_token"]);
    let e = sqlx::query("UPDATE secrets SET key_id = 'k2'")
        .execute(&mut w)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"));
    let e = sqlx::query("SELECT secret_id FROM totp_credentials")
        .execute(&mut w)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"));
    drop(w);
    let mut a = as_role(&db.pool, "scanner_app").await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM secrets")
        .fetch_one(&mut a)
        .await
        .unwrap();
    assert_eq!(n, 4);
    drop(a);
    db.drop_db().await;
}

#[tokio::test]
async fn worker_cannot_approve_threat_models() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let project = seed_project(&db.pool).await;
    let mut w = as_role(&db.pool, "scanner_worker").await;
    let insert = "INSERT INTO threat_model_versions (project_id, version_no, status, origin, content, content_hash) \
                  VALUES ($1, $2, $3, $4, '{}', $5) RETURNING id";
    for (status, origin) in [
        ("approved", "mapping"),
        ("draft", "mapping"),
        ("proposed", "admin_edit"),
    ] {
        let e = sqlx::query(insert)
            .bind(project)
            .bind(9)
            .bind(status)
            .bind(origin)
            .bind(H64)
            .fetch_one(&mut w)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{status}/{origin}");
    }
    let id: Uuid = sqlx::query(insert)
        .bind(project)
        .bind(1)
        .bind("proposed")
        .bind("mapping")
        .bind(H64)
        .fetch_one(&mut w)
        .await
        .unwrap()
        .get(0);
    for update in [
        "UPDATE threat_model_versions SET status = 'approved' WHERE id = $1",
        "UPDATE threat_model_versions SET content = '{\"x\": 1}' WHERE id = $1",
        "UPDATE threat_model_versions SET status = 'superseded', decision_note = 'x' WHERE id = $1",
    ] {
        let e = sqlx::query(update)
            .bind(id)
            .execute(&mut w)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{update}");
    }
    sqlx::query("UPDATE threat_model_versions SET status = 'superseded' WHERE id = $1")
        .bind(id)
        .execute(&mut w)
        .await
        .unwrap();
    drop(w);
    // The application role approves.
    let mut a = as_role(&db.pool, "scanner_app").await;
    sqlx::query(insert)
        .bind(project)
        .bind(2)
        .bind("approved")
        .bind("admin_edit")
        .bind(H64)
        .fetch_one(&mut a)
        .await
        .unwrap();
    drop(a);
    db.drop_db().await;
}

#[tokio::test]
async fn finding_events_are_append_only() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let project = seed_project(&db.pool).await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros) VALUES ($1, 'manual', 'main', 1) RETURNING id",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let finding: Uuid = sqlx::query_scalar(
        "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, file_path, \
           context_unit_refs, outcome, level, severity, computed_severity, severity_rule_version, \
           code_context_fingerprint, title, first_seen_scan_id, last_seen_scan_id) \
         VALUES ($1, 1, '0123456789abcdef0123456789abcdef', 'injection', 'CWE-89', 'sql_injection', 'a.ts', \
           '{}', 'exploitable', 'critic', 'high', 'high', 1, $2, 'T', $3, $3) RETURNING id",
    )
    .bind(project)
    .bind(H64)
    .bind(scan)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let mut w = as_role(&db.pool, "scanner_worker").await;
    sqlx::query("INSERT INTO finding_events (finding_id, kind, scan_id, actor_kind) VALUES ($1, 'created', $2, 'system')")
        .bind(finding)
        .bind(scan)
        .execute(&mut w)
        .await
        .unwrap();
    for sql in [
        "UPDATE finding_events SET kind = 'reopened'",
        "DELETE FROM finding_events",
    ] {
        let e = sqlx::query(sql).execute(&mut w).await.unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{sql}");
    }
    drop(w);
    // Even the owner cannot rewrite history; deleting the finding cascades.
    assert!(
        sqlx::query("UPDATE finding_events SET kind = 'reopened'")
            .execute(&db.pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM finding_events")
            .execute(&db.pool)
            .await
            .is_err()
    );
    sqlx::query("DELETE FROM findings WHERE id = $1")
        .bind(finding)
        .execute(&db.pool)
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM finding_events")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    db.drop_db().await;
}

#[tokio::test]
async fn llm_calls_are_append_only() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let project = seed_project(&db.pool).await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, cost_ceiling_micros) VALUES ($1, 'manual', 'main', 1) RETURNING id",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let insert = "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
                    prompt_hash, attempt, outcome, cost_source, temperature_applied, seed_applied, latency_ms) \
                  VALUES ($1, 'critic', 'm', 'critic/verify', '1.0', $2, 1, 'ok', 'computed', false, false, 5) \
                  RETURNING id";
    let mut w = as_role(&db.pool, "scanner_worker").await;
    let call: i64 = sqlx::query_scalar(insert)
        .bind(scan)
        .bind(H64)
        .fetch_one(&mut w)
        .await
        .unwrap();
    // The debug payload of the call: the worker inserts, reads only the retention columns and
    // deletes; it never reads the stored request or response.
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, expires_at) VALUES ($1, '{}', now())",
    )
    .bind(call)
    .execute(&mut w)
    .await
    .unwrap();
    let e = sqlx::query("SELECT request FROM llm_call_payloads")
        .execute(&mut w)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"));
    for sql in [
        "UPDATE llm_calls SET cost_micros = 0",
        "DELETE FROM llm_calls",
    ] {
        let e = sqlx::query(sql).execute(&mut w).await.unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{sql}");
    }
    drop(w);
    let mut a = as_role(&db.pool, "scanner_app").await;
    let e = sqlx::query("UPDATE llm_calls SET cost_micros = 0")
        .execute(&mut a)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"));
    drop(a);
    // The owner cannot rewrite or truncate the history either. Deleting the scan keeps the call
    // for the spend totals and only drops its link (§ 35.2, migration 20261222000018).
    for sql in [
        "UPDATE llm_calls SET cost_micros = 0",
        "DELETE FROM llm_calls",
        "TRUNCATE llm_calls CASCADE",
    ] {
        let e = sqlx::query(sql).execute(&db.pool).await.unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{sql}");
    }
    sqlx::query("DELETE FROM scans WHERE id = $1")
        .bind(scan)
        .execute(&db.pool)
        .await
        .unwrap();
    let left: Vec<Option<Uuid>> = sqlx::query_scalar("SELECT scan_id FROM llm_calls")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(left, vec![None]);
    db.drop_db().await;
}

async fn new_key(c: &mut PgConnection) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO secrets (purpose, key_id, ciphertext) VALUES ('llm_api_key', 'k1', $1) RETURNING id",
    )
    .bind(vec![9u8; 48])
    .fetch_one(c)
    .await
    .unwrap()
}

#[tokio::test]
async fn llm_connector_keys_never_outlive_their_connector() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let mut a = as_role(&db.pool, "scanner_app").await;
    let k1 = new_key(&mut a).await;
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url, key_secret_id, key_hint) \
         VALUES ('OpenRouter', 'openai_compat', 'https://openrouter.ai/api/v1', $1, 'sk-…abcd') RETURNING id",
    )
    .bind(k1)
    .fetch_one(&mut a)
    .await
    .unwrap();
    let count = |id: Uuid| {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM secrets WHERE id = $1").bind(id)
    };
    // Re-pointing to a new key deletes the old one.
    let k2 = new_key(&mut a).await;
    sqlx::query("UPDATE llm_connectors SET key_secret_id = $2 WHERE id = $1")
        .bind(connector)
        .bind(k2)
        .execute(&mut a)
        .await
        .unwrap();
    assert_eq!(count(k1).fetch_one(&mut a).await.unwrap(), 0);
    // Clearing the key (base_url change without a new key, § 4.8) deletes it.
    sqlx::query(
        "UPDATE llm_connectors SET key_secret_id = NULL, key_hint = NULL, base_url = 'https://other.example/v1' \
         WHERE id = $1",
    )
    .bind(connector)
    .execute(&mut a)
    .await
    .unwrap();
    assert_eq!(count(k2).fetch_one(&mut a).await.unwrap(), 0);
    // Deleting the connector deletes its key.
    let k3 = new_key(&mut a).await;
    sqlx::query("UPDATE llm_connectors SET key_secret_id = $2, key_hint = 'abcd' WHERE id = $1")
        .bind(connector)
        .bind(k3)
        .execute(&mut a)
        .await
        .unwrap();
    // A key hint without a key, or plain http without the private-network switch, is refused.
    for sql in [
        "UPDATE llm_connectors SET key_secret_id = NULL WHERE id = $1",
        "UPDATE llm_connectors SET base_url = 'http://ollama.internal:11434' WHERE id = $1",
    ] {
        let e = sqlx::query(sql)
            .bind(connector)
            .execute(&mut a)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("23514"), "{sql}");
    }
    sqlx::query("DELETE FROM llm_connectors WHERE id = $1")
        .bind(connector)
        .execute(&mut a)
        .await
        .unwrap();
    assert_eq!(count(k3).fetch_one(&mut a).await.unwrap(), 0);
    drop(a);
    // The worker may record a test result but never touch the URL or the key.
    let c2: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) VALUES ('Local', 'ollama', 'https://ollama.example') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let mut w = as_role(&db.pool, "scanner_worker").await;
    sqlx::query(
        "UPDATE llm_connectors SET last_test_status = 'ok', last_tested_at = now() WHERE id = $1",
    )
    .bind(c2)
    .execute(&mut w)
    .await
    .unwrap();
    let e =
        sqlx::query("UPDATE llm_connectors SET base_url = 'https://evil.example' WHERE id = $1")
            .bind(c2)
            .execute(&mut w)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("42501"));
    drop(w);
    db.drop_db().await;
}

async fn new_registry_token(c: &mut PgConnection) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO secrets (purpose, key_id, ciphertext) VALUES ('registry_token', 'k1', $1) RETURNING id",
    )
    .bind(vec![5u8; 48])
    .fetch_one(c)
    .await
    .unwrap()
}

/// ADR 0038 D9: a registry token is deleted with its registry or when it is replaced; the worker
/// can read the registry and its token (RLS) but change neither.
#[tokio::test]
async fn registry_tokens_never_outlive_their_registry() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let project = seed_project(&db.pool).await;
    let mut a = as_role(&db.pool, "scanner_app").await;
    let t1 = new_registry_token(&mut a).await;
    let registry: Uuid = sqlx::query_scalar(
        "INSERT INTO project_registries (project_id, kind, url, scope, token_secret_id, token_hint) \
         VALUES ($1, 'npm', 'https://npm.pkg.example.com', '@acme', $2, 'abcd') RETURNING id",
    )
    .bind(project)
    .bind(t1)
    .fetch_one(&mut a)
    .await
    .unwrap();
    let count = |id: Uuid| {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM secrets WHERE id = $1").bind(id)
    };
    let t2 = new_registry_token(&mut a).await;
    sqlx::query("UPDATE project_registries SET token_secret_id = $2 WHERE id = $1")
        .bind(registry)
        .bind(t2)
        .execute(&mut a)
        .await
        .unwrap();
    assert_eq!(count(t1).fetch_one(&mut a).await.unwrap(), 0);
    // Refused: a hint without a token, a Go proxy without a module pattern, a bad npm scope,
    // plain http, a second registry with the same kind and scope.
    for sql in [
        "UPDATE project_registries SET token_secret_id = NULL WHERE id = $1",
        "UPDATE project_registries SET kind = 'go_proxy', scope = NULL WHERE id = $1",
        "UPDATE project_registries SET scope = 'acme' WHERE id = $1",
        "UPDATE project_registries SET url = 'http://npm.example.com' WHERE id = $1",
    ] {
        let e = sqlx::query(sql)
            .bind(registry)
            .execute(&mut a)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("23514"), "{sql}");
    }
    let e = sqlx::query(
        "INSERT INTO project_registries (project_id, kind, url, scope) \
         VALUES ($1, 'npm', 'https://other.example.com', '@acme')",
    )
    .bind(project)
    .execute(&mut a)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("23505"));
    drop(a);
    // The worker reads registry and token, changes neither.
    let mut w = as_role(&db.pool, "scanner_worker").await;
    let seen: Uuid = sqlx::query_scalar(
        "SELECT s.id FROM project_registries r JOIN secrets s ON s.id = r.token_secret_id WHERE r.id = $1",
    )
    .bind(registry)
    .fetch_one(&mut w)
    .await
    .unwrap();
    assert_eq!(seen, t2);
    for sql in [
        "UPDATE project_registries SET url = 'https://evil.example.com' WHERE id = $1",
        "DELETE FROM project_registries WHERE id = $1",
    ] {
        let e = sqlx::query(sql)
            .bind(registry)
            .execute(&mut w)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{sql}");
    }
    drop(w);
    // Deleting the project deletes the registry and its token.
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(count(t2).fetch_one(&db.pool).await.unwrap(), 0);
    db.drop_db().await;
}

/// ADR 0039: the worker records the repository visibility and nothing else on `projects`.
#[tokio::test]
async fn worker_writes_only_the_visibility_of_a_project() {
    let Some(db) = TempDb::create(None).await else {
        return;
    };
    let project = seed_project(&db.pool).await;
    let mut w = as_role(&db.pool, "scanner_worker").await;
    sqlx::query(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() WHERE id = $1",
    )
    .bind(project)
    .execute(&mut w)
    .await
    .unwrap();
    for sql in [
        "UPDATE projects SET repo_url = 'https://github.com/evil/repo' WHERE id = $1",
        "UPDATE projects SET github_credential_id = NULL WHERE id = $1",
    ] {
        let e = sqlx::query(sql)
            .bind(project)
            .execute(&mut w)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&e).as_deref(), Some("42501"), "{sql}");
    }
    // A known visibility needs the time of the check.
    let e = sqlx::query(
        "UPDATE projects SET repo_visibility = 'private_or_missing', repo_visibility_checked_at = NULL WHERE id = $1",
    )
    .bind(project)
    .execute(&mut w)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&e).as_deref(), Some("23514"));
    drop(w);
    db.drop_db().await;
}

#[tokio::test]
async fn stage2_migrations_apply_on_a_stage1_database() {
    let Some(db) = TempDb::create(Some(STAGE1_LAST)).await else {
        return;
    };
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, display_name, role) VALUES ('alice', 'Alice', 'user') RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let project = seed_project(&db.pool).await;
    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, level) VALUES ($1, $2, 'resolver')",
    )
    .bind(project)
    .bind(user)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO secrets (purpose, key_id, ciphertext) VALUES ('totp_seed', 'k1', $1)")
        .bind(vec![1u8; 48])
        .execute(&db.pool)
        .await
        .unwrap();
    app_core::db::migrate(&db.pool)
        .await
        .expect("stage-2 migrations on stage-1 data");
    let row = sqlx::query("SELECT source_kind, bench_app FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>(0), "github");
    assert_eq!(row.get::<Option<String>, _>(1), None);
    // ADR 0039: existing projects start `unknown` and get a visibility check job.
    let row = sqlx::query(
        "SELECT p.repo_visibility, (SELECT count(*) FROM jobs j WHERE j.kind = 'github.repo_visibility' \
           AND j.payload = jsonb_build_object('project_id', p.id) AND j.status = 'queued') \
         FROM projects p WHERE p.id = $1",
    )
    .bind(project)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>(0), "unknown");
    assert_eq!(row.get::<i64, _>(1), 1);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM project_members")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    // The stage-1 rows keep working under the new grants.
    let mut a = as_role(&db.pool, "scanner_app").await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut a)
        .await
        .unwrap();
    assert_eq!(n, 1);
    drop(a);
    db.drop_db().await;
}

#[test]
fn privilege_strings_parse() {
    let p = parse_privileges("INSERT, DELETE, SELECT (call_id, expires_at)");
    assert_eq!(p.len(), 3);
    assert_eq!(p["SELECT"].as_ref().unwrap().len(), 2);
    assert!(p["INSERT"].is_none());
    assert!(parse_privileges("").is_empty());
}

/// The upgrade to migration `20261221000015` (§ 33.13) on a database at `20261221000014` that
/// holds rows of every table it changes: scans (partial), LLM calls (ok and failed), a probe
/// run with results (including a legacy `error` row), and profile versions with a run. The rows
/// survive unchanged, the new columns start empty, and the new constraints accept them.
#[tokio::test]
async fn migration_15_applies_on_a_database_at_14_holding_rows() {
    let Some(db) = TempDb::create(Some(20261221000014)).await else {
        return;
    };
    let p = &db.pool;
    let project = seed_project(p).await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, status, cost_ceiling_micros, \
           partial_reasons) VALUES ($1, 'full', 'manual', 'main', 'partial', 1000, \
           ARRAY['tasks_failed']) RETURNING id",
    )
    .bind(project)
    .fetch_one(p)
    .await
    .unwrap();
    for outcome in ["ok", "error", "retryable_error"] {
        sqlx::query(
            "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
               prompt_hash, attempt, outcome, cost_source, temperature_applied, seed_applied, \
               latency_ms) VALUES ($1, 'hunters', 'm', 'hunters/hunt', '1.0', $2, 1, $3, \
               'computed', false, false, 5)",
        )
        .bind(scan)
        .bind(H64)
        .bind(outcome)
        .execute(p)
        .await
        .unwrap();
    }
    let connector: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url) VALUES ('c', 'openai_compat', \
           'https://example.test/v1') RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    let model: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
           max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
           supports_seed) VALUES ($1, 'm', 'm', 8192, 1024, true, true, true, false) RETURNING id",
    )
    .bind(connector)
    .fetch_one(p)
    .await
    .unwrap();
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_probe_runs (status, model_ids, groups, probe_version, \
           cost_ceiling_micros, partial_reasons) \
         VALUES ('partial', ARRAY[$1::uuid], ARRAY['hunters'], 1, 1000, ARRAY['tasks_failed']) \
         RETURNING id",
    )
    .bind(model)
    .fetch_one(p)
    .await
    .unwrap();
    for (task, outcome, score) in [("schema", "passed", 100i16), ("tool_read", "error", 0)] {
        sqlx::query(
            "INSERT INTO llm_probe_results (run_id, model_id, agent_group, task_id, outcome, \
               score) VALUES ($1, $2, 'hunters', $3, $4, $5)",
        )
        .bind(run)
        .bind(model)
        .bind(task)
        .bind(outcome)
        .bind(score)
        .execute(p)
        .await
        .unwrap();
    }
    let profile: Uuid = sqlx::query_scalar(
        "INSERT INTO project_profiles (project_id, version_no, commit_sha, code_fingerprint, \
           detector_version, technologies, stats, architecture_map) \
         VALUES ($1, 1, $2, $3, 1, '[]', '{}', '{}') RETURNING id",
    )
    .bind(project)
    .bind(&H64[..40])
    .bind(H64)
    .fetch_one(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_profile_runs (project_id, profile_id, trigger, status, \
           cost_ceiling_micros) VALUES ($1, $2, 'auto', 'completed', 1000)",
    )
    .bind(project)
    .bind(profile)
    .execute(p)
    .await
    .unwrap();

    app_core::db::migrate(p)
        .await
        .expect("migration 15 on rows written at 14");

    type CallRow = (String, Option<String>, Option<i16>, Option<String>);
    let calls: Vec<CallRow> = sqlx::query_as(
        "SELECT outcome, error_class, http_status, error_message FROM llm_calls \
         WHERE scan_id = $1 ORDER BY outcome",
    )
    .bind(scan)
    .fetch_all(p)
    .await
    .unwrap();
    assert_eq!(calls.len(), 3);
    assert!(
        calls
            .iter()
            .all(|c| c.1.is_none() && c.2.is_none() && c.3.is_none())
    );
    let results: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT outcome, error_class FROM llm_probe_results WHERE run_id = $1 ORDER BY task_id",
    )
    .bind(run)
    .fetch_all(p)
    .await
    .unwrap();
    assert_eq!(
        results,
        vec![("passed".into(), None), ("error".into(), None)]
    );
    let (reasons,): (Vec<String>,) =
        sqlx::query_as("SELECT partial_reasons FROM scans WHERE id = $1")
            .bind(scan)
            .fetch_one(p)
            .await
            .unwrap();
    assert_eq!(reasons, vec!["tasks_failed".to_owned()]);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM project_profile_runs r JOIN project_profiles v ON v.id = r.profile_id \
         WHERE v.project_id = $1",
    )
    .bind(project)
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(n, 1);
    // The new values are accepted on the old rows.
    sqlx::query(
        "UPDATE scans SET partial_reasons = partial_reasons || 'llm_refused'::text WHERE id = $1",
    )
    .bind(scan)
    .execute(p)
    .await
    .expect("llm_refused on an existing scan");
    sqlx::query(
        "UPDATE llm_probe_runs SET partial_reasons = partial_reasons || 'llm_refused'::text \
         WHERE id = $1",
    )
    .bind(run)
    .execute(p)
    .await
    .expect("llm_refused on an existing probe run");
    // The worker may now prune versions (§ 33.9).
    let mut w = as_role(p, "scanner_worker").await;
    sqlx::query("DELETE FROM project_profiles WHERE id = $1")
        .bind(profile)
        .execute(&mut w)
        .await
        .expect("worker deletes a profile version");
    drop(w);
    db.drop_db().await;
}
