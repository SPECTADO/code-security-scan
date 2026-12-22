//! The upgrade to migration `20261222000018` (`docs/design/stage2.md` § 35.4, ADR 0051,
//! ADR 0052) on a database seeded at `20261221000017`: an active GitHub project with a
//! credential, one without, an archived one with a credential, and an archived project with a
//! scan, a finding, LLM calls and a debug payload. After the upgrade every project reads as
//! `unchecked` through the repositories, exactly the active project with a credential has a
//! queued `github.repo_access` job, the credential has no reported expiry, and the archived
//! project with history can be deleted for good: the LLM calls stay without their link, the
//! payload goes. Needs `TEST_DATABASE_URL`.

use app_core::domain::RepoAccessState;
use app_core::repo::project_archive;
use app_core::repo::projects::{PROJECT_COLUMNS, ProjectRow};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

/// The migration before § 35.
const BEFORE: i64 = 20261221000017;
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
        let name = format!("rau_{}", Uuid::new_v4().simple());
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
            .expect("migrate to 17");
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

/// The project row as every repository reads it (`PROJECT_COLUMNS`), archived or not.
async fn find(p: &PgPool, id: Uuid) -> Option<ProjectRow> {
    sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {PROJECT_COLUMNS} FROM projects WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(p)
    .await
    .unwrap()
}

async fn project(p: &PgPool, slug: &str, cred: Option<Uuid>, archived: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url, github_credential_id, archived_at) \
         VALUES ($1, $1, 'https://github.com/acme/' || $1, $2, \
                 CASE WHEN $3 THEN now() END) RETURNING id",
    )
    .bind(slug)
    .bind(cred)
    .bind(archived)
    .fetch_one(p)
    .await
    .unwrap()
}

#[tokio::test]
async fn projects_read_as_unchecked_and_old_history_can_be_deleted() {
    let Some(db) = Db::create().await else {
        return;
    };
    let p = &db.pool;
    let secret: Uuid = sqlx::query_scalar(
        "INSERT INTO secrets (purpose, key_id, ciphertext) \
         VALUES ('github_token', 'k1', decode(repeat('ab', 48), 'hex')) RETURNING id",
    )
    .fetch_one(p)
    .await
    .unwrap();
    let cred: Uuid = sqlx::query_scalar(
        "INSERT INTO github_credentials (name, token_secret_id, token_hint) \
         VALUES ('ci', $1, 'abcd') RETURNING id",
    )
    .bind(secret)
    .fetch_one(p)
    .await
    .unwrap();
    let with_cred = project(p, "shop", Some(cred), false).await;
    let public = project(p, "docs", None, false).await;
    let archived_cred = project(p, "old-shop", Some(cred), true).await;
    let history = project(p, "legacy", None, true).await;
    let scan: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, trigger, branch, status, cost_ceiling_micros) \
         VALUES ($1, 'manual', 'main', 'completed', 1000000) RETURNING id",
    )
    .bind(history)
    .fetch_one(p)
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
    .bind(history)
    .bind(H64)
    .bind(scan)
    .execute(p)
    .await
    .unwrap();
    let call: i64 = sqlx::query_scalar(
        "INSERT INTO llm_calls (scan_id, agent_group, model_name, prompt_id, prompt_version, \
           prompt_hash, attempt, outcome, cost_micros, cost_source, temperature_applied, \
           seed_applied, latency_ms) \
         VALUES ($1, 'mapping', 'model-a', 'mapping.draft', '1.0', $2, 1, 'ok', 1500, 'computed', \
           true, false, 10) RETURNING id",
    )
    .bind(scan)
    .bind(H64)
    .fetch_one(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_calls (purpose, project_id, run_id, agent_group, model_name, prompt_id, \
           prompt_version, prompt_hash, attempt, outcome, cost_micros, cost_source, \
           temperature_applied, seed_applied, latency_ms) \
         VALUES ('profile', $1, $2, 'mapping', 'model-a', 'profile.summary', '1.0', $3, 1, 'ok', \
           500, 'computed', true, false, 10)",
    )
    .bind(history)
    .bind(Uuid::new_v4())
    .bind(H64)
    .execute(p)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO llm_call_payloads (call_id, request, response, expires_at) \
         VALUES ($1, '{\"source\": \"code\"}', '{}', now() + interval '1 day')",
    )
    .bind(call)
    .execute(p)
    .await
    .unwrap();

    app_core::db::MIGRATOR.run(p).await.expect("upgrade");

    // Every project reads as unchecked; only the active GitHub project with a credential is
    // queued for its first check.
    for id in [with_cred, public, archived_cred, history] {
        let row = find(p, id).await.expect("project");
        assert_eq!(row.access_state(), RepoAccessState::Unchecked, "{id}");
        assert!(row.repo_access_checked_at.is_none());
        assert!(!row.access_blocks());
    }
    let queued: Vec<String> = sqlx::query_scalar(
        "SELECT payload->>'project_id' FROM jobs \
          WHERE kind = 'github.repo_access' AND status = 'queued'",
    )
    .fetch_all(p)
    .await
    .unwrap();
    assert_eq!(queued, vec![with_cred.to_string()]);
    let reported: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT reported_expires_at FROM github_credentials WHERE id = $1")
            .bind(cred)
            .fetch_one(p)
            .await
            .unwrap();
    assert!(reported.is_none());

    // History written before the upgrade can be deleted for good; spend stays.
    let mut tx = p.begin().await.unwrap();
    project_archive::lock_archived(&mut tx, history)
        .await
        .unwrap()
        .expect("archived");
    let deleted = project_archive::delete(&mut tx, history).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!((deleted.scans, deleted.findings), (1, 1));
    let (calls, linked, spend): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(scan_id) + count(project_id), \
                coalesce(sum(cost_micros), 0)::bigint FROM llm_calls",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!((calls, linked, spend), (2, 0, 2000));
    let payloads: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_call_payloads")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(payloads, 0);
    assert!(find(p, history).await.is_none());

    db.drop_db().await;
}
