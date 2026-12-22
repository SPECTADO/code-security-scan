//! The eligibility of continuing an unfinished scan (`docs/design/stage2.md` § 32.4, ADR 0046
//! D21): every reason in its order, the admin exemption from the daily cap, the 14-day boundary,
//! `superseded` by a later scan of each kind, `data_pruned`, the project's newest continuable
//! scan and the chain totals.
//!
//! Each test creates its own database on the `TEST_DATABASE_URL` cluster (superuser), because the
//! model checks read the global LLM configuration, and drops it afterwards. Without
//! `TEST_DATABASE_URL` every test prints `SKIPPED` (fails with `REQUIRE_TEST_DATABASE=1`).

use api_types::scans::ScanContinueReason as R;
use app_core::continuation::{self, Caller};
use app_core::domain::AgentGroup;
use app_core::repo::scans;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const RESOLVER: Caller = Caller {
    admin: false,
    may_resolve: true,
};
const ADMIN: Caller = Caller {
    admin: true,
    may_resolve: true,
};
const READER: Caller = Caller {
    admin: false,
    may_resolve: false,
};

struct Db {
    admin_url: String,
    name: String,
    pool: PgPool,
}

impl Db {
    async fn create() -> Option<Self> {
        let admin_url = app_core::db::test_database_url()?;
        let mut admin = PgConnection::connect(&admin_url).await.expect("connect");
        for role in ["scanner_owner", "scanner_app", "scanner_worker"] {
            let sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \
                 THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            );
            let _ = admin.execute(sqlx::AssertSqlSafe(sql)).await;
        }
        let name = format!("cont_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create database");
        let mut url = url::Url::parse(&admin_url).expect("url");
        url.set_path(&format!("/{name}"));
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(url.as_str())
            .await
            .expect("connect");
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

    async fn exec(&self, sql: &str, id: Uuid) {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .execute(&self.pool)
            .await
            .unwrap();
    }
}

macro_rules! db_or_skip {
    () => {
        match Db::create().await {
            Some(db) => db,
            None => {
                eprintln!("SKIPPED: TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

/// A public project with one priced model configured for every agent group; the daily cap is
/// lifted (the tests insert many manual scans) unless a test sets it.
async fn ready_project(db: &Db, slug: &str) -> Uuid {
    sqlx::query("UPDATE scan_settings SET manual_scans_per_day = 1000 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    let project: Uuid = sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url, repo_visibility, repo_visibility_checked_at) \
         VALUES ($1, $1, 'https://github.com/acme/app', 'public', now()) RETURNING id",
    )
    .bind(slug)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let has_connector: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM llm_connectors)")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    if !has_connector {
        let connector: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_connectors (name, kind, base_url) \
             VALUES ('Test', 'openai_compat', 'https://llm.example.com/v1') RETURNING id",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let model: Uuid = sqlx::query_scalar(
            "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens, \
               max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params, \
               supports_seed, price_input, price_output) \
             VALUES ($1, 'm', 'm', 8000, 1000, true, true, false, false, 1, 1) RETURNING id",
        )
        .bind(connector)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
             SELECT NULL, g, $1 FROM unnest(ARRAY['mapping', 'planner', \
               'first_pass', 'hunters', 'critic', 'reporter', 'test_writer']) AS g \
             ON CONFLICT (project_id, agent_group) DO UPDATE SET primary_model_id = EXCLUDED.primary_model_id",
        )
        .bind(model)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    project
}

/// A finished scan of `kind` with `status`, ended `ended_ago` ago, on branch `main`; `plan` says
/// whether its plan phase is done, and a done plan leaves one coverage row.
async fn scan(
    db: &Db,
    project: Uuid,
    kind: &str,
    status: &str,
    ended_ago: time::Duration,
    plan: bool,
) -> Uuid {
    let finished = (!matches!(status, "queued" | "running"))
        .then(|| time::OffsetDateTime::now_utc() - ended_ago);
    let trigger = if kind == "reverify" {
        "reverify"
    } else {
        "manual"
    };
    // A re-verification needs its finding (first seen by the project's first scan).
    let target: Option<Uuid> = if kind == "reverify" {
        Some(
            sqlx::query_scalar(
                "INSERT INTO findings (project_id, number, fingerprint, agent_class, cwe, cwe_class, \
                   file_path, context_unit_refs, outcome, level, severity, computed_severity, \
                   severity_rule_version, code_context_fingerprint, title, first_seen_scan_id, \
                   last_seen_scan_id) \
                 SELECT $1, (SELECT coalesce(max(number), 0) + 1 FROM findings WHERE project_id = $1), \
                   md5(random()::text), 'injection', 'CWE-89', 'sql_injection', 'src/db.ts', '{}', \
                   'exploitable', 'critic', 'high', 'high', 1, repeat('0', 64), 'SQL injection', s.id, s.id \
                 FROM scans s WHERE s.project_id = $1 ORDER BY s.created_at LIMIT 1 RETURNING id",
            )
            .bind(project)
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        )
    } else {
        None
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros, started_at, finished_at, error_code, error, target_finding_id) \
         VALUES ($1, $2, $3, 'main', $4, $5, 1000000, $6, $6, \
           CASE WHEN $5 = 'failed' THEN 'internal' END, CASE WHEN $5 = 'failed' THEN 'x' END, $7) \
         RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(trigger)
    .bind(SHA)
    .bind(status)
    .bind(finished)
    .bind(target)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    if plan {
        db.exec(
            "INSERT INTO scan_phases (scan_id, phase, status) VALUES ($1, 'plan', 'done')",
            id,
        )
        .await;
        db.exec(
            "INSERT INTO scan_unit_coverage (scan_id, unit_ref, file_path, tier, priority, \
               classes_planned, classes_done) VALUES ($1, 'src/a.ts#f', 'src/a.ts', 1, 1, 1, 0)",
            id,
        )
        .await;
    }
    id
}

fn hour() -> time::Duration {
    time::Duration::hours(1)
}

async fn reason(db: &Db, caller: Caller, id: Uuid) -> Option<R> {
    answer(db, caller, id).await.reason
}

async fn answer(db: &Db, caller: Caller, id: Uuid) -> api_types::scans::ScanContinuation {
    let row = scans::get(&db.pool, id).await.unwrap().unwrap();
    let a = continuation::eligibility(&db.pool, caller, &row)
        .await
        .unwrap()
        .expect("a full or quick scan has an answer");
    assert_eq!(a.available, a.reason.is_none());
    a
}

/// Inserts a continuation of `earlier` (ended, so it is not active).
async fn continuation_of(db: &Db, earlier: Uuid, status: &str) -> Uuid {
    let row = scans::get(&db.pool, earlier).await.unwrap().unwrap();
    sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros, continues_scan_id, chain_root_id, started_at, finished_at) \
         VALUES ($1, $2, 'manual', 'main', $3, $4, 1000000, $5, $6, now(), now()) RETURNING id",
    )
    .bind(row.project_id)
    .bind(row.kind.as_str())
    .bind(SHA)
    .bind(status)
    .bind(row.id)
    .bind(row.chain_root())
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn the_scan_and_chain_reasons_in_their_order() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;

    // A partial full scan of an hour ago: continuable by a resolver.
    let ok = scan(&db, p, "full", "partial", hour(), true).await;
    let a = answer(&db, RESOLVER, ok).await;
    assert!(a.available, "{a:?}");
    assert_eq!(a.kind, app_core::domain::ScanKind::Full);
    assert!(a.continuable_until.is_some());
    // 1. A reader is never allowed (before anything else).
    assert_eq!(reason(&db, READER, ok).await, Some(R::NotAllowed));

    // 2. Tools-only and re-verification scans are never continued: no answer at all, and the
    // refusal reason for scans.continue.
    for kind in ["tools_only", "reverify"] {
        let id = scan(&db, p, kind, "partial", hour(), true).await;
        let row = scans::get(&db.pool, id).await.unwrap().unwrap();
        assert!(
            continuation::eligibility(&db.pool, RESOLVER, &row)
                .await
                .unwrap()
                .is_none()
        );
        let mut c = db.pool.acquire().await.unwrap();
        assert_eq!(
            continuation::static_reason(&mut c, &row, time::OffsetDateTime::now_utc())
                .await
                .unwrap(),
            Some(R::KindNotContinuable)
        );
    }
    // 3. Only partial or failed scans.
    for status in ["completed", "cancelled", "running", "queued"] {
        let id = scan(&db, p, "quick", status, hour(), true).await;
        assert_eq!(
            reason(&db, RESOLVER, id).await,
            Some(R::NotUnfinished),
            "{status}"
        );
        // Not left active for the next ones.
        db.exec("UPDATE scans SET status = 'cancelled', finished_at = now() WHERE id = $1 AND status IN ('queued', 'running')", id).await;
    }
    // 4. A failed scan needs a done plan.
    let failed_early = scan(&db, p, "full", "failed", hour(), false).await;
    assert_eq!(
        reason(&db, RESOLVER, failed_early).await,
        Some(R::NoUsableWork)
    );
    db.drop_db().await;
}

#[tokio::test]
async fn a_failed_scan_with_a_plan_is_continuable_and_continued_only_once() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;
    let failed = scan(&db, p, "full", "failed", hour(), true).await;
    assert_eq!(reason(&db, RESOLVER, failed).await, None);
    // 5. Only once: then the continuation (the last link) is the one to continue.
    let cont = continuation_of(&db, failed, "partial").await;
    assert_eq!(
        reason(&db, RESOLVER, failed).await,
        Some(R::AlreadyContinued)
    );
    // The partial continuation is the chain's last link and may be continued in turn.
    assert_eq!(reason(&db, RESOLVER, cont).await, None);
    // A reader still sees not_allowed first; an already continued scan stays so when too old.
    assert_eq!(reason(&db, READER, failed).await, Some(R::NotAllowed));
    db.exec(
        "UPDATE scans SET finished_at = now() - interval '30 days' WHERE id = $1",
        failed,
    )
    .await;
    assert_eq!(
        reason(&db, RESOLVER, failed).await,
        Some(R::AlreadyContinued)
    );
    db.drop_db().await;
}

#[tokio::test]
async fn a_later_scan_of_any_kind_with_results_supersedes() {
    let db = db_or_skip!();
    for kind in ["full", "quick", "tools_only", "reverify"] {
        let p = ready_project(&db, &format!("p-{}", kind.replace('_', "-"))).await;
        let earlier = scan(&db, p, "full", "partial", hour(), true).await;
        // Failed or cancelled later scans and other branches do not supersede.
        scan(&db, p, kind, "failed", time::Duration::minutes(5), true).await;
        scan(&db, p, kind, "cancelled", time::Duration::minutes(5), true).await;
        assert_eq!(reason(&db, RESOLVER, earlier).await, None, "{kind}");
        let other: Uuid = scan(&db, p, kind, "completed", time::Duration::minutes(4), true).await;
        db.exec("UPDATE scans SET branch = 'dev' WHERE id = $1", other)
            .await;
        assert_eq!(reason(&db, RESOLVER, earlier).await, None, "{kind}");
        // A later completed scan of the same branch supersedes it.
        scan(&db, p, kind, "completed", time::Duration::minutes(3), true).await;
        assert_eq!(
            reason(&db, RESOLVER, earlier).await,
            Some(R::Superseded),
            "{kind}"
        );
    }
    // A later partial one too, and a later link of the same chain does not.
    let p = ready_project(&db, "chain").await;
    let earlier = scan(&db, p, "quick", "partial", hour(), true).await;
    let link = continuation_of(&db, earlier, "partial").await;
    assert_eq!(reason(&db, RESOLVER, link).await, None);
    scan(&db, p, "full", "partial", time::Duration::minutes(1), true).await;
    assert_eq!(reason(&db, RESOLVER, link).await, Some(R::Superseded));
    db.drop_db().await;
}

/// Every link scans the chain root's commit, so a scan outside the chain that was created after
/// the root (not only after the link) and ended with results supersedes the last link. Here a
/// re-verification (which does not block other scans of the branch) was created between the
/// root and its continuation and completed only after the continuation was created.
#[tokio::test]
async fn a_scan_created_between_two_links_supersedes_the_later_link() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;
    let root = scan(&db, p, "full", "partial", hour(), true).await;
    let reverify = scan(&db, p, "reverify", "running", hour(), false).await;
    let link = continuation_of(&db, root, "partial").await;
    db.exec(
        "INSERT INTO scan_phases (scan_id, phase, status) VALUES ($1, 'plan', 'done')",
        link,
    )
    .await;
    db.exec(
        "INSERT INTO scan_unit_coverage (scan_id, unit_ref, file_path, tier, priority, \
           classes_planned, classes_done) VALUES ($1, 'src/a.ts#f', 'src/a.ts', 1, 1, 1, 0)",
        link,
    )
    .await;
    // While the re-verification runs, the link can be continued.
    assert_eq!(reason(&db, RESOLVER, link).await, None);
    db.exec(
        "UPDATE scans SET status = 'completed', finished_at = now() WHERE id = $1",
        reverify,
    )
    .await;
    assert_eq!(reason(&db, RESOLVER, link).await, Some(R::Superseded));
    db.drop_db().await;
}

#[tokio::test]
async fn the_window_is_fourteen_days_and_pruned_data_is_reported() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;
    let day = time::Duration::days(1);
    let inside = scan(
        &db,
        p,
        "full",
        "partial",
        day * 14 - time::Duration::minutes(1),
        true,
    )
    .await;
    let a = answer(&db, RESOLVER, inside).await;
    assert_eq!(a.reason, None);
    let until = a.continuable_until.unwrap();
    assert!(until > time::OffsetDateTime::now_utc());
    let outside = scan(
        &db,
        p,
        "quick",
        "partial",
        day * 14 + time::Duration::minutes(1),
        true,
    )
    .await;
    assert_eq!(reason(&db, RESOLVER, outside).await, Some(R::TooOld));
    // 8. The plan was made but nothing it produced is stored any more.
    let pruned = scan(&db, p, "full", "partial", hour(), true).await;
    db.exec("DELETE FROM scan_unit_coverage WHERE scan_id = $1", pruned)
        .await;
    assert_eq!(reason(&db, RESOLVER, pruned).await, Some(R::DataPruned));
    db.exec(
        "INSERT INTO scan_tasks (scan_id, kind, task_key, agent_class, priority, tier, input) \
         VALUES ($1, 'hunt', 'hunt:x', 'injection', 1, 1, '{}')",
        pruned,
    )
    .await;
    assert_eq!(reason(&db, RESOLVER, pruned).await, None);
    db.drop_db().await;
}

#[tokio::test]
async fn the_start_reasons_match_scans_start_and_admins_are_not_capped() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;
    let s = scan(&db, p, "full", "partial", hour(), true).await;
    // 9. The project's repository is no longer verified public and it has no credential.
    db.exec(
        "UPDATE projects SET repo_visibility = 'unknown', repo_visibility_checked_at = NULL WHERE id = $1",
        p,
    )
    .await;
    assert_eq!(reason(&db, RESOLVER, s).await, Some(R::ProjectNotReady));
    // 9a. With a credential whose access check fails (ADR 0052, § 35.1): its own reason; an
    // unchecked or merely unreachable check does not block.
    db.exec(
        "WITH s AS (INSERT INTO secrets (id, purpose, key_id, ciphertext) \
           VALUES (gen_random_uuid(), 'github_token', 'k', decode(repeat('00', 64), 'hex')) RETURNING id), \
         g AS (INSERT INTO github_credentials (name, token_secret_id, token_hint) \
           SELECT 'ci', id, 'x' FROM s RETURNING id) \
         UPDATE projects SET github_credential_id = (SELECT id FROM g), \
           repo_access_state = 'repo_not_visible', \
           repo_access_reason = 'missing_permission_or_approval', \
           repo_access_checked_at = now() WHERE id = $1",
        p,
    )
    .await;
    assert_eq!(
        reason(&db, RESOLVER, s).await,
        Some(R::RepositoryNotAccessible)
    );
    db.exec(
        "UPDATE projects SET repo_access_state = 'unreachable', repo_access_reason = NULL WHERE id = $1",
        p,
    )
    .await;
    assert_ne!(
        reason(&db, RESOLVER, s).await,
        Some(R::RepositoryNotAccessible)
    );
    assert_ne!(reason(&db, RESOLVER, s).await, Some(R::ProjectNotReady));
    db.exec(
        "UPDATE projects SET github_credential_id = NULL, repo_access_state = 'unchecked', \
           repo_access_checked_at = NULL WHERE id = $1",
        p,
    )
    .await;
    db.exec(
        "UPDATE projects SET repo_visibility = 'public', repo_visibility_checked_at = now() WHERE id = $1",
        p,
    )
    .await;
    // 10. The daily cap of the kind (full and quick share it); the earlier scan itself was a
    // manual scan of today and counts.
    sqlx::query("UPDATE scan_settings SET manual_scans_per_day = 1 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    let a = answer(&db, RESOLVER, s).await;
    assert_eq!(a.reason, Some(R::CapReached));
    assert_eq!((a.used_today, a.daily_cap), (1, Some(1)));
    assert!(a.retry_after_seconds.is_some_and(|r| r > 0));
    let a = answer(&db, ADMIN, s).await;
    assert_eq!(a.reason, None, "admins are not capped");
    assert_eq!(a.daily_cap, None);
    sqlx::query("UPDATE scan_settings SET manual_scans_per_day = 5 WHERE id = 1")
        .execute(&db.pool)
        .await
        .unwrap();
    // 11. Models with the current configuration.
    sqlx::query("DELETE FROM agent_group_configs WHERE agent_group = 'critic'")
        .execute(&db.pool)
        .await
        .unwrap();
    let a = answer(&db, RESOLVER, s).await;
    assert_eq!(
        (a.reason, a.group),
        (Some(R::NoUsableModels), Some(AgentGroup::Critic))
    );
    sqlx::query("UPDATE llm_connectors SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(reason(&db, RESOLVER, s).await, Some(R::NoConnector));
    sqlx::query("UPDATE llm_connectors SET enabled = true")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id) \
         SELECT NULL, 'critic', id FROM llm_models LIMIT 1",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(reason(&db, RESOLVER, s).await, None);
    // 12. Another scan of the branch is active (where the continuation would run).
    let active = scan(&db, p, "tools_only", "queued", hour(), false).await;
    assert_eq!(reason(&db, RESOLVER, s).await, Some(R::ScanActive));
    db.exec("UPDATE scans SET branch = 'dev' WHERE id = $1", active)
        .await;
    assert_eq!(reason(&db, RESOLVER, s).await, None);
    // A chain reason comes before every start reason.
    db.exec(
        "UPDATE scans SET finished_at = now() - interval '20 days' WHERE id = $1",
        s,
    )
    .await;
    sqlx::query("UPDATE llm_connectors SET enabled = false")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(reason(&db, RESOLVER, s).await, Some(R::TooOld));
    db.drop_db().await;
}

#[tokio::test]
async fn the_newest_continuable_scan_and_the_chain_totals() {
    let db = db_or_skip!();
    let p = ready_project(&db, "app").await;
    assert!(
        continuation::continuable_candidate(&db.pool, p)
            .await
            .unwrap()
            .is_none()
    );
    let older = scan(&db, p, "full", "partial", hour() * 3, true).await;
    let newer = scan(&db, p, "quick", "failed", hour() * 2, true).await;
    let pick = |db: &Db| {
        let pool = db.pool.clone();
        async move {
            continuation::continuable_candidate(&pool, p)
                .await
                .unwrap()
                .map(|s| s.id)
        }
    };
    assert_eq!(pick(&db).await, Some(newer));
    // The newer one is continued: its partial continuation is now the newest continuable scan,
    // and as a later scan of the branch with results outside the older scan's chain it
    // supersedes the older scan.
    let link = continuation_of(&db, newer, "partial").await;
    db.exec(
        "UPDATE scans SET cost_spent_micros = 700, tokens_in = 10, tokens_out = 5, \
           started_at = finished_at - interval '100 seconds' WHERE id = $1",
        link,
    )
    .await;
    db.exec(
        "UPDATE scans SET cost_spent_micros = 300, tokens_in = 1, tokens_out = 2, cost_incomplete = true, \
           started_at = finished_at - interval '50 seconds' WHERE id = $1",
        newer,
    )
    .await;
    db.exec(
        "INSERT INTO scan_phases (scan_id, phase, status) VALUES ($1, 'plan', 'done')",
        link,
    )
    .await;
    db.exec(
        "INSERT INTO scan_unit_coverage (scan_id, unit_ref, file_path, tier, priority, \
           classes_planned, classes_done) VALUES ($1, 'src/a.ts#f', 'src/a.ts', 1, 1, 1, 0)",
        link,
    )
    .await;
    assert_eq!(pick(&db).await, Some(link));
    assert_eq!(reason(&db, RESOLVER, older).await, Some(R::Superseded));

    let row = scans::get(&db.pool, link).await.unwrap().unwrap();
    let chain = continuation::chain(&db.pool, &row).await.unwrap().unwrap();
    assert_eq!(chain.root_scan_id, newer);
    assert_eq!(
        chain.links.iter().map(|l| l.id).collect::<Vec<_>>(),
        vec![newer, link]
    );
    let t = &chain.totals;
    assert_eq!(
        (
            t.cost_spent_micros,
            t.tokens_in,
            t.tokens_out,
            t.cost_incomplete
        ),
        (1000, 11, 7, true)
    );
    assert_eq!(t.duration_seconds, 150);
    // The earlier link reads the same chain; an ordinary scan has none.
    let first = scans::get(&db.pool, newer).await.unwrap().unwrap();
    assert_eq!(
        continuation::chain(&db.pool, &first)
            .await
            .unwrap()
            .unwrap(),
        chain
    );
    let lone = scans::get(&db.pool, older).await.unwrap().unwrap();
    assert!(
        continuation::chain(&db.pool, &lone)
            .await
            .unwrap()
            .is_none()
    );
    db.drop_db().await;
}
