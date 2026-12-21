//! The database half of continuing an unfinished scan (`docs/design/stage2.md` § 32.3, ADR 0046,
//! migration `20261221000014`): a scan is continued at most once, a continuation stays inside
//! its project and kind, is a manual full or quick scan with a pinned commit, and a failed one may
//! carry `commit_unavailable`. Runs inside a rolled-back transaction; each refused insert runs in
//! its own savepoint. Needs `TEST_DATABASE_URL`.

use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

async fn project(tx: &mut PgConnection, slug: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO projects (slug, name, repo_url) VALUES ($1, $1, 'https://github.com/acme/p') \
         RETURNING id",
    )
    .bind(slug)
    .fetch_one(tx)
    .await
    .unwrap()
}

/// A finished scan of `kind` (ordinary, no link).
async fn earlier(tx: &mut PgConnection, project: Uuid, kind: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros) VALUES ($1, $2, 'manual', 'main', $3, 'partial', 1000) RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(SHA)
    .fetch_one(tx)
    .await
    .unwrap()
}

/// Tries to insert a continuation (already ended, so `scans_one_active_uq` stays out of the
/// way); `Err(constraint)` when the database refuses it.
#[allow(clippy::too_many_arguments)]
async fn continuation(
    tx: &mut PgConnection,
    project: Uuid,
    kind: &str,
    trigger: &str,
    commit: Option<&str>,
    continues: Uuid,
    root: Uuid,
) -> Result<Uuid, String> {
    let mut sp = tx.begin().await.unwrap();
    let r = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros, continues_scan_id, chain_root_id) \
         VALUES ($1, $2, $3, 'main', $4, 'partial', 1000, $5, $6) RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(trigger)
    .bind(commit)
    .bind(continues)
    .bind(root)
    .fetch_one(&mut *sp)
    .await;
    match r {
        Ok(id) => {
            sp.commit().await.unwrap();
            Ok(id)
        }
        Err(e) => {
            let name = app_core::error::constraint_name(&e)
                .unwrap_or("?")
                .to_owned();
            sp.rollback().await.unwrap();
            Err(name)
        }
    }
}

#[tokio::test]
async fn a_scan_is_continued_once_within_its_project_and_kind() {
    let Some(url) = app_core::db::test_database_url() else {
        return;
    };
    let pool = PgPool::connect(&url).await.expect("connect");
    app_core::db::migrate(&pool).await.expect("migrate");
    let mut tx = pool.begin().await.unwrap();
    let p = project(&mut tx, "cont-a").await;
    let other = project(&mut tx, "cont-b").await;
    let a = earlier(&mut tx, p, "full").await;

    // A first continuation; a second one of the same scan is refused (race-safe last line).
    let b = continuation(&mut tx, p, "full", "manual", Some(SHA), a, a)
        .await
        .expect("first continuation");
    assert_eq!(
        continuation(&mut tx, p, "full", "manual", Some(SHA), a, a).await,
        Err("scans_continues_uq".into())
    );
    // The chain goes on from the last link, keeping the root.
    continuation(&mut tx, p, "full", "manual", Some(SHA), b, a)
        .await
        .expect("continuation of the continuation");

    // Another kind or another project than the earlier scan: refused by the composite keys.
    let q = earlier(&mut tx, p, "full").await;
    assert_eq!(
        continuation(&mut tx, p, "quick", "manual", Some(SHA), q, q).await,
        Err("scans_continues_fk".into())
    );
    assert_eq!(
        continuation(&mut tx, other, "full", "manual", Some(SHA), q, q).await,
        Err("scans_continues_fk".into())
    );
    // A root of another kind is refused as well.
    let quick = earlier(&mut tx, p, "quick").await;
    let quick_b = continuation(&mut tx, p, "quick", "manual", Some(SHA), quick, quick)
        .await
        .expect("quick continuation");
    assert_eq!(
        continuation(&mut tx, p, "quick", "manual", Some(SHA), quick_b, q).await,
        Err("scans_chain_root_fk".into())
    );

    // Shape: pinned commit, manual trigger, full or quick only.
    let s = earlier(&mut tx, p, "full").await;
    for (kind, trigger, commit) in [("full", "manual", None), ("full", "schedule", Some(SHA))] {
        assert_eq!(
            continuation(&mut tx, p, kind, trigger, commit, s, s).await,
            Err("scans_continuation_shape".into()),
            "{kind} {trigger} {commit:?}"
        );
    }
    let t = earlier(&mut tx, p, "tools_only").await;
    assert_eq!(
        continuation(&mut tx, p, "tools_only", "manual", Some(SHA), t, t).await,
        Err("scans_continuation_shape".into())
    );

    // A link set without the other half is refused.
    let mut sp = tx.begin().await.unwrap();
    let e = sqlx::query(
        "INSERT INTO scans (project_id, kind, trigger, branch, commit_sha, status, \
           cost_ceiling_micros, continues_scan_id) \
         VALUES ($1, 'full', 'manual', 'main', $2, 'partial', 1000, $3)",
    )
    .bind(p)
    .bind(SHA)
    .bind(s)
    .execute(&mut *sp)
    .await
    .unwrap_err();
    assert_eq!(
        app_core::error::constraint_name(&e),
        Some("scans_continuation_shape")
    );
    sp.rollback().await.unwrap();

    // A failed continuation may name the lost commit.
    sqlx::query(
        "UPDATE scans SET status = 'failed', error_code = 'commit_unavailable', \
           error = 'the commit is gone' WHERE id = $1",
    )
    .bind(b)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.rollback().await.unwrap();
}
