//! `bench_runs` (WP12; `docs/design/stage2.md` § 3.7a, § 20.4): written by `scanctl bench
//! score`, read by the decision-layer gate (§ 18).

use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;

#[derive(Debug, Clone, PartialEq)]
pub struct BenchRunRow {
    pub id: Uuid,
    pub suite: String,
    pub profile: String,
    pub git_commit: Option<String>,
    pub models: Value,
    pub prompt_versions: Value,
    pub summary: Value,
    pub complete: bool,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewBenchRun {
    pub suite: String,
    pub profile: String,
    pub git_commit: Option<String>,
    pub models: Value,
    pub prompt_versions: Value,
    pub summary: Value,
    pub complete: bool,
}

fn row(r: &sqlx::postgres::PgRow) -> Result<BenchRunRow, sqlx::Error> {
    use sqlx::Row;
    Ok(BenchRunRow {
        id: r.try_get("id")?,
        suite: r.try_get("suite")?,
        profile: r.try_get("profile")?,
        git_commit: r.try_get("git_commit")?,
        models: r.try_get("models")?,
        prompt_versions: r.try_get("prompt_versions")?,
        summary: r.try_get("summary")?,
        complete: r.try_get("complete")?,
        created_at: r.try_get("created_at")?,
    })
}

pub async fn insert(conn: &mut PgConnection, new: &NewBenchRun) -> AppResult<BenchRunRow> {
    let r = sqlx::query(
        "INSERT INTO bench_runs (suite, profile, git_commit, models, prompt_versions, summary, complete)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, suite, profile, git_commit, models, prompt_versions, summary, complete, created_at",
    )
    .bind(&new.suite)
    .bind(&new.profile)
    .bind(&new.git_commit)
    .bind(&new.models)
    .bind(&new.prompt_versions)
    .bind(&new.summary)
    .bind(new.complete)
    .fetch_one(&mut *conn)
    .await?;
    Ok(row(&r)?)
}

/// Newest runs first.
pub async fn list(pool: &PgPool, limit: i64) -> AppResult<Vec<BenchRunRow>> {
    let rows = sqlx::query(
        "SELECT id, suite, profile, git_commit, models, prompt_versions, summary, complete, created_at
         FROM bench_runs ORDER BY created_at DESC, id DESC LIMIT $1",
    )
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(row).collect::<Result<_, _>>()?)
}

/// The newest complete run of `suite` (the decision-layer gate reads it).
pub async fn latest_complete(pool: &PgPool, suite: &str) -> AppResult<Option<BenchRunRow>> {
    let r = sqlx::query(
        "SELECT id, suite, profile, git_commit, models, prompt_versions, summary, complete, created_at
         FROM bench_runs WHERE suite = $1 AND complete
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(suite)
    .fetch_optional(pool)
    .await?;
    Ok(r.as_ref().map(row).transpose()?)
}
