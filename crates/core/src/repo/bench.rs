//! `bench_runs` (WP12; `docs/design/stage2.md` § 3.7a, § 20.4): written by `scanctl bench
//! score`, read by the decision-layer gate (§ 18). `scan_kind` keeps quick-scan runs apart
//! (ADR 0040): only `full` runs count for the gate.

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
    /// `full`, `quick` or `tools_only`.
    pub scan_kind: String,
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
    /// `full`, `quick` or `tools_only` (the table's CHECK).
    pub scan_kind: String,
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
        scan_kind: r.try_get("scan_kind")?,
        created_at: r.try_get("created_at")?,
    })
}

pub async fn insert(conn: &mut PgConnection, new: &NewBenchRun) -> AppResult<BenchRunRow> {
    let r = sqlx::query(
        "INSERT INTO bench_runs (suite, profile, git_commit, models, prompt_versions, summary, complete,
                                 scan_kind)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, suite, profile, git_commit, models, prompt_versions, summary, complete,
                   scan_kind, created_at",
    )
    .bind(&new.suite)
    .bind(&new.profile)
    .bind(&new.git_commit)
    .bind(&new.models)
    .bind(&new.prompt_versions)
    .bind(&new.summary)
    .bind(new.complete)
    .bind(&new.scan_kind)
    .fetch_one(&mut *conn)
    .await?;
    Ok(row(&r)?)
}

/// Newest runs first.
pub async fn list(pool: &PgPool, limit: i64) -> AppResult<Vec<BenchRunRow>> {
    let rows = sqlx::query(
        "SELECT id, suite, profile, git_commit, models, prompt_versions, summary, complete,
                scan_kind, created_at
         FROM bench_runs ORDER BY created_at DESC, id DESC LIMIT $1",
    )
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(row).collect::<Result<_, _>>()?)
}

/// The newest complete full-scan run of `suite` (the decision-layer gate reads it; quick runs
/// never count).
pub async fn latest_complete(pool: &PgPool, suite: &str) -> AppResult<Option<BenchRunRow>> {
    let r = sqlx::query(
        "SELECT id, suite, profile, git_commit, models, prompt_versions, summary, complete,
                scan_kind, created_at
         FROM bench_runs WHERE suite = $1 AND complete AND scan_kind = 'full'
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(suite)
    .fetch_optional(pool)
    .await?;
    Ok(r.as_ref().map(row).transpose()?)
}
