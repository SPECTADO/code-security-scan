//! PostgreSQL connection pool and embedded migrations.
//!
//! Queries use sqlx's runtime-checked API (`sqlx::query`, `query_as`, `QueryBuilder`); building
//! the workspace never needs a live database. Migrations from `/migrations` are embedded at
//! compile time.

use sqlx::postgres::{PgPool, PgPoolOptions};

use crate::config::DatabaseConfig;
use crate::error::AppResult;

pub use sqlx::{PgPool as Pool, Postgres, Transaction};

/// All SQL migrations, embedded from the repository's `/migrations` directory.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Opens the connection pool. Does not run migrations.
pub async fn connect(cfg: &DatabaseConfig) -> AppResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .acquire_timeout(cfg.acquire_timeout)
        .connect(&cfg.url)
        .await?;
    Ok(pool)
}

/// Applies pending migrations. Safe to call concurrently (sqlx takes an advisory lock).
pub async fn migrate(pool: &PgPool) -> AppResult<()> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Cheap liveness probe used by `/api/v1/health`.
pub async fn ping(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await
        .is_ok()
}

/// `TEST_DATABASE_URL` for the database integration tests of every crate.
///
/// Unset: the tests are skipped (each prints a `SKIPPED` line, so a database-free run is not
/// mistaken for a full one) — unless `REQUIRE_TEST_DATABASE=1` or `CI=true` is set, in which case
/// a missing database is a test failure (panic), so CI cannot go green without running them.
pub fn test_database_url() -> Option<String> {
    if let Some(url) = std::env::var("TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        return Some(url);
    }
    let required = std::env::var("REQUIRE_TEST_DATABASE").is_ok_and(|v| v != "0" && !v.is_empty())
        || std::env::var("CI").is_ok_and(|v| v.eq_ignore_ascii_case("true"));
    assert!(
        !required,
        "TEST_DATABASE_URL is not set, but REQUIRE_TEST_DATABASE/CI requires the database tests"
    );
    eprintln!("SKIPPED: TEST_DATABASE_URL is not set; database test not run");
    None
}
