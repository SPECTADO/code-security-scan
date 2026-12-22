//! Archived projects (`docs/design/stage2.md` § 35.2, ADR 0051): the list, restore and the
//! permanent delete. Every other function of [`super::projects`] ignores archived projects.
//!
//! The functions that change data take the caller's transaction: `projects.restore` and
//! `projects.delete` write their audit entry in the same transaction.

use sqlx::{FromRow, PgConnection, PgPool, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use super::projects::{PROJECT_COLUMNS, ProjectRow};
use crate::error::AppResult;

/// Scans that ended this long ago or less get their sandbox and source copy removed by
/// `project.cleanup_sandboxes`; older ones went through `scan.cleanup` or the broker's sweep.
pub const CLEANUP_WINDOW_HOURS: i64 = 48;

/// One archived project with the counts the admin sees before deciding.
#[derive(Debug, Clone, FromRow)]
pub struct ArchivedRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub repo_url: String,
    pub archived_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub scans: i64,
    pub findings: i64,
    pub active_scans: i64,
    pub active_profile_runs: i64,
}

fn push_search(qb: &mut QueryBuilder<sqlx::Postgres>, q: Option<&str>) {
    if let Some(q) = q.map(str::trim).filter(|q| !q.is_empty()) {
        let pattern = super::contains_pattern(q);
        qb.push(" AND (p.name ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR p.slug ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR p.repo_url ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
    }
}

/// Archived projects, newest archive first, filtered by `q` (case-insensitive substring of
/// name, slug or repository link), with the total for the filter. `page`/`per_page` are
/// clamped.
pub async fn list(
    pool: &PgPool,
    q: Option<&str>,
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<ArchivedRow>, u64)> {
    let (page, per_page) = super::clamp_page(Some(page), Some(per_page));
    let mut count_qb =
        QueryBuilder::new("SELECT count(*) FROM projects p WHERE p.archived_at IS NOT NULL");
    push_search(&mut count_qb, q);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut qb = QueryBuilder::new(
        "SELECT p.id, p.slug, p.name, p.repo_url, p.archived_at, p.created_at,
                (SELECT count(*) FROM scans s WHERE s.project_id = p.id) AS scans,
                (SELECT count(*) FROM findings f WHERE f.project_id = p.id) AS findings,
                (SELECT count(*) FROM scans s
                  WHERE s.project_id = p.id AND s.status IN ('queued', 'running')) AS active_scans,
                (SELECT count(*) FROM project_profile_runs r
                  WHERE r.project_id = p.id AND r.status IN ('queued', 'running'))
                  AS active_profile_runs
           FROM projects p
          WHERE p.archived_at IS NOT NULL",
    );
    push_search(&mut qb, q);
    qb.push(" ORDER BY p.archived_at DESC, p.id LIMIT ")
        .push_bind(i64::from(per_page))
        .push(" OFFSET ")
        .push_bind(super::offset(page, per_page));
    let rows: Vec<ArchivedRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok((rows, u64::try_from(total).unwrap_or(0)))
}

/// The archived project row, locked `FOR UPDATE` until the caller's transaction ends; `None`
/// when the project is missing or not archived.
pub async fn lock_archived(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ProjectRow>> {
    Ok(sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {PROJECT_COLUMNS} FROM projects
          WHERE id = $1 AND archived_at IS NOT NULL FOR UPDATE"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Brings a locked archived project back (`archived_at = NULL`) and turns every schedule of it
/// off (ADR 0051: schedules stay off until an admin turns them on). Returns the restored row and
/// the number of schedules that were on.
pub async fn restore(conn: &mut PgConnection, id: Uuid) -> AppResult<(ProjectRow, u64)> {
    let row = sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(format!(
        "UPDATE projects SET archived_at = NULL WHERE id = $1 AND archived_at IS NOT NULL
         RETURNING {PROJECT_COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(crate::AppError::not_found)?;
    let disabled = sqlx::query(
        "UPDATE scan_schedules SET enabled = false, next_run_at = NULL
          WHERE project_id = $1 AND (enabled OR next_run_at IS NOT NULL)",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok((row, disabled))
}

/// Queued or running scans and profile runs of a project (each blocks a permanent delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    pub active_scans: i64,
    pub active_profile_runs: i64,
}

/// Counts the project's active scans and profile runs (call with the project row locked).
pub async fn activity(conn: &mut PgConnection, id: Uuid) -> AppResult<Activity> {
    let (active_scans, active_profile_runs): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM scans
                  WHERE project_id = $1 AND status IN ('queued', 'running')),
                (SELECT count(*) FROM project_profile_runs
                  WHERE project_id = $1 AND status IN ('queued', 'running'))",
    )
    .bind(id)
    .fetch_one(conn)
    .await?;
    Ok(Activity {
        active_scans,
        active_profile_runs,
    })
}

/// What [`delete`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    pub scans: u64,
    pub findings: u64,
    /// Scans that ended within [`CLEANUP_WINDOW_HOURS`], newest first, at most
    /// [`crate::domain::jobs::CLEANUP_SANDBOXES_MAX_SCANS`]: their sandboxes and source copies
    /// may still exist.
    pub recent_scan_ids: Vec<Uuid>,
}

/// Counts of what a permanent delete removes (for the audit entry written before it).
pub async fn counts(conn: &mut PgConnection, id: Uuid) -> AppResult<(u64, u64)> {
    let (scans, findings): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM scans WHERE project_id = $1),
                (SELECT count(*) FROM findings WHERE project_id = $1)",
    )
    .bind(id)
    .fetch_one(conn)
    .await?;
    Ok((
        u64::try_from(scans).unwrap_or(0),
        u64::try_from(findings).unwrap_or(0),
    ))
}

/// Deletes a locked, archived, idle project for good (§ 35.2 steps 4 and 6). The caller checked
/// the guards and wrote the audit entry in the same transaction.
///
/// - The debug payloads of the project's LLM calls go first (they hold source code); the calls
///   themselves stay and lose their link (`ON DELETE SET NULL`), so instance spend is kept.
/// - Jobs that name the project, one of its scans or one of its profile runs and are not
///   running are removed (they would only fail on a missing row). A running job finishes on its
///   own and finds nothing.
/// - `DELETE FROM projects` cascades to every table that belongs to the project.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<Deleted> {
    let (scans, findings) = counts(&mut *conn, id).await?;
    let max = i64::try_from(crate::domain::jobs::CLEANUP_SANDBOXES_MAX_SCANS).unwrap_or(200);
    let recent_scan_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM scans
          WHERE project_id = $1
            AND coalesce(finished_at, updated_at) > now() - make_interval(hours => $2::int)
          ORDER BY coalesce(finished_at, updated_at) DESC, id
          LIMIT $3",
    )
    .bind(id)
    .bind(i32::try_from(CLEANUP_WINDOW_HOURS).unwrap_or(48))
    .bind(max)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM llm_call_payloads
          WHERE call_id IN (SELECT c.id FROM llm_calls c
                             WHERE c.scan_id IN (SELECT s.id FROM scans s WHERE s.project_id = $1)
                                OR c.project_id = $1)",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM jobs
          WHERE status <> 'running'
            AND (payload->>'project_id' = $1::text
                 OR payload->>'scan_id' IN (SELECT s.id::text FROM scans s WHERE s.project_id = $1)
                 OR payload->>'run_id' IN (SELECT r.id::text FROM project_profile_runs r
                                            WHERE r.project_id = $1))",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    let n = sqlx::query("DELETE FROM projects WHERE id = $1 AND archived_at IS NOT NULL")
        .bind(id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(crate::AppError::not_found());
    }
    Ok(Deleted {
        scans,
        findings,
        recent_scan_ids,
    })
}
