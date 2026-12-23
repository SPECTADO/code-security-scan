//! `project_members` table.
//!
//! Memberships only reference non-deleted users with role `user` (admins have implicit access);
//! the database enforces this with the `project_members_user_role` trigger.

use api_types::MemberLevel;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{self, AppError, AppResult};

#[derive(Debug, Clone, FromRow)]
pub struct MemberRow {
    pub project_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    /// `reader` | `resolver`.
    pub level: String,
    pub added_by: Option<Uuid>,
    pub added_by_username: Option<String>,
    pub added_by_display_name: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A membership deleted as a side effect (promotion, user deletion), for audit entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedMembership {
    pub project_id: Uuid,
    pub level: MemberLevel,
}

const MEMBER_SELECT: &str = "SELECT m.project_id, m.user_id, u.username, u.display_name, m.level,
        m.added_by, a.username AS added_by_username, a.display_name AS added_by_display_name,
        m.created_at, m.updated_at
     FROM project_members m
     JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
     LEFT JOIN users a ON a.id = m.added_by";

/// The caller's membership level in a non-archived project, or `None` (also for archived or
/// missing projects). This is the single query RBAC uses; keep it cheap (PK lookup).
pub async fn level_for(
    pool: &PgPool,
    project_id: Uuid,
    user_id: Uuid,
) -> AppResult<Option<MemberLevel>> {
    let level: Option<String> = sqlx::query_scalar(
        "SELECT m.level FROM project_members m
         JOIN projects p ON p.id = m.project_id AND p.archived_at IS NULL
         JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
         WHERE m.project_id = $1 AND m.user_id = $2",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    level.as_deref().map(super::level_from_db).transpose()
}

/// The non-archived projects a user is a member of.
pub async fn project_ids_of(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT m.project_id FROM project_members m
         JOIN projects p ON p.id = m.project_id AND p.archived_at IS NULL
         WHERE m.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

/// Members of a non-archived project ordered by username (empty for archived/missing projects).
pub async fn list(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<MemberRow>> {
    let sql = format!(
        "{MEMBER_SELECT}
         JOIN projects p ON p.id = m.project_id AND p.archived_at IS NULL
         WHERE m.project_id = $1
         ORDER BY lower(u.username), u.id"
    );
    Ok(sqlx::query_as::<_, MemberRow>(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?)
}

async fn fetch_one(
    conn: &mut PgConnection,
    project_id: Uuid,
    user_id: Uuid,
) -> AppResult<MemberRow> {
    let sql = format!("{MEMBER_SELECT} WHERE m.project_id = $1 AND m.user_id = $2");
    Ok(sqlx::query_as::<_, MemberRow>(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(user_id)
        .fetch_one(conn)
        .await?)
}

/// Insert or update; returns the previous level (for the audit summary) and the new row.
/// `added_by` is kept from the first insert.
///
/// Errors: `404` when the project is missing or archived, or the user is missing, deleted or
/// disabled; `400 validation_failed` (`user_id` `admin_has_access`) when the user is an admin.
pub async fn upsert(
    conn: &mut PgConnection,
    project_id: Uuid,
    user_id: Uuid,
    level: MemberLevel,
    added_by: Uuid,
) -> AppResult<(Option<MemberLevel>, MemberRow)> {
    let mut tx = conn.begin().await?;
    let project_ok: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND archived_at IS NULL FOR SHARE)",
    )
    .bind(project_id)
    .fetch_one(&mut *tx)
    .await?;
    if !project_ok {
        return Err(AppError::not_found());
    }
    // Lock the user row so a concurrent promotion cannot slip in between check and insert.
    let user: Option<(String, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT role, disabled_at FROM users WHERE id = $1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    match user {
        None | Some((_, Some(_))) => return Err(AppError::not_found()),
        Some((role, None)) if role == "admin" => {
            return Err(AppError::invalid_field("user_id", "admin_has_access"));
        }
        Some(_) => {}
    }
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT level FROM project_members WHERE project_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO project_members (project_id, user_id, level, added_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, user_id) DO UPDATE SET level = EXCLUDED.level",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(super::level_to_db(level))
    .bind(added_by)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if error::is_check_violation(&e, Some("project_members_user_role")) {
            AppError::invalid_field("user_id", "admin_has_access")
        } else if error::is_foreign_key_violation(&e) {
            AppError::not_found()
        } else {
            AppError::Database(e)
        }
    })?;
    let row = fetch_one(&mut tx, project_id, user_id).await?;
    tx.commit().await?;
    let previous = previous.as_deref().map(super::level_from_db).transpose()?;
    Ok((previous, row))
}

/// Returns the removed level, or `None` if the user was not a member.
pub async fn remove(
    conn: &mut PgConnection,
    project_id: Uuid,
    user_id: Uuid,
) -> AppResult<Option<MemberLevel>> {
    let level: Option<String> = sqlx::query_scalar(
        "DELETE FROM project_members WHERE project_id = $1 AND user_id = $2 RETURNING level",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(conn)
    .await?;
    level.as_deref().map(super::level_from_db).transpose()
}

/// Deletes every membership of the user (promotion to admin, user deletion) and returns them,
/// ordered by project id.
pub async fn remove_all_for_user(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<Vec<RemovedMembership>> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "WITH removed AS (
            DELETE FROM project_members WHERE user_id = $1 RETURNING project_id, level
         ) SELECT project_id, level FROM removed ORDER BY project_id",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|(project_id, level)| {
            Ok(RemovedMembership {
                project_id,
                level: super::level_from_db(&level)?,
            })
        })
        .collect()
}
