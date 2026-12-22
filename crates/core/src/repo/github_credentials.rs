//! `github_credentials` table. Tokens are stored via [`crate::secrets`] (purpose
//! `github_token`); only the last 4 characters are kept in clear as `token_hint`.

use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Keyring;
use crate::error::{self, AppError, AppResult};
use crate::secrets::{self, SecretPurpose};

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct GithubCredentialRow {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub token_secret_id: Uuid,
    pub token_hint: String,
    pub expires_at: Option<OffsetDateTime>,
    pub check_status: String,
    pub last_checked_at: Option<OffsetDateTime>,
    /// The expiry GitHub reported at the last check (§ 35.1).
    pub reported_expires_at: Option<OffsetDateTime>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct GithubCredentialView {
    pub row: GithubCredentialRow,
    pub project_count: u32,
    pub created_by_username: Option<String>,
    pub created_by_display_name: Option<String>,
    /// Active projects of the credential whose access check fails (§ 35.1), by name.
    pub failing_projects: Vec<FailingProject>,
}

/// A project whose access check with the credential fails (`token_invalid` or
/// `repo_not_visible`).
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct FailingProject {
    pub credential_id: Uuid,
    pub project_id: Uuid,
    pub project_name: String,
    pub state: String,
    pub reason: Option<String>,
    pub checked_at: Option<OffsetDateTime>,
}

/// Days before `expires_at` when `expiry_warning` turns on.
pub const EXPIRY_WARNING_DAYS: i64 = 14;

/// Last 4 characters of a token for display.
pub fn token_hint(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

const ROW_COLUMNS: &str = "id, name, description, token_secret_id, token_hint, expires_at, \
    check_status, last_checked_at, reported_expires_at, created_by, created_at, updated_at";

const VIEW_SELECT: &str = "SELECT g.id, g.name, g.description, g.token_secret_id, g.token_hint,
        g.expires_at, g.check_status, g.last_checked_at, g.reported_expires_at, g.created_by,
        g.created_at, g.updated_at,
        (SELECT count(*) FROM projects p
          WHERE p.github_credential_id = g.id AND p.archived_at IS NULL) AS project_count,
        u.username AS created_by_username, u.display_name AS created_by_display_name
     FROM github_credentials g
     LEFT JOIN users u ON u.id = g.created_by";

#[derive(FromRow)]
struct ViewRow {
    #[sqlx(flatten)]
    row: GithubCredentialRow,
    project_count: i64,
    created_by_username: Option<String>,
    created_by_display_name: Option<String>,
}

impl From<ViewRow> for GithubCredentialView {
    fn from(v: ViewRow) -> Self {
        Self {
            row: v.row,
            project_count: u32::try_from(v.project_count).unwrap_or(u32::MAX),
            created_by_username: v.created_by_username,
            created_by_display_name: v.created_by_display_name,
            failing_projects: Vec::new(),
        }
    }
}

/// All credentials ordered by name. `project_count` counts non-archived projects.
pub async fn list(pool: &PgPool) -> AppResult<Vec<GithubCredentialView>> {
    let sql = format!("{VIEW_SELECT} ORDER BY lower(g.name), g.id");
    let rows: Vec<ViewRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    let mut views: Vec<GithubCredentialView> = rows.into_iter().map(Into::into).collect();
    attach_failing(pool, &mut views).await?;
    Ok(views)
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<GithubCredentialView>> {
    let sql = format!("{VIEW_SELECT} WHERE g.id = $1");
    let row: Option<ViewRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    let mut views: Vec<GithubCredentialView> = row.into_iter().map(Into::into).collect();
    attach_failing(pool, &mut views).await?;
    Ok(views.pop())
}

/// Fills `failing_projects` of `views` with one query (index `projects_credential_access_idx`).
async fn attach_failing(pool: &PgPool, views: &mut [GithubCredentialView]) -> AppResult<()> {
    if views.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = views.iter().map(|v| v.row.id).collect();
    let rows: Vec<FailingProject> = sqlx::query_as(
        "SELECT github_credential_id AS credential_id, id AS project_id, name AS project_name,
                repo_access_state AS state, repo_access_reason AS reason,
                repo_access_checked_at AS checked_at
           FROM projects
          WHERE github_credential_id = ANY($1) AND archived_at IS NULL
            AND source_kind = 'github'
            AND repo_access_state IN ('token_invalid', 'repo_not_visible')
          ORDER BY lower(name), id",
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    for r in rows {
        if let Some(v) = views.iter_mut().find(|v| v.row.id == r.credential_id) {
            v.failing_projects.push(r);
        }
    }
    Ok(())
}

/// What the worker's credential check stores (`GET /user`, § 35.1): the token-level status and
/// details, the check time and the expiry GitHub reported (kept when the answer reported none,
/// cleared only when the token is replaced). Returns the status before, or `None` when the
/// credential is gone or its token was replaced since `token_secret_id` was read.
pub async fn record_check(
    conn: &mut PgConnection,
    id: Uuid,
    token_secret_id: Uuid,
    status: &str,
    details: &serde_json::Value,
    reported_expires_at: Option<OffsetDateTime>,
) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "UPDATE github_credentials g SET check_status = $3, check_details = $4,
                last_checked_at = now(),
                reported_expires_at = COALESCE($5, g.reported_expires_at)
           FROM (SELECT id, check_status FROM github_credentials
                  WHERE id = $1 AND token_secret_id = $2 FOR UPDATE) old
          WHERE g.id = old.id
          RETURNING old.check_status",
    )
    .bind(id)
    .bind(token_secret_id)
    .bind(status)
    .bind(details)
    .bind(reported_expires_at)
    .fetch_optional(conn)
    .await?)
}

/// Stores a reported expiry seen on a repository check (the token is unchanged).
pub async fn record_reported_expiry(
    conn: &mut PgConnection,
    id: Uuid,
    token_secret_id: Uuid,
    reported_expires_at: OffsetDateTime,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE github_credentials SET reported_expires_at = $3
          WHERE id = $1 AND token_secret_id = $2
            AND reported_expires_at IS DISTINCT FROM $3",
    )
    .bind(id)
    .bind(token_secret_id)
    .bind(reported_expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// What the credential check needs: the token's secret id and the entered and reported expiry.
pub async fn check_target(
    conn: &mut PgConnection,
    id: Uuid,
) -> AppResult<Option<(Uuid, Option<OffsetDateTime>, Option<OffsetDateTime>)>> {
    Ok(sqlx::query_as(
        "SELECT token_secret_id, expires_at, reported_expires_at FROM github_credentials WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Credentials used by at least one active GitHub project (the daily round checks those).
pub async fn ids_in_use(conn: &mut PgConnection) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT github_credential_id FROM projects
          WHERE github_credential_id IS NOT NULL AND archived_at IS NULL AND source_kind = 'github'
          ORDER BY 1",
    )
    .fetch_all(conn)
    .await?)
}

/// Decrypts the token whose secret is `token_secret_id` (the worker's checks: the token read is
/// exactly the one the stored result is tied to). Never expose through the API.
pub async fn reveal_token_by_secret(
    conn: &mut PgConnection,
    keyring: &Keyring,
    token_secret_id: Uuid,
) -> AppResult<String> {
    let plain = secrets::read(conn, keyring, SecretPurpose::GithubToken, token_secret_id).await?;
    String::from_utf8(plain)
        .map_err(|_| AppError::Internal("stored GitHub token is not valid UTF-8".into()))
}

fn map_write_error(err: sqlx::Error) -> AppError {
    if error::is_unique_violation(&err, Some("github_credentials_name_uq")) {
        AppError::invalid_field("name", "taken")
    } else {
        AppError::Database(err)
    }
}

/// Encrypts the token into a new `secrets` row and inserts the credential, atomically (a
/// savepoint when `conn` is already in a transaction). Errors: `400 validation_failed`
/// (`name` `taken`). The token is validated by the caller.
pub async fn insert(
    conn: &mut PgConnection,
    keyring: &Keyring,
    name: &str,
    description: &str,
    token: &str,
    expires_at: Option<OffsetDateTime>,
    created_by: Uuid,
) -> AppResult<GithubCredentialRow> {
    let mut tx = conn.begin().await?;
    let secret_id = secrets::create(
        &mut tx,
        keyring,
        SecretPurpose::GithubToken,
        token.as_bytes(),
    )
    .await?;
    let sql = format!(
        "INSERT INTO github_credentials (name, description, token_secret_id, token_hint,
                                         expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING {ROW_COLUMNS}"
    );
    let row = sqlx::query_as::<_, GithubCredentialRow>(sqlx::AssertSqlSafe(sql))
        .bind(name)
        .bind(description)
        .bind(secret_id)
        .bind(token_hint(token))
        .bind(expires_at)
        .bind(created_by)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_write_error)?;
    tx.commit().await?;
    Ok(row)
}

#[derive(Debug, Clone, Default)]
pub struct GithubCredentialPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    /// Replaces the stored token (and resets `check_status` to `unchecked`).
    pub token: Option<String>,
    pub expires_at: Option<Option<OffsetDateTime>>,
}

async fn lock(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<GithubCredentialRow>> {
    let sql = format!("SELECT {ROW_COLUMNS} FROM github_credentials WHERE id = $1 FOR UPDATE");
    Ok(
        sqlx::query_as::<_, GithubCredentialRow>(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(conn)
            .await?,
    )
}

/// Applies `patch` atomically and returns the row before and after. A new `token` is stored in
/// a new `secrets` row, the previous token's secret is deleted in the same transaction (trigger
/// `github_credentials_secret_cleanup`), `check_status` becomes `unchecked` and the check result
/// is cleared. Errors: `404`, `400 validation_failed` (`name` `taken`).
pub async fn update(
    conn: &mut PgConnection,
    keyring: &Keyring,
    id: Uuid,
    patch: &GithubCredentialPatch,
) -> AppResult<super::Changed<GithubCredentialRow>> {
    let mut tx = conn.begin().await?;
    let before = lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    let new_secret = match &patch.token {
        Some(token) => Some(
            secrets::create(
                &mut tx,
                keyring,
                SecretPurpose::GithubToken,
                token.as_bytes(),
            )
            .await?,
        ),
        None => None,
    };
    let sql = format!(
        "UPDATE github_credentials SET
            name = COALESCE($2, name),
            description = COALESCE($3, description),
            expires_at = CASE WHEN $4 THEN $5 ELSE expires_at END,
            token_secret_id = COALESCE($6, token_secret_id),
            token_hint = COALESCE($7, token_hint),
            check_status = CASE WHEN $6 IS NULL THEN check_status ELSE 'unchecked' END,
            check_details = CASE WHEN $6 IS NULL THEN check_details ELSE NULL END,
            last_checked_at = CASE WHEN $6 IS NULL THEN last_checked_at ELSE NULL END
         WHERE id = $1
         RETURNING {ROW_COLUMNS}"
    );
    let after = sqlx::query_as::<_, GithubCredentialRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(patch.name.as_deref())
        .bind(patch.description.as_deref())
        .bind(patch.expires_at.is_some())
        .bind(patch.expires_at.flatten())
        .bind(new_secret)
        .bind(patch.token.as_deref().map(token_hint))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_write_error)?;
    tx.commit().await?;
    Ok(super::Changed { before, after })
}

/// Deletes the credential and its token's `secrets` row atomically and returns the deleted row.
/// Archived projects that still reference it are detached (`github_credential_id = NULL`).
/// Errors: `404`, `409 conflict` while non-archived projects use it.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<GithubCredentialRow> {
    let mut tx = conn.begin().await?;
    let row = lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    let in_use: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM projects WHERE github_credential_id = $1 AND archived_at IS NULL",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if in_use > 0 {
        return Err(AppError::conflict("the credential is used by projects"));
    }
    sqlx::query(
        "UPDATE projects SET github_credential_id = NULL
         WHERE github_credential_id = $1 AND archived_at IS NOT NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM github_credentials WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if error::is_foreign_key_violation(&e) {
                AppError::conflict("the credential is used by projects")
            } else {
                AppError::Database(e)
            }
        })?;
    tx.commit().await?;
    Ok(row)
}

/// Decrypts the token for server-side use (worker, stage 2). Never expose through the API.
/// Errors: `404` when the credential does not exist.
pub async fn reveal_token(
    conn: &mut PgConnection,
    keyring: &Keyring,
    id: Uuid,
) -> AppResult<String> {
    let secret_id: Uuid =
        sqlx::query_scalar("SELECT token_secret_id FROM github_credentials WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(AppError::not_found)?;
    let plain = secrets::read(conn, keyring, SecretPurpose::GithubToken, secret_id).await?;
    String::from_utf8(plain)
        .map_err(|_| AppError::Internal("stored GitHub token is not valid UTF-8".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn hint_is_last_four_chars() {
        assert_eq!(super::token_hint("github_pat_abcdWXYZ"), "WXYZ");
        assert_eq!(super::token_hint("ab"), "ab");
    }
}
