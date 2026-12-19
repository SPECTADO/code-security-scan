//! `users` table.
//!
//! Rules enforced here (with database backing where cheap):
//! - deleted users are invisible to every function;
//! - username and e-mail are unique case-insensitively among non-deleted users
//!   (`400 validation_failed` with reason `taken`);
//! - the bootstrap admin cannot be deleted, disabled or demoted (`409 bootstrap_admin_protected`,
//!   also enforced by a trigger);
//! - promotion to admin removes the user's project memberships in the same transaction;
//! - "last active admin" checks use [`ensure_not_last_active_admin`], which locks the active
//!   admin rows so two concurrent demotions cannot both succeed.

use sqlx::{Connection, FromRow, PgConnection, PgPool, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{self, AppError, AppResult};
use crate::repo::credentials::{self, RemovedCredentials};
use crate::repo::members::{self, RemovedMembership};

#[derive(Debug, Clone, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    /// `admin` | `user` — convert with [`super::role_from_db`].
    pub role: String,
    pub locale: String,
    /// `local` | `oidc`.
    pub auth_source: String,
    pub external_subject: Option<String>,
    pub is_bootstrap_admin: bool,
    pub password_change_required: bool,
    pub failed_login_count: i32,
    pub last_failed_login_at: Option<OffsetDateTime>,
    /// Password lock (first-factor password failures at `POST /auth/login`).
    pub locked_until: Option<OffsetDateTime>,
    /// Failures of steps that need a proven first factor or a session.
    pub factor_failed_count: i32,
    pub factor_locked_until: Option<OffsetDateTime>,
    pub last_login_at: Option<OffsetDateTime>,
    pub disabled_at: Option<OffsetDateTime>,
    pub deleted_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl UserRow {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    /// End of the later of the two account locks (`UserSummary.locked_until`), if any.
    pub fn locked_until_any(&self) -> Option<OffsetDateTime> {
        match (self.locked_until, self.factor_locked_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Column list matching [`UserRow`].
pub const USER_COLUMNS: &str = "id, username, display_name, email, role, locale, auth_source, \
    external_subject, is_bootstrap_admin, password_change_required, failed_login_count, \
    last_failed_login_at, locked_until, factor_failed_count, factor_locked_until, last_login_at, \
    disabled_at, deleted_at, created_at, updated_at";

/// [`USER_COLUMNS`] qualified with the alias `u`.
const USER_COLUMNS_U: &str = "u.id, u.username, u.display_name, u.email, u.role, u.locale, \
    u.auth_source, u.external_subject, u.is_bootstrap_admin, u.password_change_required, \
    u.failed_login_count, u.last_failed_login_at, u.locked_until, u.factor_failed_count, \
    u.factor_locked_until, u.last_login_at, u.disabled_at, u.deleted_at, u.created_at, u.updated_at";

/// Credential summary columns for a user aliased `u`.
const CREDENTIAL_SUMMARY: &str = "EXISTS (SELECT 1 FROM totp_credentials t \
        WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS totp_enabled, \
    (SELECT count(*) FROM passkey_credentials pk WHERE pk.user_id = u.id) AS passkey_count, \
    (SELECT count(*) FROM recovery_codes rc \
        WHERE rc.user_id = u.id AND rc.used_at IS NULL) AS recovery_codes_remaining";

/// Data for a new local user (the password hash is written by the `auth` crate).
#[derive(Debug, Clone)]
pub struct NewUser {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: api_types::GlobalRole,
    pub locale: api_types::Locale,
    pub is_bootstrap_admin: bool,
    pub password_change_required: bool,
}

/// User row plus the credential summary needed by `User`/`CurrentUser` DTOs.
#[derive(Debug, Clone)]
pub struct UserWithCredentials {
    pub user: UserRow,
    pub totp_enabled: bool,
    pub passkey_count: u32,
    pub recovery_codes_remaining: u32,
}

#[derive(FromRow)]
struct UserWithCredentialsRow {
    #[sqlx(flatten)]
    user: UserRow,
    totp_enabled: bool,
    passkey_count: i64,
    recovery_codes_remaining: i64,
}

impl From<UserWithCredentialsRow> for UserWithCredentials {
    fn from(r: UserWithCredentialsRow) -> Self {
        Self {
            user: r.user,
            totp_enabled: r.totp_enabled,
            passkey_count: u32::try_from(r.passkey_count).unwrap_or(u32::MAX),
            recovery_codes_remaining: u32::try_from(r.recovery_codes_remaining).unwrap_or(u32::MAX),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UserFilter {
    /// Case-insensitive substring of username, display name or e-mail.
    pub q: Option<String>,
    pub role: Option<api_types::GlobalRole>,
    pub include_disabled: bool,
    /// 1-based; clamped like [`super::clamp_page`].
    pub page: u32,
    /// Clamped to 1..=200.
    pub per_page: u32,
}

pub async fn find_by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<UserRow>> {
    let sql = format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1 AND deleted_at IS NULL");
    Ok(sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

/// Case-insensitive lookup among non-deleted users.
pub async fn find_by_username(pool: &PgPool, username: &str) -> AppResult<Option<UserRow>> {
    let sql = format!(
        "SELECT {USER_COLUMNS} FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL"
    );
    Ok(sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .fetch_optional(pool)
        .await?)
}

/// Locks a non-deleted user row (`FOR UPDATE`) inside the caller's transaction.
pub async fn lock_by_id(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<UserRow>> {
    let sql =
        format!("SELECT {USER_COLUMNS} FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE");
    Ok(sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(conn)
        .await?)
}

/// `true` once any non-deleted admin exists (setup is then closed).
pub async fn any_admin_exists<'e, E: sqlx::PgExecutor<'e>>(exec: E) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND deleted_at IS NULL)",
    )
    .fetch_one(exec)
    .await?)
}

/// Number of *active admins*: role `admin`, enabled, not deleted, with confirmed TOTP.
///
/// Locks the counted user rows (`FOR UPDATE`) until the caller's transaction ends, so concurrent
/// "last admin" checks serialise. Call it inside the transaction that performs the change.
pub async fn count_active_admins(conn: &mut PgConnection) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM (
            SELECT u.id FROM users u
            JOIN totp_credentials t ON t.user_id = u.id AND t.confirmed_at IS NOT NULL
            WHERE u.role = 'admin' AND u.disabled_at IS NULL AND u.deleted_at IS NULL
            FOR UPDATE OF u
         ) active",
    )
    .fetch_one(conn)
    .await?)
}

/// `true` when the user is an active admin (see [`count_active_admins`]).
pub async fn is_active_admin(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM users u
            JOIN totp_credentials t ON t.user_id = u.id AND t.confirmed_at IS NOT NULL
            WHERE u.id = $1 AND u.role = 'admin' AND u.disabled_at IS NULL
              AND u.deleted_at IS NULL)",
    )
    .bind(id)
    .fetch_one(conn)
    .await?)
}

/// Fails with `409 last_admin` when `target` is an active admin and the only one, i.e. when
/// demoting, disabling, deleting or resetting the MFA of `target` would leave no active admin.
/// Call it inside the transaction that performs the change (it locks the admin rows).
pub async fn ensure_not_last_active_admin(conn: &mut PgConnection, target: Uuid) -> AppResult<()> {
    let count = count_active_admins(conn).await?;
    if count <= 1 && is_active_admin(conn, target).await? {
        return Err(AppError::last_admin());
    }
    Ok(())
}

fn map_user_write_error(err: sqlx::Error) -> AppError {
    if error::is_unique_violation(&err, Some("users_username_uq")) {
        AppError::invalid_field("username", "taken")
    } else if error::is_unique_violation(&err, Some("users_email_uq")) {
        AppError::invalid_field("email", "taken")
    } else if error::is_unique_violation(&err, Some("users_single_bootstrap_admin_uq")) {
        AppError::conflict("a bootstrap admin already exists")
    } else if error::is_check_violation(&err, Some("users_admin_no_memberships")) {
        AppError::conflict("the user still has project memberships")
    } else {
        error::map_bootstrap_admin(err)
    }
}

/// Inserts a local user. `400 validation_failed` (`username`/`email` `taken`) on duplicates,
/// `409 conflict` for a second bootstrap admin.
pub async fn insert(conn: &mut PgConnection, new: &NewUser) -> AppResult<UserRow> {
    let sql = format!(
        "INSERT INTO users (username, display_name, email, role, locale, is_bootstrap_admin,
                            password_change_required)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING {USER_COLUMNS}"
    );
    sqlx::query_as::<_, UserRow>(sqlx::AssertSqlSafe(sql))
        .bind(&new.username)
        .bind(&new.display_name)
        .bind(new.email.as_deref())
        .bind(super::role_to_db(new.role))
        .bind(new.locale.as_str())
        .bind(new.is_bootstrap_admin)
        .bind(new.password_change_required)
        .fetch_one(conn)
        .await
        .map_err(map_user_write_error)
}

fn push_user_filters(qb: &mut QueryBuilder<sqlx::Postgres>, filter: &UserFilter) {
    qb.push(" WHERE u.deleted_at IS NULL");
    if !filter.include_disabled {
        qb.push(" AND u.disabled_at IS NULL");
    }
    if let Some(role) = filter.role {
        qb.push(" AND u.role = ").push_bind(super::role_to_db(role));
    }
    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let pattern = super::contains_pattern(q);
        qb.push(" AND (u.username ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR u.display_name ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR u.email ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
    }
}

/// Lists non-deleted users ordered by username, with the total count for the filter.
pub async fn list(
    pool: &PgPool,
    filter: &UserFilter,
) -> AppResult<(Vec<UserWithCredentials>, u64)> {
    let (page, per_page) = super::clamp_page(Some(filter.page), Some(filter.per_page));

    let mut count_qb = QueryBuilder::new("SELECT count(*) FROM users u");
    push_user_filters(&mut count_qb, filter);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut qb = QueryBuilder::new(format!(
        "SELECT {USER_COLUMNS_U}, {CREDENTIAL_SUMMARY} FROM users u"
    ));
    push_user_filters(&mut qb, filter);
    qb.push(" ORDER BY lower(u.username), u.id LIMIT ")
        .push_bind(i64::from(per_page))
        .push(" OFFSET ")
        .push_bind(super::offset(page, per_page));
    let rows: Vec<UserWithCredentialsRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok((
        rows.into_iter().map(Into::into).collect(),
        u64::try_from(total).unwrap_or(0),
    ))
}

/// A non-deleted user with the credential summary, or `None`.
pub async fn get_with_credentials(
    pool: &PgPool,
    id: Uuid,
) -> AppResult<Option<UserWithCredentials>> {
    let sql = format!(
        "SELECT {USER_COLUMNS_U}, {CREDENTIAL_SUMMARY} FROM users u
         WHERE u.id = $1 AND u.deleted_at IS NULL"
    );
    let row = sqlx::query_as::<_, UserWithCredentialsRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(Into::into))
}

/// Partial update; `None` fields are left unchanged.
#[derive(Debug, Clone, Default)]
pub struct UserPatch {
    pub display_name: Option<String>,
    /// `Some(None)` clears the e-mail.
    pub email: Option<Option<String>>,
    pub role: Option<api_types::GlobalRole>,
    pub locale: Option<api_types::Locale>,
    /// `Some(true)` disables (keeps an existing `disabled_at`), `Some(false)` enables.
    pub disabled: Option<bool>,
    pub password_change_required: Option<bool>,
}

/// Result of [`update`].
#[derive(Debug, Clone)]
pub struct UserUpdate {
    pub before: UserRow,
    pub after: UserRow,
    /// Memberships removed because the user was promoted to admin (audit each as
    /// `project.member.removed`). Empty otherwise.
    pub removed_memberships: Vec<RemovedMembership>,
}

impl UserUpdate {
    pub fn role_changed(&self) -> bool {
        self.before.role != self.after.role
    }
    pub fn disabled_changed(&self) -> bool {
        self.before.disabled_at.is_some() != self.after.disabled_at.is_some()
    }
}

/// Applies `patch` atomically. Promotion to admin first deletes the user's memberships.
///
/// Errors: `404` (missing or deleted user), `400 validation_failed` (`email` `taken`),
/// `409 bootstrap_admin_protected` (demoting or disabling the bootstrap admin).
/// Step-up, self and last-admin rules are the caller's (they depend on the actor and their order
/// is fixed by the contract); use [`ensure_not_last_active_admin`] in the same transaction.
/// Session revocation on disable or role change is done by the caller (auth crate).
pub async fn update(conn: &mut PgConnection, id: Uuid, patch: &UserPatch) -> AppResult<UserUpdate> {
    let mut tx = conn.begin().await?;
    let before = lock_by_id(&mut tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;

    let promote = patch.role == Some(api_types::GlobalRole::Admin) && !before.is_admin();
    if before.is_bootstrap_admin
        && (patch.role == Some(api_types::GlobalRole::User) || patch.disabled == Some(true))
    {
        return Err(AppError::bootstrap_admin_protected());
    }
    let removed_memberships = if promote {
        members::remove_all_for_user(&mut tx, id).await?
    } else {
        Vec::new()
    };

    let mut qb = QueryBuilder::new("UPDATE users SET ");
    let mut set = qb.separated(", ");
    let mut any = false;
    if let Some(v) = &patch.display_name {
        set.push("display_name = ").push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = &patch.email {
        set.push("email = ").push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = patch.role {
        set.push("role = ")
            .push_bind_unseparated(super::role_to_db(v));
        any = true;
    }
    if let Some(v) = patch.locale {
        set.push("locale = ").push_bind_unseparated(v.as_str());
        any = true;
    }
    match patch.disabled {
        Some(true) => {
            set.push("disabled_at = COALESCE(disabled_at, now())");
            any = true;
        }
        Some(false) => {
            set.push("disabled_at = NULL");
            any = true;
        }
        None => {}
    }
    if let Some(v) = patch.password_change_required {
        set.push("password_change_required = ")
            .push_bind_unseparated(v);
        any = true;
    }
    let after = if any {
        qb.push(" WHERE id = ")
            .push_bind(id)
            .push(format!(" RETURNING {USER_COLUMNS}"));
        qb.build_query_as::<UserRow>()
            .fetch_one(&mut *tx)
            .await
            .map_err(map_user_write_error)?
    } else {
        before.clone()
    };
    tx.commit().await?;
    Ok(UserUpdate {
        before,
        after,
        removed_memberships,
    })
}

/// Result of [`soft_delete`].
#[derive(Debug, Clone)]
pub struct DeletedUser {
    /// The row as it was before deletion.
    pub user: UserRow,
    pub credentials: RemovedCredentials,
    pub removed_memberships: Vec<RemovedMembership>,
    pub sessions_revoked: u64,
}

/// Soft delete in one transaction: deletes every credential (password, TOTP with its `secrets`
/// row, recovery codes, passkeys, WebAuthn challenges), removes memberships, revokes all
/// sessions and sets `deleted_at` (which frees the username and e-mail for reuse).
///
/// Errors: `404` (missing or already deleted), `409 bootstrap_admin_protected`. Self and
/// last-admin rules are the caller's ([`ensure_not_last_active_admin`] in the same transaction).
pub async fn soft_delete(conn: &mut PgConnection, id: Uuid) -> AppResult<DeletedUser> {
    let mut tx = conn.begin().await?;
    let user = lock_by_id(&mut tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if user.is_bootstrap_admin {
        return Err(AppError::bootstrap_admin_protected());
    }
    let credentials = credentials::delete_all(&mut tx, id).await?;
    let removed_memberships = members::remove_all_for_user(&mut tx, id).await?;
    let sessions_revoked = sqlx::query(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query(
        "UPDATE users SET deleted_at = now(), disabled_at = COALESCE(disabled_at, now()),
                          locked_until = NULL, failed_login_count = 0,
                          factor_locked_until = NULL, factor_failed_count = 0
         WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(error::map_bootstrap_admin)?;
    tx.commit().await?;
    Ok(DeletedUser {
        user,
        credentials,
        removed_memberships,
        sessions_revoked,
    })
}
