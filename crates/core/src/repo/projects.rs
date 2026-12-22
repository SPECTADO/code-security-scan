//! `projects` table. Archived projects are invisible to every function here.

use sqlx::{Connection, FromRow, PgConnection, PgPool, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{RepoAccessReason, RepoAccessState, RepoVisibility};
use crate::error::{self, AppError, AppResult};

#[derive(Debug, Clone, FromRow)]
pub struct ProjectRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub repo_url: String,
    pub default_branch: String,
    pub stage_url: Option<String>,
    pub output_language: String,
    pub github_credential_id: Option<Uuid>,
    pub created_by: Option<Uuid>,
    pub archived_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    /// `github` or `bench_local` (stage 2, § 20.3).
    pub source_kind: String,
    /// `unknown`, `public` or `private_or_missing` (ADR 0039).
    pub repo_visibility: String,
    pub repo_visibility_checked_at: Option<OffsetDateTime>,
    /// Result of the access check with the assigned credential (ADR 0052, § 35.1):
    /// `unchecked` ... `unreachable`. Written by the worker; reset by the API.
    pub repo_access_state: String,
    pub repo_access_reason: Option<String>,
    pub repo_access_http_status: Option<i16>,
    pub repo_access_checked_at: Option<OffsetDateTime>,
    pub repo_access_changed_at: Option<OffsetDateTime>,
}

impl ProjectRow {
    /// The stored visibility (`unknown` for a value this build does not know).
    pub fn visibility(&self) -> RepoVisibility {
        RepoVisibility::parse(&self.repo_visibility).unwrap_or(RepoVisibility::Unknown)
    }

    /// The stored access state (`unchecked` for a value this build does not know).
    pub fn access_state(&self) -> RepoAccessState {
        RepoAccessState::parse(&self.repo_access_state).unwrap_or(RepoAccessState::Unchecked)
    }

    /// The stored reason of a failing access state.
    pub fn access_reason(&self) -> Option<RepoAccessReason> {
        self.repo_access_reason
            .as_deref()
            .and_then(RepoAccessReason::parse)
    }

    /// The assigned credential's access check fails (`token_invalid` or `repo_not_visible`,
    /// § 35.1): the project is not ready and a start is refused with
    /// `repository_not_accessible`.
    pub fn access_blocks(&self) -> bool {
        self.source_kind != "bench_local"
            && self.github_credential_id.is_some()
            && crate::repo_access::state_blocks(self.access_state())
    }

    /// ADR 0039, ADR 0052: a scan can start when a GitHub credential is assigned and its access
    /// check does not fail, or no credential is assigned and the repository was verified public;
    /// benchmark projects read a local directory and are always ready.
    pub fn scan_ready(&self) -> bool {
        ready_with(
            &self.source_kind,
            self.github_credential_id.is_some(),
            self.access_state(),
            self.visibility(),
        )
    }
}

/// The readiness rule of [`ProjectRow::scan_ready`] on explicit values (used to tell whether a
/// project was ready before a stored check changed one of them).
pub fn ready_with(
    source_kind: &str,
    has_credential: bool,
    access: RepoAccessState,
    visibility: RepoVisibility,
) -> bool {
    if source_kind == "bench_local" {
        return true;
    }
    if has_credential {
        !crate::repo_access::state_blocks(access)
    } else {
        visibility == RepoVisibility::Public
    }
}

/// A project joined with display data for list/detail responses.
#[derive(Debug, Clone)]
pub struct ProjectView {
    pub project: ProjectRow,
    pub github_credential_name: Option<String>,
    /// Caller's membership level (`None` for admins without membership).
    pub member_level: Option<api_types::MemberLevel>,
    /// The assigned credential's expiry as entered and as GitHub reported it (§ 35.1; shown to
    /// instance admins only).
    pub credential_expires_at: Option<OffsetDateTime>,
    pub credential_reported_expires_at: Option<OffsetDateTime>,
    /// Earliest time the per-project limits admit the next manual access check; `None` when one
    /// is admitted now (§ 35.1).
    pub next_manual_check_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct NewProject {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub repo_url: String,
    pub default_branch: String,
    pub stage_url: Option<String>,
    pub output_language: String,
    pub github_credential_id: Option<Uuid>,
    pub created_by: Uuid,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub repo_url: Option<String>,
    pub default_branch: Option<String>,
    pub stage_url: Option<Option<String>>,
    pub output_language: Option<String>,
    pub github_credential_id: Option<Option<Uuid>>,
}

/// Which projects a caller may list.
#[derive(Debug, Clone, Copy)]
pub enum ProjectScope {
    /// Admins: every non-archived project.
    All,
    /// Users: only projects where they are a member.
    MemberOf(Uuid),
}

/// Column list matching [`ProjectRow`] (unqualified). Every query that reads a [`ProjectRow`]
/// selects exactly these, so a new column is added in one place.
pub const PROJECT_COLUMNS: &str = "id, slug, name, description, repo_url, default_branch, \
    stage_url, output_language, github_credential_id, created_by, archived_at, created_at, \
    updated_at, source_kind, repo_visibility, repo_visibility_checked_at, repo_access_state, \
    repo_access_reason, repo_access_http_status, repo_access_checked_at, repo_access_changed_at";

pub async fn find_active(pool: &PgPool, id: Uuid) -> AppResult<Option<ProjectRow>> {
    let sql =
        format!("SELECT {PROJECT_COLUMNS} FROM projects WHERE id = $1 AND archived_at IS NULL");
    Ok(sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

/// Column list matching [`ProjectRow`], qualified with the alias `p`.
const PROJECT_COLUMNS_P: &str = "p.id, p.slug, p.name, p.description, p.repo_url, \
    p.default_branch, p.stage_url, p.output_language, p.github_credential_id, p.created_by, \
    p.archived_at, p.created_at, p.updated_at, p.source_kind, p.repo_visibility, \
    p.repo_visibility_checked_at, p.repo_access_state, p.repo_access_reason, \
    p.repo_access_http_status, p.repo_access_checked_at, p.repo_access_changed_at";

#[derive(FromRow)]
struct ProjectViewRow {
    #[sqlx(flatten)]
    project: ProjectRow,
    github_credential_name: Option<String>,
    member_level: Option<String>,
    credential_expires_at: Option<OffsetDateTime>,
    credential_reported_expires_at: Option<OffsetDateTime>,
    next_manual_check_at: Option<OffsetDateTime>,
}

impl ProjectViewRow {
    fn into_view(self) -> AppResult<ProjectView> {
        Ok(ProjectView {
            project: self.project,
            github_credential_name: self.github_credential_name,
            credential_expires_at: self.credential_expires_at,
            credential_reported_expires_at: self.credential_reported_expires_at,
            next_manual_check_at: self.next_manual_check_at,
            member_level: self
                .member_level
                .as_deref()
                .map(super::level_from_db)
                .transpose()?,
        })
    }
}

/// `FROM` clause with joins for a scope; the membership join is an inner join for users, so
/// projects they are not a member of are never returned.
fn push_from(qb: &mut QueryBuilder<sqlx::Postgres>, scope: ProjectScope) {
    qb.push(" FROM projects p LEFT JOIN github_credentials gc ON gc.id = p.github_credential_id");
    match scope {
        ProjectScope::All => {}
        ProjectScope::MemberOf(user_id) => {
            qb.push(" JOIN project_members m ON m.project_id = p.id AND m.user_id = ")
                .push_bind(user_id)
                .push(
                    " JOIN users mu ON mu.id = m.user_id AND mu.deleted_at IS NULL \
                     AND mu.disabled_at IS NULL",
                );
        }
    }
    qb.push(" WHERE p.archived_at IS NULL");
}

fn select_view(scope: ProjectScope) -> QueryBuilder<sqlx::Postgres> {
    let level = match scope {
        ProjectScope::All => "NULL::text",
        ProjectScope::MemberOf(_) => "m.level",
    };
    let next = crate::repo_access::next_manual_check_sql("p.id");
    let mut qb = QueryBuilder::new(format!(
        "SELECT {PROJECT_COLUMNS_P}, gc.name AS github_credential_name, {level} AS member_level, \
         gc.expires_at AS credential_expires_at, \
         gc.reported_expires_at AS credential_reported_expires_at, \
         {next} AS next_manual_check_at"
    ));
    push_from(&mut qb, scope);
    qb
}

fn push_search(qb: &mut QueryBuilder<sqlx::Postgres>, q: Option<&str>) {
    if let Some(q) = q.map(str::trim).filter(|q| !q.is_empty()) {
        let pattern = super::contains_pattern(q);
        qb.push(" AND (p.name ILIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR p.slug ILIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
    }
}

/// Non-archived projects visible in `scope`, ordered by name, filtered by `q` (case-insensitive
/// substring of name or slug), with the total for the filter. `page`/`per_page` are clamped.
pub async fn list(
    pool: &PgPool,
    scope: ProjectScope,
    q: Option<&str>,
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<ProjectView>, u64)> {
    let (page, per_page) = super::clamp_page(Some(page), Some(per_page));

    let mut count_qb = QueryBuilder::new("SELECT count(*)");
    push_from(&mut count_qb, scope);
    push_search(&mut count_qb, q);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut qb = select_view(scope);
    push_search(&mut qb, q);
    qb.push(" ORDER BY lower(p.name), p.id LIMIT ")
        .push_bind(i64::from(per_page))
        .push(" OFFSET ")
        .push_bind(super::offset(page, per_page));
    let rows: Vec<ProjectViewRow> = qb.build_query_as().fetch_all(pool).await?;
    let views = rows
        .into_iter()
        .map(ProjectViewRow::into_view)
        .collect::<AppResult<Vec<_>>>()?;
    Ok((views, u64::try_from(total).unwrap_or(0)))
}

/// One non-archived project if it is visible in `scope` (users: only as a member), else `None`.
pub async fn get(pool: &PgPool, id: Uuid, scope: ProjectScope) -> AppResult<Option<ProjectView>> {
    let mut qb = select_view(scope);
    qb.push(" AND p.id = ").push_bind(id);
    let row: Option<ProjectViewRow> = qb.build_query_as().fetch_optional(pool).await?;
    row.map(ProjectViewRow::into_view).transpose()
}

fn map_project_write_error(err: sqlx::Error) -> AppError {
    if error::is_unique_violation(&err, Some("projects_slug_uq")) {
        AppError::invalid_field("slug", "taken")
    } else if error::is_foreign_key_violation(&err)
        && error::constraint_name(&err) == Some("projects_github_credential_id_fkey")
    {
        AppError::invalid_field("github_credential_id", "not_found")
    } else {
        AppError::Database(err)
    }
}

/// Inserts a project. Errors: `400 validation_failed` (`slug` `taken`,
/// `github_credential_id` `not_found`). Values are validated and normalised by the caller.
pub async fn insert(conn: &mut PgConnection, new: &NewProject) -> AppResult<ProjectRow> {
    let sql = format!(
        "INSERT INTO projects (slug, name, description, repo_url, default_branch, stage_url,
                               output_language, github_credential_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING {PROJECT_COLUMNS}"
    );
    sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(sql))
        .bind(&new.slug)
        .bind(&new.name)
        .bind(&new.description)
        .bind(&new.repo_url)
        .bind(&new.default_branch)
        .bind(new.stage_url.as_deref())
        .bind(&new.output_language)
        .bind(new.github_credential_id)
        .bind(new.created_by)
        .fetch_one(conn)
        .await
        .map_err(map_project_write_error)
}

/// The active project row, locked `FOR UPDATE` until the caller's transaction ends.
pub async fn lock_active(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ProjectRow>> {
    let sql = format!(
        "SELECT {PROJECT_COLUMNS} FROM projects WHERE id = $1 AND archived_at IS NULL FOR UPDATE"
    );
    Ok(sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(conn)
        .await?)
}

/// Applies `patch` (the slug is immutable) and returns the row before and after, for the
/// `project.updated` audit summary. Errors: `404` (missing or archived), `400 validation_failed`
/// (`github_credential_id` `not_found`).
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    patch: &ProjectPatch,
) -> AppResult<super::Changed<ProjectRow>> {
    let mut tx = conn.begin().await?;
    let before = lock_active(&mut tx, id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut qb = QueryBuilder::new("UPDATE projects SET ");
    let mut set = qb.separated(", ");
    let mut any = false;
    if let Some(v) = &patch.name {
        set.push("name = ").push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = &patch.description {
        set.push("description = ").push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = &patch.repo_url {
        set.push("repo_url = ").push_bind_unseparated(v.clone());
        if *v != before.repo_url {
            // ADR 0039: the old answer was about another repository.
            set.push("repo_visibility = 'unknown'");
            set.push("repo_visibility_checked_at = NULL");
        }
        any = true;
    }
    if let Some(v) = &patch.default_branch {
        set.push("default_branch = ")
            .push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = &patch.stage_url {
        set.push("stage_url = ").push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = &patch.output_language {
        set.push("output_language = ")
            .push_bind_unseparated(v.clone());
        any = true;
    }
    if let Some(v) = patch.github_credential_id {
        set.push("github_credential_id = ").push_bind_unseparated(v);
        any = true;
    }
    let after = if any {
        qb.push(" WHERE id = ")
            .push_bind(id)
            .push(" RETURNING ")
            .push(PROJECT_COLUMNS);
        qb.build_query_as::<ProjectRow>()
            .fetch_one(&mut *tx)
            .await
            .map_err(map_project_write_error)?
    } else {
        before.clone()
    };
    tx.commit().await?;
    Ok(super::Changed { before, after })
}

/// Soft delete (sets `archived_at`); the project disappears from every list and lookup.
/// Errors: `404` (missing or already archived).
pub async fn archive(conn: &mut PgConnection, id: Uuid) -> AppResult<ProjectRow> {
    let sql = format!(
        "UPDATE projects SET archived_at = now() WHERE id = $1 AND archived_at IS NULL
         RETURNING {PROJECT_COLUMNS}"
    );
    sqlx::query_as::<_, ProjectRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(AppError::not_found)
}

/// What the visibility check needs: the project's current `repo_url`, or `None` when the project
/// is gone, archived or not a GitHub project (nothing to check).
pub async fn visibility_target(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT repo_url FROM projects
          WHERE id = $1 AND archived_at IS NULL AND source_kind = 'github'",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// Result of [`record_visibility`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityRecorded {
    /// Stored; carries the value before (equal to the new one when nothing changed).
    Stored { before: RepoVisibility },
    /// `repo_url` changed (or the project went away) since it was read: nothing stored, check
    /// the new URL.
    Stale,
}

/// Stores the result of a visibility check of `checked_url`, only if that is still the project's
/// `repo_url` (the API resets the visibility when the URL changes, and a slow check of the old
/// URL must not overwrite that). Runs as the worker (column grant on the two columns).
pub async fn record_visibility(
    conn: &mut PgConnection,
    id: Uuid,
    checked_url: &str,
    visibility: RepoVisibility,
) -> AppResult<VisibilityRecorded> {
    let before: Option<String> = sqlx::query_scalar(
        "UPDATE projects p SET repo_visibility = $3, repo_visibility_checked_at = now()
           FROM (SELECT id, repo_visibility FROM projects
                  WHERE id = $1 AND repo_url = $2 AND archived_at IS NULL FOR UPDATE) old
          WHERE p.id = old.id
          RETURNING old.repo_visibility",
    )
    .bind(id)
    .bind(checked_url)
    .bind(visibility.as_str())
    .fetch_optional(conn)
    .await?;
    Ok(match before {
        Some(b) => VisibilityRecorded::Stored {
            before: RepoVisibility::parse(&b).unwrap_or(RepoVisibility::Unknown),
        },
        None => VisibilityRecorded::Stale,
    })
}

// --- readiness and the automatic first scan (docs/design/stage2.md § 31.10, package B2) -------

/// Called in the transaction that may have made the project ready (`projects.create`,
/// `projects.update`, the visibility check). When the project was not ready before
/// (`was_ready = false`) and is ready now, `readiness_seq` is incremented and, unless
/// `scan_settings.auto_first_scan` is off or the project is a benchmark project, a
/// `project.auto_scan` job is enqueued for that readiness. Returns the new `readiness_seq` when a
/// transition happened. Archived projects never transition.
pub async fn note_readiness(
    conn: &mut PgConnection,
    project_id: Uuid,
    was_ready: bool,
) -> AppResult<Option<i32>> {
    if was_ready {
        return Ok(None);
    }
    let Some(row) = lock_active(conn, project_id).await? else {
        return Ok(None);
    };
    if !row.scan_ready() {
        return Ok(None);
    }
    let seq: i32 = sqlx::query_scalar(
        "UPDATE projects SET readiness_seq = readiness_seq + 1 WHERE id = $1 RETURNING readiness_seq",
    )
    .bind(project_id)
    .fetch_one(&mut *conn)
    .await?;
    let enabled: bool = sqlx::query_scalar(
        "SELECT coalesce((SELECT auto_first_scan FROM scan_settings LIMIT 1), true)",
    )
    .fetch_one(&mut *conn)
    .await?;
    if enabled && row.source_kind != "bench_local" {
        crate::jobs::enqueue(
            &mut *conn,
            &crate::domain::jobs::auto_scan_job(project_id, seq),
        )
        .await?;
    }
    Ok(Some(seq))
}

/// [`note_readiness`] after a visibility check stored `after` over `before` (the project's row is
/// locked by [`record_visibility`] in the same transaction).
pub async fn note_visibility_readiness(
    conn: &mut PgConnection,
    project_id: Uuid,
    before: RepoVisibility,
) -> AppResult<Option<i32>> {
    let Some(row) = lock_active(conn, project_id).await? else {
        return Ok(None);
    };
    let was_ready = ready_with(
        &row.source_kind,
        row.github_credential_id.is_some(),
        row.access_state(),
        before,
    );
    note_readiness(conn, project_id, was_ready).await
}

/// [`note_readiness`] after an access check stored a new state over `before` (§ 35.1): a
/// transition back to ready counts as a readiness event (automatic first scan); a transition to
/// not ready does not.
pub async fn note_access_readiness(
    conn: &mut PgConnection,
    project_id: Uuid,
    before: RepoAccessState,
) -> AppResult<Option<i32>> {
    let Some(row) = lock_active(conn, project_id).await? else {
        return Ok(None);
    };
    let was_ready = ready_with(
        &row.source_kind,
        row.github_credential_id.is_some(),
        before,
        row.visibility(),
    );
    note_readiness(conn, project_id, was_ready).await
}

// --- repository access check (docs/design/stage2.md § 35.1, ADR 0052) ---------------------------

/// What the access check needs: the project's repository and assigned credential, with the
/// credential's token secret (to detect a token replaced during the check). `None` when the
/// project is gone, archived, not a GitHub project or has no credential.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AccessTarget {
    pub repo_url: String,
    pub credential_id: Uuid,
    pub token_secret_id: Uuid,
    pub expires_at: Option<OffsetDateTime>,
    pub reported_expires_at: Option<OffsetDateTime>,
    pub state: String,
}

pub async fn access_target(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<AccessTarget>> {
    Ok(sqlx::query_as::<_, AccessTarget>(
        "SELECT p.repo_url, g.id AS credential_id, g.token_secret_id, g.expires_at,
                g.reported_expires_at, p.repo_access_state AS state
           FROM projects p JOIN github_credentials g ON g.id = p.github_credential_id
          WHERE p.id = $1 AND p.archived_at IS NULL AND p.source_kind = 'github'",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

/// The stored access state before a write, and whether the state or reason changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRecorded {
    Stored {
        before: RepoAccessState,
        before_reason: Option<RepoAccessReason>,
    },
    /// The repository, the credential or its token changed (or the project went away) since
    /// the check started: nothing stored.
    Stale,
}

/// Stores an access result checked against `target`, only while the project still has that
/// repository, credential and token (the API resets the state when one changes, and a slow
/// check must not overwrite that). `changed_at` moves only when state or reason change. Runs as
/// the worker (column grant on the five columns).
pub async fn record_access(
    conn: &mut PgConnection,
    id: Uuid,
    target: &AccessTarget,
    state: RepoAccessState,
    reason: Option<RepoAccessReason>,
    http_status: Option<u16>,
) -> AppResult<AccessRecorded> {
    let before: Option<(String, Option<String>)> = sqlx::query_as(
        "UPDATE projects p SET repo_access_state = $5, repo_access_reason = $6,
                repo_access_http_status = $7, repo_access_checked_at = now(),
                repo_access_changed_at = CASE
                    WHEN old.repo_access_state = $5 AND old.repo_access_reason IS NOT DISTINCT FROM $6
                    THEN p.repo_access_changed_at ELSE now() END
           FROM (SELECT pp.id, pp.repo_access_state, pp.repo_access_reason FROM projects pp
                   JOIN github_credentials g ON g.id = pp.github_credential_id
                  WHERE pp.id = $1 AND pp.repo_url = $2 AND pp.github_credential_id = $3
                    AND g.token_secret_id = $4 AND pp.archived_at IS NULL
                  FOR UPDATE OF pp) old
          WHERE p.id = old.id
          RETURNING old.repo_access_state, old.repo_access_reason",
    )
    .bind(id)
    .bind(&target.repo_url)
    .bind(target.credential_id)
    .bind(target.token_secret_id)
    .bind(state.as_str())
    .bind(reason.map(|r| r.as_str()))
    .bind(http_status.and_then(|s| i16::try_from(s).ok()))
    .fetch_optional(conn)
    .await?;
    Ok(match before {
        Some((b, r)) => AccessRecorded::Stored {
            before: RepoAccessState::parse(&b).unwrap_or(RepoAccessState::Unchecked),
            before_reason: r.as_deref().and_then(RepoAccessReason::parse),
        },
        None => AccessRecorded::Stale,
    })
}

/// Resets the access result of one project to `unchecked` (the API, in the transaction that
/// changed its repository or credential).
pub async fn reset_access(conn: &mut PgConnection, id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE projects SET repo_access_state = 'unchecked', repo_access_reason = NULL,
                repo_access_http_status = NULL, repo_access_checked_at = NULL,
                repo_access_changed_at = CASE WHEN repo_access_state = 'unchecked'
                    THEN repo_access_changed_at ELSE now() END
          WHERE id = $1",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Active GitHub projects that use `credential_id` (the credential check re-checks them all).
pub async fn ids_with_credential(
    conn: &mut PgConnection,
    credential_id: Uuid,
) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM projects
          WHERE github_credential_id = $1 AND archived_at IS NULL AND source_kind = 'github'
          ORDER BY id",
    )
    .bind(credential_id)
    .fetch_all(conn)
    .await?)
}

/// `projects.readiness_seq` (0 when the project never became ready since § 31 existed).
pub async fn readiness_seq(conn: &mut PgConnection, project_id: Uuid) -> AppResult<Option<i32>> {
    Ok(sqlx::query_scalar(
        "SELECT readiness_seq FROM projects WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(project_id)
    .fetch_optional(conn)
    .await?)
}
