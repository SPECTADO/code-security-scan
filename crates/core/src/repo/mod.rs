//! Data access for the non-auth domain tables.
//!
//! Rules for implementers:
//! - Runtime-checked sqlx queries only (`query`, `query_as`, `QueryBuilder`); no `query!` macros.
//! - Functions that change data take `&mut PgConnection` so callers can run them inside a
//!   transaction together with [`crate::audit::record`].
//! - Map unique violations to `AppError::conflict` / `invalid_field(.., "taken")` and FK
//!   violations to `conflict` using [`crate::error::is_unique_violation`] and friends.
//! - Row structs mirror the table; conversion to `api_types` DTOs happens in the `api` crate.
//! - Soft-deleted users (`deleted_at IS NOT NULL`) and archived projects are invisible to every
//!   function unless the name says otherwise.

//! - Multi-statement writes open a nested transaction (`Connection::begin`, a savepoint when the
//!   caller already holds a transaction), so each function is atomic on its own as well.
//! - Rows owning a `secrets` row are never deleted without that secret (ADR 0011); the database
//!   enforces this with triggers, and [`credentials`] offers the deletions the auth flows need.

pub mod credentials;
pub mod github_credentials;
pub mod members;
pub mod projects;
pub mod users;

// Stage 2 (`docs/design/stage2.md` § 29). WP1 fixes the signatures; the owning work package
// writes the bodies (each stub returns `501 not_implemented` naming it). Changing a signature
// needs the consuming package's agreement, recorded in the change.
pub mod agent_configs; // WP2
pub mod analysers; // WP5
pub mod bench; // WP12
pub mod coverage; // WP5
pub mod findings; // WP7
pub mod index; // WP5
pub mod llm_connectors; // WP2
pub mod llm_health; // § 34.5
pub mod llm_models; // WP2
pub mod llm_removals; // § 34.29
pub mod llm_schedule; // § 37
pub mod llm_setup; // B1 (§ 30)
pub mod llm_spend; // § 30.12, shared by B1 and B2
pub mod profiles; // B2 (§ 31)
pub mod project_archive; // § 35.2
pub mod registries; // WP8 (CRUD), WP5 (for_scan)
pub mod scans; // WP5
pub mod schedules; // WP8
pub mod settings; // WP8
pub mod tasks; // WP5
pub mod threat_models; // WP7
pub mod verdict_cache; // WP7

use api_types::{GlobalRole, Locale, MemberLevel};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

/// A row before and after an update, for audit summaries with before/after values.
#[derive(Debug, Clone)]
pub struct Changed<T> {
    pub before: T,
    pub after: T,
}

/// Escapes `%`, `_` and `\` so `s` matches literally inside a `LIKE … ESCAPE '\'` pattern.
pub fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `%<escaped s>%` for case-insensitive substring search with `ILIKE … ESCAPE '\'`.
pub fn contains_pattern(s: &str) -> String {
    format!("%{}%", like_escape(s))
}

/// `OFFSET` for 1-based `page` and `per_page` (callers pass values from [`clamp_page`]).
pub fn offset(page: u32, per_page: u32) -> i64 {
    i64::from(page.max(1) - 1) * i64::from(per_page)
}

pub fn role_to_db(r: GlobalRole) -> &'static str {
    match r {
        GlobalRole::Admin => "admin",
        GlobalRole::User => "user",
    }
}

pub fn role_from_db(s: &str) -> AppResult<GlobalRole> {
    match s {
        "admin" => Ok(GlobalRole::Admin),
        "user" => Ok(GlobalRole::User),
        other => Err(AppError::Internal(format!(
            "unknown role {other:?} in database"
        ))),
    }
}

pub fn level_to_db(l: MemberLevel) -> &'static str {
    match l {
        MemberLevel::Reader => "reader",
        MemberLevel::Resolver => "resolver",
    }
}

pub fn level_from_db(s: &str) -> AppResult<MemberLevel> {
    match s {
        "reader" => Ok(MemberLevel::Reader),
        "resolver" => Ok(MemberLevel::Resolver),
        other => Err(AppError::Internal(format!(
            "unknown member level {other:?} in database"
        ))),
    }
}

/// Unknown locales in the database fall back to English rather than failing.
pub fn locale_from_db(s: &str) -> Locale {
    Locale::parse(s).unwrap_or_default()
}

/// Clamps offset pagination parameters: page >= 1, 1 <= per_page <= 200.
pub fn clamp_page(page: Option<u32>, per_page: Option<u32>) -> (u32, u32) {
    (
        page.unwrap_or(1).max(1),
        per_page.unwrap_or(50).clamp(1, 200),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns_are_escaped() {
        assert_eq!(like_escape("a_b%c\\d"), "a\\_b\\%c\\\\d");
        assert_eq!(contains_pattern("x_"), "%x\\_%");
    }

    #[test]
    fn paging_helpers() {
        assert_eq!(clamp_page(None, None), (1, 50));
        assert_eq!(clamp_page(Some(0), Some(1000)), (1, 200));
        assert_eq!(offset(1, 50), 0);
        assert_eq!(offset(3, 20), 40);
    }
}

/// An entity that belongs to exactly one project, for the access guard of operations addressed
/// by the entity's id (`scans.get {id}` -> the scan's project -> `rbac::require_project`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectOf {
    Scan,
    Finding,
    Schedule,
    /// A private package registry (ADR 0038 D9).
    Registry,
    ThreatModelVersion,
    ChangeRequest,
    /// A severity override request (through its finding).
    SeverityOverride,
}

impl ProjectOf {
    fn sql(self) -> &'static str {
        match self {
            Self::Scan => "SELECT project_id FROM scans WHERE id = $1",
            Self::Finding => "SELECT project_id FROM findings WHERE id = $1",
            Self::Schedule => "SELECT project_id FROM scan_schedules WHERE id = $1",
            Self::Registry => "SELECT project_id FROM project_registries WHERE id = $1",
            Self::ThreatModelVersion => {
                "SELECT project_id FROM threat_model_versions WHERE id = $1"
            }
            Self::ChangeRequest => {
                "SELECT project_id FROM threat_model_change_requests WHERE id = $1"
            }
            Self::SeverityOverride => {
                "SELECT f.project_id FROM severity_override_requests r \
                 JOIN findings f ON f.id = r.finding_id WHERE r.id = $1"
            }
        }
    }
}

/// The project `id` (an entity of `kind`) belongs to; `not_found` when there is no such entity.
/// The caller then applies `rbac::require_project`, which answers `not_found` to non-members, so
/// the two cases are indistinguishable from outside.
pub async fn project_of(pool: &PgPool, kind: ProjectOf, id: Uuid) -> AppResult<Uuid> {
    sqlx::query_scalar(kind.sql())
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(AppError::not_found)
}

/// The project of finding `#number` in `project_id` (that is, `project_id`), or `not_found`.
pub async fn finding_project_by_number(
    pool: &PgPool,
    project_id: Uuid,
    number: i32,
) -> AppResult<Uuid> {
    sqlx::query_scalar("SELECT project_id FROM findings WHERE project_id = $1 AND number = $2")
        .bind(project_id)
        .bind(number)
        .fetch_optional(pool)
        .await?
        .ok_or_else(AppError::not_found)
}
