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

use api_types::{GlobalRole, Locale, MemberLevel};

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
