//! Project-level authorisation.
//!
//! Rules (ADR 0005):
//! - Global admins have implicit full access to every non-archived project.
//! - Other users see a project only through `project_members`; for non-members the project
//!   does not exist (`404 not_found`, never `403`).
//! - Members whose level is too low for an action get `403 forbidden`.
//! - Project configuration and membership changes are admin-only.
//!
//! Every handler under `/projects/{id}` must call [`require_project`] before touching data.

use api_types::{GlobalRole, MemberLevel, ProjectAccess};
use app_core::{AppError, AppResult};
use uuid::Uuid;

use crate::extract::Authenticated;
use crate::state::AppState;

/// What an action needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// View the project and its data.
    Read,
    /// Triage findings, comment, trigger rescans (stage 2+).
    Resolve,
    /// Change configuration or membership.
    Admin,
}

/// Pure decision function (unit-tested).
pub fn decide(
    role: GlobalRole,
    membership: Option<MemberLevel>,
    need: Need,
) -> AppResult<ProjectAccess> {
    if role == GlobalRole::Admin {
        return Ok(ProjectAccess::Admin);
    }
    let Some(level) = membership else {
        return Err(AppError::not_found());
    };
    match (need, level) {
        (Need::Admin, _) => Err(AppError::forbidden()),
        (Need::Resolve, MemberLevel::Reader) => Err(AppError::forbidden()),
        (_, MemberLevel::Reader) => Ok(ProjectAccess::Reader),
        (_, MemberLevel::Resolver) => Ok(ProjectAccess::Resolver),
    }
}

/// Loads what is needed and applies [`decide`]. Returns `not_found` for missing or archived
/// projects regardless of role.
pub async fn require_project(
    state: &AppState,
    who: &Authenticated,
    project_id: Uuid,
    need: Need,
) -> AppResult<ProjectAccess> {
    let membership = if who.role == GlobalRole::Admin {
        if app_core::repo::projects::find_active(&state.pool, project_id)
            .await?
            .is_none()
        {
            return Err(AppError::not_found());
        }
        None
    } else {
        app_core::repo::members::level_for(&state.pool, project_id, who.user.id).await?
    };
    decide(who.role, membership, need)
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::ErrorCode;

    fn code(r: AppResult<ProjectAccess>) -> Result<ProjectAccess, ErrorCode> {
        r.map_err(|e| e.code())
    }

    #[test]
    fn admin_has_full_access_everywhere() {
        for need in [Need::Read, Need::Resolve, Need::Admin] {
            assert_eq!(
                code(decide(GlobalRole::Admin, None, need)),
                Ok(ProjectAccess::Admin)
            );
        }
    }

    #[test]
    fn non_member_gets_not_found() {
        for need in [Need::Read, Need::Resolve, Need::Admin] {
            assert_eq!(
                code(decide(GlobalRole::User, None, need)),
                Err(ErrorCode::NotFound)
            );
        }
    }

    #[test]
    fn member_levels() {
        let r = Some(MemberLevel::Reader);
        let s = Some(MemberLevel::Resolver);
        assert_eq!(
            code(decide(GlobalRole::User, r, Need::Read)),
            Ok(ProjectAccess::Reader)
        );
        assert_eq!(
            code(decide(GlobalRole::User, r, Need::Resolve)),
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            code(decide(GlobalRole::User, s, Need::Resolve)),
            Ok(ProjectAccess::Resolver)
        );
        assert_eq!(
            code(decide(GlobalRole::User, s, Need::Admin)),
            Err(ErrorCode::Forbidden)
        );
    }
}
