//! Manual repository access check (`docs/design/stage2.md` § 35.1, ADR 0052): an admin or a
//! resolver of the project queues the worker's check with the project's assigned GitHub token.
//! At most one accepted request a minute and ten an hour per project, counted in the database
//! under the project's row lock (every API replica enforces the same limit); beyond it
//! `too_many_requests` with the seconds until the next request is admitted. The token never
//! passes through the API here: the worker reads it.

use api_types::audit::actions;
use api_types::members::ProjectIdParams;
use api_types::projects::RepoAccessCheckAccepted;
use app_core::audit::{self, AuditEvent};
use app_core::{AppResult, RequestContext};

use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Methods of this module whose guards are final but whose body still answers
/// `501 not_implemented` (see `ws::methods::is_pending`; § 35.6). None: the method is built.
pub const PENDING: &[&str] = &[];

/// `projects.repo_access.check` (resolver: admin or resolver member; readers `forbidden`,
/// non-members `not_found`).
pub async fn check(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ProjectIdParams,
) -> AppResult<RepoAccessCheckAccepted> {
    who.require_full()?;
    rbac::require_project(state, who, p.project_id, Need::Resolve).await?;
    let mut tx = state.pool.begin().await?;
    let accepted =
        app_core::repo_access::request_manual_check(&mut tx, p.project_id, who.user.id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::PROJECT_REPO_ACCESS_CHECK)
            .target("project", p.project_id)
            .summary(serde_json::json!({
                "job_id": accepted.job_id,
                "already_queued": accepted.job_id.is_none(),
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(RepoAccessCheckAccepted {
        project_id: p.project_id,
        job_id: accepted.job_id,
        next_manual_check_at: accepted.next_manual_check_at,
    })
}
