//! Audit log (admin).

use api_types::audit::{AuditListQuery, AuditListResponse};
use app_core::{AppResult, RequestContext};

use crate::extract::Authenticated;
use crate::state::AppState;

/// `audit_log.list` (admin).
pub async fn list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    q: AuditListQuery,
) -> AppResult<AuditListResponse> {
    who.require_admin()?;
    app_core::audit::list(&state.pool, &q).await
}
