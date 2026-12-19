use api_types::audit::{AuditListQuery, AuditListResponse};
use axum::Json;
use axum::extract::State;

use crate::error::ApiResult;
use crate::extract::{AdminSession, ApiQuery};
use crate::state::AppState;

/// `GET /audit-log` (admin).
pub async fn list(
    State(state): State<AppState>,
    AdminSession(_who): AdminSession,
    ApiQuery(q): ApiQuery<AuditListQuery>,
) -> ApiResult<Json<AuditListResponse>> {
    Ok(Json(app_core::audit::list(&state.pool, &q).await?))
}
