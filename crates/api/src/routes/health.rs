use api_types::HealthResponse;
use axum::Json;
use axum::extract::State;

use crate::state::AppState;

/// `GET /api/v1/health` — public liveness/readiness probe.
pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let database = app_core::db::ping(&state.pool).await;
    Json(HealthResponse {
        status: if database { "ok" } else { "degraded" }.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        database,
    })
}
