use api_types::config::PublicConfig;
use api_types::{Locale, ws};
use axum::Json;
use axum::extract::State;

use crate::state::AppState;

/// `GET /api/v1/config` — public, exempt from the TLS check so the UI can explain an insecure
/// setup instead of failing silently (ADR 0025). Static per deployment; holds no secret.
pub async fn config(State(state): State<AppState>) -> Json<PublicConfig> {
    Json(PublicConfig {
        insecure_transport_allowed: state.config.allow_unsecure_web,
        supported_locales: Locale::ALL.to_vec(),
        ws_path: ws::WS_PATH.into(),
        ws_protocol: ws::PROTOCOL.into(),
        reauth_window_secs: api_types::auth::REAUTH_WINDOW_SECS,
        llm_localhost_is_docker_host: state.config.llm_localhost_is_docker_host,
    })
}
