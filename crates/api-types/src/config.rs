//! `GET /api/v1/config` — public deployment settings the UI needs before sign-in.

use serde::{Deserialize, Serialize};

use crate::Locale;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicConfig {
    /// `true` when `ALLOW_UNSECURE_WEB=true`: plain HTTP/ws is accepted and the UI must show a
    /// permanent warning bar.
    pub insecure_transport_allowed: bool,
    pub supported_locales: Vec<Locale>,
    /// Path of the WebSocket endpoint (`/api/v1/ws`).
    pub ws_path: String,
    /// Subprotocol to offer (`css.v1`).
    pub ws_protocol: String,
    /// Length of the step-up re-authentication window in seconds.
    pub reauth_window_secs: u64,
}
