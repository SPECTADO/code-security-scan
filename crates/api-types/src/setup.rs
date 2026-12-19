//! First-run setup: creating the main (bootstrap) admin through the web UI with a one-time
//! setup token issued by `scanctl setup-token`. The CLI command `scanctl bootstrap-admin` is the
//! alternative that does not involve the web UI at all.

use serde::{Deserialize, Serialize};

use crate::Locale;

/// `GET /setup/status` (public).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStatusResponse {
    /// `true` once an admin account exists; `POST /setup` then always fails.
    pub initialized: bool,
    /// UI languages the server supports.
    pub supported_locales: Vec<Locale>,
}

/// `POST /setup` (public, needs a valid setup token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupRequest {
    pub setup_token: String,
    pub username: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub password: String,
    #[serde(default)]
    pub locale: Locale,
}
