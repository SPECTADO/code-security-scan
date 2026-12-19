//! Passkey (WebAuthn) management for the current user. The login ceremonies live in
//! [`crate::auth`].

use serde::{Deserialize, Serialize};

use crate::Timestamp;

/// A registered passkey (public metadata only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Passkey {
    pub id: uuid::Uuid,
    pub name: String,
    /// Whether the authenticator reports the credential as synced/backed up.
    pub backed_up: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<Timestamp>,
}

/// `POST /me/passkeys/register/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegisterStartRequest {
    /// User-chosen label, 1..=64 chars, e.g. "MacBook Touch ID".
    pub name: String,
}

/// `POST /me/passkeys/register/finish`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: uuid::Uuid,
    /// `RegisterPublicKeyCredential` JSON from the browser.
    pub credential: serde_json::Value,
}

/// `PATCH /me/passkeys/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenamePasskeyRequest {
    pub name: String,
}

/// `me.passkeys.rename` (WebSocket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenamePasskeyParams {
    pub id: uuid::Uuid,
    pub name: String,
}
