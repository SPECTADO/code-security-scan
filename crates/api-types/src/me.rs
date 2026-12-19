//! The current user: profile, preferences, password, TOTP, recovery codes, own sessions.

use serde::{Deserialize, Serialize};

use crate::auth::{AuthMethod, SessionState};
use crate::{GlobalRole, Locale, Timestamp};

/// Where the account's identity comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthSource {
    Local,
    /// Reserved for stage 4.
    Oidc,
}

/// `GET /me` — works for pending sessions too, so the UI can route to the right step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeResponse {
    pub user: CurrentUser,
    pub session: SessionInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CurrentUser {
    pub id: uuid::Uuid,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: GlobalRole,
    pub locale: Locale,
    pub auth_source: AuthSource,
    /// The main admin created at setup. Always local, always with TOTP.
    pub is_bootstrap_admin: bool,
    pub totp_enabled: bool,
    pub passkey_count: u32,
    pub recovery_codes_remaining: u32,
    pub password_change_required: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: uuid::Uuid,
    pub state: SessionState,
    pub auth_methods: Vec<AuthMethod>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    /// Absolute expiry; idle expiry may end the session earlier.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: Timestamp,
}

/// `PATCH /me`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateMeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<Locale>,
}

/// `POST /me/password`. Other sessions of the user are revoked on success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// `POST /me/totp/enrol` — starts (or restarts) an unconfirmed enrolment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrolStartResponse {
    /// Base32 secret for manual entry.
    pub secret_base32: String,
    /// `otpauth://totp/...` URI; the UI renders it as a QR code locally.
    pub otpauth_uri: String,
    pub issuer: String,
    pub account_name: String,
    pub digits: u8,
    pub period_seconds: u32,
    /// Always `"SHA1"` for authenticator compatibility.
    pub algorithm: String,
}

/// `POST /me/totp/verify` — confirms the enrolment with a first code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpVerifyRequest {
    pub code: String,
}

/// Response to `POST /me/totp/verify`. Recovery codes are shown exactly once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TotpVerifyResponse {
    pub recovery_codes: Vec<String>,
    /// The session after enrolment (upgraded to `full` when it was `pending_totp_enrolment`).
    pub login: crate::auth::LoginResponse,
}

/// `GET /me/recovery-codes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryCodesStatus {
    pub remaining: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub generated_at: Option<Timestamp>,
}

/// `POST /me/recovery-codes/regenerate` — invalidates all previous codes. Shown exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCodesResponse {
    pub codes: Vec<String>,
}

/// `GET /me/sessions` item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: uuid::Uuid,
    /// `true` for the session making the request.
    pub current: bool,
    pub state: SessionState,
    pub auth_methods: Vec<AuthMethod>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: Timestamp,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}
