//! User administration (admin only).

use serde::{Deserialize, Serialize};

use crate::me::AuthSource;
use crate::{GlobalRole, Locale, Timestamp};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub id: uuid::Uuid,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub role: GlobalRole,
    pub locale: Locale,
    pub auth_source: AuthSource,
    pub is_bootstrap_admin: bool,
    pub disabled: bool,
    /// Set while the account is locked after repeated failed logins.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub locked_until: Option<Timestamp>,
    pub password_change_required: bool,
    pub totp_enabled: bool,
    pub passkey_count: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<Timestamp>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `GET /users` query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserListQuery {
    /// Case-insensitive substring of username, display name or email.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub role: Option<GlobalRole>,
    /// Include disabled accounts (default false). Deleted accounts are never listed.
    #[serde(default)]
    pub include_disabled: bool,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// `POST /users`. The account must change the initial password at first login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub role: GlobalRole,
    #[serde(default)]
    pub locale: Locale,
    pub initial_password: String,
}

/// `PATCH /users/{id}`. Absent fields stay unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `null` clears the e-mail.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub email: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<GlobalRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<Locale>,
    /// Disabling revokes all sessions of the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

/// `POST /users/{id}/reset-password`. Revokes the user's sessions and forces a change at next
/// login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResetPasswordRequest {
    pub new_password: String,
}

/// `users.update` (WebSocket): the target id plus the unchanged PATCH body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateUserParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub patch: UpdateUserRequest,
}

/// `users.reset_password` (WebSocket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResetPasswordParams {
    pub id: uuid::Uuid,
    pub new_password: String,
}
