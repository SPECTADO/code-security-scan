//! Append-only audit log (admin read only).

use serde::{Deserialize, Serialize};

use crate::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    /// Background jobs and the server itself.
    System,
    /// `scanctl` maintenance commands.
    Cli,
    /// Unauthenticated requests (e.g. failed logins).
    Anonymous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub kind: ActorKind,
    pub user_id: Option<uuid::Uuid>,
    /// Snapshot of the username (or attempted username) at the time of the event.
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
    pub actor: AuditActor,
    /// Dotted action name, see [`actions`].
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    /// `{"before": {...}, "after": {...}, ...}` — never contains secrets.
    pub summary: serde_json::Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

/// `GET /audit-log` query. Keyset pagination: pass the previous response's `next_before_id`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditListQuery {
    #[serde(default)]
    pub actor_id: Option<uuid::Uuid>,
    /// Exact action, or a prefix ending in `.` (e.g. `auth.`).
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<Timestamp>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub to: Option<Timestamp>,
    #[serde(default)]
    pub before_id: Option<i64>,
    /// Default 50, max 200.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditListResponse {
    /// Newest first.
    pub items: Vec<AuditEntry>,
    pub next_before_id: Option<i64>,
}

/// Canonical audit action names. The UI translates them; the backend must only use these.
pub mod actions {
    // auth
    pub const AUTH_LOGIN_PASSWORD: &str = "auth.login.password";
    pub const AUTH_LOGIN_TOTP: &str = "auth.login.totp";
    pub const AUTH_LOGIN_RECOVERY_CODE: &str = "auth.login.recovery_code";
    pub const AUTH_LOGIN_PASSKEY: &str = "auth.login.passkey";
    pub const AUTH_LOGIN_PASSWORDLESS: &str = "auth.login.passwordless";
    pub const AUTH_LOCKOUT: &str = "auth.lockout";
    pub const AUTH_LOGOUT: &str = "auth.logout";
    /// Step-up re-authentication (`/auth/reauth*`), success and failure; summary `{"method"}`.
    pub const AUTH_REAUTH: &str = "auth.reauth";
    pub const AUTH_SESSION_REVOKED: &str = "auth.session.revoked";
    pub const AUTH_PASSWORD_CHANGED: &str = "auth.password.changed";
    pub const AUTH_TOTP_ENROLLED: &str = "auth.totp.enrolled";
    pub const AUTH_TOTP_DISABLED: &str = "auth.totp.disabled";
    pub const AUTH_RECOVERY_CODES_REGENERATED: &str = "auth.recovery_codes.regenerated";
    pub const AUTH_PASSKEY_REGISTERED: &str = "auth.passkey.registered";
    pub const AUTH_PASSKEY_RENAMED: &str = "auth.passkey.renamed";
    pub const AUTH_PASSKEY_DELETED: &str = "auth.passkey.deleted";
    // setup
    pub const SETUP_TOKEN_ISSUED: &str = "setup.token.issued";
    pub const SETUP_COMPLETED: &str = "setup.completed";
    // users
    pub const USER_CREATED: &str = "user.created";
    pub const USER_UPDATED: &str = "user.updated";
    pub const USER_ROLE_CHANGED: &str = "user.role.changed";
    pub const USER_DISABLED: &str = "user.disabled";
    pub const USER_ENABLED: &str = "user.enabled";
    pub const USER_DELETED: &str = "user.deleted";
    pub const USER_PASSWORD_RESET: &str = "user.password.reset";
    pub const USER_MFA_RESET: &str = "user.mfa.reset";
    pub const USER_UNLOCKED: &str = "user.unlocked";
    pub const USER_PREFERENCES_UPDATED: &str = "user.preferences.updated";
    // projects & access
    pub const PROJECT_CREATED: &str = "project.created";
    pub const PROJECT_UPDATED: &str = "project.updated";
    pub const PROJECT_ARCHIVED: &str = "project.archived";
    pub const PROJECT_MEMBER_SET: &str = "project.member.set";
    pub const PROJECT_MEMBER_REMOVED: &str = "project.member.removed";
    // credentials
    pub const GITHUB_CREDENTIAL_CREATED: &str = "github_credential.created";
    pub const GITHUB_CREDENTIAL_UPDATED: &str = "github_credential.updated";
    pub const GITHUB_CREDENTIAL_TOKEN_REPLACED: &str = "github_credential.token_replaced";
    pub const GITHUB_CREDENTIAL_DELETED: &str = "github_credential.deleted";
    // maintenance
    pub const SECRETS_REENCRYPTED: &str = "secrets.reencrypted";
}
