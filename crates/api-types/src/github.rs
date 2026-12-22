//! Named GitHub credentials (fine-grained personal access tokens). Admin only.
//! The token is write-only: it is accepted on create/update and never returned.

use serde::{Deserialize, Serialize};

use crate::projects::{RepoAccessReason, RepoAccessState};
use crate::{Timestamp, UserRef};

/// Result of the last permission check against GitHub (performed from stage 2 on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialCheckStatus {
    Unchecked,
    Ok,
    InsufficientPermissions,
    Invalid,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GithubCredential {
    pub id: uuid::Uuid,
    pub name: String,
    pub description: String,
    /// Last 4 characters of the token, for recognition only.
    pub token_hint: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<Timestamp>,
    /// The expiry GitHub reported for the token (`github-authentication-token-expiration`)
    /// at its last check (§ 35.1); `null` when GitHub reported none (a token without expiry, or
    /// not checked yet). It takes precedence over `expires_at` for `expiry_warning`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub reported_expires_at: Option<Timestamp>,
    /// `true` when the effective expiry (`reported_expires_at`, else `expires_at`) is within the
    /// warning window (14 days) or past.
    pub expiry_warning: bool,
    pub check_status: CredentialCheckStatus,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<Timestamp>,
    /// Number of projects using this credential.
    pub project_count: u32,
    /// Active projects using this credential whose repository access check fails
    /// (`token_invalid` or `repo_not_visible`), by project name (§ 35.1).
    pub failing_projects: Vec<CredentialProjectAccess>,
    pub created_by: Option<UserRef>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// A project where the credential's access check fails (admin view, § 35.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialProjectAccess {
    pub project_id: uuid::Uuid,
    pub project_name: String,
    pub state: RepoAccessState,
    pub reason: Option<RepoAccessReason>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<Timestamp>,
}

/// Short reference embedded in [`crate::projects::Project`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCredentialRef {
    pub id: uuid::Uuid,
    pub name: String,
}

/// `POST /github-credentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGithubCredentialRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// The PAT. Write-only.
    pub token: String,
    /// Token expiry as configured on GitHub (stage 2 reads it from GitHub automatically).
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<Timestamp>,
}

/// `PATCH /github-credentials/{id}`. Absent fields stay unchanged; sending `token` replaces it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGithubCredentialRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// `null` clears the expiry.
    #[serde(
        default,
        with = "opt_opt_rfc3339",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<Timestamp>>,
}

/// `double_option` for RFC 3339 timestamps.
mod opt_opt_rfc3339 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::Timestamp;

    #[derive(serde::Serialize, Deserialize)]
    #[serde(transparent)]
    struct W(#[serde(with = "time::serde::rfc3339::option")] Option<Timestamp>);

    pub fn serialize<S: Serializer>(
        v: &Option<Option<Timestamp>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(inner) => serde::Serialize::serialize(&W(*inner), s),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<Timestamp>>, D::Error> {
        W::deserialize(d).map(|w| Some(w.0))
    }
}

/// `github_credentials.update` (WebSocket): the credential id plus the unchanged PATCH body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGithubCredentialParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub patch: UpdateGithubCredentialRequest,
}
