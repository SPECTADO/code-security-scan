//! Projects. Admins create and configure; members read according to their level.

use serde::{Deserialize, Serialize};

use crate::github::GithubCredentialRef;
use crate::{OutputLanguage, ProjectAccess, Timestamp};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Project {
    pub id: uuid::Uuid,
    /// URL-friendly unique identifier, immutable after creation.
    pub slug: String,
    pub name: String,
    pub description: String,
    /// `https://github.com/<owner>/<repo>` (no credentials, no `.git` required).
    pub repo_url: String,
    pub default_branch: String,
    /// Stage environment base URL. Live testing stays off until stage 4 adds explicit
    /// authorisation; stage 1 only stores it.
    pub stage_url: Option<String>,
    pub output_language: OutputLanguage,
    /// Visible to admins only; `null` for non-admins even when set.
    pub github_credential: Option<GithubCredentialRef>,
    /// The caller's effective access.
    pub my_access: ProjectAccess,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: Timestamp,
}

/// `GET /projects` query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectListQuery {
    /// Case-insensitive substring of name or slug.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// `POST /projects` (admin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    pub name: String,
    /// Derived from `name` when absent. `^[a-z0-9][a-z0-9-]{0,62}$`.
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub repo_url: String,
    /// Default `"main"`.
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub stage_url: Option<String>,
    /// Default `"en"`.
    #[serde(default)]
    pub output_language: Option<OutputLanguage>,
    #[serde(default)]
    pub github_credential_id: Option<uuid::Uuid>,
}

/// `PATCH /projects/{id}` (admin). Absent fields stay unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProjectRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    /// `null` clears it.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub stage_url: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_language: Option<OutputLanguage>,
    /// `null` unassigns the credential.
    #[serde(
        default,
        with = "crate::double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub github_credential_id: Option<Option<uuid::Uuid>>,
}

/// `projects.update` (WebSocket): the project id plus the unchanged PATCH body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProjectParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub patch: UpdateProjectRequest,
}
