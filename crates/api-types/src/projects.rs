//! Projects. Admins create and configure; members read according to their level.

use serde::{Deserialize, Serialize};

use crate::github::GithubCredentialRef;
use crate::{OutputLanguage, ProjectAccess, Timestamp};

crate::wire_enum! {
    /// What an anonymous request to GitHub said about the repository (ADR 0039). The worker
    /// checks it on create, when `repo_url` or the credential changes and at every scan start.
    /// `unknown`: not checked yet, or GitHub could not be asked (no egress, unreachable, rate
    /// limited); `public`: anyone can clone it, a scan needs no GitHub credential;
    /// `private_or_missing`: GitHub refused an anonymous clone (private or nonexistent).
    pub enum RepoVisibility {
        Unknown => "unknown",
        Public => "public",
        PrivateOrMissing => "private_or_missing",
    }
}

crate::wire_enum! {
    /// What the worker's request with the project's assigned GitHub token said about the
    /// repository (ADR 0052, `docs/design/stage2.md` § 35.1). `unchecked`: not asked yet since
    /// the repository, the credential or its token last changed; `ok`: the token sees the
    /// repository; `token_invalid`: GitHub refused the token (invalid, revoked or expired);
    /// `repo_not_visible`: the token is valid but does not see this repository (missing
    /// permission, waiting for the organisation's approval, or single sign-on not authorised);
    /// `rate_limited`: GitHub limited the requests; `unreachable`: GitHub could not be asked.
    /// Only `token_invalid` and `repo_not_visible` make the project not ready.
    pub enum RepoAccessState {
        Unchecked => "unchecked",
        Ok => "ok",
        TokenInvalid => "token_invalid",
        RepoNotVisible => "repo_not_visible",
        RateLimited => "rate_limited",
        Unreachable => "unreachable",
    }
}

crate::wire_enum! {
    /// The general reason of a failing [`RepoAccessState`], shown to every member (§ 35.1).
    /// `missing_permission_or_approval` (`repo_not_visible`): the token lacks access to the
    /// repository, or the organisation has not approved it yet; GitHub answers both the same
    /// way. `sso_required` (`repo_not_visible`): the organisation enforces single sign-on and
    /// the token is not authorised for it. `token_expired` (`token_invalid`): the token's known
    /// expiry date has passed.
    pub enum RepoAccessReason {
        MissingPermissionOrApproval => "missing_permission_or_approval",
        SsoRequired => "sso_required",
        TokenExpired => "token_expired",
    }
}

/// Details of the access check that only instance admins see (§ 35.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAccessAdminDetail {
    /// The credential the result is about (the project's assigned one).
    pub credential: GithubCredentialRef,
    /// GitHub's HTTP status of the last answer; `null` when GitHub could not be asked or the
    /// project was not checked yet.
    pub http_status: Option<u16>,
    /// The token's expiry: as GitHub reported it, else as the admin entered it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub token_expires_at: Option<Timestamp>,
    /// `token_expires_at` is within 14 days or past.
    pub expiry_warning: bool,
}

/// The result of the repository access check of a project with an assigned GitHub credential
/// (ADR 0052, § 35.1). Every member sees `state`, `reason` and `checked_at`; `admin` is set for
/// instance admins only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAccess {
    pub state: RepoAccessState,
    /// General reason of a failing state; `null` otherwise.
    pub reason: Option<RepoAccessReason>,
    /// When GitHub last answered (or could not be asked); `null` while `unchecked`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<Timestamp>,
    /// The caller may start a check by hand (`projects.repo_access.check`): admin or resolver.
    pub may_check: bool,
    /// Earliest time the per-project limits (1 a minute, 10 an hour) admit the next manual
    /// check; `null` when one is admitted now.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_manual_check_at: Option<Timestamp>,
    /// Instance admins only; `null` for members.
    pub admin: Option<RepoAccessAdminDetail>,
}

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
    /// Last anonymous visibility check of `repo_url` (ADR 0039).
    pub repo_visibility: RepoVisibility,
    /// When `repo_visibility` was last determined; `null` before the first check.
    #[serde(with = "time::serde::rfc3339::option")]
    pub repo_visibility_checked_at: Option<Timestamp>,
    /// A scan can start: a GitHub credential is assigned and its access check is not failing
    /// (`token_invalid`, `repo_not_visible`), **or** no credential is assigned and the
    /// repository was verified public (`unknown` without a credential is not ready; ADR 0039,
    /// ADR 0052). Visible to every member, unlike the credential itself.
    pub scan_ready: bool,
    /// The access check with the assigned credential (§ 35.1); `null` when no credential is
    /// assigned or the project reads a local benchmark directory.
    pub repo_access: Option<RepoAccess>,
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

/// `projects.archived.list` (admin): archived projects, newest archive first (§ 35.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedProjectListQuery {
    /// Case-insensitive substring of name or slug.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub per_page: Option<u32>,
}

/// One archived project in `projects.archived.list` (admin only, § 35.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchivedProject {
    pub id: uuid::Uuid,
    pub slug: String,
    pub name: String,
    pub repo_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub archived_at: Timestamp,
    /// Scans and findings that a permanent delete removes.
    pub scans: u64,
    pub findings: u64,
    /// Queued or running scans and profile runs: while any exists, `projects.delete` refuses
    /// (`validation_failed`, field `project`, `scan_active` / `profile_run_active`).
    pub active_scans: u64,
    pub active_profile_runs: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: Timestamp,
}

/// `projects.delete` (admin + step-up, § 35.2): deletes an **archived** project for good.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteProjectParams {
    pub id: uuid::Uuid,
    /// Must equal the project's name exactly (after trimming surrounding white space); else
    /// `validation_failed`, field `confirm_name`, reason `mismatch`.
    pub confirm_name: String,
}

/// `projects.delete` result: what was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDeleted {
    pub project_id: uuid::Uuid,
    pub scans: u64,
    pub findings: u64,
}

/// `projects.repo_access.check` result (§ 35.1): the check is queued; the result arrives with
/// `project.repo_access.updated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAccessCheckAccepted {
    pub project_id: uuid::Uuid,
    /// The queued job; `null` when a check of the project was already queued or running (the
    /// request still counts against the limits).
    pub job_id: Option<uuid::Uuid>,
    /// Earliest time the next manual check is admitted.
    #[serde(with = "time::serde::rfc3339")]
    pub next_manual_check_at: Timestamp,
}

/// `projects.update` (WebSocket): the project id plus the unchanged PATCH body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProjectParams {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub patch: UpdateProjectRequest,
}
