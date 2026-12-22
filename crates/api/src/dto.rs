//! Conversions from repository rows / auth types to `api_types` DTOs.

use api_types::auth::{LoginResponse, SessionState};
use api_types::github::{
    CredentialCheckStatus, CredentialProjectAccess, GithubCredential, GithubCredentialRef,
};
use api_types::me::{AuthSource, CurrentUser, MeResponse, SessionInfo};
use api_types::members::ProjectMember;
use api_types::projects::{
    Project, RepoAccess, RepoAccessAdminDetail, RepoAccessReason, RepoAccessState,
};
use api_types::users::User;
use api_types::{ProjectAccess, UserRef};
use app_core::AppResult;
use app_core::repo::github_credentials::GithubCredentialView;
use app_core::repo::members::MemberRow;
use app_core::repo::projects::ProjectView;
use app_core::repo::users::{UserRow, UserWithCredentials};
use app_core::repo::{level_from_db, locale_from_db, role_from_db};
use app_core::repo_access;
use auth::Session;
use time::OffsetDateTime;

pub fn auth_source(s: &str) -> AuthSource {
    if s == "oidc" {
        AuthSource::Oidc
    } else {
        AuthSource::Local
    }
}

pub fn user(u: &UserWithCredentials) -> AppResult<User> {
    let r = &u.user;
    Ok(User {
        id: r.id,
        username: r.username.clone(),
        display_name: r.display_name.clone(),
        email: r.email.clone(),
        role: role_from_db(&r.role)?,
        locale: locale_from_db(&r.locale),
        auth_source: auth_source(&r.auth_source),
        is_bootstrap_admin: r.is_bootstrap_admin,
        disabled: r.disabled_at.is_some(),
        locked_until: r
            .locked_until_any()
            .filter(|t| *t > OffsetDateTime::now_utc()),
        password_change_required: r.password_change_required,
        totp_enabled: u.totp_enabled,
        passkey_count: u.passkey_count,
        last_login_at: r.last_login_at,
        created_at: r.created_at,
        updated_at: r.updated_at,
    })
}

pub fn user_ref(r: &UserRow) -> UserRef {
    UserRef {
        id: r.id,
        username: r.username.clone(),
        display_name: r.display_name.clone(),
    }
}

pub fn session_info(s: &Session) -> SessionInfo {
    SessionInfo {
        id: s.id,
        state: s.state,
        auth_methods: s.auth_methods.clone(),
        created_at: s.created_at,
        expires_at: s.expires_at,
    }
}

pub fn me(u: &UserWithCredentials, s: &Session) -> AppResult<MeResponse> {
    let r = &u.user;
    Ok(MeResponse {
        user: CurrentUser {
            id: r.id,
            username: r.username.clone(),
            display_name: r.display_name.clone(),
            email: r.email.clone(),
            role: role_from_db(&r.role)?,
            locale: locale_from_db(&r.locale),
            auth_source: auth_source(&r.auth_source),
            is_bootstrap_admin: r.is_bootstrap_admin,
            totp_enabled: u.totp_enabled,
            passkey_count: u.passkey_count,
            recovery_codes_remaining: u.recovery_codes_remaining,
            password_change_required: r.password_change_required,
        },
        session: session_info(s),
    })
}

/// Builds the login step response; `me` is included only for full sessions.
pub fn login_response(
    s: &Session,
    methods: Vec<api_types::auth::SecondFactorMethod>,
    me: Option<MeResponse>,
) -> LoginResponse {
    LoginResponse {
        status: s.state,
        second_factor_methods: if s.state == SessionState::PendingSecondFactor {
            methods
        } else {
            Vec::new()
        },
        me: if s.state == SessionState::Full {
            me
        } else {
            None
        },
    }
}

pub fn project(v: &ProjectView, access: ProjectAccess) -> Project {
    let p = &v.project;
    let github_credential = if access == ProjectAccess::Admin {
        p.github_credential_id.map(|id| GithubCredentialRef {
            id,
            name: v.github_credential_name.clone().unwrap_or_default(),
        })
    } else {
        None
    };
    Project {
        id: p.id,
        slug: p.slug.clone(),
        name: p.name.clone(),
        description: p.description.clone(),
        repo_url: p.repo_url.clone(),
        default_branch: p.default_branch.clone(),
        stage_url: p.stage_url.clone(),
        output_language: p.output_language.clone(),
        github_credential,
        repo_visibility: p.visibility(),
        repo_visibility_checked_at: p.repo_visibility_checked_at,
        scan_ready: p.scan_ready(),
        repo_access: repo_access(v, access),
        my_access: access,
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

/// The access check view of § 35.1: `null` without a credential (or for a benchmark project);
/// state, reason and times for every member; the credential, HTTP status and token expiry for
/// instance admins only (ADR 0052).
fn repo_access(v: &ProjectView, access: ProjectAccess) -> Option<RepoAccess> {
    let p = &v.project;
    let credential_id = p.github_credential_id?;
    if p.source_kind != "github" {
        return None;
    }
    let admin = (access == ProjectAccess::Admin).then(|| {
        let expiry = repo_access::effective_expiry(
            v.credential_expires_at,
            v.credential_reported_expires_at,
        );
        RepoAccessAdminDetail {
            credential: GithubCredentialRef {
                id: credential_id,
                name: v.github_credential_name.clone().unwrap_or_default(),
            },
            http_status: p
                .repo_access_http_status
                .and_then(|s| u16::try_from(s).ok()),
            token_expires_at: expiry,
            expiry_warning: repo_access::expiry_warning(expiry, OffsetDateTime::now_utc()),
        }
    });
    Some(RepoAccess {
        state: p.access_state(),
        reason: p.access_reason(),
        checked_at: p.repo_access_checked_at,
        may_check: access >= ProjectAccess::Resolver,
        next_manual_check_at: v.next_manual_check_at,
        admin,
    })
}

pub fn member(m: &MemberRow) -> AppResult<ProjectMember> {
    Ok(ProjectMember {
        user: UserRef {
            id: m.user_id,
            username: m.username.clone(),
            display_name: m.display_name.clone(),
        },
        level: level_from_db(&m.level)?,
        added_by: m.added_by.map(|id| UserRef {
            id,
            username: m.added_by_username.clone().unwrap_or_default(),
            display_name: m.added_by_display_name.clone().unwrap_or_default(),
        }),
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

pub fn check_status(s: &str) -> CredentialCheckStatus {
    match s {
        "ok" => CredentialCheckStatus::Ok,
        "insufficient_permissions" => CredentialCheckStatus::InsufficientPermissions,
        "invalid" => CredentialCheckStatus::Invalid,
        "expired" => CredentialCheckStatus::Expired,
        _ => CredentialCheckStatus::Unchecked,
    }
}

pub fn github_credential(v: &GithubCredentialView) -> GithubCredential {
    let r = &v.row;
    let expiry = repo_access::effective_expiry(r.expires_at, r.reported_expires_at);
    GithubCredential {
        id: r.id,
        name: r.name.clone(),
        description: r.description.clone(),
        token_hint: r.token_hint.clone(),
        expires_at: r.expires_at,
        reported_expires_at: r.reported_expires_at,
        expiry_warning: repo_access::expiry_warning(expiry, OffsetDateTime::now_utc()),
        check_status: check_status(&r.check_status),
        last_checked_at: r.last_checked_at,
        project_count: v.project_count,
        failing_projects: v
            .failing_projects
            .iter()
            .map(|f| CredentialProjectAccess {
                project_id: f.project_id,
                project_name: f.project_name.clone(),
                state: RepoAccessState::parse(&f.state).unwrap_or(RepoAccessState::Unchecked),
                reason: f.reason.as_deref().and_then(RepoAccessReason::parse),
                checked_at: f.checked_at,
            })
            .collect(),
        created_by: r.created_by.map(|id| UserRef {
            id,
            username: v.created_by_username.clone().unwrap_or_default(),
            display_name: v.created_by_display_name.clone().unwrap_or_default(),
        }),
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}
