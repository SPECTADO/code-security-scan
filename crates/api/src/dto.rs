//! Conversions from repository rows / auth types to `api_types` DTOs.

use api_types::auth::{LoginResponse, SessionState};
use api_types::github::{CredentialCheckStatus, GithubCredential, GithubCredentialRef};
use api_types::me::{AuthSource, CurrentUser, MeResponse, SessionInfo};
use api_types::members::ProjectMember;
use api_types::projects::Project;
use api_types::users::User;
use api_types::{ProjectAccess, UserRef};
use app_core::AppResult;
use app_core::repo::github_credentials::{EXPIRY_WARNING_DAYS, GithubCredentialView};
use app_core::repo::members::MemberRow;
use app_core::repo::projects::ProjectView;
use app_core::repo::users::{UserRow, UserWithCredentials};
use app_core::repo::{level_from_db, locale_from_db, role_from_db};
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
        my_access: access,
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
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
    let warn_from = OffsetDateTime::now_utc() + time::Duration::days(EXPIRY_WARNING_DAYS);
    GithubCredential {
        id: r.id,
        name: r.name.clone(),
        description: r.description.clone(),
        token_hint: r.token_hint.clone(),
        expires_at: r.expires_at,
        expiry_warning: r.expires_at.is_some_and(|e| e <= warn_from),
        check_status: check_status(&r.check_status),
        last_checked_at: r.last_checked_at,
        project_count: v.project_count,
        created_by: r.created_by.map(|id| UserRef {
            id,
            username: v.created_by_username.clone().unwrap_or_default(),
            display_name: v.created_by_display_name.clone().unwrap_or_default(),
        }),
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}
