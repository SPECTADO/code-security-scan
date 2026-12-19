//! One typed function per stage-1 endpoint (`docs/api/stage1.md`), using the DTOs of
//! `crates/api-types`. Page authors call these; they never build URLs by hand.
//!
//! Login-flow calls use [`SessionHandling::Local`]: their `401`s are the user's typing errors,
//! not a lost session. Everything else uses the global session handling of [`super::request`].
//! Sensitive (`+reauth`) calls should be wrapped in [`crate::ui::reauth::with_reauth`].

use api_types::audit::{AuditListQuery, AuditListResponse};
use api_types::auth::{
    LoginResponse, PasskeyChallengeResponse, PasskeyFinishRequest, PasswordLoginRequest,
    ReauthRequest, ReauthResponse, RecoveryCodeLoginRequest, TotpLoginRequest,
};
use api_types::github::{
    CreateGithubCredentialRequest, GithubCredential, UpdateGithubCredentialRequest,
};
use api_types::me::{
    ChangePasswordRequest, MeResponse, RecoveryCodesResponse, RecoveryCodesStatus, SessionSummary,
    TotpEnrolStartResponse, TotpVerifyRequest, TotpVerifyResponse, UpdateMeRequest,
};
use api_types::members::{ProjectMember, PutMemberRequest};
use api_types::passkeys::{
    Passkey, PasskeyRegisterFinishRequest, PasskeyRegisterStartRequest, RenamePasskeyRequest,
};
use api_types::projects::{CreateProjectRequest, Project, ProjectListQuery, UpdateProjectRequest};
use api_types::setup::{SetupRequest, SetupStatusResponse};
use api_types::users::{
    AdminResetPasswordRequest, CreateUserRequest, UpdateUserRequest, User, UserListQuery,
};
use api_types::{GlobalRole, HealthResponse, OkResponse, Page};
use uuid::Uuid;

use super::{ApiError, Method, SessionHandling, get, query, request, send, send_empty};
use crate::app::AppCtx;

type R<T> = Result<T, ApiError>;

async fn local<B: serde::Serialize, T: serde::de::DeserializeOwned>(
    ctx: AppCtx,
    method: Method,
    path: &str,
    body: Option<&B>,
) -> R<T> {
    let json = match body {
        Some(b) => Some(serde_json::to_string(b).map_err(|e| ApiError::Unexpected {
            status: 0,
            detail: format!("cannot encode request: {e}"),
        })?),
        None => None,
    };
    request(ctx, method, path, json, SessionHandling::Local).await
}

const NO_BODY: Option<&()> = None;

// --- health / setup ---------------------------------------------------------------------------

pub async fn health(ctx: AppCtx) -> R<HealthResponse> {
    local(ctx, Method::Get, "/health", NO_BODY).await
}

pub async fn setup_status(ctx: AppCtx) -> R<SetupStatusResponse> {
    local(ctx, Method::Get, "/setup/status", NO_BODY).await
}

pub async fn setup(ctx: AppCtx, body: &SetupRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/setup", Some(body)).await
}

// --- login --------------------------------------------------------------------------------------

pub async fn login_password(ctx: AppCtx, body: &PasswordLoginRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/auth/login", Some(body)).await
}

pub async fn login_totp(ctx: AppCtx, body: &TotpLoginRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/auth/login/totp", Some(body)).await
}

pub async fn login_recovery_code(ctx: AppCtx, body: &RecoveryCodeLoginRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/auth/login/recovery-code", Some(body)).await
}

pub async fn login_passkey_start(ctx: AppCtx) -> R<PasskeyChallengeResponse> {
    local(ctx, Method::Post, "/auth/login/passkey/start", NO_BODY).await
}

pub async fn login_passkey_finish(ctx: AppCtx, body: &PasskeyFinishRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/auth/login/passkey/finish", Some(body)).await
}

pub async fn passwordless_start(ctx: AppCtx) -> R<PasskeyChallengeResponse> {
    local(ctx, Method::Post, "/auth/passkey/start", NO_BODY).await
}

pub async fn passwordless_finish(ctx: AppCtx, body: &PasskeyFinishRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/auth/passkey/finish", Some(body)).await
}

pub async fn logout(ctx: AppCtx) -> R<OkResponse> {
    local(ctx, Method::Post, "/auth/logout", NO_BODY).await
}

// --- step-up re-authentication ------------------------------------------------------------------

pub async fn reauth(ctx: AppCtx, body: &ReauthRequest) -> R<ReauthResponse> {
    local(ctx, Method::Post, "/auth/reauth", Some(body)).await
}

pub async fn reauth_passkey_start(ctx: AppCtx) -> R<PasskeyChallengeResponse> {
    local(ctx, Method::Post, "/auth/reauth/passkey/start", NO_BODY).await
}

pub async fn reauth_passkey_finish(ctx: AppCtx, body: &PasskeyFinishRequest) -> R<ReauthResponse> {
    local(ctx, Method::Post, "/auth/reauth/passkey/finish", Some(body)).await
}

// --- current user -------------------------------------------------------------------------------

/// `GET /me` without global handling (the caller decides what a `401` means).
pub async fn me_local(ctx: AppCtx) -> R<MeResponse> {
    local(ctx, Method::Get, "/me", NO_BODY).await
}

pub async fn me(ctx: AppCtx) -> R<MeResponse> {
    get(ctx, "/me").await
}

pub async fn update_me(ctx: AppCtx, body: &UpdateMeRequest) -> R<MeResponse> {
    send(ctx, Method::Patch, "/me", body).await
}

/// `POST /me/password` — also the forced password change step (`pending_password_change`).
pub async fn change_password(ctx: AppCtx, body: &ChangePasswordRequest) -> R<LoginResponse> {
    local(ctx, Method::Post, "/me/password", Some(body)).await
}

pub async fn totp_enrol(ctx: AppCtx) -> R<TotpEnrolStartResponse> {
    local(ctx, Method::Post, "/me/totp/enrol", NO_BODY).await
}

pub async fn totp_verify(ctx: AppCtx, body: &TotpVerifyRequest) -> R<TotpVerifyResponse> {
    local(ctx, Method::Post, "/me/totp/verify", Some(body)).await
}

/// `user+reauth`.
pub async fn totp_disable(ctx: AppCtx) -> R<OkResponse> {
    send_empty(ctx, Method::Post, "/me/totp/disable").await
}

pub async fn recovery_codes_status(ctx: AppCtx) -> R<RecoveryCodesStatus> {
    get(ctx, "/me/recovery-codes").await
}

/// `user+reauth`.
pub async fn recovery_codes_regenerate(ctx: AppCtx) -> R<RecoveryCodesResponse> {
    send_empty(ctx, Method::Post, "/me/recovery-codes/regenerate").await
}

pub async fn my_sessions(ctx: AppCtx) -> R<Vec<SessionSummary>> {
    get(ctx, "/me/sessions").await
}

pub async fn revoke_my_session(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Delete, &format!("/me/sessions/{id}")).await
}

// --- own passkeys -------------------------------------------------------------------------------

pub async fn my_passkeys(ctx: AppCtx) -> R<Vec<Passkey>> {
    get(ctx, "/me/passkeys").await
}

/// `user+reauth`. Feed `options` to [`crate::web::webauthn::create_credential`].
pub async fn passkey_register_start(
    ctx: AppCtx,
    body: &PasskeyRegisterStartRequest,
) -> R<PasskeyChallengeResponse> {
    send(ctx, Method::Post, "/me/passkeys/register/start", body).await
}

pub async fn passkey_register_finish(
    ctx: AppCtx,
    body: &PasskeyRegisterFinishRequest,
) -> R<Passkey> {
    send(ctx, Method::Post, "/me/passkeys/register/finish", body).await
}

/// `user+reauth`.
pub async fn rename_passkey(ctx: AppCtx, id: Uuid, body: &RenamePasskeyRequest) -> R<Passkey> {
    send(ctx, Method::Patch, &format!("/me/passkeys/{id}"), body).await
}

/// `user+reauth`.
pub async fn delete_passkey(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Delete, &format!("/me/passkeys/{id}")).await
}

// --- users (admin) ------------------------------------------------------------------------------

pub async fn list_users(ctx: AppCtx, q: &UserListQuery) -> R<Page<User>> {
    let qs = query(&[
        ("q", q.q.clone().filter(|s| !s.is_empty())),
        (
            "role",
            q.role.map(|r| match r {
                GlobalRole::Admin => "admin".to_owned(),
                GlobalRole::User => "user".to_owned(),
            }),
        ),
        (
            "include_disabled",
            q.include_disabled.then(|| "true".to_owned()),
        ),
        ("page", q.page.map(|p| p.to_string())),
        ("per_page", q.per_page.map(|p| p.to_string())),
    ]);
    get(ctx, &format!("/users{qs}")).await
}

/// `admin, +reauth if role = admin`.
pub async fn create_user(ctx: AppCtx, body: &CreateUserRequest) -> R<User> {
    send(ctx, Method::Post, "/users", body).await
}

pub async fn get_user(ctx: AppCtx, id: Uuid) -> R<User> {
    get(ctx, &format!("/users/{id}")).await
}

/// `admin, +reauth if the role changes or an admin is disabled`.
pub async fn update_user(ctx: AppCtx, id: Uuid, body: &UpdateUserRequest) -> R<User> {
    send(ctx, Method::Patch, &format!("/users/{id}"), body).await
}

/// `admin, +reauth if the target is an admin`.
pub async fn delete_user(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Delete, &format!("/users/{id}")).await
}

/// `admin+reauth`.
pub async fn reset_user_password(
    ctx: AppCtx,
    id: Uuid,
    body: &AdminResetPasswordRequest,
) -> R<OkResponse> {
    send(
        ctx,
        Method::Post,
        &format!("/users/{id}/reset-password"),
        body,
    )
    .await
}

/// `admin+reauth`.
pub async fn reset_user_mfa(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Post, &format!("/users/{id}/reset-mfa")).await
}

pub async fn unlock_user(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Post, &format!("/users/{id}/unlock")).await
}

// --- projects -----------------------------------------------------------------------------------

pub async fn list_projects(ctx: AppCtx, q: &ProjectListQuery) -> R<Page<Project>> {
    let qs = query(&[
        ("q", q.q.clone().filter(|s| !s.is_empty())),
        ("page", q.page.map(|p| p.to_string())),
        ("per_page", q.per_page.map(|p| p.to_string())),
    ]);
    get(ctx, &format!("/projects{qs}")).await
}

pub async fn create_project(ctx: AppCtx, body: &CreateProjectRequest) -> R<Project> {
    send(ctx, Method::Post, "/projects", body).await
}

pub async fn get_project(ctx: AppCtx, id: Uuid) -> R<Project> {
    get(ctx, &format!("/projects/{id}")).await
}

pub async fn update_project(ctx: AppCtx, id: Uuid, body: &UpdateProjectRequest) -> R<Project> {
    send(ctx, Method::Patch, &format!("/projects/{id}"), body).await
}

/// Archives the project (soft delete).
pub async fn archive_project(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Delete, &format!("/projects/{id}")).await
}

pub async fn list_members(ctx: AppCtx, project: Uuid) -> R<Vec<ProjectMember>> {
    get(ctx, &format!("/projects/{project}/members")).await
}

pub async fn put_member(
    ctx: AppCtx,
    project: Uuid,
    user: Uuid,
    body: &PutMemberRequest,
) -> R<ProjectMember> {
    send(
        ctx,
        Method::Put,
        &format!("/projects/{project}/members/{user}"),
        body,
    )
    .await
}

pub async fn remove_member(ctx: AppCtx, project: Uuid, user: Uuid) -> R<OkResponse> {
    send_empty(
        ctx,
        Method::Delete,
        &format!("/projects/{project}/members/{user}"),
    )
    .await
}

// --- GitHub credentials (admin) -----------------------------------------------------------------

pub async fn list_github_credentials(ctx: AppCtx) -> R<Vec<GithubCredential>> {
    get(ctx, "/github-credentials").await
}

/// `admin+reauth`.
pub async fn create_github_credential(
    ctx: AppCtx,
    body: &CreateGithubCredentialRequest,
) -> R<GithubCredential> {
    send(ctx, Method::Post, "/github-credentials", body).await
}

pub async fn get_github_credential(ctx: AppCtx, id: Uuid) -> R<GithubCredential> {
    get(ctx, &format!("/github-credentials/{id}")).await
}

/// `admin, +reauth if token is sent`.
pub async fn update_github_credential(
    ctx: AppCtx,
    id: Uuid,
    body: &UpdateGithubCredentialRequest,
) -> R<GithubCredential> {
    send(
        ctx,
        Method::Patch,
        &format!("/github-credentials/{id}"),
        body,
    )
    .await
}

/// `admin+reauth`.
pub async fn delete_github_credential(ctx: AppCtx, id: Uuid) -> R<OkResponse> {
    send_empty(ctx, Method::Delete, &format!("/github-credentials/{id}")).await
}

// --- audit log (admin) --------------------------------------------------------------------------

pub async fn audit_log(ctx: AppCtx, q: &AuditListQuery) -> R<AuditListResponse> {
    let fmt = |t: &api_types::Timestamp| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    };
    let qs = query(&[
        ("actor_id", q.actor_id.map(|u| u.to_string())),
        ("action", q.action.clone().filter(|s| !s.is_empty())),
        (
            "target_type",
            q.target_type.clone().filter(|s| !s.is_empty()),
        ),
        ("target_id", q.target_id.clone().filter(|s| !s.is_empty())),
        ("from", q.from.as_ref().and_then(fmt)),
        ("to", q.to.as_ref().and_then(fmt)),
        ("before_id", q.before_id.map(|i| i.to_string())),
        ("limit", q.limit.map(|l| l.to_string())),
    ]);
    get(ctx, &format!("/audit-log{qs}")).await
}
