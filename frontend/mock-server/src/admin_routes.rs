//! Mock routes of the admin pages: users, project create/update, project members (write),
//! GitHub credentials and the audit log, plus one mock-only helper.
//!
//! This is a child module of `main.rs` and reuses its session, error and data helpers. The state
//! it adds on top of `Data` (disabled/locked flags, GitHub credentials, the audit trail, who added
//! a member) lives in [`Extra`], created on first use and seeded with a few accounts and 120
//! historic audit entries so paging and filters have something to show.
//!
//! Rules implemented like the contract (`docs/api/stage1.md`): admin checks (`403 forbidden`), the
//! step-up window (`403 reauthentication_required`, see `recent_reauth`), the bootstrap admin
//! protection, self-protection, `last_admin`, sessions revoked on disable/role change/reset,
//! promotion removing memberships, GitHub token write-only with a 4 character hint, `409 conflict`
//! when deleting a credential that a project uses, keyset paging of the audit log.
//!
//! The mock-only `POST /api/v1/__mock/expire-reauth` (ends the caller's re-authentication window
//! so the e2e tests can exercise the dialog, routed only with `--test-hooks`) lives in `account.rs`.
//! Not enforced here (the mock's login lives in `main.rs`): a disabled or locked account can
//! still sign in.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use api_types::{
    ErrorCode, GlobalRole, Locale, OkResponse, Page, ProjectAccess, UserRef,
    audit::{ActorKind, AuditActor, AuditEntry, AuditListResponse, AuditOutcome},
    github::{
        CreateGithubCredentialRequest, CredentialCheckStatus, GithubCredential,
        GithubCredentialRef, UpdateGithubCredentialRequest,
    },
    me::AuthSource,
    members::{ProjectMember, PutMemberRequest},
    projects::{CreateProjectRequest, Project, UpdateProjectRequest},
    users::{AdminResetPasswordRequest, CreateUserRequest, UpdateUserRequest},
};
use axum::{
    Router,
    extract::{Path as UrlPath, Query, State},
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    AppState, Data, Session, Totp, User, error, error_with, field_error, now, ok, parse,
    recent_reauth, require_full,
};

struct Cred {
    meta: GithubCredential,
    token: String,
}

#[derive(Default)]
struct Extra {
    seeded: bool,
    disabled: HashSet<Uuid>,
    locked: HashMap<Uuid, OffsetDateTime>,
    last_login: HashMap<Uuid, OffsetDateTime>,
    creds: Vec<Cred>,
    audit: Vec<AuditEntry>,
    added_by: HashMap<(Uuid, Uuid), UserRef>,
}

fn extra() -> &'static Mutex<Extra> {
    static EXTRA: OnceLock<Mutex<Extra>> = OnceLock::new();
    EXTRA.get_or_init(|| Mutex::new(Extra::default()))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/users/{id}/reset-password", post(reset_password))
        .route("/users/{id}/reset-mfa", post(reset_mfa))
        .route("/users/{id}/unlock", post(unlock_user))
        .route("/projects", post(create_project))
        .route("/projects/{id}", axum::routing::patch(update_project))
        .route(
            "/projects/{id}/members/{user_id}",
            axum::routing::put(put_member).delete(remove_member),
        )
        .route(
            "/github-credentials",
            get(list_credentials).post(create_credential),
        )
        .route(
            "/github-credentials/{id}",
            get(get_credential)
                .patch(update_credential)
                .delete(delete_credential),
        )
        .route("/audit-log", get(audit_log))
}

// --- helpers -----------------------------------------------------------------------------------

fn admin(data: &Data, headers: &HeaderMap) -> Result<(String, Session, User), Response> {
    let (token, s) = require_full(data, headers)?;
    let user = data.user(s.user).clone();
    if user.role != GlobalRole::Admin {
        return Err(error(ErrorCode::Forbidden, "admin only"));
    }
    Ok((token, s, user))
}

fn need_reauth(s: &Session) -> Result<(), Response> {
    if recent_reauth(s) {
        Ok(())
    } else {
        Err(error(
            ErrorCode::ReauthenticationRequired,
            "re-authentication required",
        ))
    }
}

fn not_found() -> Response {
    error(ErrorCode::NotFound, "not found")
}

fn uuid_of(text: &str) -> Result<Uuid, Response> {
    Uuid::parse_str(text).map_err(|_| not_found())
}

fn user_ref(u: &User) -> UserRef {
    UserRef {
        id: u.id,
        username: u.username.clone(),
        display_name: u.display_name.clone(),
    }
}

fn api_user(x: &Extra, u: &User) -> api_types::users::User {
    api_types::users::User {
        id: u.id,
        username: u.username.clone(),
        display_name: u.display_name.clone(),
        email: u.email.clone(),
        role: u.role,
        locale: u.locale,
        auth_source: AuthSource::Local,
        is_bootstrap_admin: u.bootstrap,
        disabled: x.disabled.contains(&u.id),
        locked_until: x.locked.get(&u.id).copied(),
        password_change_required: u.password_change_required,
        totp_enabled: u.totp == Totp::Confirmed,
        passkey_count: u.passkeys.len() as u32,
        last_login_at: x.last_login.get(&u.id).copied(),
        created_at: u.created_at,
        updated_at: u.created_at,
    }
}

fn record(
    x: &mut Extra,
    actor: &User,
    action: &str,
    target: Option<(&str, String)>,
    summary: serde_json::Value,
) {
    let id = x.audit.last().map_or(1, |e| e.id + 1);
    x.audit.push(AuditEntry {
        id,
        occurred_at: now(),
        actor: AuditActor {
            kind: ActorKind::User,
            user_id: Some(actor.id),
            label: Some(actor.username.clone()),
        },
        action: action.into(),
        target_type: target.as_ref().map(|(t, _)| (*t).to_owned()),
        target_id: target.map(|(_, i)| i),
        outcome: AuditOutcome::Success,
        summary,
        ip: Some("127.0.0.1".into()),
        user_agent: Some("mock".into()),
        request_id: Some(format!("mock-{id}")),
    });
}

fn revoke_sessions(data: &mut Data, user: Uuid) {
    data.sessions.retain(|_, s| s.user != user);
}

fn active_admins(data: &Data, x: &Extra, excluding: Option<Uuid>) -> usize {
    data.users
        .iter()
        .filter(|u| {
            u.role == GlobalRole::Admin
                && u.totp == Totp::Confirmed
                && !x.disabled.contains(&u.id)
                && Some(u.id) != excluding
        })
        .count()
}

fn cred_ref(c: &Cred) -> GithubCredentialRef {
    GithubCredentialRef {
        id: c.meta.id,
        name: c.meta.name.clone(),
    }
}

fn warn_flag(expires: Option<OffsetDateTime>) -> bool {
    expires.is_some_and(|e| e - now() < time::Duration::days(14))
}

fn cred_out(data: &Data, c: &Cred) -> GithubCredential {
    let mut meta = c.meta.clone();
    meta.expiry_warning = warn_flag(meta.expires_at);
    meta.project_count = data
        .projects
        .iter()
        .filter(|(p, archived)| {
            !archived
                && p.github_credential
                    .as_ref()
                    .is_some_and(|r| r.id == c.meta.id)
        })
        .count() as u32;
    meta
}

fn page_of<T: Clone>(all: &[T], page: Option<u32>, per_page: Option<u32>) -> Page<T> {
    let per_page = per_page.unwrap_or(50).clamp(1, 200);
    let page = page.unwrap_or(1).max(1);
    Page {
        items: all
            .iter()
            .skip(((page - 1) * per_page) as usize)
            .take(per_page as usize)
            .cloned()
            .collect(),
        page,
        per_page,
        total: all.len() as u64,
    }
}

/// Seeds extra accounts, a credential and old audit entries on the first admin request.
fn ensure_seeded(data: &mut Data, x: &mut Extra) {
    if x.seeded {
        return;
    }
    x.seeded = true;
    let t = now();
    for (username, name, password) in [
        ("carol", "Carol Svoboda", "carol-password-1"),
        ("dave", "Dave Horak", "dave-password-1"),
    ] {
        let id = data.new_id();
        data.users.push(User {
            id,
            username: username.into(),
            display_name: name.into(),
            email: Some(format!("{username}@example.test")),
            password: password.into(),
            role: GlobalRole::User,
            locale: Locale::En,
            totp: Totp::None,
            recovery_codes: Vec::new(),
            passkeys: Vec::new(),
            password_change_required: false,
            bootstrap: false,
            created_at: t,
        });
        if username == "carol" {
            x.locked.insert(id, t + time::Duration::minutes(30));
        } else {
            x.disabled.insert(id);
        }
    }
    let cred_id = data.new_id();
    x.creds.push(Cred {
        meta: GithubCredential {
            id: cred_id,
            name: "acme-readonly".into(),
            description: "Read-only token for the acme organisation".into(),
            token_hint: "x9Qz".into(),
            expires_at: Some(t + time::Duration::days(5)),
            expiry_warning: true,
            check_status: CredentialCheckStatus::Unchecked,
            last_checked_at: None,
            project_count: 0,
            created_by: None,
            created_at: t,
            updated_at: t,
        },
        token: "github_pat_seeded_x9Qz".into(),
    });
    let actions = [
        "auth.login.password",
        "auth.logout",
        "user.created",
        "project.created",
        "project.member.set",
        "github_credential.created",
    ];
    let actor = data.users.iter().find(|u| u.bootstrap).cloned();
    for i in 0..120i64 {
        let action = actions[(i as usize) % actions.len()];
        let who = actor
            .as_ref()
            .map_or("system".to_owned(), |a| a.username.clone());
        x.audit.push(AuditEntry {
            id: i + 1,
            occurred_at: t - time::Duration::minutes(120 - i),
            actor: AuditActor {
                kind: if actor.is_some() {
                    ActorKind::User
                } else {
                    ActorKind::System
                },
                user_id: actor.as_ref().map(|a| a.id),
                label: Some(who),
            },
            action: action.into(),
            target_type: action.split('.').next().map(str::to_owned),
            target_id: Some(Uuid::from_u128(0xA000 + i as u128).to_string()),
            outcome: if i % 17 == 0 {
                AuditOutcome::Failure
            } else {
                AuditOutcome::Success
            },
            summary: json!({ "seed": i }),
            ip: Some("10.0.0.5".into()),
            user_agent: Some("mock".into()),
            request_id: Some(format!("seed-{i}")),
        });
    }
}

macro_rules! ctx {
    ($st:expr, $headers:expr) => {{
        let mut data = $st.data.lock().unwrap();
        let mut x = extra().lock().unwrap();
        ensure_seeded(&mut data, &mut x);
        let (token, session, me) = match admin(&data, &$headers) {
            Ok(v) => v,
            Err(e) => return e,
        };
        (data, x, token, session, me)
    }};
}

fn username_ok(name: &str) -> bool {
    (3..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn password_error(password: &str, field: &str) -> Option<Response> {
    (password.chars().count() < super::MIN_PASSWORD).then(|| {
        error_with(
            ErrorCode::PasswordPolicy,
            "password policy",
            vec![api_types::FieldError {
                field: field.into(),
                reason: "too_short".into(),
            }],
        )
    })
}

// --- users -------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct UserQuery {
    q: Option<String>,
    role: Option<GlobalRole>,
    #[serde(default)]
    include_disabled: bool,
    page: Option<u32>,
    per_page: Option<u32>,
}

async fn list_users(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UserQuery>,
) -> Response {
    let (data, x, ..) = ctx!(st, headers);
    let needle = q.q.unwrap_or_default().to_lowercase();
    let all: Vec<api_types::users::User> = data
        .users
        .iter()
        .filter(|u| q.include_disabled || !x.disabled.contains(&u.id))
        .filter(|u| q.role.is_none_or(|r| r == u.role))
        .filter(|u| {
            needle.is_empty()
                || u.username.to_lowercase().contains(&needle)
                || u.display_name.to_lowercase().contains(&needle)
                || u.email
                    .as_ref()
                    .is_some_and(|e| e.to_lowercase().contains(&needle))
        })
        .map(|u| api_user(&x, u))
        .collect();
    ok(&page_of(&all, q.page, q.per_page))
}

async fn create_user(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: CreateUserRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    if req.role == GlobalRole::Admin
        && let Err(e) = need_reauth(&session)
    {
        return e;
    }
    let username = req.username.trim().to_owned();
    if !username_ok(&username) {
        return field_error(ErrorCode::ValidationFailed, "username", "invalid_format");
    }
    if req.display_name.trim().is_empty() {
        return field_error(ErrorCode::ValidationFailed, "display_name", "required");
    }
    if data.users.iter().any(|u| u.username == username) {
        return field_error(ErrorCode::ValidationFailed, "username", "taken");
    }
    if let Some(email) = &req.email
        && data.users.iter().any(|u| u.email.as_ref() == Some(email))
    {
        return field_error(ErrorCode::ValidationFailed, "email", "taken");
    }
    if let Some(e) = password_error(&req.initial_password, "initial_password") {
        return e;
    }
    let id = data.new_id();
    let user = User {
        id,
        username,
        display_name: req.display_name.trim().to_owned(),
        email: req.email.clone(),
        password: req.initial_password,
        role: req.role,
        locale: req.locale,
        totp: Totp::None,
        recovery_codes: Vec::new(),
        passkeys: Vec::new(),
        password_change_required: true,
        bootstrap: false,
        created_at: now(),
    };
    data.users.push(user.clone());
    record(
        &mut x,
        &me,
        "user.created",
        Some(("user", id.to_string())),
        json!({ "username": user.username, "role": user.role }),
    );
    ok(&api_user(&x, &user))
}

async fn get_user(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (data, x, ..) = ctx!(st, headers);
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    match data.users.iter().find(|u| u.id == id) {
        Some(u) => ok(&api_user(&x, u)),
        None => not_found(),
    }
}

async fn update_user(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: String,
) -> Response {
    let req: UpdateUserRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(target) = data.users.iter().find(|u| u.id == id).cloned() else {
        return not_found();
    };
    let role_change = req.role.is_some_and(|r| r != target.role);
    let disable_admin = req.disabled == Some(true) && target.role == GlobalRole::Admin;
    if (role_change || disable_admin)
        && let Err(e) = need_reauth(&session)
    {
        return e;
    }
    let demote = role_change && req.role == Some(GlobalRole::User);
    let disable = req.disabled == Some(true) && !x.disabled.contains(&id);
    if target.bootstrap && (demote || req.disabled == Some(true)) {
        return error(ErrorCode::BootstrapAdminProtected, "bootstrap admin");
    }
    if me.id == id && (role_change || req.disabled == Some(true)) {
        return error(ErrorCode::Forbidden, "cannot change yourself");
    }
    if (demote || disable)
        && target.role == GlobalRole::Admin
        && target.totp == Totp::Confirmed
        && active_admins(&data, &x, Some(id)) == 0
    {
        return error(ErrorCode::LastAdmin, "last admin");
    }
    if let Some(name) = &req.display_name
        && name.trim().is_empty()
    {
        return field_error(ErrorCode::ValidationFailed, "display_name", "required");
    }
    if let Some(Some(email)) = &req.email
        && data
            .users
            .iter()
            .any(|u| u.id != id && u.email.as_ref() == Some(email))
    {
        return field_error(ErrorCode::ValidationFailed, "email", "taken");
    }
    {
        let u = data.user_mut(id);
        if let Some(n) = req.display_name {
            u.display_name = n.trim().to_owned();
        }
        if let Some(e) = req.email {
            u.email = e;
        }
        if let Some(l) = req.locale {
            u.locale = l;
        }
        if let Some(r) = req.role {
            u.role = r;
        }
    }
    let mut actions = vec!["user.updated"];
    if role_change {
        actions.push("user.role.changed");
        revoke_sessions(&mut data, id);
        if req.role == Some(GlobalRole::Admin) {
            for list in data.members.values_mut() {
                list.retain(|(u, _)| *u != id);
            }
        }
    }
    match req.disabled {
        Some(true) if disable => {
            x.disabled.insert(id);
            revoke_sessions(&mut data, id);
            actions.push("user.disabled");
        }
        Some(false) if x.disabled.remove(&id) => actions.push("user.enabled"),
        _ => {}
    }
    for action in actions {
        record(
            &mut x,
            &me,
            action,
            Some(("user", id.to_string())),
            json!({}),
        );
    }
    let updated = data.user(id).clone();
    ok(&api_user(&x, &updated))
}

async fn delete_user(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(target) = data.users.iter().find(|u| u.id == id).cloned() else {
        return not_found();
    };
    if target.role == GlobalRole::Admin
        && let Err(e) = need_reauth(&session)
    {
        return e;
    }
    if target.bootstrap {
        return error(ErrorCode::BootstrapAdminProtected, "bootstrap admin");
    }
    if me.id == id {
        return error(ErrorCode::Forbidden, "cannot delete yourself");
    }
    if target.role == GlobalRole::Admin
        && target.totp == Totp::Confirmed
        && active_admins(&data, &x, Some(id)) == 0
    {
        return error(ErrorCode::LastAdmin, "last admin");
    }
    revoke_sessions(&mut data, id);
    for list in data.members.values_mut() {
        list.retain(|(u, _)| *u != id);
    }
    data.users.retain(|u| u.id != id);
    x.disabled.remove(&id);
    x.locked.remove(&id);
    record(
        &mut x,
        &me,
        "user.deleted",
        Some(("user", id.to_string())),
        json!({ "username": target.username }),
    );
    ok(&OkResponse::OK)
}

async fn reset_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: String,
) -> Response {
    let req: AdminResetPasswordRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    if let Err(e) = need_reauth(&session) {
        return e;
    }
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if me.id == id {
        return error(ErrorCode::Forbidden, "use POST /me/password");
    }
    if !data.users.iter().any(|u| u.id == id) {
        return not_found();
    }
    if let Some(e) = password_error(&req.new_password, "new_password") {
        return e;
    }
    {
        let u = data.user_mut(id);
        u.password = req.new_password;
        u.password_change_required = true;
    }
    revoke_sessions(&mut data, id);
    record(
        &mut x,
        &me,
        "user.password.reset",
        Some(("user", id.to_string())),
        json!({}),
    );
    ok(&OkResponse::OK)
}

async fn reset_mfa(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    if let Err(e) = need_reauth(&session) {
        return e;
    }
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if me.id == id {
        return error(ErrorCode::Forbidden, "not for your own account");
    }
    let Some(target) = data.users.iter().find(|u| u.id == id).cloned() else {
        return not_found();
    };
    if target.role == GlobalRole::Admin
        && target.totp == Totp::Confirmed
        && active_admins(&data, &x, Some(id)) == 0
    {
        return error(ErrorCode::LastAdmin, "last admin");
    }
    {
        let u = data.user_mut(id);
        u.totp = Totp::None;
        u.recovery_codes.clear();
        u.passkeys.clear();
    }
    revoke_sessions(&mut data, id);
    record(
        &mut x,
        &me,
        "user.mfa.reset",
        Some(("user", id.to_string())),
        json!({}),
    );
    ok(&OkResponse::OK)
}

async fn unlock_user(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (data, mut x, _, _, me) = ctx!(st, headers);
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if !data.users.iter().any(|u| u.id == id) {
        return not_found();
    }
    x.locked.remove(&id);
    record(
        &mut x,
        &me,
        "user.unlocked",
        Some(("user", id.to_string())),
        json!({}),
    );
    ok(&OkResponse::OK)
}

// --- projects ----------------------------------------------------------------------------------

fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_owned()
}

/// `https://github.com/<owner>/<repo>` without a trailing slash or `.git`.
fn normalise_repo(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/');
    let url = url
        .strip_suffix(".git")
        .unwrap_or(url)
        .trim_end_matches('/');
    let rest = url.strip_prefix("https://github.com/")?;
    let mut parts = rest.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && !owner.is_empty() && !repo.is_empty()).then(|| url.to_owned())
}

fn language_ok(l: &str) -> bool {
    let b = l.as_bytes();
    match b.len() {
        2 => b.iter().all(u8::is_ascii_lowercase),
        5 => {
            b[..2].iter().all(u8::is_ascii_lowercase)
                && b[2] == b'-'
                && b[3..].iter().all(u8::is_ascii_uppercase)
        }
        _ => false,
    }
}

fn credential_ref(x: &Extra, id: Uuid) -> Option<GithubCredentialRef> {
    x.creds.iter().find(|c| c.meta.id == id).map(cred_ref)
}

async fn create_project(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: CreateProjectRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, _, me) = ctx!(st, headers);
    if req.name.trim().is_empty() {
        return field_error(ErrorCode::ValidationFailed, "name", "required");
    }
    let Some(repo_url) = normalise_repo(&req.repo_url) else {
        return field_error(ErrorCode::ValidationFailed, "repo_url", "invalid_format");
    };
    let slug = req
        .slug
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| slugify(&req.name));
    if slug.is_empty() {
        return field_error(ErrorCode::ValidationFailed, "slug", "invalid_format");
    }
    if data.projects.iter().any(|(p, _)| p.slug == slug) {
        return field_error(ErrorCode::ValidationFailed, "slug", "taken");
    }
    let language = req.output_language.clone().unwrap_or_else(|| "en".into());
    if !language_ok(&language) {
        return field_error(
            ErrorCode::ValidationFailed,
            "output_language",
            "invalid_format",
        );
    }
    let credential = match req.github_credential_id {
        Some(cid) => match credential_ref(&x, cid) {
            Some(r) => Some(r),
            None => {
                return field_error(
                    ErrorCode::ValidationFailed,
                    "github_credential_id",
                    "not_available",
                );
            }
        },
        None => None,
    };
    let t = now();
    let project = Project {
        id: data.new_id(),
        slug,
        name: req.name.trim().to_owned(),
        description: req.description.unwrap_or_default(),
        repo_url,
        default_branch: req.default_branch.unwrap_or_else(|| "main".into()),
        stage_url: req.stage_url,
        output_language: language,
        github_credential: credential,
        my_access: ProjectAccess::Admin,
        created_at: t,
        updated_at: t,
    };
    data.projects.push((project.clone(), false));
    record(
        &mut x,
        &me,
        "project.created",
        Some(("project", project.id.to_string())),
        json!({ "slug": project.slug }),
    );
    ok(&project)
}

async fn update_project(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: String,
) -> Response {
    let req: UpdateProjectRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, _, me) = ctx!(st, headers);
    let id = match uuid_of(&id) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let Some(index) = data
        .projects
        .iter()
        .position(|(p, archived)| p.id == id && !archived)
    else {
        return not_found();
    };
    let mut p = data.projects[index].0.clone();
    if let Some(n) = req.name {
        if n.trim().is_empty() {
            return field_error(ErrorCode::ValidationFailed, "name", "required");
        }
        p.name = n.trim().to_owned();
    }
    if let Some(d) = req.description {
        p.description = d;
    }
    if let Some(url) = req.repo_url {
        match normalise_repo(&url) {
            Some(u) => p.repo_url = u,
            None => {
                return field_error(ErrorCode::ValidationFailed, "repo_url", "invalid_format");
            }
        }
    }
    if let Some(b) = req.default_branch {
        if b.trim().is_empty() {
            return field_error(ErrorCode::ValidationFailed, "default_branch", "required");
        }
        p.default_branch = b;
    }
    if let Some(s) = req.stage_url {
        p.stage_url = s;
    }
    if let Some(l) = req.output_language {
        if !language_ok(&l) {
            return field_error(
                ErrorCode::ValidationFailed,
                "output_language",
                "invalid_format",
            );
        }
        p.output_language = l;
    }
    if let Some(c) = req.github_credential_id {
        p.github_credential = match c {
            None => None,
            Some(cid) => match credential_ref(&x, cid) {
                Some(r) => Some(r),
                None => {
                    return field_error(
                        ErrorCode::ValidationFailed,
                        "github_credential_id",
                        "not_available",
                    );
                }
            },
        };
    }
    p.updated_at = now();
    data.projects[index].0 = p.clone();
    record(
        &mut x,
        &me,
        "project.updated",
        Some(("project", id.to_string())),
        json!({}),
    );
    ok(&p)
}

// --- members -----------------------------------------------------------------------------------

async fn put_member(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath((id, user_id)): UrlPath<(String, String)>,
    body: String,
) -> Response {
    let req: PutMemberRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, _, me) = ctx!(st, headers);
    let (Ok(pid), Ok(uid)) = (uuid_of(&id), uuid_of(&user_id)) else {
        return not_found();
    };
    if !data.projects.iter().any(|(p, a)| p.id == pid && !a) {
        return not_found();
    }
    let Some(target) = data.users.iter().find(|u| u.id == uid).cloned() else {
        return not_found();
    };
    if target.role == GlobalRole::Admin {
        return field_error(ErrorCode::ValidationFailed, "user_id", "admin_has_access");
    }
    if x.disabled.contains(&uid) {
        return field_error(ErrorCode::ValidationFailed, "user_id", "not_available");
    }
    let list = data.members.entry(pid).or_default();
    let before = list.iter().find(|(u, _)| *u == uid).map(|(_, l)| *l);
    match list.iter_mut().find(|(u, _)| *u == uid) {
        Some(entry) => entry.1 = req.level,
        None => list.push((uid, req.level)),
    }
    x.added_by
        .entry((pid, uid))
        .or_insert_with(|| user_ref(&me));
    record(
        &mut x,
        &me,
        "project.member.set",
        Some(("project", pid.to_string())),
        json!({ "user_id": uid, "before": before, "after": { "level": req.level } }),
    );
    let t = now();
    ok(&ProjectMember {
        user: user_ref(&target),
        level: req.level,
        added_by: x.added_by.get(&(pid, uid)).cloned(),
        created_at: t,
        updated_at: t,
    })
}

async fn remove_member(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath((id, user_id)): UrlPath<(String, String)>,
) -> Response {
    let (mut data, mut x, _, _, me) = ctx!(st, headers);
    let (Ok(pid), Ok(uid)) = (uuid_of(&id), uuid_of(&user_id)) else {
        return not_found();
    };
    let Some(list) = data.members.get_mut(&pid) else {
        return not_found();
    };
    let before = list.len();
    list.retain(|(u, _)| *u != uid);
    if list.len() == before {
        return not_found();
    }
    x.added_by.remove(&(pid, uid));
    record(
        &mut x,
        &me,
        "project.member.removed",
        Some(("project", pid.to_string())),
        json!({ "user_id": uid }),
    );
    ok(&OkResponse::OK)
}

// --- GitHub credentials ------------------------------------------------------------------------

fn token_ok(token: &str) -> bool {
    token.starts_with("github_pat_") && token.len() >= 15
}

fn hint(token: &str) -> String {
    token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

async fn list_credentials(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (data, x, ..) = ctx!(st, headers);
    let list: Vec<GithubCredential> = x.creds.iter().map(|c| cred_out(&data, c)).collect();
    ok(&list)
}

async fn create_credential(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let req: CreateGithubCredentialRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (mut data, mut x, _, session, me) = ctx!(st, headers);
    if let Err(e) = need_reauth(&session) {
        return e;
    }
    let name = req.name.trim().to_owned();
    if name.is_empty() {
        return field_error(ErrorCode::ValidationFailed, "name", "required");
    }
    if x.creds.iter().any(|c| c.meta.name == name) {
        return field_error(ErrorCode::ValidationFailed, "name", "taken");
    }
    if !token_ok(&req.token) {
        return field_error(ErrorCode::ValidationFailed, "token", "invalid_format");
    }
    let t = now();
    let id = data.new_id();
    let cred = Cred {
        meta: GithubCredential {
            id,
            name,
            description: req.description.unwrap_or_default(),
            token_hint: hint(&req.token),
            expires_at: req.expires_at,
            expiry_warning: warn_flag(req.expires_at),
            check_status: CredentialCheckStatus::Unchecked,
            last_checked_at: None,
            project_count: 0,
            created_by: Some(user_ref(&me)),
            created_at: t,
            updated_at: t,
        },
        token: req.token,
    };
    let out = cred_out(&data, &cred);
    x.creds.push(cred);
    record(
        &mut x,
        &me,
        "github_credential.created",
        Some(("github_credential", id.to_string())),
        json!({ "name": out.name }),
    );
    ok(&out)
}

async fn get_credential(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (data, x, ..) = ctx!(st, headers);
    let Ok(id) = uuid_of(&id) else {
        return not_found();
    };
    match x.creds.iter().find(|c| c.meta.id == id) {
        Some(c) => ok(&cred_out(&data, c)),
        None => not_found(),
    }
}

async fn update_credential(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: String,
) -> Response {
    let req: UpdateGithubCredentialRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (data, mut x, _, session, me) = ctx!(st, headers);
    let Ok(id) = uuid_of(&id) else {
        return not_found();
    };
    if req.token.is_some()
        && let Err(e) = need_reauth(&session)
    {
        return e;
    }
    let Some(index) = x.creds.iter().position(|c| c.meta.id == id) else {
        return not_found();
    };
    if let Some(name) = &req.name {
        let name = name.trim();
        if name.is_empty() {
            return field_error(ErrorCode::ValidationFailed, "name", "required");
        }
        if x.creds
            .iter()
            .any(|c| c.meta.id != id && c.meta.name == name)
        {
            return field_error(ErrorCode::ValidationFailed, "name", "taken");
        }
    }
    if let Some(token) = &req.token
        && !token_ok(token)
    {
        return field_error(ErrorCode::ValidationFailed, "token", "invalid_format");
    }
    let replaced = req.token.is_some();
    {
        let c = &mut x.creds[index];
        if let Some(n) = req.name {
            c.meta.name = n.trim().to_owned();
        }
        if let Some(d) = req.description {
            c.meta.description = d;
        }
        if let Some(e) = req.expires_at {
            c.meta.expires_at = e;
        }
        if let Some(token) = req.token {
            c.meta.token_hint = hint(&token);
            c.meta.check_status = CredentialCheckStatus::Unchecked;
            c.token = token;
        }
        c.meta.updated_at = now();
    }
    // Names shown on projects follow a rename.
    let (new_name, cred_id) = (x.creds[index].meta.name.clone(), id);
    let mut data = data;
    for (p, _) in data.projects.iter_mut() {
        if let Some(r) = &mut p.github_credential
            && r.id == cred_id
        {
            r.name = new_name.clone();
        }
    }
    record(
        &mut x,
        &me,
        "github_credential.updated",
        Some(("github_credential", id.to_string())),
        json!({}),
    );
    if replaced {
        record(
            &mut x,
            &me,
            "github_credential.token_replaced",
            Some(("github_credential", id.to_string())),
            json!({}),
        );
    }
    let out = cred_out(&data, &x.creds[index]);
    ok(&out)
}

async fn delete_credential(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let (data, mut x, _, session, me) = ctx!(st, headers);
    if let Err(e) = need_reauth(&session) {
        return e;
    }
    let Ok(id) = uuid_of(&id) else {
        return not_found();
    };
    let Some(index) = x.creds.iter().position(|c| c.meta.id == id) else {
        return not_found();
    };
    if cred_out(&data, &x.creds[index]).project_count > 0 {
        return error(ErrorCode::Conflict, "credential in use");
    }
    let removed = x.creds.remove(index);
    record(
        &mut x,
        &me,
        "github_credential.deleted",
        Some(("github_credential", id.to_string())),
        json!({ "name": removed.meta.name }),
    );
    ok(&OkResponse::OK)
}

// --- audit log ---------------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuditQuery {
    actor_id: Option<Uuid>,
    action: Option<String>,
    target_type: Option<String>,
    target_id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before_id: Option<i64>,
    limit: Option<u32>,
}

fn parse_time(text: &Option<String>) -> Result<Option<OffsetDateTime>, Response> {
    match text {
        None => Ok(None),
        Some(t) => OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
            .map(Some)
            .map_err(|_| error(ErrorCode::BadRequest, "bad timestamp")),
    }
}

async fn audit_log(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let (_data, x, ..) = ctx!(st, headers);
    let (from, to) = match (parse_time(&q.from), parse_time(&q.to)) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
    let matching: Vec<&AuditEntry> = x
        .audit
        .iter()
        .rev()
        .filter(|e| q.before_id.is_none_or(|b| e.id < b))
        .filter(|e| q.actor_id.is_none_or(|a| e.actor.user_id == Some(a)))
        .filter(|e| match q.action.as_deref() {
            None | Some("") => true,
            Some(a) if a.ends_with('.') => e.action.starts_with(a),
            Some(a) => e.action == a,
        })
        .filter(|e| {
            q.target_type
                .as_deref()
                .is_none_or(|t| t.is_empty() || e.target_type.as_deref() == Some(t))
        })
        .filter(|e| {
            q.target_id
                .as_deref()
                .is_none_or(|t| t.is_empty() || e.target_id.as_deref() == Some(t))
        })
        .filter(|e| from.is_none_or(|f| e.occurred_at >= f))
        .filter(|e| to.is_none_or(|t| e.occurred_at <= t))
        .collect();
    let items: Vec<AuditEntry> = matching.iter().take(limit).map(|e| (*e).clone()).collect();
    let next_before_id = if matching.len() > limit {
        items.last().map(|e| e.id)
    } else {
        None
    };
    ok(&AuditListResponse {
        items,
        next_before_id,
    })
}
