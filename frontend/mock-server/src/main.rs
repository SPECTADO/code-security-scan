//! Development mock of the stage-1 API (`docs/api/stage1.md`) for the frontend.
//!
//! It serves the packaged web bundle (static files, SPA fallback to `index.html` for
//! extension-less paths) and implements the contract's request/response shapes with the shared
//! DTOs of `crates/api-types`: setup, the whole login state machine (password, TOTP, recovery
//! code, passkey as second factor, passwordless passkey, forced password change, TOTP
//! enrolment), step-up re-authentication, `GET/PATCH /me`, projects (list, detail, archive,
//! members) and the WebSocket. `admin_routes.rs` adds the admin pages' endpoints (users, project
//! create/update, member writes, GitHub credentials, audit log). Every other contract endpoint
//! answers `501 not_implemented`.
//!
//! It is NOT a security implementation: state lives in memory, TOTP accepts the fixed code
//! `123456`, and WebAuthn responses are checked only structurally (challenge, type, known
//! credential id; no signature verification). CSRF is enforced like the real API (`Origin` and
//! `x-requested-with` on writes) so the client's headers are tested.
//!
//! Usage: `css-mock-server <bundle-dir> [port] [--setup-token TOKEN] [--seed-admin] [--test-hooks]`
//! (default port 18787, token `mock-setup-token`). Seeded accounts:
//! - `alice` / `alice-password-1` (role user, a passkey with credential id [`ALICE_CREDENTIAL_ID`],
//!   no TOTP: password login answers `pending_second_factor` with `passkey`; passwordless login
//!   is `full`), member of two projects;
//! - `bob` / `bob-temp-password` (role user, `password_change_required`);
//! - with `--seed-admin`: `admin` / `admin-password-1` with confirmed TOTP (setup is closed).
//!
//! `--test-hooks` adds the mock-only test hooks under `/api/v1/__mock/` (see `account.rs`); they
//! are never part of the contract. The mock is a development tool only: it is excluded from every
//! image (`.dockerignore`, `deploy/frontend.Dockerfile` copies only the app's own inputs and
//! rejects a bundle that mentions it).

mod account;

mod admin_routes;

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use api_types::{
    API_PREFIX, ApiErrorBody, CLIENT_HEADER_NAME, CLIENT_HEADER_VALUE, ErrorCode, ErrorEnvelope,
    FieldError, GlobalRole, HealthResponse, Locale, OkResponse, Page, ProjectAccess, UserRef,
    auth::{
        AuthMethod, LoginResponse, PasskeyChallengeResponse, PasskeyFinishRequest,
        PasswordLoginRequest, REAUTH_WINDOW_SECS, ReauthRequest, ReauthResponse,
        RecoveryCodeLoginRequest, SecondFactorMethod, SessionState, TotpLoginRequest,
    },
    me::{
        AuthSource, ChangePasswordRequest, CurrentUser, MeResponse, SessionInfo,
        TotpEnrolStartResponse, TotpVerifyRequest, TotpVerifyResponse, UpdateMeRequest,
    },
    members::ProjectMember,
    passkeys::{Passkey, PasskeyRegisterFinishRequest, PasskeyRegisterStartRequest},
    projects::Project,
    setup::{SetupRequest, SetupStatusResponse},
    ws::{ClientMessage, ServerEvent, ServerMessage},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        Path as UrlPath, Query, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use uuid::Uuid;

const COOKIE: &str = api_types::SESSION_COOKIE_INSECURE;
/// The only TOTP code the mock accepts.
const TOTP_CODE: &str = "123456";
/// base64url of `alice-passkey-1`: the e2e test adds a credential with this id to Chrome's
/// virtual authenticator.
pub const ALICE_CREDENTIAL_ID: &str = "YWxpY2UtcGFzc2tleS0x";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const MIN_PASSWORD: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Totp {
    None,
    Pending,
    Confirmed,
}

#[derive(Clone, Debug)]
struct User {
    id: Uuid,
    username: String,
    display_name: String,
    email: Option<String>,
    password: String,
    role: GlobalRole,
    locale: Locale,
    totp: Totp,
    recovery_codes: Vec<String>,
    passkeys: Vec<(Uuid, String, String)>, // (id, name, credential id)
    password_change_required: bool,
    bootstrap: bool,
    created_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
struct Session {
    id: Uuid,
    user: Uuid,
    state: SessionState,
    methods: Vec<AuthMethod>,
    second_factor_done: bool,
    first_factor_passkey: bool,
    created_at: OffsetDateTime,
    reauth_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq)]
enum ChallengeKind {
    Passwordless,
    SecondFactor { session: Uuid },
    Reauth { session: Uuid },
    Register { session: Uuid, name: String },
}

#[derive(Clone, Debug)]
struct Challenge {
    challenge: String,
    kind: ChallengeKind,
}

struct Data {
    setup_token: String,
    users: Vec<User>,
    sessions: HashMap<String, Session>,
    challenges: HashMap<Uuid, Challenge>,
    projects: Vec<(Project, bool)>, // (project, archived)
    members: HashMap<Uuid, Vec<(Uuid, api_types::MemberLevel)>>,
    counter: u64,
}

impl Data {
    fn next_u128(&mut self) -> u128 {
        self.counter += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        (nanos << 20) ^ u128::from(self.counter)
    }

    fn new_id(&mut self) -> Uuid {
        Uuid::from_u128(self.next_u128())
    }

    fn token(&mut self) -> String {
        format!("{:032x}", self.next_u128())
    }

    fn initialized(&self) -> bool {
        self.users.iter().any(|u| u.role == GlobalRole::Admin)
    }

    fn user(&self, id: Uuid) -> &User {
        self.users.iter().find(|u| u.id == id).expect("user")
    }

    fn user_mut(&mut self, id: Uuid) -> &mut User {
        self.users.iter_mut().find(|u| u.id == id).expect("user")
    }
}

#[derive(Clone)]
struct AppState {
    root: Arc<PathBuf>,
    data: Arc<Mutex<Data>>,
}

// --- responses ---------------------------------------------------------------------------------

fn error_with(code: ErrorCode, message: &str, fields: Vec<FieldError>) -> Response {
    let status = StatusCode::from_u16(code.http_status()).unwrap();
    let body = ErrorEnvelope {
        error: ApiErrorBody {
            code,
            message: message.to_owned(),
            fields,
            retry_after_seconds: None,
            request_id: Some("mock".into()),
        },
    };
    (status, Json(body)).into_response()
}

fn error(code: ErrorCode, message: &str) -> Response {
    error_with(code, message, Vec::new())
}

fn field_error(code: ErrorCode, field: &str, reason: &str) -> Response {
    error_with(
        code,
        "validation failed",
        vec![FieldError {
            field: field.into(),
            reason: reason.into(),
        }],
    )
}

fn ok<T: Serialize>(value: &T) -> Response {
    Json(value).into_response()
}

fn with_cookie(mut res: Response, token: &str) -> Response {
    let cookie = format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict");
    res.headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    res
}

fn clear_cookie(mut res: Response) -> Response {
    res.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
        ))
        .unwrap(),
    );
    res
}

fn parse<T: DeserializeOwned>(body: &str) -> Result<T, Response> {
    serde_json::from_str(body)
        .map_err(|e| error(ErrorCode::BadRequest, &format!("malformed JSON: {e}")))
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

// --- session helpers ---------------------------------------------------------------------------

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_owned())
}

fn current(data: &Data, headers: &HeaderMap) -> Option<(String, Session)> {
    let token = cookie_token(headers)?;
    data.sessions.get(&token).map(|s| (token, s.clone()))
}

/// The pending-state error for a session that is not `full`.
fn pending_error(state: SessionState) -> Response {
    match state {
        SessionState::PendingSecondFactor => {
            error(ErrorCode::SecondFactorRequired, "second factor required")
        }
        SessionState::PendingPasswordChange => error(
            ErrorCode::PasswordChangeRequired,
            "password change required",
        ),
        SessionState::PendingTotpEnrolment => {
            error(ErrorCode::TotpEnrolmentRequired, "totp enrolment required")
        }
        SessionState::Full => error(ErrorCode::Internal, "unexpected"),
    }
}

fn require_full(data: &Data, headers: &HeaderMap) -> Result<(String, Session), Response> {
    match current(data, headers) {
        None => Err(error(ErrorCode::Unauthenticated, "no session")),
        Some((_, s)) if s.state != SessionState::Full => Err(pending_error(s.state)),
        Some(found) => Ok(found),
    }
}

fn require_state(
    data: &Data,
    headers: &HeaderMap,
    allowed: &[SessionState],
) -> Result<(String, Session), Response> {
    match current(data, headers) {
        None => Err(error(ErrorCode::Unauthenticated, "no session")),
        Some((_, s)) if !allowed.contains(&s.state) => Err(pending_error(s.state)),
        Some(found) => Ok(found),
    }
}

fn recent_reauth(s: &Session) -> bool {
    s.reauth_at
        .is_some_and(|t| (now() - t).whole_seconds() < REAUTH_WINDOW_SECS as i64)
}

/// The next state of the contract's login state machine (ADR 0012), MFA_REQUIRED_FOR_USERS off.
fn next_state(user: &User, s: &Session) -> SessionState {
    let needs_2f = !s.second_factor_done
        && match user.role {
            GlobalRole::Admin => user.totp == Totp::Confirmed,
            GlobalRole::User => {
                !s.first_factor_passkey
                    && (user.totp == Totp::Confirmed || !user.passkeys.is_empty())
            }
        };
    if needs_2f {
        SessionState::PendingSecondFactor
    } else if user.password_change_required {
        SessionState::PendingPasswordChange
    } else if user.totp != Totp::Confirmed && user.role == GlobalRole::Admin {
        SessionState::PendingTotpEnrolment
    } else {
        SessionState::Full
    }
}

fn second_factor_methods(user: &User) -> Vec<SecondFactorMethod> {
    let mut m = Vec::new();
    if user.totp == Totp::Confirmed {
        m.push(SecondFactorMethod::Totp);
        if !user.recovery_codes.is_empty() {
            m.push(SecondFactorMethod::RecoveryCode);
        }
    }
    if user.role == GlobalRole::User && !user.passkeys.is_empty() {
        m.push(SecondFactorMethod::Passkey);
    }
    m
}

fn me_of(user: &User, s: &Session) -> MeResponse {
    MeResponse {
        user: CurrentUser {
            id: user.id,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            role: user.role,
            locale: user.locale,
            auth_source: AuthSource::Local,
            is_bootstrap_admin: user.bootstrap,
            totp_enabled: user.totp == Totp::Confirmed,
            passkey_count: user.passkeys.len() as u32,
            recovery_codes_remaining: user.recovery_codes.len() as u32,
            password_change_required: user.password_change_required,
        },
        session: SessionInfo {
            id: s.id,
            state: s.state,
            auth_methods: s.methods.clone(),
            created_at: s.created_at,
            expires_at: s.created_at + Duration::from_secs(12 * 3600),
        },
    }
}

/// Advances the session, rotates the cookie and answers `LoginResponse`.
fn advance(data: &mut Data, old_token: Option<&str>, s: Session) -> Response {
    let (body, token) = advance_login(data, old_token, s);
    with_cookie(ok(&body), &token)
}

/// Advances the session and stores it under a new token: (`LoginResponse`, new token).
fn advance_login(
    data: &mut Data,
    old_token: Option<&str>,
    mut s: Session,
) -> (LoginResponse, String) {
    let user = data.user(s.user).clone();
    s.state = next_state(&user, &s);
    if s.state == SessionState::Full {
        s.reauth_at = Some(now());
    }
    if let Some(t) = old_token {
        data.sessions.remove(t);
    }
    let token = data.token();
    data.sessions.insert(token.clone(), s.clone());
    let body = LoginResponse {
        status: s.state,
        second_factor_methods: if s.state == SessionState::PendingSecondFactor {
            second_factor_methods(&user)
        } else {
            Vec::new()
        },
        me: (s.state == SessionState::Full).then(|| me_of(&user, &s)),
    };
    (body, token)
}

fn new_session(data: &mut Data, user: Uuid, method: AuthMethod) -> Session {
    Session {
        id: data.new_id(),
        user,
        state: SessionState::PendingSecondFactor,
        methods: vec![method],
        second_factor_done: false,
        first_factor_passkey: method == AuthMethod::Passkey,
        created_at: now(),
        reauth_at: None,
    }
}

fn recovery_codes(data: &mut Data) -> Vec<String> {
    (0..10)
        .map(|i| {
            let n = data.next_u128() as u32;
            format!(
                "RC{i:02}-{:04X}-{:04X}-MOCK",
                n & 0xffff,
                (n >> 16) & 0xffff
            )
        })
        .collect()
}

fn totp_ok(code: &str) -> bool {
    code.replace(' ', "") == TOTP_CODE
}

// --- WebAuthn (structural checks only) ---------------------------------------------------------

fn b64url_encode(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn rp_id(headers: &HeaderMap) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_owned())
        .unwrap_or_else(|| "localhost".into())
}

fn new_challenge(data: &mut Data, kind: ChallengeKind) -> (Uuid, String) {
    let id = data.new_id();
    let bytes: Vec<u8> = data.next_u128().to_le_bytes().to_vec();
    let challenge = b64url_encode(&bytes);
    data.challenges.insert(
        id,
        Challenge {
            challenge: challenge.clone(),
            kind,
        },
    );
    (id, challenge)
}

fn request_options(
    data: &mut Data,
    headers: &HeaderMap,
    kind: ChallengeKind,
    allow: Vec<String>,
) -> PasskeyChallengeResponse {
    let (challenge_id, challenge) = new_challenge(data, kind);
    let allow: Vec<serde_json::Value> = allow
        .into_iter()
        .map(|id| serde_json::json!({"type": "public-key", "id": id}))
        .collect();
    let mut pk = serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id(headers),
        "timeout": 60000,
        "userVerification": "required",
    });
    if !allow.is_empty() {
        pk["allowCredentials"] = serde_json::Value::Array(allow);
    }
    PasskeyChallengeResponse {
        challenge_id,
        options: serde_json::json!({ "publicKey": pk }),
    }
}

/// Checks a finish request against its challenge; returns the credential id.
fn check_credential(
    data: &mut Data,
    id: Uuid,
    credential: &serde_json::Value,
    ceremony: &str,
) -> Result<(ChallengeKind, String), Response> {
    let failed = || error(ErrorCode::PasskeyFailed, "passkey verification failed");
    let challenge = data.challenges.remove(&id).ok_or_else(failed)?;
    let client_data = credential["response"]["clientDataJSON"]
        .as_str()
        .and_then(b64url_decode)
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .ok_or_else(failed)?;
    if client_data["type"] != ceremony
        || client_data["challenge"].as_str() != Some(challenge.challenge.as_str())
    {
        return Err(failed());
    }
    let cred_id = credential["rawId"]
        .as_str()
        .or(credential["id"].as_str())
        .ok_or_else(failed)?;
    Ok((challenge.kind, cred_id.trim_end_matches('=').to_owned()))
}

// --- handlers: setup & health ------------------------------------------------------------------

async fn health() -> Response {
    ok(&HealthResponse {
        status: "ok".into(),
        version: "mock".into(),
        database: true,
    })
}

async fn setup_status(State(st): State<AppState>) -> Response {
    let data = st.data.lock().unwrap();
    ok(&SetupStatusResponse {
        initialized: data.initialized(),
        supported_locales: Locale::ALL.to_vec(),
    })
}

async fn setup(State(st): State<AppState>, body: String) -> Response {
    let req: SetupRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    if data.initialized() {
        return error(ErrorCode::SetupAlreadyCompleted, "setup already completed");
    }
    if req.setup_token != data.setup_token {
        return error(ErrorCode::InvalidSetupToken, "invalid setup token");
    }
    if req.username.trim().is_empty() {
        return field_error(ErrorCode::ValidationFailed, "username", "required");
    }
    if req.password.len() < MIN_PASSWORD {
        return field_error(ErrorCode::PasswordPolicy, "password", "too_short");
    }
    let id = data.new_id();
    data.users.push(User {
        id,
        username: req.username.trim().into(),
        display_name: req.display_name.trim().into(),
        email: req.email,
        password: req.password,
        role: GlobalRole::Admin,
        locale: req.locale,
        totp: Totp::None,
        recovery_codes: Vec::new(),
        passkeys: Vec::new(),
        password_change_required: false,
        bootstrap: true,
        created_at: now(),
    });
    let mut s = new_session(&mut data, id, AuthMethod::SetupToken);
    s.methods.push(AuthMethod::Password);
    s.second_factor_done = true;
    advance(&mut data, None, s)
}

// --- handlers: login ---------------------------------------------------------------------------

async fn login(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: PasswordLoginRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let Some(user) = data
        .users
        .iter()
        .find(|u| u.username == req.username && u.password == req.password)
        .cloned()
    else {
        return error(ErrorCode::InvalidCredentials, "invalid credentials");
    };
    let old = cookie_token(&headers);
    if let Some(t) = &old {
        data.sessions.remove(t);
    }
    let s = new_session(&mut data, user.id, AuthMethod::Password);
    advance(&mut data, None, s)
}

fn second_factor_session(data: &Data, headers: &HeaderMap) -> Result<(String, Session), Response> {
    require_state(data, headers, &[SessionState::PendingSecondFactor])
}

async fn login_totp(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: TotpLoginRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, mut s) = match second_factor_session(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if data.user(s.user).totp != Totp::Confirmed || !totp_ok(&req.code) {
        return error(ErrorCode::InvalidTotp, "invalid totp");
    }
    s.methods.push(AuthMethod::Totp);
    s.second_factor_done = true;
    advance(&mut data, Some(&token), s)
}

async fn login_recovery(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: RecoveryCodeLoginRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, mut s) = match second_factor_session(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let normalise = |c: &str| c.replace(['-', ' '], "").to_uppercase();
    let wanted = normalise(&req.code);
    let user = data.user_mut(s.user);
    let Some(pos) = user
        .recovery_codes
        .iter()
        .position(|c| normalise(c) == wanted)
    else {
        return error(ErrorCode::InvalidRecoveryCode, "invalid recovery code");
    };
    user.recovery_codes.remove(pos);
    s.methods.push(AuthMethod::RecoveryCode);
    s.second_factor_done = true;
    advance(&mut data, Some(&token), s)
}

async fn login_passkey_start(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match second_factor_session(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let user = data.user(s.user).clone();
    if user.role == GlobalRole::Admin {
        return error(
            ErrorCode::Forbidden,
            "a passkey is never an admin's second factor",
        );
    }
    if user.passkeys.is_empty() {
        return error(ErrorCode::PasskeyFailed, "no passkeys");
    }
    let allow = user.passkeys.iter().map(|p| p.2.clone()).collect();
    ok(&request_options(
        &mut data,
        &headers,
        ChallengeKind::SecondFactor { session: s.id },
        allow,
    ))
}

async fn login_passkey_finish(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let req: PasskeyFinishRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, mut s) = match second_factor_session(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if data.user(s.user).role == GlobalRole::Admin {
        return error(ErrorCode::Forbidden, "admin");
    }
    let (kind, cred) =
        match check_credential(&mut data, req.challenge_id, &req.credential, "webauthn.get") {
            Ok(v) => v,
            Err(e) => return e,
        };
    if kind != (ChallengeKind::SecondFactor { session: s.id })
        || !data.user(s.user).passkeys.iter().any(|p| p.2 == cred)
    {
        return error(ErrorCode::PasskeyFailed, "passkey verification failed");
    }
    s.methods.push(AuthMethod::Passkey);
    s.second_factor_done = true;
    advance(&mut data, Some(&token), s)
}

async fn passwordless_start(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    ok(&request_options(
        &mut data,
        &headers,
        ChallengeKind::Passwordless,
        Vec::new(),
    ))
}

async fn passwordless_finish(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let req: PasskeyFinishRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (kind, cred) =
        match check_credential(&mut data, req.challenge_id, &req.credential, "webauthn.get") {
            Ok(v) => v,
            Err(e) => return e,
        };
    let Some(user) = data
        .users
        .iter()
        .find(|u| u.passkeys.iter().any(|p| p.2 == cred))
        .cloned()
    else {
        return error(ErrorCode::PasskeyFailed, "unknown passkey");
    };
    if kind != ChallengeKind::Passwordless {
        return error(ErrorCode::PasskeyFailed, "wrong challenge");
    }
    if let Some(t) = cookie_token(&headers) {
        data.sessions.remove(&t);
    }
    let mut s = new_session(&mut data, user.id, AuthMethod::Passkey);
    // A user-verified passkey counts as two factors for a user; for an admin it is only the
    // first factor (row 7).
    s.second_factor_done = user.role == GlobalRole::User;
    advance(&mut data, None, s)
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    match current(&data, &headers) {
        None => error(ErrorCode::Unauthenticated, "no session"),
        Some((token, _)) => {
            data.sessions.remove(&token);
            clear_cookie(ok(&OkResponse::OK))
        }
    }
}

// --- handlers: step-up -------------------------------------------------------------------------

fn reauth_done(data: &mut Data, token: &str, mut s: Session) -> Response {
    let at = now();
    s.reauth_at = Some(at);
    data.sessions.remove(token);
    let new_token = data.token();
    data.sessions.insert(new_token.clone(), s);
    with_cookie(
        ok(&ReauthResponse {
            reauthenticated_until: at + Duration::from_secs(REAUTH_WINDOW_SECS),
        }),
        &new_token,
    )
}

async fn reauth(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: ReauthRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let user = data.user(s.user).clone();
    match req {
        ReauthRequest::Password { password } if password == user.password => {
            reauth_done(&mut data, &token, s)
        }
        ReauthRequest::Password { .. } => {
            error(ErrorCode::InvalidCredentials, "invalid credentials")
        }
        ReauthRequest::Totp { .. } if user.totp != Totp::Confirmed => {
            field_error(ErrorCode::ValidationFailed, "method", "not_available")
        }
        ReauthRequest::Totp { code } if totp_ok(&code) => reauth_done(&mut data, &token, s),
        ReauthRequest::Totp { .. } => error(ErrorCode::InvalidTotp, "invalid totp"),
    }
}

async fn reauth_passkey_start(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let allow: Vec<String> = data
        .user(s.user)
        .passkeys
        .iter()
        .map(|p| p.2.clone())
        .collect();
    if allow.is_empty() {
        return field_error(ErrorCode::ValidationFailed, "method", "not_available");
    }
    ok(&request_options(
        &mut data,
        &headers,
        ChallengeKind::Reauth { session: s.id },
        allow,
    ))
}

async fn reauth_passkey_finish(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let req: PasskeyFinishRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (kind, cred) =
        match check_credential(&mut data, req.challenge_id, &req.credential, "webauthn.get") {
            Ok(v) => v,
            Err(e) => return e,
        };
    if kind != (ChallengeKind::Reauth { session: s.id })
        || !data.user(s.user).passkeys.iter().any(|p| p.2 == cred)
    {
        return error(ErrorCode::PasskeyFailed, "passkey verification failed");
    }
    reauth_done(&mut data, &token, s)
}

// --- handlers: me ------------------------------------------------------------------------------

async fn me(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let data = st.data.lock().unwrap();
    match current(&data, &headers) {
        None => error(ErrorCode::Unauthenticated, "no session"),
        Some((_, s)) => ok(&me_of(data.user(s.user), &s)),
    }
}

async fn update_me(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: UpdateMeRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(name) = &req.display_name
        && name.trim().is_empty()
    {
        return field_error(ErrorCode::ValidationFailed, "display_name", "required");
    }
    let user = data.user_mut(s.user);
    if let Some(name) = req.display_name {
        user.display_name = name.trim().into();
    }
    if let Some(locale) = req.locale {
        user.locale = locale;
    }
    let user = user.clone();
    ok(&me_of(&user, &s))
}

async fn change_password(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: ChangePasswordRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, mut s) = match require_state(
        &data,
        &headers,
        &[SessionState::PendingPasswordChange, SessionState::Full],
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let user = data.user(s.user).clone();
    if req.current_password != user.password {
        return error(ErrorCode::InvalidCredentials, "invalid credentials");
    }
    if req.new_password.len() < MIN_PASSWORD {
        return field_error(ErrorCode::PasswordPolicy, "new_password", "too_short");
    }
    if req.new_password == user.username {
        return field_error(
            ErrorCode::PasswordPolicy,
            "new_password",
            "same_as_username",
        );
    }
    let u = data.user_mut(s.user);
    u.password = req.new_password;
    u.password_change_required = false;
    let uid = s.user;
    data.sessions
        .retain(|t, other| other.user != uid || t == &token);
    s.reauth_at = Some(now());
    advance(&mut data, Some(&token), s)
}

async fn totp_enrol(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_state(
        &data,
        &headers,
        &[SessionState::PendingTotpEnrolment, SessionState::Full],
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // Voluntary enrolment from a full session is a step-up action (contract § POST
    // /me/totp/enrol); the mandatory enrolment of a pending session is not.
    if s.state == SessionState::Full && !recent_reauth(&s) {
        return error(
            ErrorCode::ReauthenticationRequired,
            "re-authentication required",
        );
    }
    let user = data.user_mut(s.user);
    if user.totp == Totp::Confirmed {
        return error(ErrorCode::Conflict, "totp already confirmed");
    }
    user.totp = Totp::Pending;
    let account = user.username.clone();
    ok(&TotpEnrolStartResponse {
        secret_base32: TOTP_SECRET.into(),
        otpauth_uri: format!(
            "otpauth://totp/Code%20Security%20Scan:{account}?secret={TOTP_SECRET}&issuer=Code%20Security%20Scan&algorithm=SHA1&digits=6&period=30"
        ),
        issuer: "Code Security Scan".into(),
        account_name: account,
        digits: 6,
        period_seconds: 30,
        algorithm: "SHA1".into(),
    })
}

async fn totp_verify(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: TotpVerifyRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (token, mut s) = match require_state(
        &data,
        &headers,
        &[SessionState::PendingTotpEnrolment, SessionState::Full],
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // Same step-up rule as enrolment for a full session.
    if s.state == SessionState::Full && !recent_reauth(&s) {
        return error(
            ErrorCode::ReauthenticationRequired,
            "re-authentication required",
        );
    }
    if data.user(s.user).totp != Totp::Pending {
        return error(ErrorCode::Conflict, "no pending enrolment");
    }
    if !totp_ok(&req.code) {
        return error(ErrorCode::InvalidTotp, "invalid totp");
    }
    let codes = recovery_codes(&mut data);
    let u = data.user_mut(s.user);
    u.totp = Totp::Confirmed;
    u.recovery_codes = codes.clone();
    if !s.methods.contains(&AuthMethod::Totp) {
        s.methods.push(AuthMethod::Totp);
    }
    s.second_factor_done = true;
    let (login, new_token) = advance_login(&mut data, Some(&token), s);
    with_cookie(
        ok(&TotpVerifyResponse {
            recovery_codes: codes,
            login,
        }),
        &new_token,
    )
}

async fn register_start(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: PasskeyRegisterStartRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !recent_reauth(&s) {
        return error(
            ErrorCode::ReauthenticationRequired,
            "re-authentication required",
        );
    }
    if req.name.trim().is_empty() || req.name.chars().count() > 64 {
        return field_error(ErrorCode::ValidationFailed, "name", "invalid_format");
    }
    let user = data.user(s.user).clone();
    let (challenge_id, challenge) = new_challenge(
        &mut data,
        ChallengeKind::Register {
            session: s.id,
            name: req.name,
        },
    );
    let exclude: Vec<serde_json::Value> = user
        .passkeys
        .iter()
        .map(|p| serde_json::json!({"type": "public-key", "id": p.2}))
        .collect();
    ok(&PasskeyChallengeResponse {
        challenge_id,
        options: serde_json::json!({"publicKey": {
            "rp": {"name": "Code Security Scan", "id": rp_id(&headers)},
            "user": {"id": b64url_encode(user.id.as_bytes()), "name": user.username, "displayName": user.display_name},
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
            "timeout": 60000,
            "attestation": "none",
            "excludeCredentials": exclude,
            "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "required"}
        }}),
    })
}

async fn register_finish(State(st): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let req: PasskeyRegisterFinishRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (kind, cred) = match check_credential(
        &mut data,
        req.challenge_id,
        &req.credential,
        "webauthn.create",
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ChallengeKind::Register { session, name } = kind else {
        return error(ErrorCode::PasskeyFailed, "wrong challenge");
    };
    if session != s.id
        || req.credential["response"]["attestationObject"]
            .as_str()
            .is_none()
    {
        return error(ErrorCode::PasskeyFailed, "passkey verification failed");
    }
    if data
        .users
        .iter()
        .any(|u| u.passkeys.iter().any(|p| p.2 == cred))
    {
        return error(ErrorCode::Conflict, "credential already registered");
    }
    let id = data.new_id();
    data.user_mut(s.user)
        .passkeys
        .push((id, name.clone(), cred));
    ok(&Passkey {
        id,
        name,
        backed_up: false,
        created_at: now(),
        last_used_at: None,
    })
}

// --- handlers: projects ------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct ListQuery {
    q: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
}

fn visible(data: &Data, user: &User, project: &Project) -> Option<ProjectAccess> {
    if user.role == GlobalRole::Admin {
        return Some(ProjectAccess::Admin);
    }
    data.members
        .get(&project.id)?
        .iter()
        .find(|(u, _)| *u == user.id)
        .map(|(_, l)| match l {
            api_types::MemberLevel::Reader => ProjectAccess::Reader,
            api_types::MemberLevel::Resolver => ProjectAccess::Resolver,
        })
}

fn project_for(user: &User, p: &Project, access: ProjectAccess) -> Project {
    let mut p = p.clone();
    p.my_access = access;
    if user.role != GlobalRole::Admin {
        p.github_credential = None;
    }
    p
}

async fn list_projects(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    let data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let user = data.user(s.user).clone();
    let needle = q.q.unwrap_or_default().to_lowercase();
    let all: Vec<Project> = data
        .projects
        .iter()
        .filter(|(_, archived)| !archived)
        .filter_map(|(p, _)| visible(&data, &user, p).map(|a| project_for(&user, p, a)))
        .filter(|p| {
            needle.is_empty() || p.name.to_lowercase().contains(&needle) || p.slug.contains(&needle)
        })
        .collect();
    let per_page = q.per_page.unwrap_or(50).clamp(1, 200);
    let page = q.page.unwrap_or(1).max(1);
    let items = all
        .iter()
        .skip(((page - 1) * per_page) as usize)
        .take(per_page as usize)
        .cloned()
        .collect();
    ok(&Page {
        items,
        page,
        per_page,
        total: all.len() as u64,
    })
}

fn find_project(data: &Data, headers: &HeaderMap, id: &str) -> Result<(User, Project), Response> {
    let (_, s) = require_full(data, headers)?;
    let user = data.user(s.user).clone();
    let not_found = || error(ErrorCode::NotFound, "not found");
    let id = Uuid::parse_str(id).map_err(|_| not_found())?;
    let (p, _) = data
        .projects
        .iter()
        .find(|(p, archived)| p.id == id && !archived)
        .ok_or_else(not_found)?;
    let access = visible(data, &user, p).ok_or_else(not_found)?;
    Ok((user.clone(), project_for(&user, p, access)))
}

async fn get_project(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let data = st.data.lock().unwrap();
    match find_project(&data, &headers, &id) {
        Ok((_, p)) => ok(&p),
        Err(e) => e,
    }
}

async fn archive_project(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let mut data = st.data.lock().unwrap();
    let (user, p) = match find_project(&data, &headers, &id) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if user.role != GlobalRole::Admin {
        return error(ErrorCode::Forbidden, "admin only");
    }
    if let Some(entry) = data.projects.iter_mut().find(|(q, _)| q.id == p.id) {
        entry.1 = true;
    }
    ok(&OkResponse::OK)
}

async fn list_members(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let data = st.data.lock().unwrap();
    let (_, p) = match find_project(&data, &headers, &id) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let members: Vec<ProjectMember> = data
        .members
        .get(&p.id)
        .map(|list| {
            list.iter()
                .map(|(uid, level)| {
                    let u = data.user(*uid);
                    ProjectMember {
                        user: UserRef {
                            id: u.id,
                            username: u.username.clone(),
                            display_name: u.display_name.clone(),
                        },
                        level: *level,
                        added_by: None,
                        created_at: u.created_at,
                        updated_at: u.created_at,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    ok(&members)
}

async fn not_implemented() -> Response {
    error(
        ErrorCode::NotImplemented,
        "not implemented in the mock server",
    )
}

// --- WebSocket ---------------------------------------------------------------------------------

async fn ws(State(st): State<AppState>, headers: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    let user = {
        let data = st.data.lock().unwrap();
        match require_full(&data, &headers) {
            Ok((_, s)) => s.user,
            Err(e) => return e,
        }
    };
    if !same_origin(&headers) {
        return error(ErrorCode::CsrfRejected, "foreign origin");
    }
    upgrade.on_upgrade(move |socket| ws_session(socket, user))
}

async fn ws_session(mut socket: WebSocket, user: Uuid) {
    let send = |m: &ServerMessage| Message::Text(serde_json::to_string(m).unwrap().into());
    if socket
        .send(send(&ServerMessage::Hello {
            user_id: user,
            server_time: now(),
        }))
        .await
        .is_err()
    {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut n = 0u64;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                n += 1;
                let event = ServerMessage::Event(ServerEvent {
                    topic: "system".into(),
                    name: "mock.heartbeat".into(),
                    payload: serde_json::json!({"n": n}),
                    occurred_at: now(),
                });
                if socket.send(send(&event)).await.is_err() { return; }
            }
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(t))) => {
                    let reply = match serde_json::from_str::<ClientMessage>(t.as_str()) {
                        Ok(ClientMessage::Ping { nonce }) => ServerMessage::Pong { nonce, server_time: now() },
                        Err(_) => ServerMessage::Error { code: ErrorCode::BadRequest, message: "unknown message".into() },
                    };
                    if socket.send(send(&reply)).await.is_err() { return; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                _ => {}
            }
        }
    }
}

// --- middleware --------------------------------------------------------------------------------

fn same_origin(headers: &HeaderMap) -> bool {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    let origin = headers.get(header::ORIGIN).and_then(|h| h.to_str().ok());
    matches!((host, origin), (Some(h), Some(o)) if o == format!("http://{h}"))
}

/// CSRF check of the contract (writes need a same-origin `Origin` and the client header) and
/// `cache-control: no-store` on every API response.
async fn api_guard(req: Request, next: Next) -> Response {
    let write = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if write {
        let header_ok = req
            .headers()
            .get(CLIENT_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            == Some(CLIENT_HEADER_VALUE);
        if !header_ok || !same_origin(req.headers()) {
            return error(ErrorCode::CsrfRejected, "csrf rejected");
        }
    }
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res.headers_mut()
        .insert("x-request-id", HeaderValue::from_static("mock"));
    res
}

// --- static files ------------------------------------------------------------------------------

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "wasm" => "application/wasm",
        "css" => "text/css; charset=utf-8",
        "json" | "webmanifest" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Static files with the SPA fallback NSH's web docs ask hosts for.
async fn static_files(State(st): State<AppState>, uri: Uri) -> Response {
    if uri.path().starts_with(API_PREFIX) {
        return not_implemented().await;
    }
    let rel = Path::new(uri.path().trim_start_matches('/'));
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut path = st.root.join(rel);
    let has_ext = rel.extension().is_some();
    if uri.path() == "/" || (!has_ext && !path.is_file()) {
        path = st.root.join("index.html");
    }
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let cache = if path.ends_with("index.html") || path.ends_with("manifest.webmanifest") {
                "no-cache"
            } else {
                "public, max-age=31536000, immutable"
            };
            Response::builder()
                .header(header::CONTENT_TYPE, content_type(&path))
                .header(header::CACHE_CONTROL, cache)
                .body(Body::from(bytes))
                .unwrap()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

// --- seed data ---------------------------------------------------------------------------------

fn seed(setup_token: String, seed_admin: bool) -> Data {
    let mut data = Data {
        setup_token,
        users: Vec::new(),
        sessions: HashMap::new(),
        challenges: HashMap::new(),
        projects: Vec::new(),
        members: HashMap::new(),
        counter: 0,
    };
    let t = now();
    let user =
        |data: &mut Data, username: &str, name: &str, password: &str, role: GlobalRole| User {
            id: data.new_id(),
            username: username.into(),
            display_name: name.into(),
            email: None,
            password: password.into(),
            role,
            locale: Locale::En,
            totp: Totp::None,
            recovery_codes: Vec::new(),
            passkeys: Vec::new(),
            password_change_required: false,
            bootstrap: false,
            created_at: t,
        };
    let mut alice = user(
        &mut data,
        "alice",
        "Alice Novak",
        "alice-password-1",
        GlobalRole::User,
    );
    let pk_id = data.new_id();
    alice.passkeys.push((
        pk_id,
        "Test authenticator".into(),
        ALICE_CREDENTIAL_ID.into(),
    ));
    let mut bob = user(
        &mut data,
        "bob",
        "Bob Dvorak",
        "bob-temp-password",
        GlobalRole::User,
    );
    bob.password_change_required = true;
    if seed_admin {
        let mut admin = user(
            &mut data,
            "admin",
            "Main Admin",
            "admin-password-1",
            GlobalRole::Admin,
        );
        admin.totp = Totp::Confirmed;
        admin.bootstrap = true;
        admin.recovery_codes = vec!["AAAA-BBBB-CCCC-DDDD".into()];
        data.users.push(admin);
    }
    let alice_id = alice.id;
    data.users.push(alice);
    data.users.push(bob);
    let specs = [
        ("payments-api", "Payments API", "acme/payments-api"),
        ("web-shop", "Web Shop", "acme/web-shop"),
        ("mobile-backend", "Mobile Backend", "acme/mobile-backend"),
        ("identity", "Identity Service", "acme/identity"),
    ];
    for (i, (slug, name, repo)) in specs.iter().enumerate() {
        let id = Uuid::from_u128(0x1000_0000_0000_0000_0000_0000_0000_0000 + i as u128 + 1);
        data.projects.push((
            Project {
                id,
                slug: (*slug).into(),
                name: (*name).into(),
                description: String::new(),
                repo_url: format!("https://github.com/{repo}"),
                default_branch: "main".into(),
                stage_url: None,
                output_language: "en".into(),
                github_credential: None,
                my_access: ProjectAccess::Admin,
                created_at: t,
                updated_at: t,
            },
            false,
        ));
        if i < 2 {
            let level = if i == 0 {
                api_types::MemberLevel::Resolver
            } else {
                api_types::MemberLevel::Reader
            };
            data.members.insert(id, vec![(alice_id, level)]);
        }
    }
    data
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let root =
        PathBuf::from(args.next().expect(
            "usage: css-mock-server <bundle-dir> [port] [--setup-token TOKEN] [--seed-admin] [--test-hooks]",
        ));
    let mut port: u16 = 18787;
    let mut token = "mock-setup-token".to_owned();
    let mut seed_admin = false;
    let mut test_hooks = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--setup-token" => token = args.next().expect("token"),
            "--seed-admin" => seed_admin = true,
            "--test-hooks" => test_hooks = true,
            p => port = p.parse().expect("port"),
        }
    }
    let state = AppState {
        root: Arc::new(root),
        data: Arc::new(Mutex::new(seed(token, seed_admin))),
    };
    let mut api = Router::new()
        .route("/health", get(health))
        .route("/setup/status", get(setup_status))
        .route("/setup", post(setup))
        .route("/auth/login", post(login))
        .route("/auth/login/totp", post(login_totp))
        .route("/auth/login/recovery-code", post(login_recovery))
        .route("/auth/login/passkey/start", post(login_passkey_start))
        .route("/auth/login/passkey/finish", post(login_passkey_finish))
        .route("/auth/passkey/start", post(passwordless_start))
        .route("/auth/passkey/finish", post(passwordless_finish))
        .route("/auth/logout", post(logout))
        .route("/auth/reauth", post(reauth))
        .route("/auth/reauth/passkey/start", post(reauth_passkey_start))
        .route("/auth/reauth/passkey/finish", post(reauth_passkey_finish))
        .route("/me", get(me).patch(update_me))
        .route("/me/password", post(change_password))
        .route("/me/totp/enrol", post(totp_enrol))
        .route("/me/totp/verify", post(totp_verify))
        .route("/me/passkeys/register/start", post(register_start))
        .route("/me/passkeys/register/finish", post(register_finish))
        .route("/projects", get(list_projects))
        .route("/projects/{id}", get(get_project).delete(archive_project))
        .route("/projects/{id}/members", get(list_members))
        .merge(account::routes())
        .route("/ws", get(ws))
        .merge(admin_routes::router());
    if test_hooks {
        println!("mock test hooks enabled (/api/v1/__mock/*)");
        api = api.merge(account::test_hook_routes());
    }
    let api = api
        .fallback(not_implemented)
        .layer(middleware::from_fn(api_guard))
        .with_state(state.clone());
    let app = Router::new()
        .nest(API_PREFIX, api)
        .fallback(static_files)
        .with_state(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("mock server on http://localhost:{port} (setup token: see --setup-token)");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
