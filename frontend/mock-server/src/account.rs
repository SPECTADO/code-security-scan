//! Mock routes of the signed-in user's account security (contract § "Current user" and
//! § "Passkeys (own)"): `POST /me/totp/disable`, `GET /me/recovery-codes`,
//! `POST /me/recovery-codes/regenerate`, `GET /me/sessions`, `DELETE /me/sessions/{id}`,
//! `GET /me/passkeys`, `PATCH`/`DELETE /me/passkeys/{id}`.
//!
//! The `+reauth` endpoints answer `403 reauthentication_required` outside the 10-minute window,
//! like the real API. For the e2e test there is one mock-only hook that is NOT part of the
//! contract and only routed when the mock is started with `--test-hooks`:
//! `POST /api/v1/__mock/expire-reauth` clears the calling session's re-authentication time, so
//! the next sensitive call needs the step-up dialog.
//!
//! Mock limitations: sessions have no recorded IP address, user agent or activity time (the
//! list reports `127.0.0.1`, no user agent and `last_seen_at = created_at`); passkeys report the
//! account's creation time, `backed_up: false` and no last use. Recovery codes created at TOTP
//! enrolment have no recorded generation time (`generated_at: null`) until they are regenerated.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use api_types::me::{RecoveryCodesResponse, RecoveryCodesStatus, SessionSummary};
use api_types::passkeys::RenamePasskeyRequest;

use super::*;

/// When each user's recovery codes were last regenerated through this module.
fn generated_at() -> &'static Mutex<HashMap<Uuid, OffsetDateTime>> {
    static MAP: OnceLock<Mutex<HashMap<Uuid, OffsetDateTime>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/me/totp/disable", post(totp_disable))
        .route("/me/recovery-codes", get(recovery_status))
        .route("/me/recovery-codes/regenerate", post(recovery_regenerate))
        .route("/me/sessions", get(list_sessions))
        .route("/me/sessions/{id}", delete(revoke_session))
        .route("/me/passkeys", get(list_passkeys))
        .route(
            "/me/passkeys/{id}",
            patch(rename_passkey).delete(delete_passkey),
        )
}

/// The mock-only test hooks (not in the contract), routed only with `--test-hooks`.
pub(crate) fn test_hook_routes() -> Router<AppState> {
    Router::new().route("/__mock/expire-reauth", post(expire_reauth))
}

fn reauth_required() -> Response {
    error(
        ErrorCode::ReauthenticationRequired,
        "re-authentication required",
    )
}

fn passkey_dto(user: &User, (id, name, _): &(Uuid, String, String)) -> Passkey {
    Passkey {
        id: *id,
        name: name.clone(),
        backed_up: false,
        created_at: user.created_at,
        last_used_at: None,
    }
}

async fn totp_disable(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if data.user(s.user).role == GlobalRole::Admin {
        return error(ErrorCode::Forbidden, "admins must keep TOTP");
    }
    if !recent_reauth(&s) {
        return reauth_required();
    }
    let user = data.user_mut(s.user);
    if user.totp != Totp::Confirmed {
        return error(ErrorCode::Conflict, "totp not enabled");
    }
    user.totp = Totp::None;
    user.recovery_codes.clear();
    generated_at().lock().unwrap().remove(&s.user);
    ok(&OkResponse::OK)
}

async fn recovery_status(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    ok(&RecoveryCodesStatus {
        remaining: data.user(s.user).recovery_codes.len() as u32,
        generated_at: generated_at().lock().unwrap().get(&s.user).copied(),
    })
}

async fn recovery_regenerate(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !recent_reauth(&s) {
        return reauth_required();
    }
    if data.user(s.user).totp != Totp::Confirmed {
        return error(ErrorCode::Conflict, "totp not enabled");
    }
    let codes = recovery_codes(&mut data);
    data.user_mut(s.user).recovery_codes = codes.clone();
    generated_at().lock().unwrap().insert(s.user, now());
    ok(&RecoveryCodesResponse { codes })
}

async fn list_sessions(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let data = st.data.lock().unwrap();
    let (token, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut list: Vec<SessionSummary> = data
        .sessions
        .iter()
        .filter(|(_, other)| other.user == s.user)
        .map(|(t, other)| SessionSummary {
            id: other.id,
            current: *t == token,
            state: other.state,
            auth_methods: other.methods.clone(),
            created_at: other.created_at,
            last_seen_at: other.created_at,
            expires_at: other.created_at + Duration::from_secs(12 * 3600),
            ip: Some("127.0.0.1".into()),
            user_agent: None,
        })
        .collect();
    list.sort_by_key(|x| x.created_at);
    ok(&list)
}

async fn revoke_session(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return error(ErrorCode::NotFound, "not found");
    };
    let before = data.sessions.len();
    data.sessions
        .retain(|_, other| !(other.id == id && other.user == s.user));
    if data.sessions.len() == before {
        return error(ErrorCode::NotFound, "not found");
    }
    ok(&OkResponse::OK)
}

async fn list_passkeys(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let user = data.user(s.user);
    let list: Vec<Passkey> = user.passkeys.iter().map(|p| passkey_dto(user, p)).collect();
    ok(&list)
}

async fn rename_passkey(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: String,
) -> Response {
    let req: RenamePasskeyRequest = match parse(&body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !recent_reauth(&s) {
        return reauth_required();
    }
    let id = Uuid::parse_str(&id).unwrap_or_default();
    let name = req.name.trim().to_owned();
    let user = data.user_mut(s.user);
    let Some(index) = user.passkeys.iter().position(|p| p.0 == id) else {
        return error(ErrorCode::NotFound, "not found");
    };
    if name.is_empty() {
        return field_error(ErrorCode::ValidationFailed, "name", "required");
    }
    if name.chars().count() > 64 {
        return field_error(ErrorCode::ValidationFailed, "name", "too_long");
    }
    user.passkeys[index].1 = name;
    let user = user.clone();
    ok(&passkey_dto(&user, &user.passkeys[index]))
}

async fn delete_passkey(
    State(st): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let mut data = st.data.lock().unwrap();
    let (_, s) = match require_full(&data, &headers) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !recent_reauth(&s) {
        return reauth_required();
    }
    let id = Uuid::parse_str(&id).unwrap_or_default();
    let user = data.user_mut(s.user);
    let before = user.passkeys.len();
    user.passkeys.retain(|p| p.0 != id);
    if user.passkeys.len() == before {
        return error(ErrorCode::NotFound, "not found");
    }
    ok(&OkResponse::OK)
}

/// Mock-only test hook (not in the contract): forget the session's last re-authentication.
async fn expire_reauth(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let mut data = st.data.lock().unwrap();
    let Some((token, _)) = current(&data, &headers) else {
        return error(ErrorCode::Unauthenticated, "no session");
    };
    if let Some(s) = data.sessions.get_mut(&token) {
        s.reauth_at = None;
    }
    ok(&OkResponse::OK)
}
