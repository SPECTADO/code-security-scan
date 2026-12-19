//! Router for `/api/v1`. The full contract is in `docs/api/stage1.md`; keep both in sync.

use api_types::API_PREFIX;
use axum::Router;
use axum::http::header;
use axum::routing::{get, post, put};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::trace::TraceLayer;

use crate::error;
use crate::middleware::{self, MakeUuidRequestId};
use crate::state::AppState;

mod audit;
mod auth;
mod github;
mod health;
mod me;
mod members;
mod passkeys;
mod projects;
mod setup;
mod users;
mod ws;

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/health", get(health::health))
        // setup
        .route("/setup/status", get(setup::status))
        .route("/setup", post(setup::complete))
        // login
        .route("/auth/login", post(auth::login_password))
        .route("/auth/login/totp", post(auth::login_totp))
        .route("/auth/login/recovery-code", post(auth::login_recovery_code))
        .route("/auth/login/passkey/start", post(auth::login_passkey_start))
        .route(
            "/auth/login/passkey/finish",
            post(auth::login_passkey_finish),
        )
        .route("/auth/passkey/start", post(auth::passwordless_start))
        .route("/auth/passkey/finish", post(auth::passwordless_finish))
        .route("/auth/logout", post(auth::logout))
        // step-up re-authentication
        .route("/auth/reauth", post(auth::reauth))
        .route(
            "/auth/reauth/passkey/start",
            post(auth::reauth_passkey_start),
        )
        .route(
            "/auth/reauth/passkey/finish",
            post(auth::reauth_passkey_finish),
        )
        // own account
        .route("/me", get(me::get_me).patch(me::update_me))
        .route("/me/password", post(me::change_password))
        .route("/me/totp/enrol", post(me::totp_enrol))
        .route("/me/totp/verify", post(me::totp_verify))
        .route("/me/totp/disable", post(me::totp_disable))
        .route("/me/recovery-codes", get(me::recovery_codes_status))
        .route(
            "/me/recovery-codes/regenerate",
            post(me::recovery_codes_regenerate),
        )
        .route("/me/sessions", get(me::list_sessions))
        .route(
            "/me/sessions/{id}",
            axum::routing::delete(me::revoke_session),
        )
        .route("/me/passkeys", get(passkeys::list))
        .route(
            "/me/passkeys/register/start",
            post(passkeys::register_start),
        )
        .route(
            "/me/passkeys/register/finish",
            post(passkeys::register_finish),
        )
        .route(
            "/me/passkeys/{id}",
            axum::routing::patch(passkeys::rename).delete(passkeys::delete),
        )
        // users (admin)
        .route("/users", get(users::list).post(users::create))
        .route(
            "/users/{id}",
            get(users::get).patch(users::update).delete(users::delete),
        )
        .route("/users/{id}/reset-password", post(users::reset_password))
        .route("/users/{id}/reset-mfa", post(users::reset_mfa))
        .route("/users/{id}/unlock", post(users::unlock))
        // projects
        .route("/projects", get(projects::list).post(projects::create))
        .route(
            "/projects/{id}",
            get(projects::get)
                .patch(projects::update)
                .delete(projects::archive),
        )
        .route("/projects/{id}/members", get(members::list))
        .route(
            "/projects/{id}/members/{user_id}",
            put(members::put).delete(members::remove),
        )
        // GitHub credentials (admin)
        .route(
            "/github-credentials",
            get(github::list).post(github::create),
        )
        .route(
            "/github-credentials/{id}",
            get(github::get)
                .patch(github::update)
                .delete(github::delete),
        )
        // audit (admin)
        .route("/audit-log", get(audit::list))
        // realtime
        .route("/ws", get(ws::upgrade))
        .fallback(error::not_found)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::csrf_guard,
        ));

    // Outermost first. Everything the API answers — including timeouts (408) and oversized
    // bodies (413) — passes through `security_headers` and carries the request id.
    let layers = ServiceBuilder::new()
        .layer(SetSensitiveHeadersLayer::new([
            header::COOKIE,
            header::SET_COOKIE,
            header::AUTHORIZATION,
        ]))
        .layer(axum::middleware::from_fn(middleware::sanitise_request_id))
        .layer(SetRequestIdLayer::x_request_id(MakeUuidRequestId))
        .layer(axum::middleware::from_fn(middleware::request_id_scope))
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(axum::middleware::from_fn(middleware::security_headers))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::request_timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::body_limit,
        ))
        .layer(RequestBodyLimitLayer::new(state.config.body_limit_bytes));

    Router::new()
        .nest(API_PREFIX, v1)
        .fallback(error::not_found)
        .layer(layers)
        .with_state(state)
}

/// Sets the session cookie (HttpOnly, SameSite=Strict, Path=/, Secure unless disabled for dev).
/// No `Max-Age`: a browser-session cookie; the server enforces expiry.
pub fn set_session_cookie(jar: CookieJar, state: &AppState, token: &str) -> CookieJar {
    let cookie = Cookie::build((state.config.session_cookie_name(), token.to_owned()))
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .path("/")
        .build();
    jar.add(cookie)
}

/// Expires the session cookie.
pub fn clear_session_cookie(jar: CookieJar, state: &AppState) -> CookieJar {
    let cookie = Cookie::build((state.config.session_cookie_name(), ""))
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time::Duration::ZERO)
        .build();
    jar.add(cookie)
}
