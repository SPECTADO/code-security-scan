//! Router for `/api/v1`. REST is kept only for the session flows, the session bootstrap, health,
//! public configuration and the WebSocket upgrade (ADR 0024). The contract is
//! `docs/api/ws-protocol.md` § 1 (endpoints) and `docs/api/stage1.md` (rules); keep them in sync.
//! Every other path answers `404 not_found`, including a method that is not listed for a kept
//! path (e.g. `PATCH /me`, now the WebSocket method `me.update`).

use api_types::API_PREFIX;
use axum::Router;
use axum::http::header;
use axum::routing::{MethodRouter, get, post};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::trace::TraceLayer;

use crate::error;
use crate::middleware::{self, MakeUuidRequestId};
use crate::state::AppState;

mod auth;
mod config;
mod health;
mod me;
mod setup;

/// A kept route: unlisted methods answer `404 not_found` (not `405`), like removed routes.
fn only(m: MethodRouter<AppState>) -> MethodRouter<AppState> {
    m.fallback(error::not_found)
}

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/health", only(get(health::health)))
        .route("/config", only(get(config::config)))
        // setup
        .route("/setup/status", only(get(setup::status)))
        .route("/setup", only(post(setup::complete)))
        // login
        .route("/auth/login", only(post(auth::login_password)))
        .route("/auth/login/totp", only(post(auth::login_totp)))
        .route(
            "/auth/login/recovery-code",
            only(post(auth::login_recovery_code)),
        )
        .route(
            "/auth/login/passkey/start",
            only(post(auth::login_passkey_start)),
        )
        .route(
            "/auth/login/passkey/finish",
            only(post(auth::login_passkey_finish)),
        )
        .route("/auth/passkey/start", only(post(auth::passwordless_start)))
        .route(
            "/auth/passkey/finish",
            only(post(auth::passwordless_finish)),
        )
        .route("/auth/logout", only(post(auth::logout)))
        // step-up re-authentication
        .route("/auth/reauth", only(post(auth::reauth)))
        .route(
            "/auth/reauth/passkey/start",
            only(post(auth::reauth_passkey_start)),
        )
        .route(
            "/auth/reauth/passkey/finish",
            only(post(auth::reauth_passkey_finish)),
        )
        // session bootstrap and the account steps that rotate the cookie
        .route("/me", only(get(me::get_me)))
        .route("/me/password", only(post(me::change_password)))
        .route("/me/totp/enrol", only(post(me::totp_enrol)))
        .route("/me/totp/verify", only(post(me::totp_verify)))
        // everything else: WebSocket RPC
        .route("/ws", only(get(crate::ws::upgrade)))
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
            middleware::tls_guard,
        ))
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
