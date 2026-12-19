//! Code Security Scan web UI: Rust with Native Shell (NSH 0.10.1), web target (WASM).
//!
//! Module map (see `frontend/README.md` for conventions):
//! - [`app`] — `AppCtx` (shared state), startup, navigation through the guard, session changes.
//! - [`route`] — every stage-1 route and the route guard (unit-tested).
//! - [`api`] — typed REST client for `docs/api/stage1.md` using `crates/api-types`.
//! - [`auth`] — setup, login, second factor, forced password change, TOTP enrolment.
//! - [`layout`] — top bar, role-dependent navigation, user menu, toasts, re-auth dialog host.
//! - [`pages`] — one directory per page with its own dictionary.
//! - [`ui`] — reusable building blocks for page authors.
//! - [`web`] — browser-only glue (WebSocket, WebAuthn), ADR 0013.
//! - [`i18n`] — dictionary registry (en, cs).
//!
//! The UI is an untrusted client: route guards only decide what is shown; the backend enforces
//! every permission.

pub mod api;
pub mod app;
pub mod auth;
pub mod clock;
pub mod i18n;
pub mod layout;
pub mod pages;
pub mod route;
pub mod ui;
pub mod util;
pub mod web;

use nsh_core::element::desktop::window as app_window;
use nsh_core::prelude::*;

use crate::app::AppCtx;

#[native_module("app/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

/// The root component (`nsh.json` `"root": "App"`).
#[component]
pub fn App() -> impl IntoElement {
    i18n::install();
    let ctx = AppCtx::new();
    // Applies WebSocket events to signals for the app's lifetime (queue-plus-spawn bridge).
    spawn(web::ws::pump(ctx));
    spawn(app::run(ctx));
    app_window().id("main").content(move || layout::shell(ctx))
}
