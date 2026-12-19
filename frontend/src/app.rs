//! Application state (`AppCtx`), startup, navigation through the route guard, and session
//! transitions. Every page receives the `AppCtx`; it is `Copy` (signals only).

use std::time::Duration;

use api_types::auth::{LoginResponse, SecondFactorMethod, SessionState};
use api_types::me::{MeResponse, UpdateMeRequest};
use api_types::ws::ServerEvent;
use api_types::{GlobalRole, Locale};
use nsh_core::prelude::*;
use nsh_core::url_scheme::HistoryBehavior;

use crate::api::{ApiError, endpoints};
use crate::route::{Guard, Route, SessionView, guard, split_url};
use crate::ui::toast::{Toast, ToastKind};

/// State of the live-update WebSocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsStatus {
    Idle,
    Connecting,
    Open,
    Closed(u16),
}

/// The app's shared state. All fields are signals, so the struct is `Copy` and can be moved into
/// closures and tasks freely.
#[derive(Clone, Copy)]
pub struct AppCtx {
    /// The route currently shown (after the guard).
    pub route: Signal<Route>,
    /// `true` when the shown route is an admin page and the user is not an admin.
    pub forbidden: Signal<bool>,
    /// `scheme://host:port` of the page; API URLs are built from it.
    pub origin: Signal<String>,
    /// `true` while `GET /setup/status` reports `initialized: false`.
    pub setup_open: Signal<bool>,
    /// `false` until the startup requests answered.
    pub session_known: Signal<bool>,
    /// The current user and session (`GET /me`), `None` without a session.
    pub me: Signal<Option<MeResponse>>,
    /// Methods offered for `pending_second_factor` (from the last `LoginResponse`).
    pub second_factor_methods: Signal<Vec<SecondFactorMethod>>,
    /// A deep link to open once the session is full.
    pub return_to: Signal<Option<Route>>,
    pub toasts: Signal<Vec<Toast>>,
    pub(crate) toast_seq: Signal<u64>,
    /// `true` while the re-authentication dialog is open (see `ui::reauth`).
    pub reauth_open: Signal<bool>,
    pub ws_status: Signal<WsStatus>,
    /// The last `event` message from the WebSocket.
    pub ws_last_event: Signal<Option<ServerEvent>>,
    /// Text of a fatal startup problem (backend unreachable), shown above the app.
    pub startup_error: Signal<Option<String>>,
    /// The root component's owner: tasks that must outlive the page that started them run
    /// under it ([`AppCtx::spawn_app`]).
    root: Owner,
}

impl AppCtx {
    pub fn new() -> Self {
        AppCtx {
            route: signal(Route::Loading),
            forbidden: signal(false),
            origin: signal(String::new()),
            setup_open: signal(false),
            session_known: signal(false),
            me: signal(None),
            second_factor_methods: signal(Vec::new()),
            return_to: signal(None),
            toasts: signal(Vec::new()),
            toast_seq: signal(0),
            reauth_open: signal(false),
            ws_status: signal(WsStatus::Idle),
            ws_last_event: signal(None),
            startup_error: signal(None),
            root: Owner::current(),
        }
    }

    /// Spawns a task owned by the app rather than by the current page or menu, so it survives
    /// navigation (sign-out from a closing menu, session refreshes).
    pub fn spawn_app(&self, task: impl std::future::Future<Output = ()> + 'static) {
        self.root.run(|| {
            spawn(task);
        });
    }

    // --- session queries ------------------------------------------------------------------------

    /// What the guard knows (untracked).
    pub fn session_view(&self) -> SessionView {
        if !self.session_known.get_untracked() {
            return SessionView::Unknown;
        }
        match self.me.get_untracked() {
            None => SessionView::Anonymous,
            Some(me) => match me.session.state {
                SessionState::Full => SessionView::Full {
                    admin: me.user.role == GlobalRole::Admin,
                },
                state => SessionView::Pending(state),
            },
        }
    }

    /// Reactive: whether the current user is a full-session admin.
    pub fn is_admin(&self) -> bool {
        self.me.get().is_some_and(|me| {
            me.session.state == SessionState::Full && me.user.role == GlobalRole::Admin
        })
    }

    /// Reactive: whether there is a full session.
    pub fn is_full(&self) -> bool {
        self.me
            .get()
            .is_some_and(|me| me.session.state == SessionState::Full)
    }

    // --- navigation -----------------------------------------------------------------------------

    /// Opens `target` as a new history entry (through the guard).
    pub fn navigate(&self, target: Route) {
        self.go(target, Some(HistoryBehavior::Push));
    }

    /// Opens `target`, replacing the current history entry.
    pub fn replace(&self, target: Route) {
        self.go(target, Some(HistoryBehavior::Replace));
    }

    /// Re-applies the guard to the current route (after a session change).
    pub fn reroute(&self) {
        let current = self.route.get_untracked();
        self.go(current, Some(HistoryBehavior::Replace));
    }

    /// Shows `target` after the guard. `history` is `None` when the browser already moved
    /// (back/forward); redirects always replace the entry.
    pub fn go(&self, target: Route, history: Option<HistoryBehavior>) {
        let session = self.session_view();
        let return_to = self.return_to.get_untracked();
        let decision = guard(
            &target,
            self.setup_open.get_untracked(),
            session,
            return_to.as_ref(),
        );
        let (shown, history, forbidden) = match decision {
            Guard::Show => (target.clone(), history, false),
            Guard::Forbidden => (target.clone(), history, true),
            Guard::Redirect(to) => {
                if target.is_return_target()
                    && matches!(session, SessionView::Anonymous | SessionView::Pending(_))
                {
                    self.return_to.set(Some(target.clone()));
                }
                (to, Some(HistoryBehavior::Replace), false)
            }
        };
        if let SessionView::Full { .. } = session
            && shown.is_return_target()
        {
            self.return_to.set(None);
        }
        if let Some(history) = history
            && let Err(e) = set_app_url_with(shown.path(), history)
        {
            log_line(&format!("set_app_url failed: {e}"));
        }
        batch(|| {
            self.forbidden.set(forbidden);
            self.route.set(shown);
        });
        if matches!(session, SessionView::Full { .. }) {
            crate::web::ws::connect(*self);
        } else {
            crate::web::ws::disconnect();
        }
    }

    // --- session transitions --------------------------------------------------------------------

    /// Applies the answer of a login step (`/auth/login*`, `/setup`, `/me/password`,
    /// `/me/totp/verify`) and routes to the next step or into the app.
    pub async fn apply_login(&self, response: LoginResponse) {
        self.second_factor_methods
            .set(response.second_factor_methods.clone());
        match response.me {
            Some(me) if response.status == SessionState::Full => self.set_me(Some(me)),
            _ => match endpoints::me_local(*self).await {
                Ok(me) => self.set_me(Some(me)),
                Err(e) => {
                    self.toast_error(&e);
                    self.set_me(None);
                }
            },
        }
        if self.setup_open.get_untracked()
            && let Ok(status) = endpoints::setup_status(*self).await
        {
            self.setup_open.set(!status.initialized);
        }
        self.reroute();
    }

    /// Replaces the user, applying their locale.
    pub fn set_me(&self, me: Option<MeResponse>) {
        if let Some(me) = &me {
            crate::i18n::apply_locale(me.user.locale.as_str());
        }
        self.me.set(me);
    }

    /// Re-reads `GET /me` and re-routes (after a pending-state `403`).
    pub fn refresh_session(&self) {
        let ctx = *self;
        self.spawn_app(async move {
            match endpoints::me_local(ctx).await {
                Ok(me) => ctx.set_me(Some(me)),
                Err(e) if e.is(api_types::ErrorCode::Unauthenticated) => ctx.me.set(None),
                Err(e) => ctx.toast_error(&e),
            }
            ctx.reroute();
        });
    }

    /// The server says the session is gone: forget it and go to `/login`, remembering the page.
    pub fn session_lost(&self) {
        let had_session = self.me.get_untracked().is_some();
        crate::web::ws::disconnect();
        self.me.set(None);
        self.reauth_open.set(false);
        crate::ui::reauth::cancel_pending();
        if had_session {
            self.toast(ToastKind::Error, t!("error.unauthenticated"));
        }
        self.reroute();
    }

    /// Signs out (`POST /auth/logout`) and goes to `/login`.
    pub async fn logout(&self) {
        // The session ends either way; a failed request only leaves a server-side session that
        // expires on its own.
        if let Err(e) = endpoints::logout(*self).await {
            log_line(&format!("logout failed: {e:?}"));
        }
        crate::web::ws::disconnect();
        self.me.set(None);
        self.return_to.set(None);
        self.second_factor_methods.set(Vec::new());
        self.navigate(Route::Login);
    }

    /// Switches the UI language; with a full session it is saved through `PATCH /me`.
    pub fn change_locale(&self, locale: Locale) {
        crate::i18n::apply_locale(locale.as_str());
        if !self.is_full_untracked() {
            return;
        }
        let ctx = *self;
        self.spawn_app(async move {
            let body = UpdateMeRequest {
                display_name: None,
                locale: Some(locale),
            };
            match endpoints::update_me(ctx, &body).await {
                Ok(me) => ctx.me.set(Some(me)),
                Err(e) => ctx.toast_error(&e),
            }
        });
    }

    fn is_full_untracked(&self) -> bool {
        self.me
            .get_untracked()
            .is_some_and(|me| me.session.state == SessionState::Full)
    }

    // --- toasts ---------------------------------------------------------------------------------

    /// Shows a toast that disappears after a few seconds.
    pub fn toast(&self, kind: ToastKind, text: impl Into<String>) {
        let id = self.toast_seq.get_untracked() + 1;
        self.toast_seq.set(id);
        let text = text.into();
        self.toasts
            .update(|list| list.push(Toast { id, kind, text }));
    }

    pub fn toast_success(&self, text: impl Into<String>) {
        self.toast(ToastKind::Success, text);
    }

    /// Shows an API error as a toast (translated).
    pub fn toast_error(&self, error: &ApiError) {
        self.toast(ToastKind::Error, error.message());
    }

    pub fn dismiss_toast(&self, id: u64) {
        self.toasts.update(|list| list.retain(|t| t.id != id));
    }
}

impl Default for AppCtx {
    fn default() -> Self {
        Self::new()
    }
}

/// How long a toast stays.
pub const TOAST_DURATION: Duration = Duration::from_secs(6);

/// Logs to the browser console (NSH's `eprintln!` reaches it on the web through the runtime's
/// log, when the runtime forwards it).
pub fn log_line(msg: &str) {
    eprintln!("[css] {msg}");
}

/// Startup: read the page URL (deep link), ask the backend about setup and the session, route
/// through the guard, then follow back/forward for the app's lifetime.
pub async fn run(ctx: AppCtx) {
    let url = app_url().await.unwrap_or_default();
    let (origin, path) = split_url(&url);
    ctx.origin.set(origin);

    match endpoints::setup_status(ctx).await {
        Ok(status) => ctx.setup_open.set(!status.initialized),
        Err(e) => {
            log_line(&format!("GET /setup/status failed: {e:?}"));
            ctx.startup_error.set(Some(e.message()));
        }
    }
    match endpoints::me_local(ctx).await {
        Ok(me) => ctx.set_me(Some(me)),
        Err(e) if e.is(api_types::ErrorCode::Unauthenticated) => ctx.me.set(None),
        Err(e) => {
            log_line(&format!("GET /me failed: {e:?}"));
            ctx.me.set(None);
        }
    }
    ctx.session_known.set(true);
    ctx.go(Route::parse(&path), Some(HistoryBehavior::Replace));
    loop {
        let change = next_app_url_change().await;
        let (_, path) = split_url(&change.url);
        ctx.go(Route::parse(&path), None);
    }
}
