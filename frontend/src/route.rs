//! URL routing: every stage-1 route, parsing from and rendering to a path, and the route guard.
//!
//! NSH has no router for Rust apps (ADR 0013), so the app owns this enum. The app reads the URL
//! with `app_url()`, writes it with `set_app_url_with(path, HistoryBehavior)` and follows
//! back/forward with `next_app_url_change()` (see `app.rs`). The guard below only decides what the
//! UI shows; the backend enforces every permission.

use api_types::auth::SessionState;

/// Tabs of the project detail page (`/projects/:id`, `/projects/:id/members`,
/// `/projects/:id/settings`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectTab {
    Overview,
    Members,
    /// Admin only.
    Settings,
}

/// Every page of the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Before the first `GET /setup/status` + `GET /me` answers: nothing decided yet.
    Loading,
    /// `/` — redirects to the home page of the session.
    Home,
    // --- public / login flow ---
    /// `/setup` — first-run setup (only while no admin exists).
    Setup,
    /// `/login` — first factor (password or passwordless passkey).
    Login,
    /// `/login/second-factor` — session `pending_second_factor`.
    LoginSecondFactor,
    /// `/login/change-password` — session `pending_password_change`.
    LoginChangePassword,
    /// `/login/enrol-totp` — session `pending_totp_enrolment`.
    LoginEnrolTotp,
    // --- any full session ---
    /// `/projects`
    Projects,
    /// `/projects/:id[/members|/settings]`
    Project { id: String, tab: ProjectTab },
    /// `/account` — profile and locale.
    Account,
    /// `/account/security` — password, TOTP, recovery codes, passkeys, sessions.
    AccountSecurity,
    // --- admin only ---
    /// `/admin/users`
    AdminUsers,
    /// `/admin/users/:id`
    AdminUser { id: String },
    /// `/admin/projects/new`
    AdminProjectNew,
    /// `/admin/github-credentials`
    AdminGithubCredentials,
    /// `/admin/audit-log`
    AdminAuditLog,
    /// Anything else (the original path is kept so the URL stays as typed).
    NotFound(String),
}

/// Who may see a route (UI only; the backend decides for real).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Always shown (loading, not found).
    Any,
    /// Only while setup is open.
    SetupOnly,
    /// Only without a session.
    Anonymous,
    /// Only for a session in this pending state.
    Pending(SessionState),
    /// A `full` session, any role.
    User,
    /// A `full` session with role `admin`.
    Admin,
}

impl Route {
    /// Parses a path (query and fragment are ignored).
    pub fn parse(path: &str) -> Route {
        let path = path.split(['?', '#']).next().unwrap_or("/");
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        match segments.as_slice() {
            [] => Route::Home,
            ["setup"] => Route::Setup,
            ["login"] => Route::Login,
            ["login", "second-factor"] => Route::LoginSecondFactor,
            ["login", "change-password"] => Route::LoginChangePassword,
            ["login", "enrol-totp"] => Route::LoginEnrolTotp,
            ["projects"] => Route::Projects,
            ["projects", id] => Route::Project {
                id: (*id).to_owned(),
                tab: ProjectTab::Overview,
            },
            ["projects", id, "members"] => Route::Project {
                id: (*id).to_owned(),
                tab: ProjectTab::Members,
            },
            ["projects", id, "settings"] => Route::Project {
                id: (*id).to_owned(),
                tab: ProjectTab::Settings,
            },
            ["account"] => Route::Account,
            ["account", "security"] => Route::AccountSecurity,
            ["admin", "users"] => Route::AdminUsers,
            ["admin", "users", id] => Route::AdminUser {
                id: (*id).to_owned(),
            },
            ["admin", "projects", "new"] => Route::AdminProjectNew,
            ["admin", "github-credentials"] => Route::AdminGithubCredentials,
            ["admin", "audit-log"] => Route::AdminAuditLog,
            _ => Route::NotFound(path.to_owned()),
        }
    }

    /// The canonical path of the route.
    pub fn path(&self) -> String {
        match self {
            Route::Loading | Route::Home => "/".into(),
            Route::Setup => "/setup".into(),
            Route::Login => "/login".into(),
            Route::LoginSecondFactor => "/login/second-factor".into(),
            Route::LoginChangePassword => "/login/change-password".into(),
            Route::LoginEnrolTotp => "/login/enrol-totp".into(),
            Route::Projects => "/projects".into(),
            Route::Project { id, tab } => match tab {
                ProjectTab::Overview => format!("/projects/{id}"),
                ProjectTab::Members => format!("/projects/{id}/members"),
                ProjectTab::Settings => format!("/projects/{id}/settings"),
            },
            Route::Account => "/account".into(),
            Route::AccountSecurity => "/account/security".into(),
            Route::AdminUsers => "/admin/users".into(),
            Route::AdminUser { id } => format!("/admin/users/{id}"),
            Route::AdminProjectNew => "/admin/projects/new".into(),
            Route::AdminGithubCredentials => "/admin/github-credentials".into(),
            Route::AdminAuditLog => "/admin/audit-log".into(),
            Route::NotFound(path) => path.clone(),
        }
    }

    pub fn access(&self) -> Access {
        match self {
            Route::Loading | Route::NotFound(_) | Route::Home => Access::Any,
            Route::Setup => Access::SetupOnly,
            Route::Login => Access::Anonymous,
            Route::LoginSecondFactor => Access::Pending(SessionState::PendingSecondFactor),
            Route::LoginChangePassword => Access::Pending(SessionState::PendingPasswordChange),
            Route::LoginEnrolTotp => Access::Pending(SessionState::PendingTotpEnrolment),
            Route::Projects | Route::Project { .. } | Route::Account | Route::AccountSecurity => {
                Access::User
            }
            Route::AdminUsers
            | Route::AdminUser { .. }
            | Route::AdminProjectNew
            | Route::AdminGithubCredentials
            | Route::AdminAuditLog => Access::Admin,
        }
    }

    /// The route that completes a pending session state.
    pub fn for_pending(state: SessionState) -> Route {
        match state {
            SessionState::PendingSecondFactor => Route::LoginSecondFactor,
            SessionState::PendingPasswordChange => Route::LoginChangePassword,
            SessionState::PendingTotpEnrolment => Route::LoginEnrolTotp,
            SessionState::Full => Route::Projects,
        }
    }

    /// Whether this route is worth returning to after login (deep links into the app).
    pub fn is_return_target(&self) -> bool {
        matches!(self.access(), Access::User | Access::Admin)
    }
}

/// What the guard knows about the client's authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionView {
    /// Still loading `GET /setup/status` / `GET /me`.
    Unknown,
    /// No session (`401` from `GET /me`).
    Anonymous,
    /// A pending session in the given state.
    Pending(SessionState),
    /// A full session.
    Full { admin: bool },
}

/// Result of the guard for a requested route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard {
    /// Show the requested route.
    Show,
    /// Show a "forbidden" page while keeping the URL (a user on an admin page).
    Forbidden,
    /// Replace the URL with another route.
    Redirect(Route),
}

/// The route guard. `setup_open` is `true` while `GET /setup/status` says `initialized: false`.
/// `return_to` is where a deep link wanted to go before login.
pub fn guard(
    route: &Route,
    setup_open: bool,
    session: SessionView,
    return_to: Option<&Route>,
) -> Guard {
    if matches!(route, Route::Loading) || session == SessionView::Unknown {
        return Guard::Show;
    }
    // While no admin exists, everything leads to setup, except the TOTP enrolment that setup
    // itself starts (the admin exists once POST /setup succeeded; the status is refreshed then).
    if setup_open {
        return match (route, session) {
            (Route::Setup, _) => Guard::Show,
            (_, SessionView::Pending(state)) => pending(route, state),
            _ => Guard::Redirect(Route::Setup),
        };
    }
    let home = |admin: bool| -> Route {
        match return_to {
            Some(r) if r.access() != Access::Admin || admin => r.clone(),
            _ => Route::Projects,
        }
    };
    match session {
        SessionView::Unknown => Guard::Show,
        SessionView::Anonymous => match route.access() {
            Access::Any if *route == Route::Home => Guard::Redirect(Route::Login),
            Access::Any | Access::Anonymous => Guard::Show,
            _ => Guard::Redirect(Route::Login),
        },
        SessionView::Pending(state) => pending(route, state),
        SessionView::Full { admin } => match route.access() {
            Access::Any if *route == Route::Home => Guard::Redirect(home(admin)),
            Access::Any | Access::User => Guard::Show,
            Access::Admin if admin => Guard::Show,
            Access::Admin => Guard::Forbidden,
            Access::SetupOnly | Access::Anonymous | Access::Pending(_) => {
                Guard::Redirect(home(admin))
            }
        },
    }
}

fn pending(route: &Route, state: SessionState) -> Guard {
    let step = Route::for_pending(state);
    if *route == step {
        Guard::Show
    } else {
        Guard::Redirect(step)
    }
}

/// Splits `http://host:port/path?q` into (`http://host:port`, `/path?q`).
pub fn split_url(url: &str) -> (String, String) {
    let after_scheme = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[after_scheme..].find('/') {
        Some(i) => (
            url[..after_scheme + i].to_owned(),
            url[after_scheme + i..].to_owned(),
        ),
        None => (url.to_owned(), "/".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[&str] = &[
        "/setup",
        "/login",
        "/login/second-factor",
        "/login/change-password",
        "/login/enrol-totp",
        "/projects",
        "/projects/p1",
        "/projects/p1/members",
        "/projects/p1/settings",
        "/account",
        "/account/security",
        "/admin/users",
        "/admin/users/u1",
        "/admin/projects/new",
        "/admin/github-credentials",
        "/admin/audit-log",
    ];

    #[test]
    fn every_route_round_trips() {
        for path in ALL {
            let route = Route::parse(path);
            assert!(
                !matches!(route, Route::NotFound(_)),
                "{path} is not registered"
            );
            assert_eq!(&route.path(), path);
        }
    }

    #[test]
    fn parses_details() {
        assert_eq!(Route::parse("/"), Route::Home);
        assert_eq!(Route::parse("/projects/"), Route::Projects);
        assert_eq!(
            Route::parse("/projects/p2?tab=x"),
            Route::Project {
                id: "p2".into(),
                tab: ProjectTab::Overview
            }
        );
        assert_eq!(Route::parse("/nope/x"), Route::NotFound("/nope/x".into()));
        assert_eq!(Route::parse("/nope/x").path(), "/nope/x");
    }

    #[test]
    fn anonymous_users_go_to_login() {
        let s = SessionView::Anonymous;
        assert_eq!(
            guard(&Route::Projects, false, s, None),
            Guard::Redirect(Route::Login)
        );
        assert_eq!(
            guard(&Route::AdminUsers, false, s, None),
            Guard::Redirect(Route::Login)
        );
        assert_eq!(
            guard(&Route::Home, false, s, None),
            Guard::Redirect(Route::Login)
        );
        assert_eq!(guard(&Route::Login, false, s, None), Guard::Show);
        assert_eq!(
            guard(&Route::Setup, false, s, None),
            Guard::Redirect(Route::Login)
        );
        assert_eq!(
            guard(&Route::LoginSecondFactor, false, s, None),
            Guard::Redirect(Route::Login)
        );
    }

    #[test]
    fn open_setup_captures_everything() {
        let s = SessionView::Anonymous;
        assert_eq!(
            guard(&Route::Login, true, s, None),
            Guard::Redirect(Route::Setup)
        );
        assert_eq!(guard(&Route::Setup, true, s, None), Guard::Show);
        let te = SessionView::Pending(SessionState::PendingTotpEnrolment);
        assert_eq!(guard(&Route::LoginEnrolTotp, true, te, None), Guard::Show);
        assert_eq!(
            guard(&Route::Projects, true, te, None),
            Guard::Redirect(Route::LoginEnrolTotp)
        );
    }

    #[test]
    fn pending_sessions_are_held_on_their_step() {
        for (state, step) in [
            (SessionState::PendingSecondFactor, Route::LoginSecondFactor),
            (
                SessionState::PendingPasswordChange,
                Route::LoginChangePassword,
            ),
            (SessionState::PendingTotpEnrolment, Route::LoginEnrolTotp),
        ] {
            let s = SessionView::Pending(state);
            assert_eq!(guard(&step, false, s, None), Guard::Show);
            for other in [
                Route::Projects,
                Route::Login,
                Route::AdminUsers,
                Route::Home,
            ] {
                assert_eq!(guard(&other, false, s, None), Guard::Redirect(step.clone()));
            }
        }
    }

    #[test]
    fn full_sessions_respect_roles_and_return_targets() {
        let user = SessionView::Full { admin: false };
        let admin = SessionView::Full { admin: true };
        assert_eq!(
            guard(&Route::AdminUsers, false, user, None),
            Guard::Forbidden
        );
        assert_eq!(guard(&Route::AdminUsers, false, admin, None), Guard::Show);
        assert_eq!(
            guard(&Route::Login, false, user, None),
            Guard::Redirect(Route::Projects)
        );
        let deep = Route::Project {
            id: "p2".into(),
            tab: ProjectTab::Members,
        };
        assert_eq!(
            guard(&Route::Login, false, user, Some(&deep)),
            Guard::Redirect(deep.clone())
        );
        assert_eq!(
            guard(&Route::Home, false, admin, Some(&deep)),
            Guard::Redirect(deep)
        );
        // A user is not sent back to an admin page they cannot see.
        assert_eq!(
            guard(&Route::Login, false, user, Some(&Route::AdminAuditLog)),
            Guard::Redirect(Route::Projects)
        );
        assert_eq!(
            guard(&Route::LoginEnrolTotp, false, admin, None),
            Guard::Redirect(Route::Projects)
        );
    }

    #[test]
    fn splits_urls() {
        assert_eq!(
            split_url("http://127.0.0.1:8787/projects/p1"),
            ("http://127.0.0.1:8787".into(), "/projects/p1".into())
        );
        assert_eq!(
            split_url("https://x.dev"),
            ("https://x.dev".into(), "/".into())
        );
    }
}
