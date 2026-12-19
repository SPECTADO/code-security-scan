//! Texts of the application shell (`layout.*`).

use crate::i18n::Dict;

pub const DICT: Dict = Dict {
    prefix: "layout",
    entries: &[
        ("layout.nav.projects", "Projects", "Projekty"),
        ("layout.nav.users", "Users", "Uživatelé"),
        ("layout.nav.new_project", "New project", "Nový projekt"),
        (
            "layout.nav.github_credentials",
            "GitHub credentials",
            "Přístupy ke GitHubu",
        ),
        ("layout.nav.audit_log", "Audit log", "Auditní záznam"),
        ("layout.user_menu", "User menu", "Uživatelská nabídka"),
        ("layout.menu.account", "Account", "Účet"),
        ("layout.menu.security", "Security", "Zabezpečení"),
        ("layout.menu.language", "Language", "Jazyk"),
        ("layout.menu.sign_out", "Sign out", "Odhlásit se"),
        (
            "layout.ws.label",
            "Live updates: %{status}",
            "Živé aktualizace: %{status}",
        ),
        ("layout.ws.idle", "off", "vypnuto"),
        ("layout.ws.connecting", "connecting", "připojování"),
        ("layout.ws.open", "connected", "připojeno"),
        (
            "layout.ws.closed",
            "disconnected (%{code})",
            "odpojeno (%{code})",
        ),
        (
            "layout.backend_unreachable",
            "The server is not reachable: %{detail}",
            "Server není dostupný: %{detail}",
        ),
    ],
};
