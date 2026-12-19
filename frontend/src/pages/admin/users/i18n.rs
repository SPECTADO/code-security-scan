//! Texts of `/admin/users` (`admin_users.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "admin_users";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("admin_users.title", "Users", "Uživatelé"),
        (
            "admin_users.search",
            "Search by username, name or e-mail",
            "Hledat podle uživatelského jména, jména nebo e-mailu",
        ),
        ("admin_users.new", "New user", "Nový uživatel"),
        (
            "admin_users.new_title",
            "Create a user",
            "Vytvořit uživatele",
        ),
        (
            "admin_users.new_hint",
            "The user must choose a new password at the first sign-in.",
            "Uživatel si při prvním přihlášení musí zvolit nové heslo.",
        ),
        (
            "admin_users.admin_hint",
            "An administrator must also set up an authenticator app (TOTP) at the first sign-in. Creating one asks you to confirm your identity.",
            "Administrátor si při prvním přihlášení musí navíc nastavit ověřovací aplikaci (TOTP). Vytvoření vyžaduje potvrzení vaší totožnosti.",
        ),
        ("admin_users.create", "Create user", "Vytvořit uživatele"),
        (
            "admin_users.created",
            "User “%{name}” was created.",
            "Uživatel „%{name}“ byl vytvořen.",
        ),
        ("admin_users.col_username", "Username", "Uživatelské jméno"),
        ("admin_users.col_name", "Name", "Jméno"),
        ("admin_users.col_email", "E-mail", "E-mail"),
        ("admin_users.col_role", "Role", "Role"),
        ("admin_users.col_status", "Status", "Stav"),
        (
            "admin_users.col_last_login",
            "Last sign-in",
            "Poslední přihlášení",
        ),
        ("admin_users.never", "never", "nikdy"),
        ("admin_users.locale", "Language", "Jazyk"),
        (
            "admin_users.initial_password",
            "Initial password",
            "Počáteční heslo",
        ),
        ("admin_users.status_active", "active", "aktivní"),
        ("admin_users.status_disabled", "disabled", "zakázaný"),
        ("admin_users.status_locked", "locked", "uzamčený"),
        (
            "admin_users.status_password_change",
            "must change password",
            "musí změnit heslo",
        ),
        ("admin_users.filter_role", "Role", "Role"),
        ("admin_users.filter_all", "All", "Všechny"),
        (
            "admin_users.filter_disabled",
            "Disabled accounts",
            "Zakázané účty",
        ),
        ("admin_users.hide_disabled", "Hide", "Skrýt"),
        ("admin_users.show_disabled", "Show", "Zobrazit"),
    ],
};
