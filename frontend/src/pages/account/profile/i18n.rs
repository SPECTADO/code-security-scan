//! Texts of `/account` (`account_profile.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "account_profile";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("account_profile.title", "Profile", "Profil"),
        (
            "account_profile.intro",
            "Your display name and the language of the interface.",
            "Vaše zobrazované jméno a jazyk rozhraní.",
        ),
        ("account_profile.preferences", "Preferences", "Předvolby"),
        (
            "account_profile.display_name",
            "Display name",
            "Zobrazované jméno",
        ),
        ("account_profile.language", "Language", "Jazyk"),
        (
            "account_profile.language_hint",
            "The language is saved to your account and used on every device.",
            "Jazyk se uloží k vašemu účtu a použije se na všech zařízeních.",
        ),
        (
            "account_profile.saved",
            "Your profile was saved.",
            "Váš profil byl uložen.",
        ),
        (
            "account_profile.no_changes",
            "There is nothing to save.",
            "Není co uložit.",
        ),
        ("account_profile.account", "Account", "Účet"),
        ("account_profile.username", "Username", "Uživatelské jméno"),
        ("account_profile.email", "E-mail", "E-mail"),
        ("account_profile.role", "Role", "Role"),
        (
            "account_profile.auth_source",
            "Sign-in source",
            "Zdroj přihlášení",
        ),
        (
            "account_profile.auth_source.local",
            "Local account",
            "Místní účet",
        ),
        (
            "account_profile.auth_source.oidc",
            "Single sign-on",
            "Jednotné přihlášení",
        ),
        (
            "account_profile.bootstrap_admin",
            "Main administrator (cannot be deleted, disabled or demoted)",
            "Hlavní administrátor (nelze smazat, zakázat ani degradovat)",
        ),
        ("account_profile.session_started", "Started", "Zahájena"),
        ("account_profile.session_expires", "Expires", "Vyprší"),
        (
            "account_profile.security_link",
            "Password, authenticator app, passkeys and sessions",
            "Heslo, autentizační aplikace, přístupové klíče a relace",
        ),
    ],
};
