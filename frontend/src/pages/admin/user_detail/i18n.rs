//! Texts of `/admin/users/:id` (`admin_user_detail.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "admin_user_detail";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("admin_user_detail.title", "User", "Uživatel"),
        (
            "admin_user_detail.back",
            "← All users",
            "← Všichni uživatelé",
        ),
        ("admin_user_detail.account", "Account", "Účet"),
        (
            "admin_user_detail.username",
            "Username",
            "Uživatelské jméno",
        ),
        ("admin_user_detail.role", "Role", "Role"),
        ("admin_user_detail.status", "Status", "Stav"),
        (
            "admin_user_detail.auth_source",
            "Sign-in source",
            "Zdroj přihlášení",
        ),
        (
            "admin_user_detail.totp",
            "Authenticator app (TOTP)",
            "Ověřovací aplikace (TOTP)",
        ),
        ("admin_user_detail.passkeys", "Passkeys", "Passkeys"),
        (
            "admin_user_detail.last_login",
            "Last sign-in",
            "Poslední přihlášení",
        ),
        ("admin_user_detail.created", "Created", "Vytvořen"),
        (
            "admin_user_detail.bootstrap_note",
            "This is the main administrator. It cannot be demoted, disabled or deleted.",
            "Toto je hlavní administrátor. Nelze mu změnit roli, zakázat ho ani smazat.",
        ),
        (
            "admin_user_detail.self_note",
            "This is your own account. Use your account pages to change your password or security settings.",
            "Toto je váš vlastní účet. Heslo a zabezpečení změníte na stránkách svého účtu.",
        ),
        ("admin_user_detail.profile", "Profile", "Profil"),
        (
            "admin_user_detail.display_name",
            "Display name",
            "Zobrazované jméno",
        ),
        ("admin_user_detail.email", "E-mail", "E-mail"),
        ("admin_user_detail.locale", "Language", "Jazyk"),
        ("admin_user_detail.role_section", "Role", "Role"),
        (
            "admin_user_detail.role_hint",
            "Changing the role signs the user out everywhere. Promoting a user to administrator removes their project memberships, because administrators can access every project.",
            "Změna role uživatele všude odhlásí. Povýšení na administrátora odebere členství v projektech, protože administrátoři mají přístup ke všem projektům.",
        ),
        (
            "admin_user_detail.role_change",
            "Change role",
            "Změnit roli",
        ),
        (
            "admin_user_detail.role_confirm_title",
            "Change the role?",
            "Změnit roli?",
        ),
        (
            "admin_user_detail.role_confirm_text",
            "“%{name}” will become: %{role}.",
            "Uživatel „%{name}“ bude mít roli: %{role}.",
        ),
        (
            "admin_user_detail.role_changed",
            "The role was changed.",
            "Role byla změněna.",
        ),
        ("admin_user_detail.status_section", "Access", "Přístup"),
        (
            "admin_user_detail.status_hint",
            "A disabled account cannot sign in and is signed out everywhere.",
            "Zakázaný účet se nemůže přihlásit a je všude odhlášen.",
        ),
        (
            "admin_user_detail.disable",
            "Disable account",
            "Zakázat účet",
        ),
        ("admin_user_detail.enable", "Enable account", "Povolit účet"),
        (
            "admin_user_detail.disable_title",
            "Disable this account?",
            "Zakázat tento účet?",
        ),
        (
            "admin_user_detail.disable_text",
            "“%{name}” will be signed out everywhere and cannot sign in until you enable the account again.",
            "Uživatel „%{name}“ bude všude odhlášen a nebude se moci přihlásit, dokud účet znovu nepovolíte.",
        ),
        (
            "admin_user_detail.disabled_done",
            "The account was disabled.",
            "Účet byl zakázán.",
        ),
        (
            "admin_user_detail.enabled_done",
            "The account was enabled.",
            "Účet byl povolen.",
        ),
        (
            "admin_user_detail.unlock",
            "Unlock account",
            "Odemknout účet",
        ),
        (
            "admin_user_detail.unlocked_done",
            "The account was unlocked.",
            "Účet byl odemknut.",
        ),
        (
            "admin_user_detail.security_section",
            "Password and second factor",
            "Heslo a druhý faktor",
        ),
        (
            "admin_user_detail.security_hint",
            "Both actions sign the user out everywhere and ask you to confirm your identity.",
            "Obě akce uživatele všude odhlásí a vyžadují potvrzení vaší totožnosti.",
        ),
        (
            "admin_user_detail.password_reset",
            "Reset password",
            "Obnovit heslo",
        ),
        (
            "admin_user_detail.password_reset_hint",
            "Set a temporary password. The user must replace it at the next sign-in.",
            "Nastavte dočasné heslo. Uživatel ho bude muset při příštím přihlášení změnit.",
        ),
        (
            "admin_user_detail.new_password",
            "Temporary password",
            "Dočasné heslo",
        ),
        (
            "admin_user_detail.password_reset_apply",
            "Set temporary password",
            "Nastavit dočasné heslo",
        ),
        (
            "admin_user_detail.password_reset_done",
            "The password was reset.",
            "Heslo bylo obnoveno.",
        ),
        (
            "admin_user_detail.mfa_reset",
            "Reset second factor",
            "Obnovit druhý faktor",
        ),
        (
            "admin_user_detail.mfa_title",
            "Reset the second factor?",
            "Obnovit druhý faktor?",
        ),
        (
            "admin_user_detail.mfa_text",
            "The authenticator app, recovery codes and passkeys of “%{name}” will be removed. An administrator must set up a new authenticator app at the next sign-in.",
            "Ověřovací aplikace, záložní kódy a passkeys uživatele „%{name}“ budou odstraněny. Administrátor si při příštím přihlášení musí nastavit novou ověřovací aplikaci.",
        ),
        (
            "admin_user_detail.mfa_reset_done",
            "The second factor was reset.",
            "Druhý faktor byl obnoven.",
        ),
        (
            "admin_user_detail.danger_section",
            "Delete account",
            "Smazání účtu",
        ),
        (
            "admin_user_detail.delete_hint",
            "Deleting removes the account, its credentials and its project memberships. The audit log keeps its history.",
            "Smazání odstraní účet, jeho přihlašovací údaje a členství v projektech. Auditní záznam zůstane zachován.",
        ),
        (
            "admin_user_detail.delete",
            "Delete user",
            "Smazat uživatele",
        ),
        (
            "admin_user_detail.delete_title",
            "Delete this user?",
            "Smazat tohoto uživatele?",
        ),
        (
            "admin_user_detail.delete_text",
            "“%{name}” will be deleted. This cannot be undone.",
            "Uživatel „%{name}“ bude smazán. Akci nelze vrátit.",
        ),
        (
            "admin_user_detail.deleted_done",
            "User “%{name}” was deleted.",
            "Uživatel „%{name}“ byl smazán.",
        ),
    ],
};
