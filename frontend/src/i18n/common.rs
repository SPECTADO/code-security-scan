//! Shared texts: generic words (`common.*`), API error codes (`error.*`) and validation reasons
//! (`common.reason.*`). Page modules reuse these instead of repeating them.

use super::Dict;

pub const COMMON: Dict = Dict {
    prefix: "common",
    entries: &[
        (
            "common.app_title",
            "Code Security Scan",
            "Code Security Scan",
        ),
        ("common.loading", "Loading…", "Načítání…"),
        ("common.save", "Save", "Uložit"),
        ("common.cancel", "Cancel", "Zrušit"),
        ("common.confirm", "Confirm", "Potvrdit"),
        ("common.delete", "Delete", "Smazat"),
        ("common.close", "Close", "Zavřít"),
        ("common.continue", "Continue", "Pokračovat"),
        ("common.back", "Back", "Zpět"),
        ("common.search", "Search", "Hledat"),
        ("common.retry", "Try again", "Zkusit znovu"),
        ("common.yes", "Yes", "Ano"),
        ("common.no", "No", "Ne"),
        ("common.none", "—", "—"),
        ("common.saved", "Saved.", "Uloženo."),
        (
            "common.page_of",
            "Page %{page} of %{pages}",
            "Strana %{page} z %{pages}",
        ),
        ("common.total", "%{total} total", "Celkem %{total}"),
        ("common.previous", "Previous", "Předchozí"),
        ("common.next", "Next", "Další"),
        ("common.empty", "Nothing here yet.", "Zatím tu nic není."),
        (
            "common.not_found_title",
            "Page not found",
            "Stránka nenalezena",
        ),
        (
            "common.not_found_text",
            "There is no page at %{path}.",
            "Na adrese %{path} žádná stránka není.",
        ),
        ("common.forbidden_title", "Not allowed", "Nepovoleno"),
        (
            "common.forbidden_text",
            "This page is for administrators only.",
            "Tato stránka je jen pro administrátory.",
        ),
        ("common.go_home", "Go to projects", "Přejít na projekty"),
        (
            "common.placeholder",
            "This page is registered and will be completed in a later step.",
            "Tato stránka je zaregistrovaná a bude dokončena v dalším kroku.",
        ),
        ("common.role.admin", "Administrator", "Administrátor"),
        ("common.role.user", "User", "Uživatel"),
        ("common.access.reader", "Reader", "Čtenář"),
        ("common.access.resolver", "Resolver", "Řešitel"),
        ("common.access.admin", "Admin", "Admin"),
        ("common.lang.en", "English", "Angličtina"),
        ("common.lang.cs", "Czech", "Čeština"),
        (
            "common.network_error",
            "Network error: %{detail}",
            "Chyba sítě: %{detail}",
        ),
        (
            "common.unexpected",
            "Unexpected response (%{status}).",
            "Neočekávaná odpověď (%{status}).",
        ),
        (
            "common.request_id",
            "Request id: %{id}",
            "ID požadavku: %{id}",
        ),
        (
            "common.retry_after",
            "Try again in %{seconds} s.",
            "Zkuste to znovu za %{seconds} s.",
        ),
        (
            "common.reason.required",
            "This field is required.",
            "Toto pole je povinné.",
        ),
        (
            "common.reason.invalid_format",
            "The format is not valid.",
            "Formát není platný.",
        ),
        (
            "common.reason.too_long",
            "This is too long.",
            "Hodnota je příliš dlouhá.",
        ),
        (
            "common.reason.too_short",
            "This is too short.",
            "Hodnota je příliš krátká.",
        ),
        (
            "common.reason.taken",
            "This is already taken.",
            "Tato hodnota je už použitá.",
        ),
        (
            "common.reason.same_as_username",
            "The password must not be the username.",
            "Heslo nesmí být stejné jako uživatelské jméno.",
        ),
        (
            "common.reason.too_simple",
            "The password is too simple.",
            "Heslo je příliš jednoduché.",
        ),
        (
            "common.reason.not_available",
            "This method is not available for your account.",
            "Tato metoda není pro váš účet dostupná.",
        ),
        (
            "common.reason.admin_has_access",
            "Administrators already have access to every project.",
            "Administrátoři mají přístup ke všem projektům.",
        ),
        (
            "common.reason.mismatch",
            "The values do not match.",
            "Hodnoty se neshodují.",
        ),
        (
            "common.reason.not_found",
            "The referenced item does not exist.",
            "Odkazovaná položka neexistuje.",
        ),
        (
            "common.reason.unknown",
            "Not valid (%{reason}).",
            "Neplatné (%{reason}).",
        ),
    ],
};

pub const ERRORS: Dict = Dict {
    prefix: "error",
    entries: &[
        (
            "error.bad_request",
            "The request was not understood.",
            "Požadavku nebylo porozuměno.",
        ),
        (
            "error.validation_failed",
            "Please check the highlighted fields.",
            "Zkontrolujte označená pole.",
        ),
        (
            "error.password_policy",
            "The new password does not meet the password rules.",
            "Nové heslo nesplňuje pravidla pro hesla.",
        ),
        (
            "error.unauthenticated",
            "Your session has ended. Please sign in again.",
            "Vaše relace skončila. Přihlaste se prosím znovu.",
        ),
        (
            "error.invalid_credentials",
            "Wrong username or password.",
            "Chybné uživatelské jméno nebo heslo.",
        ),
        (
            "error.invalid_totp",
            "Wrong or already used code.",
            "Chybný nebo již použitý kód.",
        ),
        (
            "error.invalid_recovery_code",
            "Unknown or already used recovery code.",
            "Neznámý nebo již použitý záchranný kód.",
        ),
        (
            "error.passkey_failed",
            "The passkey could not be verified.",
            "Přístupový klíč se nepodařilo ověřit.",
        ),
        (
            "error.invalid_setup_token",
            "The setup token is wrong, expired or already used.",
            "Instalační token je chybný, vypršel nebo už byl použit.",
        ),
        (
            "error.forbidden",
            "You are not allowed to do this.",
            "K této akci nemáte oprávnění.",
        ),
        (
            "error.second_factor_required",
            "Please finish signing in with your second factor.",
            "Dokončete přihlášení druhým faktorem.",
        ),
        (
            "error.totp_enrolment_required",
            "Please set up your authenticator app first.",
            "Nejprve si nastavte autentizační aplikaci.",
        ),
        (
            "error.password_change_required",
            "Please change your password first.",
            "Nejprve si změňte heslo.",
        ),
        (
            "error.csrf_rejected",
            "The request was rejected by the server's origin check.",
            "Požadavek odmítla kontrola původu na serveru.",
        ),
        (
            "error.reauthentication_required",
            "Please confirm it is you.",
            "Potvrďte prosím svou totožnost.",
        ),
        ("error.not_found", "Not found.", "Nenalezeno."),
        (
            "error.conflict",
            "This conflicts with the current state.",
            "Tato akce je v rozporu s aktuálním stavem.",
        ),
        (
            "error.setup_already_completed",
            "Setup is already complete.",
            "Instalace už byla dokončena.",
        ),
        (
            "error.last_admin",
            "This would leave no active administrator.",
            "Nezůstal by žádný aktivní administrátor.",
        ),
        (
            "error.bootstrap_admin_protected",
            "The main administrator cannot be deleted, disabled, demoted or reset here.",
            "Hlavního administrátora zde nelze smazat, zablokovat, degradovat ani resetovat.",
        ),
        (
            "error.account_locked",
            "The account is temporarily locked.",
            "Účet je dočasně zablokován.",
        ),
        (
            "error.too_many_requests",
            "Too many attempts.",
            "Příliš mnoho pokusů.",
        ),
        (
            "error.request_timeout",
            "The server took too long to answer.",
            "Server neodpověděl včas.",
        ),
        (
            "error.payload_too_large",
            "The request is too large.",
            "Požadavek je příliš velký.",
        ),
        (
            "error.internal",
            "Something went wrong on the server.",
            "Na serveru došlo k chybě.",
        ),
        (
            "error.not_implemented",
            "This is not available in this version yet.",
            "V této verzi to zatím není k dispozici.",
        ),
        (
            "error.service_unavailable",
            "The service is temporarily unavailable.",
            "Služba je dočasně nedostupná.",
        ),
    ],
};
