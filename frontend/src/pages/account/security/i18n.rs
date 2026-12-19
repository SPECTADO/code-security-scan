//! Texts of `/account/security` (`account_security.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "account_security";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("account_security.title", "Security", "Zabezpečení"),
        (
            "account_security.intro",
            "Password, authenticator app, recovery codes, passkeys and active sessions.",
            "Heslo, autentizační aplikace, záchranné kódy, přístupové klíče a aktivní relace.",
        ),
        // --- password ---
        ("account_security.password.title", "Password", "Heslo"),
        (
            "account_security.password.intro",
            "Changing the password signs out all your other sessions.",
            "Změna hesla odhlásí všechny vaše ostatní relace.",
        ),
        (
            "account_security.password.current",
            "Current password",
            "Současné heslo",
        ),
        (
            "account_security.password.new",
            "New password",
            "Nové heslo",
        ),
        (
            "account_security.password.confirm",
            "New password again",
            "Nové heslo znovu",
        ),
        (
            "account_security.password.submit",
            "Change password",
            "Změnit heslo",
        ),
        (
            "account_security.password.missing",
            "Enter the current and the new password.",
            "Zadejte současné a nové heslo.",
        ),
        (
            "account_security.password.differ",
            "The new passwords do not match.",
            "Nová hesla se neshodují.",
        ),
        (
            "account_security.password.changed",
            "Your password was changed. Other sessions were signed out.",
            "Heslo bylo změněno. Ostatní relace byly odhlášeny.",
        ),
        (
            "account_security.password.not_local",
            "Your account signs in through single sign-on and has no password here.",
            "Váš účet se přihlašuje jednotným přihlášením a nemá zde heslo.",
        ),
        // --- TOTP ---
        (
            "account_security.totp.title",
            "Authenticator app",
            "Autentizační aplikace",
        ),
        ("account_security.totp.enabled", "Enabled", "Zapnuto"),
        (
            "account_security.totp.disabled",
            "Not set up",
            "Nenastaveno",
        ),
        (
            "account_security.totp.intro_off",
            "Use an authenticator app (TOTP) as a second factor when you sign in with your password.",
            "Používejte autentizační aplikaci (TOTP) jako druhý faktor při přihlášení heslem.",
        ),
        (
            "account_security.totp.intro_on",
            "Sign-ins with your password ask for a code from your authenticator app.",
            "Přihlášení heslem vyžaduje kód z vaší autentizační aplikace.",
        ),
        (
            "account_security.totp.setup",
            "Set up authenticator app",
            "Nastavit autentizační aplikaci",
        ),
        (
            "account_security.totp.scan",
            "Scan the QR code with your authenticator app, then enter the 6-digit code it shows.",
            "Naskenujte QR kód autentizační aplikací a zadejte 6místný kód, který zobrazí.",
        ),
        (
            "account_security.totp.manual",
            "Or enter this secret manually:",
            "Nebo zadejte tento klíč ručně:",
        ),
        (
            "account_security.totp.details",
            "%{issuer} · %{account} · %{digits} digits every %{period} s",
            "%{issuer} · %{account} · %{digits} číslic každých %{period} s",
        ),
        (
            "account_security.totp.code",
            "Code from the app",
            "Kód z aplikace",
        ),
        (
            "account_security.totp.enter_code",
            "Enter the code from your authenticator app.",
            "Zadejte kód z autentizační aplikace.",
        ),
        (
            "account_security.totp.verify",
            "Confirm code",
            "Potvrdit kód",
        ),
        (
            "account_security.totp.enrolled",
            "The authenticator app is set up.",
            "Autentizační aplikace je nastavena.",
        ),
        (
            "account_security.totp.disable",
            "Turn off authenticator app",
            "Vypnout autentizační aplikaci",
        ),
        (
            "account_security.totp.disable_title",
            "Turn off the authenticator app?",
            "Vypnout autentizační aplikaci?",
        ),
        (
            "account_security.totp.disable_text",
            "Your authenticator app and all recovery codes stop working.",
            "Autentizační aplikace i všechny záchranné kódy přestanou fungovat.",
        ),
        (
            "account_security.totp.disabled_done",
            "The authenticator app was turned off.",
            "Autentizační aplikace byla vypnuta.",
        ),
        (
            "account_security.totp.admin_required",
            "Administrators must always keep an authenticator app.",
            "Administrátoři musí mít autentizační aplikaci vždy zapnutou.",
        ),
        // --- recovery codes ---
        (
            "account_security.recovery.title",
            "Recovery codes",
            "Záchranné kódy",
        ),
        (
            "account_security.recovery.intro",
            "Each code works once instead of an authenticator code when you sign in.",
            "Každý kód lze při přihlášení jednou použít místo kódu z autentizátoru.",
        ),
        (
            "account_security.recovery.needs_totp",
            "Recovery codes are available after you set up an authenticator app.",
            "Záchranné kódy jsou k dispozici po nastavení autentizační aplikace.",
        ),
        (
            "account_security.recovery.remaining",
            "Codes left: %{remaining}",
            "Zbývá kódů: %{remaining}",
        ),
        (
            "account_security.recovery.generated",
            "Generated %{at}",
            "Vygenerováno %{at}",
        ),
        (
            "account_security.recovery.low",
            "You are running out of recovery codes. Generate new ones.",
            "Docházejí vám záchranné kódy. Vygenerujte nové.",
        ),
        (
            "account_security.recovery.regenerate",
            "Generate new codes",
            "Vygenerovat nové kódy",
        ),
        (
            "account_security.recovery.regenerate_title",
            "Generate new recovery codes?",
            "Vygenerovat nové záchranné kódy?",
        ),
        (
            "account_security.recovery.regenerate_text",
            "All your current recovery codes stop working.",
            "Všechny vaše současné záchranné kódy přestanou fungovat.",
        ),
        (
            "account_security.recovery.show_once",
            "Save these codes somewhere safe. They are shown only now.",
            "Uložte si tyto kódy na bezpečné místo. Zobrazují se jen teď.",
        ),
        (
            "account_security.recovery.saved",
            "I have saved the codes",
            "Kódy mám uložené",
        ),
        // --- passkeys ---
        (
            "account_security.passkeys.title",
            "Passkeys",
            "Přístupové klíče",
        ),
        (
            "account_security.passkeys.intro",
            "Sign in without a password using your device's screen lock or a security key.",
            "Přihlašujte se bez hesla pomocí zámku obrazovky zařízení nebo bezpečnostního klíče.",
        ),
        (
            "account_security.passkeys.admin_note",
            "For administrators a passkey replaces only the password; the authenticator code is still required.",
            "U administrátorů nahrazuje přístupový klíč jen heslo; kód z autentizátoru je stále vyžadován.",
        ),
        (
            "account_security.passkeys.none",
            "You have no passkeys yet.",
            "Zatím nemáte žádné přístupové klíče.",
        ),
        (
            "account_security.passkeys.name",
            "Name of the new passkey",
            "Název nového přístupového klíče",
        ),
        (
            "account_security.passkeys.name_placeholder",
            "e.g. MacBook Touch ID",
            "např. MacBook Touch ID",
        ),
        (
            "account_security.passkeys.add",
            "Add passkey",
            "Přidat přístupový klíč",
        ),
        (
            "account_security.passkeys.added",
            "Passkey “%{name}” was added.",
            "Přístupový klíč „%{name}“ byl přidán.",
        ),
        (
            "account_security.passkeys.created",
            "Added %{at}",
            "Přidán %{at}",
        ),
        (
            "account_security.passkeys.last_used",
            "Last used %{at}",
            "Naposledy použit %{at}",
        ),
        (
            "account_security.passkeys.never_used",
            "Never used",
            "Dosud nepoužit",
        ),
        (
            "account_security.passkeys.synced",
            "Synced",
            "Synchronizován",
        ),
        (
            "account_security.passkeys.device_bound",
            "This device only",
            "Jen toto zařízení",
        ),
        ("account_security.passkeys.rename", "Rename", "Přejmenovat"),
        (
            "account_security.passkeys.new_name",
            "New name",
            "Nový název",
        ),
        (
            "account_security.passkeys.renamed",
            "The passkey was renamed.",
            "Přístupový klíč byl přejmenován.",
        ),
        (
            "account_security.passkeys.delete_title",
            "Delete this passkey?",
            "Smazat tento přístupový klíč?",
        ),
        (
            "account_security.passkeys.delete_text",
            "“%{name}” can no longer be used to sign in.",
            "„%{name}“ už nebude možné použít k přihlášení.",
        ),
        (
            "account_security.passkeys.deleted",
            "Passkey “%{name}” was deleted.",
            "Přístupový klíč „%{name}“ byl smazán.",
        ),
        // --- sessions ---
        (
            "account_security.sessions.title",
            "Active sessions",
            "Aktivní relace",
        ),
        (
            "account_security.sessions.intro",
            "Devices and browsers that are signed in to your account.",
            "Zařízení a prohlížeče přihlášené k vašemu účtu.",
        ),
        (
            "account_security.sessions.current",
            "This session",
            "Tato relace",
        ),
        (
            "account_security.sessions.unknown_agent",
            "Unknown browser",
            "Neznámý prohlížeč",
        ),
        (
            "account_security.sessions.details",
            "Signed in %{created} · last active %{seen} · expires %{expires}",
            "Přihlášeno %{created} · naposledy aktivní %{seen} · vyprší %{expires}",
        ),
        (
            "account_security.sessions.ip",
            "IP address %{ip}",
            "IP adresa %{ip}",
        ),
        (
            "account_security.sessions.methods",
            "Signed in with: %{methods}",
            "Přihlášeno pomocí: %{methods}",
        ),
        (
            "account_security.sessions.pending",
            "Sign-in not finished",
            "Nedokončené přihlášení",
        ),
        ("account_security.sessions.revoke", "Sign out", "Odhlásit"),
        (
            "account_security.sessions.revoke_title",
            "Sign out this session?",
            "Odhlásit tuto relaci?",
        ),
        (
            "account_security.sessions.revoke_text",
            "The device using it will have to sign in again.",
            "Zařízení, které ji používá, se bude muset znovu přihlásit.",
        ),
        (
            "account_security.sessions.revoked",
            "The session was signed out.",
            "Relace byla odhlášena.",
        ),
        // --- sign-in method names ---
        ("account_security.method.password", "password", "heslo"),
        (
            "account_security.method.totp",
            "authenticator code",
            "kód z autentizátoru",
        ),
        (
            "account_security.method.recovery_code",
            "recovery code",
            "záchranný kód",
        ),
        (
            "account_security.method.passkey",
            "passkey",
            "přístupový klíč",
        ),
        (
            "account_security.method.setup_token",
            "setup token",
            "instalační token",
        ),
        (
            "account_security.method.oidc",
            "single sign-on",
            "jednotné přihlášení",
        ),
    ],
};
