//! Texts of the authentication screens (`auth.*`).

use crate::i18n::Dict;

pub const DICT: Dict = Dict {
    prefix: "auth",
    entries: &[
        ("auth.login_title", "Sign in", "Přihlášení"),
        ("auth.username", "Username", "Uživatelské jméno"),
        ("auth.password", "Password", "Heslo"),
        ("auth.sign_in", "Sign in", "Přihlásit se"),
        ("auth.or", "or", "nebo"),
        (
            "auth.sign_in_passkey",
            "Sign in with a passkey",
            "Přihlásit se přístupovým klíčem",
        ),
        (
            "auth.enter_credentials",
            "Enter your username and password.",
            "Zadejte uživatelské jméno a heslo.",
        ),
        ("auth.language", "Language", "Jazyk"),
        ("auth.cancel_sign_in", "Cancel sign-in", "Zrušit přihlášení"),
        ("auth.second_factor_title", "Second factor", "Druhý faktor"),
        (
            "auth.totp_code",
            "6-digit code from your authenticator app",
            "6místný kód z autentizační aplikace",
        ),
        ("auth.recovery_code", "Recovery code", "Záchranný kód"),
        (
            "auth.use_totp",
            "Use authenticator code",
            "Použít kód z autentizátoru",
        ),
        (
            "auth.use_recovery_code",
            "Use a recovery code",
            "Použít záchranný kód",
        ),
        (
            "auth.use_passkey",
            "Use a passkey",
            "Použít přístupový klíč",
        ),
        (
            "auth.passkey_second_factor_hint",
            "Press Verify and follow your browser's passkey prompt.",
            "Stiskněte Ověřit a postupujte podle výzvy prohlížeče.",
        ),
        ("auth.verify", "Verify", "Ověřit"),
        ("auth.enter_code", "Enter the code.", "Zadejte kód."),
        (
            "auth.setup_title",
            "Set up Code Security Scan",
            "Instalace Code Security Scan",
        ),
        (
            "auth.setup_intro",
            "Create the main administrator. You need the one-time setup token printed by `scanctl setup-token`.",
            "Vytvořte hlavního administrátora. Potřebujete jednorázový instalační token z příkazu `scanctl setup-token`.",
        ),
        ("auth.setup_token", "Setup token", "Instalační token"),
        ("auth.display_name", "Display name", "Zobrazované jméno"),
        (
            "auth.email_optional",
            "E-mail (optional)",
            "E-mail (nepovinný)",
        ),
        (
            "auth.password_confirm",
            "Repeat the password",
            "Zopakujte heslo",
        ),
        (
            "auth.passwords_differ",
            "The passwords do not match.",
            "Hesla se neshodují.",
        ),
        (
            "auth.setup_submit",
            "Create administrator",
            "Vytvořit administrátora",
        ),
        (
            "auth.change_password_title",
            "Change your password",
            "Změna hesla",
        ),
        (
            "auth.change_password_intro",
            "Your password was set by an administrator. Choose your own password to continue.",
            "Vaše heslo nastavil administrátor. Pro pokračování si zvolte vlastní heslo.",
        ),
        (
            "auth.current_password",
            "Current password",
            "Současné heslo",
        ),
        ("auth.new_password", "New password", "Nové heslo"),
        (
            "auth.enter_passwords",
            "Enter the current and the new password.",
            "Zadejte současné a nové heslo.",
        ),
        (
            "auth.change_password_submit",
            "Change password",
            "Změnit heslo",
        ),
        (
            "auth.password_changed",
            "Your password was changed.",
            "Heslo bylo změněno.",
        ),
        (
            "auth.enrol_title",
            "Set up your authenticator app",
            "Nastavení autentizační aplikace",
        ),
        (
            "auth.enrol_intro",
            "Two-factor authentication is required for your account. Scan the QR code with an authenticator app, then enter the code it shows.",
            "Váš účet vyžaduje dvoufázové ověření. Naskenujte QR kód autentizační aplikací a zadejte kód, který zobrazí.",
        ),
        (
            "auth.enrol_manual",
            "Or enter this secret manually:",
            "Nebo zadejte tento klíč ručně:",
        ),
        (
            "auth.enrol_details",
            "%{issuer} · %{account} · %{digits} digits · every %{period} s",
            "%{issuer} · %{account} · %{digits} číslic · každých %{period} s",
        ),
        (
            "auth.enrol_uri",
            "Setup link (otpauth URI):",
            "Odkaz pro nastavení (otpauth URI):",
        ),
        ("auth.enrol_submit", "Confirm code", "Potvrdit kód"),
        (
            "auth.recovery_codes_intro",
            "Save these recovery codes somewhere safe. Each can be used once instead of an authenticator code. They are shown only now.",
            "Uložte si tyto záchranné kódy na bezpečné místo. Každý lze jednou použít místo kódu z autentizátoru. Zobrazují se pouze teď.",
        ),
        (
            "auth.recovery_codes_saved",
            "I have saved the codes",
            "Kódy mám uložené",
        ),
    ],
};
