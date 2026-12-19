//! Texts of the shared building blocks (`ui.*`).

use crate::i18n::Dict;

pub const DICT: Dict = Dict {
    prefix: "ui",
    entries: &[
        (
            "ui.reauth.title",
            "Confirm it is you",
            "Potvrďte svou totožnost",
        ),
        (
            "ui.reauth.text",
            "This action is sensitive. Please confirm your identity to continue.",
            "Tato akce je citlivá. Pro pokračování potvrďte svou totožnost.",
        ),
        ("ui.reauth.use_password", "Password", "Heslo"),
        (
            "ui.reauth.use_totp",
            "Authenticator code",
            "Kód z autentizátoru",
        ),
        ("ui.reauth.use_passkey", "Passkey", "Přístupový klíč"),
        ("ui.reauth.password", "Current password", "Současné heslo"),
        (
            "ui.reauth.totp",
            "6-digit code from your authenticator app",
            "6místný kód z autentizační aplikace",
        ),
        (
            "ui.reauth.passkey_hint",
            "Press Confirm and follow your browser's passkey prompt.",
            "Stiskněte Potvrdit a postupujte podle výzvy prohlížeče.",
        ),
        ("ui.reauth.confirm", "Confirm", "Potvrdit"),
        (
            "ui.passkey.unsupported",
            "This browser does not support passkeys.",
            "Tento prohlížeč nepodporuje přístupové klíče.",
        ),
        (
            "ui.passkey.cancelled",
            "The passkey prompt was cancelled.",
            "Výzva k přístupovému klíči byla zrušena.",
        ),
        (
            "ui.passkey.failed",
            "Passkey error: %{detail}",
            "Chyba přístupového klíče: %{detail}",
        ),
        (
            "ui.qr_label",
            "QR code for your authenticator app",
            "QR kód pro autentizační aplikaci",
        ),
    ],
};
