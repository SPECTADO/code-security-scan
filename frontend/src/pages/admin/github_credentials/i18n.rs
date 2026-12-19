//! Texts of `/admin/github-credentials` (`admin_github_credentials.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "admin_github_credentials";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        (
            "admin_github_credentials.title",
            "GitHub credentials",
            "Přístupy ke GitHubu",
        ),
        (
            "admin_github_credentials.intro",
            "Fine-grained personal access tokens used to read repositories. A token is stored encrypted and can never be shown again; only its last characters are displayed.",
            "Jemně nastavené osobní přístupové tokeny pro čtení repozitářů. Token se ukládá šifrovaně a nelze jej znovu zobrazit; vidíte jen jeho poslední znaky.",
        ),
        (
            "admin_github_credentials.new",
            "New credential",
            "Nový přístup",
        ),
        (
            "admin_github_credentials.new_title",
            "Add a credential",
            "Přidat přístup",
        ),
        (
            "admin_github_credentials.token_hint",
            "Create a fine-grained token on GitHub with read-only access to the repository contents and paste it here. You will be asked to confirm your identity.",
            "Na GitHubu vytvořte jemně nastavený token s přístupem jen pro čtení obsahu repozitáře a vložte ho sem. Budete požádáni o potvrzení totožnosti.",
        ),
        ("admin_github_credentials.name", "Name", "Název"),
        (
            "admin_github_credentials.description",
            "Description (optional)",
            "Popis (volitelný)",
        ),
        (
            "admin_github_credentials.token",
            "Token (github_pat_…)",
            "Token (github_pat_…)",
        ),
        (
            "admin_github_credentials.expires",
            "Expires on (YYYY-MM-DD, optional)",
            "Platí do (RRRR-MM-DD, volitelné)",
        ),
        (
            "admin_github_credentials.create",
            "Add credential",
            "Přidat přístup",
        ),
        (
            "admin_github_credentials.created",
            "Credential “%{name}” was added.",
            "Přístup „%{name}“ byl přidán.",
        ),
        ("admin_github_credentials.col_name", "Name", "Název"),
        ("admin_github_credentials.col_token", "Token", "Token"),
        (
            "admin_github_credentials.col_expires",
            "Expires",
            "Platnost do",
        ),
        ("admin_github_credentials.col_status", "Check", "Kontrola"),
        (
            "admin_github_credentials.col_projects",
            "Projects",
            "Projekty",
        ),
        (
            "admin_github_credentials.no_expiry",
            "no expiry",
            "bez expirace",
        ),
        (
            "admin_github_credentials.check_unchecked",
            "not checked",
            "nezkontrolováno",
        ),
        ("admin_github_credentials.check_ok", "ok", "v pořádku"),
        (
            "admin_github_credentials.check_insufficient",
            "insufficient permissions",
            "nedostatečná oprávnění",
        ),
        (
            "admin_github_credentials.check_invalid",
            "invalid",
            "neplatný",
        ),
        (
            "admin_github_credentials.check_expired",
            "expired",
            "vypršel",
        ),
        (
            "admin_github_credentials.expiry_warning",
            "Expires within 14 days or already expired",
            "Vyprší do 14 dnů nebo již vypršel",
        ),
        (
            "admin_github_credentials.edit_title",
            "Credential “%{name}”",
            "Přístup „%{name}“",
        ),
        ("admin_github_credentials.created_by", "Added by", "Přidal"),
        ("admin_github_credentials.created_at", "Added on", "Přidáno"),
        (
            "admin_github_credentials.save_details",
            "Save details",
            "Uložit údaje",
        ),
        (
            "admin_github_credentials.replace_hint",
            "Replacing the token deletes the old one for good and asks you to confirm your identity.",
            "Výměna tokenu starý token nenávratně smaže a vyžaduje potvrzení vaší totožnosti.",
        ),
        (
            "admin_github_credentials.new_token",
            "New token (write-only)",
            "Nový token (jen pro zápis)",
        ),
        (
            "admin_github_credentials.replace",
            "Replace token",
            "Vyměnit token",
        ),
        (
            "admin_github_credentials.token_replaced",
            "The token was replaced.",
            "Token byl vyměněn.",
        ),
        (
            "admin_github_credentials.delete_title",
            "Delete this credential?",
            "Smazat tento přístup?",
        ),
        (
            "admin_github_credentials.delete_text",
            "“%{name}” and its stored token will be deleted. This is refused while a project still uses it.",
            "Přístup „%{name}“ a jeho uložený token budou smazány. Dokud jej používá nějaký projekt, smazání se odmítne.",
        ),
        (
            "admin_github_credentials.deleted",
            "Credential “%{name}” was deleted.",
            "Přístup „%{name}“ byl smazán.",
        ),
    ],
};
