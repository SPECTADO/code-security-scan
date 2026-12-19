//! Texts of `/admin/audit-log` (`admin_audit_log.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "admin_audit_log";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("admin_audit_log.title", "Audit log", "Auditní záznam"),
        ("admin_audit_log.filters", "Filters", "Filtry"),
        (
            "admin_audit_log.action",
            "Action or action prefix",
            "Akce nebo začátek akce",
        ),
        (
            "admin_audit_log.actor_id",
            "Actor (user id)",
            "Autor (id uživatele)",
        ),
        ("admin_audit_log.target_type", "Target type", "Typ cíle"),
        ("admin_audit_log.target_id", "Target id", "Id cíle"),
        ("admin_audit_log.from", "From day", "Od dne"),
        ("admin_audit_log.to", "To day", "Do dne"),
        ("admin_audit_log.groups", "Groups:", "Skupiny:"),
        ("admin_audit_log.apply", "Apply filters", "Použít filtry"),
        ("admin_audit_log.reset", "Reset", "Zrušit filtry"),
        ("admin_audit_log.col_time", "Time", "Čas"),
        ("admin_audit_log.col_actor", "Actor", "Autor"),
        ("admin_audit_log.col_action", "Action", "Akce"),
        ("admin_audit_log.col_target", "Target", "Cíl"),
        ("admin_audit_log.col_outcome", "Outcome", "Výsledek"),
        ("admin_audit_log.col_ip", "IP address", "IP adresa"),
        ("admin_audit_log.outcome_success", "success", "úspěch"),
        ("admin_audit_log.outcome_failure", "failure", "selhání"),
        ("admin_audit_log.outcome_denied", "denied", "zamítnuto"),
        ("admin_audit_log.actor_user", "user", "uživatel"),
        ("admin_audit_log.actor_system", "system", "systém"),
        (
            "admin_audit_log.actor_cli",
            "command line",
            "příkazová řádka",
        ),
        ("admin_audit_log.actor_anonymous", "anonymous", "anonym"),
        (
            "admin_audit_log.load_older",
            "Load older entries",
            "Načíst starší záznamy",
        ),
        (
            "admin_audit_log.shown",
            "%{count} entries shown",
            "Zobrazeno záznamů: %{count}",
        ),
        (
            "admin_audit_log.detail_title",
            "Audit entry",
            "Záznam auditu",
        ),
        ("admin_audit_log.user_agent", "Browser", "Prohlížeč"),
        ("admin_audit_log.request_id", "Request id", "Id požadavku"),
        ("admin_audit_log.entry_id", "Entry id", "Id záznamu"),
        ("admin_audit_log.summary", "Details", "Podrobnosti"),
    ],
};
