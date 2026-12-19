//! Texts of `/projects` (`projects.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "projects";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("projects.title", "Projects", "Projekty"),
        (
            "projects.search",
            "Search by name or slug",
            "Hledat podle názvu nebo zkratky",
        ),
        ("projects.new", "New project", "Nový projekt"),
        ("projects.col_name", "Name", "Název"),
        ("projects.col_slug", "Slug", "Zkratka"),
        ("projects.col_repo", "Repository", "Repozitář"),
        ("projects.col_branch", "Branch", "Větev"),
        ("projects.col_access", "My access", "Můj přístup"),
        ("projects.created", "Created", "Vytvořeno"),
        ("projects.preview_title", "Project", "Projekt"),
        ("projects.open", "Open project", "Otevřít projekt"),
        ("projects.archive", "Archive", "Archivovat"),
        (
            "projects.archive_title",
            "Archive this project?",
            "Archivovat tento projekt?",
        ),
        (
            "projects.archive_text",
            "“%{name}” will be hidden everywhere. Its history stays in the audit log.",
            "Projekt „%{name}“ bude všude skrytý. Jeho historie zůstane v auditním záznamu.",
        ),
        (
            "projects.archived",
            "“%{name}” was archived.",
            "Projekt „%{name}“ byl archivován.",
        ),
    ],
};
