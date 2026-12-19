//! Texts of `/admin/projects/new` (`admin_project_new.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "admin_project_new";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("admin_project_new.title", "New project", "Nový projekt"),
        (
            "admin_project_new.back",
            "← All projects",
            "← Všechny projekty",
        ),
        ("admin_project_new.repository", "Project", "Projekt"),
        ("admin_project_new.name", "Name", "Název"),
        (
            "admin_project_new.slug",
            "Slug (optional)",
            "Zkratka (volitelná)",
        ),
        (
            "admin_project_new.slug_placeholder",
            "made from the name",
            "vznikne z názvu",
        ),
        (
            "admin_project_new.description",
            "Description (optional)",
            "Popis (volitelný)",
        ),
        (
            "admin_project_new.repo_url",
            "GitHub repository URL",
            "Adresa repozitáře na GitHubu",
        ),
        (
            "admin_project_new.default_branch",
            "Default branch",
            "Výchozí větev",
        ),
        (
            "admin_project_new.stage_url",
            "Stage URL (optional)",
            "Adresa stage prostředí (volitelná)",
        ),
        ("admin_project_new.scanning", "Scanning", "Skenování"),
        (
            "admin_project_new.output_language",
            "Output language",
            "Jazyk výstupu",
        ),
        (
            "admin_project_new.output_language_hint",
            "Language of the findings, as a code such as en or cs.",
            "Jazyk nálezů jako kód, například en nebo cs.",
        ),
        (
            "admin_project_new.create",
            "Create project",
            "Vytvořit projekt",
        ),
        (
            "admin_project_new.created",
            "Project “%{name}” was created.",
            "Projekt „%{name}“ byl vytvořen.",
        ),
    ],
};
