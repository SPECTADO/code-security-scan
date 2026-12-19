//! Texts of `/projects/:id` (`project_detail.*`).

use crate::i18n::Dict;

pub const PREFIX: &str = "project_detail";

pub const DICT: Dict = Dict {
    prefix: PREFIX,
    entries: &[
        ("project_detail.title", "Project", "Projekt"),
        (
            "project_detail.back",
            "← All projects",
            "← Všechny projekty",
        ),
        ("project_detail.tab_overview", "Overview", "Přehled"),
        ("project_detail.tab_members", "Members", "Členové"),
        ("project_detail.tab_settings", "Settings", "Nastavení"),
        // overview
        (
            "project_detail.details",
            "Project details",
            "Údaje o projektu",
        ),
        ("project_detail.repo", "Repository", "Repozitář"),
        ("project_detail.branch", "Default branch", "Výchozí větev"),
        (
            "project_detail.stage_url",
            "Stage URL",
            "Adresa stage prostředí",
        ),
        ("project_detail.no_stage_url", "not set", "nenastaveno"),
        (
            "project_detail.language",
            "Output language",
            "Jazyk výstupu",
        ),
        ("project_detail.slug", "Slug", "Zkratka"),
        ("project_detail.access", "My access", "Můj přístup"),
        ("project_detail.created", "Created", "Vytvořeno"),
        ("project_detail.updated", "Updated", "Změněno"),
        ("project_detail.description", "Description", "Popis"),
        (
            "project_detail.credential",
            "GitHub credential",
            "Přístup ke GitHubu",
        ),
        ("project_detail.no_credential", "none", "žádný"),
        // members
        ("project_detail.members_title", "Members", "Členové"),
        (
            "project_detail.members_hint",
            "Readers can see the project. Resolvers can also work on findings. Administrators always have full access and are not listed.",
            "Čtenáři projekt vidí. Řešitelé mohou navíc pracovat s nálezy. Administrátoři mají vždy plný přístup a v seznamu nejsou.",
        ),
        (
            "project_detail.no_members",
            "This project has no members yet.",
            "Tento projekt zatím nemá žádné členy.",
        ),
        (
            "project_detail.added_by",
            "added by %{name} on %{date}",
            "přidal(a) %{name}, %{date}",
        ),
        (
            "project_detail.make_level",
            "Make %{level}",
            "Nastavit: %{level}",
        ),
        (
            "project_detail.level_changed",
            "The access level was changed.",
            "Úroveň přístupu byla změněna.",
        ),
        ("project_detail.remove", "Remove", "Odebrat"),
        (
            "project_detail.remove_title",
            "Remove this member?",
            "Odebrat tohoto člena?",
        ),
        (
            "project_detail.remove_text",
            "“%{name}” will lose access to this project.",
            "Uživatel „%{name}“ ztratí přístup k tomuto projektu.",
        ),
        (
            "project_detail.removed",
            "“%{name}” was removed from the project.",
            "Uživatel „%{name}“ byl z projektu odebrán.",
        ),
        ("project_detail.add_title", "Add a member", "Přidat člena"),
        (
            "project_detail.add_hint",
            "Only enabled users with the role “user” can be added; administrators already have access.",
            "Přidat lze jen povolené uživatele s rolí „uživatel“; administrátoři přístup už mají.",
        ),
        (
            "project_detail.add_level",
            "Access level",
            "Úroveň přístupu",
        ),
        ("project_detail.find_user", "Find a user", "Najít uživatele"),
        ("project_detail.add", "Add", "Přidat"),
        (
            "project_detail.added",
            "“%{name}” was added to the project.",
            "Uživatel „%{name}“ byl přidán do projektu.",
        ),
        (
            "project_detail.no_candidates",
            "No more users to add.",
            "Nejsou žádní další uživatelé k přidání.",
        ),
        // settings
        (
            "project_detail.settings_title",
            "Project settings",
            "Nastavení projektu",
        ),
        ("project_detail.name", "Name", "Název"),
        (
            "project_detail.saved",
            "The project was saved.",
            "Projekt byl uložen.",
        ),
        (
            "project_detail.archive_section",
            "Archive project",
            "Archivace projektu",
        ),
        (
            "project_detail.archive_hint",
            "An archived project is hidden everywhere. Its history stays in the audit log.",
            "Archivovaný projekt je všude skrytý. Jeho historie zůstane v auditním záznamu.",
        ),
    ],
};
