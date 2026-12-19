//! `/admin/projects/new` — create a project (admin only).
//!
//! `POST /projects` with name, optional slug, description, repository URL (normalised by the
//! server to `https://github.com/<owner>/<repo>`), default branch, stage URL, output language
//! and an optional GitHub credential. Server-side validation reasons (`slug` taken, unknown
//! credential, malformed URL) are shown under their fields. On success the new project opens.

pub mod i18n;

use api_types::projects::CreateProjectRequest;
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::pages::admin::users::shared::non_blank;
use crate::pages::projects::detail::settings::credential_field;
use crate::route::{ProjectTab, Route};
use crate::ui::{
    FormErrors, Variant, button_with, link_button, muted_text, page, section, text_field,
};

pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let name = signal(String::new());
    let slug = signal(String::new());
    let description = signal(String::new());
    let repo_url = signal(String::new());
    let branch = signal("main".to_owned());
    let stage_url = signal(String::new());
    let language = signal("en".to_owned());
    let credential = signal(Option::<uuid::Uuid>::None);
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let mut missing = false;
        if name.get_untracked().trim().is_empty() {
            errors.set_field("name", "required");
            missing = true;
        }
        if repo_url.get_untracked().trim().is_empty() {
            errors.set_field("repo_url", "required");
            missing = true;
        }
        if missing {
            return;
        }
        let body = CreateProjectRequest {
            name: name.get_untracked().trim().to_owned(),
            slug: non_blank(&slug.get_untracked()),
            description: non_blank(&description.get_untracked()),
            repo_url: repo_url.get_untracked().trim().to_owned(),
            default_branch: non_blank(&branch.get_untracked()),
            stage_url: non_blank(&stage_url.get_untracked()),
            output_language: non_blank(&language.get_untracked()),
            github_credential_id: credential.get_untracked(),
        };
        busy.set(true);
        spawn(async move {
            let result = endpoints::create_project(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(project) => {
                    ctx.toast_success(t!("admin_project_new.created", name = project.name));
                    ctx.navigate(Route::Project {
                        id: project.id.to_string(),
                        tab: ProjectTab::Overview,
                    });
                }
                Err(e) => errors.set(&e),
            }
        });
    };

    page(
        || t!("admin_project_new.title"),
        view()
            .gap_4()
            .child(link_button(
                || t!("admin_project_new.back"),
                move || ctx.navigate(Route::Projects),
            ))
            .child(section(
                || t!("admin_project_new.repository"),
                view()
                    .gap_3()
                    .child(
                        text_field(|| t!("admin_project_new.name"), name)
                            .max_length(128)
                            .errors(errors, "name"),
                    )
                    .child(
                        text_field(|| t!("admin_project_new.slug"), slug)
                            .max_length(64)
                            .errors(errors, "slug")
                            .placeholder(|| t!("admin_project_new.slug_placeholder")),
                    )
                    .child(
                        text_field(|| t!("admin_project_new.description"), description)
                            .width(560.0)
                            .errors(errors, "description"),
                    )
                    .child(
                        text_field(|| t!("admin_project_new.repo_url"), repo_url)
                            .width(560.0)
                            .errors(errors, "repo_url")
                            .placeholder(|| "https://github.com/owner/repo".to_owned()),
                    )
                    .child(
                        text_field(|| t!("admin_project_new.default_branch"), branch)
                            .errors(errors, "default_branch"),
                    )
                    .child(
                        text_field(|| t!("admin_project_new.stage_url"), stage_url)
                            .width(560.0)
                            .errors(errors, "stage_url")
                            .placeholder(|| "https://stage.example.com".to_owned()),
                    ),
            ))
            .child(section(
                || t!("admin_project_new.scanning"),
                view()
                    .gap_3()
                    .child(
                        text_field(|| t!("admin_project_new.output_language"), language)
                            .max_length(5)
                            .errors(errors, "output_language")
                            .width(120.0),
                    )
                    .child(muted_text(|| t!("admin_project_new.output_language_hint")))
                    .child(credential_field(ctx, credential, errors)),
            ))
            .child(errors.general())
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Primary,
                        || t!("admin_project_new.create"),
                        Some(busy),
                        submit,
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.cancel"),
                        None,
                        move || ctx.navigate(Route::Projects),
                    )),
            ),
    )
}
