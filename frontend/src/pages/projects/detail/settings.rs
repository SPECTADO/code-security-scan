//! The settings tab (admins only): edit repository, branch, stage URL, output language and the
//! GitHub credential; archive the project.

use api_types::github::GithubCredential;
use api_types::projects::{Project, UpdateProjectRequest};
use nsh_core::prelude::*;

use super::Refresh;
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::pages::admin::users::shared::{non_blank, opt};
use crate::route::Route;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load};
use crate::ui::{
    FormErrors, Variant, button_with, choice_field, loading, muted_text, section, text_field,
};

/// The GitHub credential choice (loads the credentials; admins only). `None` = no credential.
/// Reused by `/admin/projects/new`. Errors for `github_credential_id` show under the choice.
pub fn credential_field(
    ctx: AppCtx,
    selected: Signal<Option<uuid::Uuid>>,
    errors: FormErrors,
) -> View {
    let credentials = signal(Loadable::<Vec<GithubCredential>>::Loading);
    load(credentials, endpoints::list_github_credentials(ctx));
    view()
        .gap_1()
        .child(dynamic(move || match credentials.get() {
            Loadable::Loading => loading().into_element(),
            Loadable::Failed(e) => text(e.message())
                .text_color(move || nsh_base::theme().destructive)
                .into_element(),
            Loadable::Loaded(list) => {
                let mut options = vec![opt(None, || t!("project_detail.no_credential"))];
                for c in list {
                    let label = if c.expiry_warning {
                        format!("{} ⚠", c.name)
                    } else {
                        c.name.clone()
                    };
                    options.push(opt(Some(c.id), move || label.clone()));
                }
                choice_field(|| t!("project_detail.credential"), selected, options).into_element()
            }
        }))
        .child(dynamic(move || {
            errors.field("github_credential_id").map(|msg| {
                text(msg)
                    .text_size(px(13.0))
                    .text_color(move || nsh_base::theme().destructive)
            })
        }))
}

pub fn settings_tab(ctx: AppCtx, p: &Project, refresh: Refresh) -> View {
    let id = p.id;
    let name = signal(p.name.clone());
    let description = signal(p.description.clone());
    let repo_url = signal(p.repo_url.clone());
    let branch = signal(p.default_branch.clone());
    let stage_url = signal(p.stage_url.clone().unwrap_or_default());
    let language = signal(p.output_language.clone());
    let credential = signal(p.github_credential.as_ref().map(|c| c.id));
    let busy = signal(false);
    let errors = FormErrors::new();

    let save = {
        let refresh = refresh.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            errors.clear();
            let body = UpdateProjectRequest {
                name: Some(name.get_untracked().trim().to_owned()),
                description: Some(description.get_untracked().trim().to_owned()),
                repo_url: Some(repo_url.get_untracked().trim().to_owned()),
                default_branch: Some(branch.get_untracked().trim().to_owned()),
                stage_url: Some(non_blank(&stage_url.get_untracked())),
                output_language: Some(language.get_untracked().trim().to_owned()),
                github_credential_id: Some(credential.get_untracked()),
            };
            busy.set(true);
            let refresh = refresh.clone();
            spawn(async move {
                let result = endpoints::update_project(ctx, id, &body).await;
                busy.set(false);
                match result {
                    Ok(_) => {
                        ctx.toast_success(t!("project_detail.saved"));
                        refresh();
                    }
                    Err(e) => errors.set(&e),
                }
            });
        }
    };
    let archive = {
        let project_name = p.name.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            let project_name = project_name.clone();
            spawn(async move {
                let yes = confirm(
                    t!("projects.archive_title"),
                    t!("projects.archive_text", name = project_name.clone()),
                    t!("projects.archive"),
                    true,
                )
                .await;
                if !yes {
                    return;
                }
                busy.set(true);
                let result = endpoints::archive_project(ctx, id).await;
                busy.set(false);
                match result {
                    Ok(_) => {
                        ctx.toast_success(t!("projects.archived", name = project_name));
                        ctx.navigate(Route::Projects);
                    }
                    Err(e) => ctx.toast_error(&e),
                }
            });
        }
    };

    view()
        .gap_4()
        .child(section(
            || t!("project_detail.settings_title"),
            view()
                .gap_3()
                .child(
                    text_field(|| t!("project_detail.name"), name)
                        .max_length(128)
                        .errors(errors, "name"),
                )
                .child(
                    text_field(|| t!("project_detail.description"), description)
                        .width(560.0)
                        .errors(errors, "description"),
                )
                .child(
                    text_field(|| t!("project_detail.repo"), repo_url)
                        .width(560.0)
                        .errors(errors, "repo_url"),
                )
                .child(
                    text_field(|| t!("project_detail.branch"), branch)
                        .errors(errors, "default_branch"),
                )
                .child(
                    text_field(|| t!("project_detail.stage_url"), stage_url)
                        .width(560.0)
                        .errors(errors, "stage_url")
                        .placeholder(|| t!("project_detail.no_stage_url")),
                )
                .child(
                    text_field(|| t!("project_detail.language"), language)
                        .max_length(5)
                        .width(120.0)
                        .errors(errors, "output_language"),
                )
                .child(credential_field(ctx, credential, errors))
                .child(errors.general())
                .child(button_with(
                    Variant::Primary,
                    || t!("common.save"),
                    Some(busy),
                    save,
                )),
        ))
        .child(section(
            || t!("project_detail.archive_section"),
            view()
                .gap_3()
                .child(muted_text(|| t!("project_detail.archive_hint")))
                .child(button_with(
                    Variant::Destructive,
                    || t!("projects.archive"),
                    Some(busy),
                    archive,
                )),
        ))
}
