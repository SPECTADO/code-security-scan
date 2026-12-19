//! `/projects/:id`, `/projects/:id/members`, `/projects/:id/settings` — one project.
//!
//! - Overview: repository, branch, stage URL, output language, access (and, for admins, the
//!   GitHub credential).
//! - Members (`members.rs`): everyone who can open the project sees the list; admins add users,
//!   change the level (reader or resolver) and remove members.
//! - Settings (`settings.rs`): admins only; edit the project and archive it.
//!
//! A non-member gets `404 not_found` for any project URL: the API message is shown. The
//! admin-only controls are hidden for everyone else (the API enforces it as well).

pub mod i18n;
pub mod members;
pub mod settings;

use std::rc::Rc;

use api_types::projects::Project;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::pages::projects::list::access_label;
use crate::route::{ProjectTab, Route};
use crate::ui::load::{Loadable, show};
use crate::ui::{link_button, muted_text, page, section};
use crate::util::format_time;

/// Reloads the project after a change.
pub type Refresh = Rc<dyn Fn()>;

pub fn screen(ctx: AppCtx, id: String, tab: ProjectTab) -> impl IntoElement {
    let project = signal(Loadable::<Project>::Loading);
    let uuid = uuid::Uuid::parse_str(&id).ok();
    let refresh: Refresh = Rc::new(move || {
        let Some(uuid) = uuid else {
            project.set(Loadable::Failed(invalid_id()));
            return;
        };
        spawn(async move {
            project.set(match endpoints::get_project(ctx, uuid).await {
                Ok(p) => Loadable::Loaded(p),
                Err(e) => Loadable::Failed(e),
            });
        });
    });
    refresh();

    let title = move || match project.get() {
        Loadable::Loaded(p) => p.name,
        _ => t!("project_detail.title"),
    };
    page(
        title,
        view()
            .gap_4()
            .child(link_button(
                || t!("project_detail.back"),
                move || ctx.navigate(Route::Projects),
            ))
            .child(show(project, move |p: Project| {
                body(ctx, p, tab, refresh.clone())
            })),
    )
}

fn invalid_id() -> ApiError {
    ApiError::Api {
        status: 404,
        body: api_types::ApiErrorBody {
            code: api_types::ErrorCode::NotFound,
            message: "invalid project id".into(),
            fields: Vec::new(),
            retry_after_seconds: None,
            request_id: None,
        },
    }
}

fn body(ctx: AppCtx, p: Project, tab: ProjectTab, refresh: Refresh) -> View {
    let id = p.id.to_string();
    let tab_button = move |label: &'static str, target: ProjectTab| {
        let id = id.clone();
        view()
            .px_3()
            .py_2()
            .border_b_1()
            .border_color(move || {
                if tab == target {
                    theme().primary
                } else {
                    theme().background
                }
            })
            .role(AccessibilityRole::Tab)
            .on_press(move || {
                ctx.navigate(Route::Project {
                    id: id.clone(),
                    tab: target,
                })
            })
            .child(text(move || t!(label)).text_size(px(14.0)))
    };
    let tabs = view()
        .flex_row()
        .gap_2()
        .border_b_1()
        .border_color(move || theme().border)
        .child(tab_button(
            "project_detail.tab_overview",
            ProjectTab::Overview,
        ))
        .child(tab_button(
            "project_detail.tab_members",
            ProjectTab::Members,
        ))
        .child(when(
            move || ctx.is_admin(),
            move || tab_button("project_detail.tab_settings", ProjectTab::Settings),
        ));
    let content = match tab {
        ProjectTab::Overview => overview(ctx, &p),
        ProjectTab::Members => members::members_tab(ctx, &p),
        ProjectTab::Settings => view().child(dynamic({
            let p = p.clone();
            move || {
                if ctx.is_admin() {
                    settings::settings_tab(ctx, &p, refresh.clone()).into_element()
                } else {
                    text(|| t!("common.forbidden_text")).into_element()
                }
            }
        })),
    };
    view().gap_4().child(tabs).child(content)
}

fn line(label: &'static str, value: String) -> View {
    view()
        .flex_row()
        .gap_2()
        .child(muted_text(move || t!(label)).w(px(170.0)))
        .child(text(value).text_size(px(14.0)).flex_1())
}

fn overview(ctx: AppCtx, p: &Project) -> View {
    let credential = p
        .github_credential
        .as_ref()
        .map(|c| c.name.clone())
        .unwrap_or_else(|| t!("project_detail.no_credential"));
    let mut details = view()
        .gap_2()
        .child(line("project_detail.repo", p.repo_url.clone()))
        .child(line("project_detail.branch", p.default_branch.clone()))
        .child(line(
            "project_detail.stage_url",
            p.stage_url
                .clone()
                .unwrap_or_else(|| t!("project_detail.no_stage_url")),
        ))
        .child(line("project_detail.language", p.output_language.clone()))
        .child(line("project_detail.slug", p.slug.clone()))
        .child(line("project_detail.access", access_label(p.my_access)))
        .child(line("project_detail.created", format_time(&p.created_at)))
        .child(line("project_detail.updated", format_time(&p.updated_at)));
    if !p.description.is_empty() {
        details = details.child(line("project_detail.description", p.description.clone()));
    }
    view().gap_4().child(section(
        || t!("project_detail.details"),
        view().gap_2().child(details).child(when(
            move || ctx.is_admin(),
            move || line("project_detail.credential", credential.clone()),
        )),
    ))
}
