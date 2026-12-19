//! `/projects` — the projects the caller can see (admins: all non-archived; users: their
//! memberships), with search and pagination.
//!
//! Also the reference page for the building blocks: nsh-base `DataTable` (through
//! `ui::table::data_table_view`), nsh-base `Dialog` (the preview modal, `ui::dialog::modal`),
//! nsh-base `AlertDialog` (the archive confirmation, `ui::dialog::confirm`), `ui::pagination`,
//! `ui::load` and toasts.

pub mod i18n;

use std::rc::Rc;

use api_types::projects::{Project, ProjectListQuery};
use api_types::{Page, ProjectAccess};
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::route::{ProjectTab, Route};
use crate::ui::dialog::{confirm, modal};
use crate::ui::load::{Loadable, load};
use crate::ui::pagination::pager;
use crate::ui::table::{column, data_table_view};
use crate::ui::{Variant, button_with, muted_text, page, text_field};
use crate::util::format_time;

/// Rows per page.
pub const PER_PAGE: u32 = 25;

pub fn access_label(access: ProjectAccess) -> String {
    match access {
        ProjectAccess::Reader => t!("common.access.reader"),
        ProjectAccess::Resolver => t!("common.access.resolver"),
        ProjectAccess::Admin => t!("common.access.admin"),
    }
}

pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let search_input = signal(String::new());
    let search = signal(String::new());
    let page_no = signal(1u32);
    let reload = signal(0u32);
    let result = signal(Loadable::<Page<Project>>::Loading);
    let total = signal(0u64);
    let selected = signal(Option::<Project>::None);

    effect(move || {
        let query = ProjectListQuery {
            q: Some(search.get()),
            page: Some(page_no.get()),
            per_page: Some(PER_PAGE),
        };
        reload.get();
        untracked(|| {
            load(result, async move {
                endpoints::list_projects(ctx, &query).await
            })
        });
    });
    effect(move || {
        if let Loadable::Loaded(p) = result.get() {
            total.set(p.total);
        }
    });

    let rows = move || match result.get() {
        Loadable::Loaded(p) => p.items,
        _ => Vec::new(),
    };
    let columns = vec![
        column(
            "name",
            || t!("projects.col_name"),
            |p: &Project| p.name.clone(),
        )
        .grow(1.0),
        column(
            "slug",
            || t!("projects.col_slug"),
            |p: &Project| p.slug.clone(),
        )
        .width(160.0),
        column(
            "repo",
            || t!("projects.col_repo"),
            |p: &Project| p.repo_url.clone(),
        )
        .width(320.0),
        column(
            "branch",
            || t!("projects.col_branch"),
            |p: &Project| p.default_branch.clone(),
        )
        .width(110.0),
        column(
            "access",
            || t!("projects.col_access"),
            |p: &Project| access_label(p.my_access),
        )
        .width(110.0),
    ];
    let on_press: Rc<dyn Fn(Project)> = Rc::new(move |p: Project| selected.set(Some(p)));

    let apply_search = move || {
        page_no.set(1);
        search.set(search_input.get_untracked().trim().to_owned());
    };

    let archive = move |project: Project| {
        spawn(async move {
            let yes = confirm(
                t!("projects.archive_title"),
                t!("projects.archive_text", name = project.name),
                t!("projects.archive"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            match endpoints::archive_project(ctx, project.id).await {
                Ok(_) => {
                    ctx.toast_success(t!("projects.archived", name = project.name));
                    selected.set(None);
                    reload.update(|n| *n += 1);
                }
                Err(e) => ctx.toast_error(&e),
            }
        });
    };

    page(
        || t!("projects.title"),
        view()
            .gap_4()
            .child(
                view()
                    .flex_row()
                    .items_end()
                    .gap_2()
                    .child(
                        text_field(|| t!("projects.search"), search_input).on_submit(apply_search),
                    )
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.search"),
                        None,
                        apply_search,
                    ))
                    .child(view().flex_1())
                    .child(when(
                        move || ctx.is_admin(),
                        move || {
                            button_with(
                                Variant::Primary,
                                || t!("projects.new"),
                                None,
                                move || ctx.navigate(Route::AdminProjectNew),
                            )
                        },
                    )),
            )
            .child(dynamic(move || match result.get() {
                Loadable::Failed(e) => {
                    Some(text(e.message()).text_color(move || nsh_base::theme().destructive))
                }
                _ => None,
            }))
            .child(when(
                move || matches!(result.get(), Loadable::Loading),
                crate::ui::loading,
            ))
            .child(data_table_view(columns, rows, Some(on_press)))
            .child(pager(page_no, PER_PAGE, total))
            .child(modal(
                move || selected.get().is_some(),
                || t!("projects.preview_title"),
                move || selected.set(None),
                move || preview(ctx, selected, archive),
            )),
    )
}

fn preview(
    ctx: AppCtx,
    selected: Signal<Option<Project>>,
    archive: impl Fn(Project) + Clone + 'static,
) -> View {
    let Some(p) = selected.get_untracked() else {
        return view();
    };
    let open = {
        let id = p.id.to_string();
        move || {
            selected.set(None);
            ctx.navigate(Route::Project {
                id: id.clone(),
                tab: ProjectTab::Overview,
            });
        }
    };
    let line = |label: &'static str, value: String| {
        view()
            .flex_row()
            .gap_2()
            .child(muted_text(move || t!(label)).w(px(130.0)))
            .child(text(value).text_size(px(14.0)))
    };
    let project = p.clone();
    view()
        .gap_3()
        .child(text(p.name.clone()).text_size(px(20.0)))
        .child(line("projects.col_slug", p.slug.clone()))
        .child(line("projects.col_repo", p.repo_url.clone()))
        .child(line("projects.col_branch", p.default_branch.clone()))
        .child(line("projects.col_access", access_label(p.my_access)))
        .child(line("projects.created", format_time(&p.created_at)))
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(button_with(
                    Variant::Primary,
                    || t!("projects.open"),
                    None,
                    open,
                ))
                .child(when(
                    move || ctx.is_admin(),
                    move || {
                        let project = project.clone();
                        let archive = archive.clone();
                        button_with(
                            Variant::Destructive,
                            || t!("projects.archive"),
                            None,
                            move || archive(project.clone()),
                        )
                    },
                ))
                .child(button_with(
                    Variant::Secondary,
                    || t!("common.close"),
                    None,
                    move || selected.set(None),
                )),
        )
}
