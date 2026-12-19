//! The members tab: the list (everyone with access), and for admins adding users, changing the
//! level and removing members.

use api_types::members::{ProjectMember, PutMemberRequest};
use api_types::projects::Project;
use api_types::users::{User, UserListQuery};
use api_types::{GlobalRole, MemberLevel, Page};
use nsh_core::prelude::*;

use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::pages::admin::users::shared::opt;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load};
use crate::ui::toast::ToastKind;
use crate::ui::{
    Variant, badge, button_with, choice_field, loading, muted_text, section, text_field,
};
use crate::util::format_time;

/// Rows of the user picker.
const PICKER_ROWS: u32 = 10;

pub fn level_label(level: MemberLevel) -> String {
    match level {
        MemberLevel::Reader => t!("common.access.reader"),
        MemberLevel::Resolver => t!("common.access.resolver"),
    }
}

/// The error text of a member change: the reason of the `user_id` field when there is one
/// (`admin_has_access`), else the general message.
fn error_text(e: &ApiError) -> String {
    e.field_message("user_id").unwrap_or_else(|| e.message())
}

pub fn members_tab(ctx: AppCtx, project: &Project) -> View {
    let project_id = project.id;
    let members = signal(Loadable::<Vec<ProjectMember>>::Loading);
    let reload = signal(0u32);
    effect(move || {
        reload.get();
        untracked(|| load(members, endpoints::list_members(ctx, project_id)));
    });

    let list = dynamic(move || match members.get() {
        Loadable::Loading => loading().into_element(),
        Loadable::Failed(e) => view()
            .flex_row()
            .items_center()
            .gap_3()
            .child(text(e.message()).text_color(move || nsh_base::theme().destructive))
            .child(button_with(
                Variant::Secondary,
                || t!("common.retry"),
                None,
                move || reload.update(|n| *n += 1),
            ))
            .into_element(),
        Loadable::Loaded(list) if list.is_empty() => {
            muted_text(|| t!("project_detail.no_members")).into_element()
        }
        Loadable::Loaded(list) => {
            let mut rows = view().gap_2();
            for m in list {
                rows = rows.child(member_row(ctx, project_id, m, reload));
            }
            rows.into_element()
        }
    });

    let mut tab = view().gap_4().child(section(
        || t!("project_detail.members_title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("project_detail.members_hint")))
            .child(list),
    ));
    tab = tab.child(when(
        move || ctx.is_admin(),
        move || add_panel(ctx, project_id, members, reload),
    ));
    tab
}

fn member_row(ctx: AppCtx, project: uuid::Uuid, m: ProjectMember, reload: Signal<u32>) -> View {
    let user_id = m.user.id;
    let username = m.user.username.clone();
    let busy = signal(false);

    let set_level = move |level: MemberLevel| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn(async move {
            let result =
                endpoints::put_member(ctx, project, user_id, &PutMemberRequest { level }).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("project_detail.level_changed"));
                    reload.update(|n| *n += 1);
                }
                Err(e) => ctx.toast(ToastKind::Error, error_text(&e)),
            }
        });
    };
    let remove = {
        let username = username.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            let username = username.clone();
            spawn(async move {
                let yes = confirm(
                    t!("project_detail.remove_title"),
                    t!("project_detail.remove_text", name = username.clone()),
                    t!("project_detail.remove"),
                    true,
                )
                .await;
                if !yes {
                    return;
                }
                busy.set(true);
                let result = endpoints::remove_member(ctx, project, user_id).await;
                busy.set(false);
                match result {
                    Ok(_) => {
                        ctx.toast_success(t!("project_detail.removed", name = username));
                        reload.update(|n| *n += 1);
                    }
                    Err(e) => ctx.toast_error(&e),
                }
            });
        }
    };

    let current = m.level;
    let added_by = m
        .added_by
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| t!("common.none"));
    let other = match current {
        MemberLevel::Reader => MemberLevel::Resolver,
        MemberLevel::Resolver => MemberLevel::Reader,
    };
    view()
        .flex_row()
        .items_center()
        .gap_3()
        .child(
            view()
                .w(px(260.0))
                .child(text(m.user.display_name.clone()).text_size(px(14.0)))
                .child(muted_text(move || m.user.username.clone())),
        )
        .child(badge(move || level_label(current)))
        .child(
            muted_text(move || {
                t!(
                    "project_detail.added_by",
                    name = added_by.clone(),
                    date = format_time(&m.created_at)
                )
            })
            .flex_1(),
        )
        .child(when(
            move || ctx.is_admin(),
            move || {
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Secondary,
                        move || t!("project_detail.make_level", level = level_label(other)),
                        Some(busy),
                        move || set_level(other),
                    ))
                    .child(button_with(
                        Variant::Destructive,
                        || t!("project_detail.remove"),
                        Some(busy),
                        remove.clone(),
                    ))
            },
        ))
}

/// The "add a member" panel (admins): search users with role `user`, pick a level, add.
fn add_panel(
    ctx: AppCtx,
    project: uuid::Uuid,
    members: Signal<Loadable<Vec<ProjectMember>>>,
    reload: Signal<u32>,
) -> View {
    let query = signal(String::new());
    let level = signal(MemberLevel::Reader);
    let candidates = signal(Loadable::<Page<User>>::Loading);
    let busy = signal(false);

    let search = move || {
        let q = UserListQuery {
            q: Some(query.get_untracked().trim().to_owned()),
            role: Some(GlobalRole::User),
            include_disabled: false,
            page: Some(1),
            per_page: Some(PICKER_ROWS),
        };
        load(
            candidates,
            async move { endpoints::list_users(ctx, &q).await },
        );
    };
    search();

    let add = move |user: User| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let level = level.get_untracked();
        spawn(async move {
            let result =
                endpoints::put_member(ctx, project, user.id, &PutMemberRequest { level }).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("project_detail.added", name = user.username));
                    reload.update(|n| *n += 1);
                }
                Err(e) => ctx.toast(ToastKind::Error, error_text(&e)),
            }
        });
    };

    let results = dynamic(move || match candidates.get() {
        Loadable::Loading => loading().into_element(),
        Loadable::Failed(e) => text(e.message())
            .text_color(move || nsh_base::theme().destructive)
            .into_element(),
        Loadable::Loaded(page) => {
            let existing: Vec<uuid::Uuid> = members
                .get()
                .loaded()
                .map(|l| l.iter().map(|m| m.user.id).collect())
                .unwrap_or_default();
            let free: Vec<User> = page
                .items
                .into_iter()
                .filter(|u| !existing.contains(&u.id))
                .collect();
            if free.is_empty() {
                return muted_text(|| t!("project_detail.no_candidates")).into_element();
            }
            let mut rows = view().gap_2();
            for u in free {
                let caption = u.display_name.clone();
                let username = u.username.clone();
                rows = rows.child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(
                            view()
                                .w(px(260.0))
                                .child(text(caption).text_size(px(14.0)))
                                .child(muted_text(move || username.clone())),
                        )
                        .child(button_with(
                            Variant::Primary,
                            || t!("project_detail.add"),
                            Some(busy),
                            move || add(u.clone()),
                        )),
                );
            }
            rows.into_element()
        }
    });

    section(
        || t!("project_detail.add_title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("project_detail.add_hint")))
            .child(choice_field(
                || t!("project_detail.add_level"),
                level,
                vec![
                    opt(MemberLevel::Reader, || level_label(MemberLevel::Reader)),
                    opt(MemberLevel::Resolver, || level_label(MemberLevel::Resolver)),
                ],
            ))
            .child(
                view()
                    .flex_row()
                    .items_end()
                    .gap_2()
                    .child(text_field(|| t!("project_detail.find_user"), query).on_submit(search))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.search"),
                        None,
                        search,
                    )),
            )
            .child(results),
    )
}
