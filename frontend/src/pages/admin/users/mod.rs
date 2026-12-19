//! `/admin/users` — user administration: list with search and filters, create a user.
//!
//! Admin only (the guard hides the page from users; the API enforces it). A row opens
//! `/admin/users/:id` for everything else. Creating an admin needs step-up re-authentication
//! (`with_reauth`); the new account must change its initial password at first login.

pub mod i18n;
pub mod shared;

use std::rc::Rc;

use api_types::users::{CreateUserRequest, User, UserListQuery};
use api_types::{GlobalRole, Locale, Page};
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::route::Route;
use crate::ui::load::{Loadable, load};
use crate::ui::pagination::pager;
use crate::ui::reauth::with_reauth;
use crate::ui::table::{column, data_table_view};
use crate::ui::{
    FormErrors, Variant, button_with, choice_field, muted_text, page, password_field, section,
    text_field,
};
use crate::util::format_time;
use shared::{locale_label, non_blank, opt, role_label};

/// Rows per page.
pub const PER_PAGE: u32 = 25;

/// "disabled · locked · must change password", or "active".
pub fn status_text(u: &User) -> String {
    let mut parts = Vec::new();
    if u.disabled {
        parts.push(t!("admin_users.status_disabled"));
    }
    if u.locked_until.is_some_and(|l| l > crate::clock::now_utc()) {
        parts.push(t!("admin_users.status_locked"));
    }
    if u.password_change_required {
        parts.push(t!("admin_users.status_password_change"));
    }
    if parts.is_empty() {
        t!("admin_users.status_active")
    } else {
        parts.join(" · ")
    }
}

pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let search_input = signal(String::new());
    let search = signal(String::new());
    let role_filter = signal(Option::<GlobalRole>::None);
    let include_disabled = signal(false);
    let page_no = signal(1u32);
    let reload = signal(0u32);
    let result = signal(Loadable::<Page<User>>::Loading);
    let total = signal(0u64);
    let creating = signal(false);

    effect(move || {
        let query = UserListQuery {
            q: Some(search.get()),
            role: role_filter.get(),
            include_disabled: include_disabled.get(),
            page: Some(page_no.get()),
            per_page: Some(PER_PAGE),
        };
        reload.get();
        untracked(|| {
            load(
                result,
                async move { endpoints::list_users(ctx, &query).await },
            )
        });
    });
    // A changed filter starts again at the first page.
    effect(move || {
        search.get();
        role_filter.get();
        include_disabled.get();
        untracked(|| {
            if page_no.get() != 1 {
                page_no.set(1);
            }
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
            "username",
            || t!("admin_users.col_username"),
            |u: &User| u.username.clone(),
        )
        .width(160.0),
        column(
            "name",
            || t!("admin_users.col_name"),
            |u: &User| u.display_name.clone(),
        )
        .grow(1.0),
        column(
            "email",
            || t!("admin_users.col_email"),
            |u: &User| u.email.clone().unwrap_or_else(|| t!("common.none")),
        )
        .width(220.0),
        column(
            "role",
            || t!("admin_users.col_role"),
            |u: &User| role_label(u.role),
        )
        .width(130.0),
        column(
            "status",
            || t!("admin_users.col_status"),
            |u: &User| status_text(u),
        )
        .width(200.0),
        column(
            "last_login",
            || t!("admin_users.col_last_login"),
            |u: &User| {
                u.last_login_at
                    .as_ref()
                    .map(format_time)
                    .unwrap_or_else(|| t!("admin_users.never"))
            },
        )
        .width(170.0),
    ];
    let on_press: Rc<dyn Fn(User)> = Rc::new(move |u: User| {
        ctx.navigate(Route::AdminUser {
            id: u.id.to_string(),
        })
    });

    let apply_search = move || search.set(search_input.get_untracked().trim().to_owned());

    let filters = view()
        .gap_3()
        .child(
            view()
                .flex_row()
                .items_end()
                .gap_2()
                .child(
                    text_field(|| t!("admin_users.search"), search_input).on_submit(apply_search),
                )
                .child(button_with(
                    Variant::Secondary,
                    || t!("common.search"),
                    None,
                    apply_search,
                ))
                .child(view().flex_1())
                .child(button_with(
                    Variant::Primary,
                    || t!("admin_users.new"),
                    None,
                    move || creating.set(true),
                )),
        )
        .child(
            view()
                .flex_row()
                .gap_6()
                .child(choice_field(
                    || t!("admin_users.filter_role"),
                    role_filter,
                    vec![
                        opt(None, || t!("admin_users.filter_all")),
                        opt(Some(GlobalRole::Admin), || t!("common.role.admin")),
                        opt(Some(GlobalRole::User), || t!("common.role.user")),
                    ],
                ))
                .child(choice_field(
                    || t!("admin_users.filter_disabled"),
                    include_disabled,
                    vec![
                        opt(false, || t!("admin_users.hide_disabled")),
                        opt(true, || t!("admin_users.show_disabled")),
                    ],
                )),
        );

    page(
        || t!("admin_users.title"),
        view()
            .gap_4()
            .child(when(
                move || creating.get(),
                move || create_form(ctx, creating, reload),
            ))
            .child(filters)
            .child(dynamic(move || match result.get() {
                Loadable::Failed(e) => Some(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(text(e.message()).text_color(move || nsh_base::theme().destructive))
                        .child(button_with(
                            Variant::Secondary,
                            || t!("common.retry"),
                            None,
                            move || reload.update(|n| *n += 1),
                        )),
                ),
                _ => None,
            }))
            .child(when(
                move || matches!(result.get(), Loadable::Loading),
                crate::ui::loading,
            ))
            .child(data_table_view(columns, rows, Some(on_press)))
            .child(pager(page_no, PER_PAGE, total)),
    )
}

/// The inline "new user" form.
fn create_form(ctx: AppCtx, open: Signal<bool>, reload: Signal<u32>) -> View {
    let username = signal(String::new());
    let display_name = signal(String::new());
    let email = signal(String::new());
    let role = signal(GlobalRole::User);
    let locale = signal(Locale::En);
    let password = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let body = CreateUserRequest {
            username: username.get_untracked().trim().to_owned(),
            display_name: display_name.get_untracked().trim().to_owned(),
            email: non_blank(&email.get_untracked()),
            role: role.get_untracked(),
            locale: locale.get_untracked(),
            initial_password: password.get_untracked(),
        };
        busy.set(true);
        spawn(async move {
            let result = with_reauth(ctx, || endpoints::create_user(ctx, &body)).await;
            busy.set(false);
            match result {
                Ok(user) => {
                    ctx.toast_success(t!("admin_users.created", name = user.username));
                    open.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => errors.set(&e),
            }
        });
    };

    section(
        || t!("admin_users.new_title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_users.new_hint")))
            .child(
                view()
                    .flex_row()
                    .gap_4()
                    .child(
                        text_field(|| t!("admin_users.col_username"), username)
                            .username()
                            .max_length(64)
                            .errors(errors, "username"),
                    )
                    .child(
                        text_field(|| t!("admin_users.col_name"), display_name)
                            .max_length(128)
                            .errors(errors, "display_name"),
                    )
                    .child(
                        text_field(|| t!("admin_users.col_email"), email)
                            .email()
                            .errors(errors, "email"),
                    ),
            )
            .child(
                view()
                    .flex_row()
                    .gap_6()
                    .child(choice_field(
                        || t!("admin_users.col_role"),
                        role,
                        vec![
                            opt(GlobalRole::User, || role_label(GlobalRole::User)),
                            opt(GlobalRole::Admin, || role_label(GlobalRole::Admin)),
                        ],
                    ))
                    .child(choice_field(
                        || t!("admin_users.locale"),
                        locale,
                        Locale::ALL
                            .into_iter()
                            .map(|l| opt(l, move || locale_label(l)))
                            .collect(),
                    )),
            )
            .child(when(
                move || role.get() == GlobalRole::Admin,
                || muted_text(|| t!("admin_users.admin_hint")),
            ))
            .child(
                password_field(|| t!("admin_users.initial_password"), password)
                    .new_password()
                    .errors(errors, "initial_password")
                    .on_submit(submit),
            )
            .child(errors.general())
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Primary,
                        || t!("admin_users.create"),
                        Some(busy),
                        submit,
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.cancel"),
                        None,
                        move || open.set(false),
                    )),
            ),
    )
}
