//! Every stage-1 page, one directory each: `pages/<area>/<page>/mod.rs` (the view) and
//! `pages/<area>/<page>/i18n.rs` (its dictionary, key prefix = the page's `PREFIX`).
//!
//! This file and `route.rs` already register all stage-1 routes, page modules and dictionaries,
//! so page authors work only inside their page's directory (see `frontend/README.md`
//! § "Conventions for page authors").

pub mod account;
pub mod admin;
pub mod projects;

use nsh_core::prelude::*;

use crate::app::AppCtx;
use crate::i18n::Dict;
use crate::route::Route;
use crate::ui::{Variant, button_with, muted_text, page};

/// Dictionaries of all pages (installed by `i18n::install`).
pub const DICTS: &[&Dict] = &[
    &projects::list::i18n::DICT,
    &projects::detail::i18n::DICT,
    &account::profile::i18n::DICT,
    &account::security::i18n::DICT,
    &admin::users::i18n::DICT,
    &admin::user_detail::i18n::DICT,
    &admin::project_new::i18n::DICT,
    &admin::github_credentials::i18n::DICT,
    &admin::audit_log::i18n::DICT,
];

/// The page for a route. `forbidden` is the guard's verdict for admin pages.
pub fn render(ctx: AppCtx, route: Route, forbidden: bool) -> AnyElement {
    if forbidden {
        return forbidden_page(ctx).into_element();
    }
    match route {
        Route::Loading | Route::Home => muted_text(|| t!("common.loading")).p_6().into_element(),
        Route::Setup => crate::auth::setup::view_setup(ctx).into_element(),
        Route::Login => crate::auth::login::view_login(ctx).into_element(),
        Route::LoginSecondFactor => {
            crate::auth::second_factor::view_second_factor(ctx).into_element()
        }
        Route::LoginChangePassword => {
            crate::auth::change_password::view_change_password(ctx).into_element()
        }
        Route::LoginEnrolTotp => crate::auth::enrol_totp::view_enrol_totp(ctx).into_element(),
        Route::Projects => projects::list::screen(ctx).into_element(),
        Route::Project { id, tab } => projects::detail::screen(ctx, id, tab).into_element(),
        Route::Account => account::profile::screen(ctx).into_element(),
        Route::AccountSecurity => account::security::screen(ctx).into_element(),
        Route::AdminUsers => admin::users::screen(ctx).into_element(),
        Route::AdminUser { id } => admin::user_detail::screen(ctx, id).into_element(),
        Route::AdminProjectNew => admin::project_new::screen(ctx).into_element(),
        Route::AdminGithubCredentials => admin::github_credentials::screen(ctx).into_element(),
        Route::AdminAuditLog => admin::audit_log::screen(ctx).into_element(),
        Route::NotFound(path) => not_found_page(ctx, path).into_element(),
    }
}

fn not_found_page(ctx: AppCtx, path: String) -> View {
    page(
        || t!("common.not_found_title"),
        view()
            .gap_3()
            .child(text(move || t!("common.not_found_text", path = path)))
            .child(button_with(
                Variant::Secondary,
                || t!("common.go_home"),
                None,
                move || ctx.navigate(Route::Home),
            )),
    )
}

fn forbidden_page(ctx: AppCtx) -> View {
    page(
        || t!("common.forbidden_title"),
        view()
            .gap_3()
            .child(text(|| t!("common.forbidden_text")))
            .child(button_with(
                Variant::Secondary,
                || t!("common.go_home"),
                None,
                move || ctx.navigate(Route::Projects),
            )),
    )
}

/// The standard placeholder body for a page that is registered but not built yet.
pub fn placeholder(
    title: impl Fn() -> String + 'static,
    intro: impl Fn() -> String + 'static,
) -> View {
    page(
        title,
        view()
            .gap_2()
            .child(text(intro).text_size(px(14.0)))
            .child(muted_text(|| t!("common.placeholder"))),
    )
}
