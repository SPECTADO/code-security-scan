//! The application shell: top bar with role-dependent navigation, the user menu (account,
//! security, language, sign out), the live-update indicator, the page area, toasts and the
//! re-authentication dialog.

pub mod i18n;

use api_types::Locale;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::{AppCtx, WsStatus};
use crate::route::Route;
use crate::ui::reauth::reauth_dialog;
use crate::ui::toast::toast_stack;

/// The whole window content.
pub fn shell(ctx: AppCtx) -> impl IntoElement {
    view()
        .flex_1()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(top_bar(ctx))
        .child(dynamic(move || {
            ctx.startup_error.get().map(|message| {
                view().px_6().py_3().bg(move || theme().destructive).child(
                    text(move || t!("layout.backend_unreachable", detail = message))
                        .text_color(move || theme().primary_foreground),
                )
            })
        }))
        .child(scroll().flex_1().child(dynamic(move || {
            let (route, forbidden) = (ctx.route.get(), ctx.forbidden.get());
            // Pages are built untracked: only a route change rebuilds them.
            untracked(|| crate::pages::render(ctx, route, forbidden))
        })))
        .child(toast_stack(ctx))
        .child(reauth_dialog(ctx))
}

fn nav_link(ctx: AppCtx, label: &'static str, target: Route) -> View {
    let active = {
        let target = target.clone();
        move || {
            let current = ctx.route.get();
            current == target
                || matches!(
                    (&current, &target),
                    (Route::Project { .. }, Route::Projects)
                )
                || matches!(
                    (&current, &target),
                    (Route::AdminUser { .. }, Route::AdminUsers)
                )
        }
    };
    view()
        .px_3()
        .py_2()
        .rounded(px(6.0))
        .bg(move || {
            if active() {
                theme().accent
            } else {
                theme().background
            }
        })
        .role(AccessibilityRole::Link)
        .on_press(move || ctx.navigate(target.clone()))
        .child(text(move || t!(label)).text_size(px(14.0)))
}

fn top_bar(ctx: AppCtx) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .px_6()
        .py_3()
        .border_b_1()
        .border_color(move || theme().border)
        .child(
            text(|| t!("common.app_title"))
                .text_size(px(18.0))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(view().w(px(16.0)))
        .child(when(
            move || ctx.is_full(),
            move || {
                view()
                    .flex_row()
                    .gap_1()
                    .child(nav_link(ctx, "layout.nav.projects", Route::Projects))
                    .child(when(
                        move || ctx.is_admin(),
                        move || {
                            view()
                                .flex_row()
                                .gap_1()
                                .child(nav_link(ctx, "layout.nav.users", Route::AdminUsers))
                                .child(nav_link(
                                    ctx,
                                    "layout.nav.new_project",
                                    Route::AdminProjectNew,
                                ))
                                .child(nav_link(
                                    ctx,
                                    "layout.nav.github_credentials",
                                    Route::AdminGithubCredentials,
                                ))
                                .child(nav_link(ctx, "layout.nav.audit_log", Route::AdminAuditLog))
                        },
                    ))
            },
        ))
        .child(view().flex_1())
        .child(when(move || ctx.is_full(), move || ws_indicator(ctx)))
        .child(
            when(move || ctx.is_full(), move || user_menu(ctx))
                .otherwise(move || language_switch(ctx)),
        )
}

fn ws_indicator(ctx: AppCtx) -> Text {
    text(move || {
        let status = match ctx.ws_status.get() {
            WsStatus::Idle => t!("layout.ws.idle"),
            WsStatus::Connecting => t!("layout.ws.connecting"),
            WsStatus::Open => t!("layout.ws.open"),
            WsStatus::Closed(code) => t!("layout.ws.closed", code = code),
        };
        t!("layout.ws.label", status = status)
    })
    .text_size(px(12.0))
    .text_color(move || theme().muted_foreground)
}

/// EN / CS buttons. With a full session the choice is saved through `PATCH /me`.
fn language_switch(ctx: AppCtx) -> View {
    let lang = move |locale: Locale| {
        view()
            .px_2()
            .py_1()
            .rounded(px(4.0))
            .border_1()
            .border_color(move || theme().border)
            .role(AccessibilityRole::Button)
            .on_press(move || ctx.change_locale(locale))
            .child(text(locale.as_str().to_uppercase()).text_size(px(12.0)))
    };
    view()
        .flex_row()
        .gap_1()
        .child(lang(Locale::En))
        .child(lang(Locale::Cs))
}

fn user_menu(ctx: AppCtx) -> View {
    let open = signal(false);
    let name = move || {
        ctx.me
            .get()
            .map(|m| m.user.display_name)
            .unwrap_or_default()
    };
    let item = move |label: &'static str, action: Box<dyn Fn()>| {
        view()
            .px_3()
            .py_2()
            .rounded(px(4.0))
            .hover(|s| s.bg(theme().accent))
            .role(AccessibilityRole::Menuitem)
            .on_press(move || {
                open.set(false);
                action();
            })
            .child(text(move || t!(label)).text_size(px(14.0)))
    };
    view()
        .relative()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1()
                .px_3()
                .py_2()
                .rounded(px(6.0))
                .border_1()
                .border_color(move || theme().border)
                .role(AccessibilityRole::Button)
                .label(|| SharedString::from(t!("layout.user_menu")))
                .on_press(move || open.update(|o| *o = !*o))
                .child(text(move || format!("{} ▾", name())).text_size(px(14.0))),
        )
        // The menu is an overlay (above the page, outside the top bar's layout) with a transparent
        // full-window backdrop that closes it on an outside press.
        .child(when(
            move || open.get(),
            move || {
                overlay()
                    .absolute()
                    .inset_0()
                    .on_press(move || open.set(false))
                    .child(user_menu_panel(ctx, item))
            },
        ))
}

fn user_menu_panel(ctx: AppCtx, item: impl Fn(&'static str, Box<dyn Fn()>) -> View) -> View {
    view()
        .absolute()
        .top(px(56.0))
        .right(px(24.0))
        .w(px(240.0))
        .p_2()
        .gap_1()
        .rounded(px(8.0))
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().popover)
        .role(AccessibilityRole::Menu)
        // Presses inside the panel must not reach the backdrop.
        .on_press(|| {})
        .child(crate::ui::muted_text(move || {
            ctx.me
                .get()
                .map(|m| {
                    let role = match m.user.role {
                        api_types::GlobalRole::Admin => t!("common.role.admin"),
                        api_types::GlobalRole::User => t!("common.role.user"),
                    };
                    format!("{} · {role}", m.user.username)
                })
                .unwrap_or_default()
        }))
        .child(item(
            "layout.menu.account",
            Box::new(move || ctx.navigate(Route::Account)),
        ))
        .child(item(
            "layout.menu.security",
            Box::new(move || ctx.navigate(Route::AccountSecurity)),
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .px_3()
                .py_2()
                .child(text(|| t!("layout.menu.language")).text_size(px(14.0)))
                .child(language_switch(ctx)),
        )
        .child(item(
            "layout.menu.sign_out",
            Box::new(move || ctx.spawn_app(async move { ctx.logout().await })),
        ))
}
