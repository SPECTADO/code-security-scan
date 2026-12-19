//! The authentication screens: first-run setup, login (password, passwordless passkey), second
//! factor (TOTP, recovery code, passkey), forced password change and mandatory TOTP enrolment.
//! The re-authentication dialog lives in `ui::reauth`; logout in the layout's user menu.
//!
//! Every login step answers a `LoginResponse`; screens hand it to `AppCtx::apply_login`, which
//! re-reads the session and lets the route guard pick the next step (contract § Login).

pub mod change_password;
pub mod enrol_totp;
pub mod i18n;
pub mod login;
pub mod second_factor;
pub mod setup;

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::AppCtx;
use crate::ui::{Variant, button_with};

/// The centered card all auth screens use.
pub(crate) fn auth_card(title: impl Fn() -> String + 'static, content: impl IntoElement) -> View {
    view().w_full().items_center().py_8().child(
        view()
            .gap_4()
            .p_6()
            .w(px(440.0))
            .rounded(px(12.0))
            .border_1()
            .border_color(move || theme().border)
            .bg(move || theme().card)
            .child(
                text(title)
                    .text_size(px(22.0))
                    .font_weight(FontWeight::SEMIBOLD),
            )
            .child(content),
    )
}

/// "Cancel sign-in": ends a pending session and returns to `/login`.
pub(crate) fn cancel_sign_in(ctx: AppCtx) -> View {
    button_with(
        Variant::Ghost,
        || t!("auth.cancel_sign_in"),
        None,
        move || {
            ctx.spawn_app(async move { ctx.logout().await });
        },
    )
}
