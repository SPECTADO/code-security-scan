//! `/login/change-password` — session `pending_password_change` (admin-created account or admin
//! password reset): the temporary password and a new one (`POST /me/password`).

use api_types::me::ChangePasswordRequest;
use nsh_core::prelude::*;

use super::{auth_card, cancel_sign_in};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::{FormErrors, Variant, button_with, password_field};

pub fn view_change_password(ctx: AppCtx) -> impl IntoElement {
    let current = signal(String::new());
    let new = signal(String::new());
    let confirm = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        if current.get_untracked().is_empty() || new.get_untracked().is_empty() {
            errors.set_message(t!("auth.enter_passwords"));
            return;
        }
        if new.get_untracked() != confirm.get_untracked() {
            errors.set_field("password_confirm", "mismatch");
            errors.set_message(t!("auth.passwords_differ"));
            return;
        }
        busy.set(true);
        let body = ChangePasswordRequest {
            current_password: current.get_untracked(),
            new_password: new.get_untracked(),
        };
        spawn(async move {
            let result = endpoints::change_password(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(resp) => {
                    ctx.toast_success(t!("auth.password_changed"));
                    ctx.apply_login(resp).await;
                }
                Err(e) => errors.set(&e),
            }
        });
    };

    auth_card(
        || t!("auth.change_password_title"),
        view()
            .gap_3()
            .child(text(|| t!("auth.change_password_intro")).text_size(px(14.0)))
            .child(
                password_field(|| t!("auth.current_password"), current)
                    .errors(errors, "current_password"),
            )
            .child(
                password_field(|| t!("auth.new_password"), new)
                    .new_password()
                    .errors(errors, "new_password"),
            )
            .child(
                password_field(|| t!("auth.password_confirm"), confirm)
                    .new_password()
                    .errors(errors, "password_confirm")
                    .on_submit(submit),
            )
            .child(errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("auth.change_password_submit"),
                Some(busy),
                submit,
            ))
            .child(cancel_sign_in(ctx)),
    )
}
