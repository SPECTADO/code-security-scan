//! Password change (`POST /me/password`). The current password is the proof, so no step-up
//! dialog is needed; success sets the session's re-authentication time and revokes the user's
//! other sessions.

use api_types::me::{AuthSource, ChangePasswordRequest};
use nsh_core::prelude::*;

use super::{Shared, actions};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::{FormErrors, Variant, button_with, muted_text, password_field, section};

pub(super) fn section_view(ctx: AppCtx, shared: Shared) -> View {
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
            errors.set_message(t!("account_security.password.missing"));
            return;
        }
        if new.get_untracked() != confirm.get_untracked() {
            errors.set_field("password_confirm", "mismatch");
            errors.set_message(t!("account_security.password.differ"));
            return;
        }
        busy.set(true);
        let body = ChangePasswordRequest {
            current_password: current.get_untracked(),
            new_password: new.get_untracked(),
        };
        shared.spawn(async move {
            let result = endpoints::change_password(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(resp) => {
                    batch(|| {
                        current.set(String::new());
                        new.set(String::new());
                        confirm.set(String::new());
                    });
                    if let Some(me) = resp.me {
                        ctx.me.set(Some(me));
                    }
                    shared.sessions_reload.update(|n| *n += 1);
                    ctx.toast_success(t!("account_security.password.changed"));
                }
                Err(e) => {
                    current.set(String::new());
                    errors.set(&e);
                }
            }
        });
    };

    let local = move || {
        ctx.me
            .get()
            .is_some_and(|m| m.user.auth_source == AuthSource::Local)
    };

    section(
        || t!("account_security.password.title"),
        when(local, move || {
            view()
                .gap_3()
                .child(muted_text(|| t!("account_security.password.intro")))
                .child(
                    password_field(|| t!("account_security.password.current"), current)
                        .errors(errors, "current_password"),
                )
                .child(
                    password_field(|| t!("account_security.password.new"), new)
                        .new_password()
                        .errors(errors, "new_password"),
                )
                .child(
                    password_field(|| t!("account_security.password.confirm"), confirm)
                        .new_password()
                        .errors(errors, "password_confirm")
                        .on_submit(submit),
                )
                .child(errors.general())
                .child(actions().child(button_with(
                    Variant::Primary,
                    || t!("account_security.password.submit"),
                    Some(busy),
                    submit,
                )))
        })
        .otherwise(|| muted_text(|| t!("account_security.password.not_local"))),
    )
}
