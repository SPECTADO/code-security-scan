//! `/login` — first factor: username + password, or a passwordless passkey (discoverable
//! credential). The next step comes from the `LoginResponse` (contract § Login).

use api_types::auth::PasswordLoginRequest;
use nsh_core::prelude::*;

use super::auth_card;
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::passkey::{self, assert_passkey};
use crate::ui::{FormErrors, Variant, button_with, password_field, text_field};

pub fn view_login(ctx: AppCtx) -> impl IntoElement {
    let username = signal(String::new());
    let password = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        if username.get_untracked().trim().is_empty() || password.get_untracked().is_empty() {
            errors.set_message(t!("auth.enter_credentials"));
            return;
        }
        busy.set(true);
        let body = PasswordLoginRequest {
            username: username.get_untracked().trim().to_owned(),
            password: password.get_untracked(),
        };
        spawn(async move {
            let result = endpoints::login_password(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(resp) => ctx.apply_login(resp).await,
                Err(e) => {
                    password.set(String::new());
                    errors.set(&e);
                }
            }
        });
    };

    let passwordless = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        busy.set(true);
        spawn(async move {
            let result = async {
                let challenge = endpoints::passwordless_start(ctx).await?;
                let finish = assert_passkey(challenge).await?;
                Ok::<_, passkey::CeremonyError>(endpoints::passwordless_finish(ctx, &finish).await?)
            }
            .await;
            busy.set(false);
            match result {
                Ok(resp) => ctx.apply_login(resp).await,
                Err(e) => errors.set_message(e.message()),
            }
        });
    };

    auth_card(
        || t!("auth.login_title"),
        view()
            .gap_3()
            .child(text_field(|| t!("auth.username"), username).username())
            .child(password_field(|| t!("auth.password"), password).on_submit(submit))
            .child(errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("auth.sign_in"),
                Some(busy),
                submit,
            ))
            .child(when(passkey::supported, move || {
                view()
                    .gap_2()
                    .child(crate::ui::muted_text(|| t!("auth.or")))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("auth.sign_in_passkey"),
                        Some(busy),
                        passwordless,
                    ))
            })),
    )
}
