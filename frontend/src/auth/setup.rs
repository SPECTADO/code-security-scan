//! `/setup` — first-run setup: setup token (from `scanctl setup-token`) and the main admin.
//! Success leads to the mandatory TOTP enrolment (state machine row 11).

use std::rc::Rc;

use api_types::Locale;
use api_types::setup::SetupRequest;
use nsh_core::prelude::*;

use super::auth_card;
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::{FormErrors, Variant, button_with, choice_field, password_field, text_field};

pub fn view_setup(ctx: AppCtx) -> impl IntoElement {
    let token = signal(String::new());
    let username = signal(String::new());
    let display_name = signal(String::new());
    let email = signal(String::new());
    let password = signal(String::new());
    let password2 = signal(String::new());
    let locale = signal(Locale::En);
    let busy = signal(false);
    let errors = FormErrors::new();

    // The chosen language applies at once.
    effect(move || crate::i18n::apply_locale(locale.get().as_str()));

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        for (field, value) in [
            ("setup_token", token),
            ("username", username),
            ("display_name", display_name),
            ("password", password),
        ] {
            if value.get_untracked().trim().is_empty() {
                errors.set_field(field, "required");
            }
        }
        if password.get_untracked() != password2.get_untracked() {
            errors.set_field("password_confirm", "mismatch");
            errors.set_message(t!("auth.passwords_differ"));
            return;
        }
        if errors.any_untracked() {
            return;
        }
        busy.set(true);
        let email = email.get_untracked().trim().to_owned();
        let body = SetupRequest {
            setup_token: token.get_untracked().trim().to_owned(),
            username: username.get_untracked().trim().to_owned(),
            display_name: display_name.get_untracked().trim().to_owned(),
            email: (!email.is_empty()).then_some(email),
            password: password.get_untracked(),
            locale: locale.get_untracked(),
        };
        spawn(async move {
            let result = endpoints::setup(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(resp) => ctx.apply_login(resp).await,
                Err(e) => {
                    if e.is(api_types::ErrorCode::SetupAlreadyCompleted) {
                        ctx.setup_open.set(false);
                        ctx.toast_error(&e);
                        ctx.reroute();
                    } else {
                        errors.set(&e);
                    }
                }
            }
        });
    };

    auth_card(
        || t!("auth.setup_title"),
        view()
            .gap_3()
            .child(text(|| t!("auth.setup_intro")).text_size(px(14.0)))
            .child(choice_field(
                || t!("auth.language"),
                locale,
                vec![
                    (
                        Locale::En,
                        Rc::new(|| t!("common.lang.en")) as Rc<dyn Fn() -> String>,
                    ),
                    (Locale::Cs, Rc::new(|| t!("common.lang.cs"))),
                ],
            ))
            .child(text_field(|| t!("auth.setup_token"), token).errors(errors, "setup_token"))
            .child(
                text_field(|| t!("auth.username"), username)
                    .username()
                    .errors(errors, "username"),
            )
            .child(
                text_field(|| t!("auth.display_name"), display_name).errors(errors, "display_name"),
            )
            .child(
                text_field(|| t!("auth.email_optional"), email)
                    .email()
                    .errors(errors, "email"),
            )
            .child(
                password_field(|| t!("auth.password"), password)
                    .new_password()
                    .errors(errors, "password"),
            )
            .child(
                password_field(|| t!("auth.password_confirm"), password2)
                    .new_password()
                    .errors(errors, "password_confirm")
                    .on_submit(submit),
            )
            .child(errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("auth.setup_submit"),
                Some(busy),
                submit,
            )),
    )
}
