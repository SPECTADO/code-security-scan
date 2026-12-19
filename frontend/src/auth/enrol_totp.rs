//! `/login/enrol-totp` — session `pending_totp_enrolment` (admins without TOTP, users when
//! `MFA_REQUIRED_FOR_USERS`, and the first admin right after setup).
//!
//! `POST /me/totp/enrol` gives the secret and the `otpauth://` URI (shown as text and as a QR
//! code rendered locally); `POST /me/totp/verify` confirms it with a first code and returns the
//! recovery codes, which are shown exactly once before the session continues.

use api_types::auth::LoginResponse;
use api_types::me::{TotpEnrolStartResponse, TotpVerifyRequest};
use nsh_base::theme;
use nsh_core::prelude::*;

use super::{auth_card, cancel_sign_in};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::load::{Loadable, load, show};
use crate::ui::qr::qr_code;
use crate::ui::{FormErrors, Variant, button_with, muted_text, text_field};

pub fn view_enrol_totp(ctx: AppCtx) -> impl IntoElement {
    let enrolment = signal(Loadable::<TotpEnrolStartResponse>::Loading);
    let code = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();
    // After a successful verify: the recovery codes and the session to continue with.
    let done = signal(Option::<(Vec<String>, LoginResponse)>::None);

    load(enrolment, endpoints::totp_enrol(ctx));

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let value = code.get_untracked();
        if value.trim().is_empty() {
            errors.set_message(t!("auth.enter_code"));
            return;
        }
        busy.set(true);
        spawn(async move {
            let result = endpoints::totp_verify(ctx, &TotpVerifyRequest { code: value }).await;
            busy.set(false);
            match result {
                Ok(resp) => done.set(Some((resp.recovery_codes, resp.login))),
                Err(e) => {
                    code.set(String::new());
                    errors.set(&e);
                }
            }
        });
    };

    let enrol_step = move || {
        show(enrolment, move |e: TotpEnrolStartResponse| {
            let uri = e.otpauth_uri.clone();
            view()
                .gap_3()
                .child(text(|| t!("auth.enrol_intro")).text_size(px(14.0)))
                .child(view().items_center().child(qr_code(&e.otpauth_uri, 200)))
                .child(muted_text(|| t!("auth.enrol_manual")))
                .child(
                    text(e.secret_base32.clone())
                        .text_size(px(16.0))
                        .font_family("monospace")
                        .selectable(true),
                )
                .child(muted_text(move || {
                    t!(
                        "auth.enrol_details",
                        issuer = e.issuer,
                        account = e.account_name,
                        digits = e.digits,
                        period = e.period_seconds
                    )
                }))
                .child(muted_text(|| t!("auth.enrol_uri")))
                .child(text(uri).text_size(px(12.0)).selectable(true))
                .child(
                    text_field(|| t!("auth.totp_code"), code)
                        .one_time_code()
                        .max_length(7)
                        .on_submit(submit),
                )
                .child(errors.general())
                .child(button_with(
                    Variant::Primary,
                    || t!("auth.enrol_submit"),
                    Some(busy),
                    submit,
                ))
        })
    };

    let codes_step = move || {
        dynamic(move || {
            done.get().map(|(codes, login)| {
                let list = codes.join("\n");
                view()
                    .gap_3()
                    .child(text(|| t!("auth.recovery_codes_intro")).text_size(px(14.0)))
                    .child(
                        view()
                            .p_3()
                            .rounded(px(8.0))
                            .bg(move || theme().muted)
                            .child(
                                text(list)
                                    .font_family("monospace")
                                    .text_size(px(15.0))
                                    .selectable(true),
                            ),
                    )
                    .child(button_with(
                        Variant::Primary,
                        || t!("auth.recovery_codes_saved"),
                        None,
                        move || {
                            let login = login.clone();
                            spawn(async move { ctx.apply_login(login).await });
                        },
                    ))
            })
        })
    };

    auth_card(
        || t!("auth.enrol_title"),
        view()
            .gap_3()
            .child(when(move || done.get().is_none(), enrol_step).otherwise(codes_step))
            .child(when(
                move || done.get().is_none(),
                move || cancel_sign_in(ctx),
            )),
    )
}
