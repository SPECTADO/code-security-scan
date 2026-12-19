//! Authenticator app (TOTP): enrolment from a full session (`POST /me/totp/enrol` + `/verify`)
//! and turning it off (`POST /me/totp/disable`, +reauth). Admins must keep TOTP (the server
//! answers `403 forbidden`), so the "turn off" action is not shown to them.

use api_types::me::{TotpEnrolStartResponse, TotpVerifyRequest};
use nsh_core::prelude::*;

use super::{Shared, actions, codes_box, refresh_me};
use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, show};
use crate::ui::qr::qr_code;
use crate::ui::reauth::{NeedsReauth, with_reauth};
use crate::ui::{FormErrors, Variant, badge, button_with, muted_text, section, text_field};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Fresh recovery codes from the verify step, shown once.
    Codes,
    Enabled {
        admin: bool,
    },
    Enrolling,
    Off,
}

/// Shows an action's error, except a cancelled re-authentication (the user chose to stop).
pub(super) fn report(ctx: AppCtx, error: &ApiError) {
    if !error.needs_reauth() {
        ctx.toast_error(error);
    }
}

pub(super) fn section_view(ctx: AppCtx, shared: Shared) -> View {
    let enrolling = signal(false);
    let enrolment = signal(Loadable::<TotpEnrolStartResponse>::Loading);
    let new_codes = signal(Option::<Vec<String>>::None);
    let code = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let start = move || {
        errors.clear();
        code.set(String::new());
        enrolment.set(Loadable::Loading);
        enrolling.set(true);
        shared.spawn(async move {
            // Voluntary enrolment from a full session is a step-up action: the server answers
            // `reauthentication_required` outside the re-auth window, and the dialog retries.
            match with_reauth(ctx, move || endpoints::totp_enrol(ctx)).await {
                Ok(v) => enrolment.set(Loadable::Loaded(v)),
                // Re-authentication cancelled: back to the "off" state, nothing to report.
                Err(e) if e.needs_reauth() => enrolling.set(false),
                Err(e) => enrolment.set(Loadable::Failed(e)),
            }
        });
    };

    let verify = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let value = code.get_untracked();
        if value.trim().is_empty() {
            errors.set_message(t!("account_security.totp.enter_code"));
            return;
        }
        busy.set(true);
        shared.spawn(async move {
            // Like enrolment, confirming it from a full session needs a recent re-auth.
            let body = TotpVerifyRequest { code: value };
            let result = with_reauth(ctx, || endpoints::totp_verify(ctx, &body)).await;
            busy.set(false);
            match result {
                Ok(resp) => {
                    batch(|| {
                        enrolling.set(false);
                        code.set(String::new());
                        new_codes.set(Some(resp.recovery_codes));
                    });
                    match resp.login.me {
                        Some(me) => ctx.me.set(Some(me)),
                        None => refresh_me(ctx).await,
                    }
                    shared.recovery_reload.update(|n| *n += 1);
                    ctx.toast_success(t!("account_security.totp.enrolled"));
                }
                Err(e) => {
                    code.set(String::new());
                    errors.set(&e);
                }
            }
        });
    };

    let disable = move || {
        if busy.get_untracked() {
            return;
        }
        shared.spawn(async move {
            let yes = confirm(
                t!("account_security.totp.disable_title"),
                t!("account_security.totp.disable_text"),
                t!("account_security.totp.disable"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            busy.set(true);
            let result = with_reauth(ctx, move || endpoints::totp_disable(ctx)).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    refresh_me(ctx).await;
                    shared.recovery_reload.update(|n| *n += 1);
                    ctx.toast_success(t!("account_security.totp.disabled_done"));
                }
                Err(e) => report(ctx, &e),
            }
        });
    };

    let mode = move || {
        if new_codes.get().is_some() {
            return Mode::Codes;
        }
        let me = ctx.me.get();
        if me.as_ref().is_some_and(|m| m.user.totp_enabled) {
            Mode::Enabled {
                admin: ctx.is_admin(),
            }
        } else if enrolling.get() {
            Mode::Enrolling
        } else {
            Mode::Off
        }
    };

    let body = dynamic(move || {
        let m = mode();
        untracked(|| match m {
            Mode::Codes => codes_box(new_codes.get_untracked().unwrap_or_default(), move || {
                new_codes.set(None)
            })
            .into_element(),
            Mode::Enabled { admin } => {
                let mut v = view()
                    .gap_3()
                    .child(
                        view()
                            .flex_row()
                            .child(badge(|| t!("account_security.totp.enabled"))),
                    )
                    .child(muted_text(|| t!("account_security.totp.intro_on")));
                v = if admin {
                    v.child(muted_text(|| t!("account_security.totp.admin_required")))
                } else {
                    v.child(actions().child(button_with(
                        Variant::Destructive,
                        || t!("account_security.totp.disable"),
                        Some(busy),
                        disable,
                    )))
                };
                v.into_element()
            }
            Mode::Enrolling => enrol_view(enrolment, code, busy, errors, verify, move || {
                enrolling.set(false)
            })
            .into_element(),
            Mode::Off => view()
                .gap_3()
                .child(
                    view()
                        .flex_row()
                        .child(badge(|| t!("account_security.totp.disabled"))),
                )
                .child(muted_text(|| t!("account_security.totp.intro_off")))
                .child(actions().child(button_with(
                    Variant::Primary,
                    || t!("account_security.totp.setup"),
                    None,
                    start,
                )))
                .into_element(),
        })
    });

    section(|| t!("account_security.totp.title"), body)
}

fn enrol_view(
    enrolment: Signal<Loadable<TotpEnrolStartResponse>>,
    code: Signal<String>,
    busy: Signal<bool>,
    errors: FormErrors,
    verify: impl Fn() + Copy + 'static,
    cancel: impl Fn() + Copy + 'static,
) -> View {
    view()
        .gap_3()
        .child(show(enrolment, move |e: TotpEnrolStartResponse| {
            view()
                .gap_3()
                .child(text(|| t!("account_security.totp.scan")).text_size(px(14.0)))
                .child(view().flex_row().child(qr_code(&e.otpauth_uri, 200)))
                .child(muted_text(|| t!("account_security.totp.manual")))
                .child(
                    text(e.secret_base32.clone())
                        .text_size(px(16.0))
                        .font_family("monospace")
                        .selectable(true),
                )
                .child(muted_text({
                    let e = e.clone();
                    move || {
                        t!(
                            "account_security.totp.details",
                            issuer = e.issuer,
                            account = e.account_name,
                            digits = e.digits,
                            period = e.period_seconds
                        )
                    }
                }))
                .child(
                    text(e.otpauth_uri.clone())
                        .text_size(px(12.0))
                        .selectable(true),
                )
                .child(
                    text_field(|| t!("account_security.totp.code"), code)
                        .one_time_code()
                        .max_length(7)
                        .on_submit(verify),
                )
                .child(errors.general())
                .child(
                    actions()
                        .child(button_with(
                            Variant::Primary,
                            || t!("account_security.totp.verify"),
                            Some(busy),
                            verify,
                        ))
                        .child(button_with(
                            Variant::Secondary,
                            || t!("common.cancel"),
                            None,
                            cancel,
                        )),
                )
        }))
        // A failed enrol request (e.g. 409 conflict) still needs a way back.
        .child(when(
            move || matches!(enrolment.get(), Loadable::Failed(_)),
            move || {
                actions().child(button_with(
                    Variant::Secondary,
                    || t!("common.back"),
                    None,
                    cancel,
                ))
            },
        ))
}
