//! Step-up re-authentication (contract § "Step-up re-authentication", ADR 0012).
//!
//! Sensitive endpoints answer `403 reauthentication_required` when the session has not proved
//! the user's credentials in the last 10 minutes. Wrap such calls in [`with_reauth`]: on that
//! error it opens the re-authentication dialog (password, TOTP code or passkey, as the account
//! allows; recovery codes are not accepted), and after a successful proof retries the call once.
//!
//! ```ignore
//! spawn(async move {
//!     match with_reauth(ctx, move || endpoints::recovery_codes_regenerate(ctx)).await {
//!         Ok(codes) => show(codes),
//!         Err(e) => ctx.toast_error(&e),   // also when the user cancelled the dialog
//!     }
//! });
//! ```

use std::cell::RefCell;
use std::future::Future;

use api_types::ErrorCode;
use api_types::auth::ReauthRequest;
use api_types::me::AuthSource;
use nsh_core::prelude::*;

use super::button::{Variant, button_with};
use super::form::{FormErrors, password_field, text_field};
use super::passkey::{CeremonyError, assert_passkey};
use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::util::{Sender, oneshot};

/// Errors that can mean "re-authenticate and retry".
pub trait NeedsReauth {
    fn needs_reauth(&self) -> bool;
}

impl NeedsReauth for ApiError {
    fn needs_reauth(&self) -> bool {
        self.is(ErrorCode::ReauthenticationRequired)
    }
}

impl NeedsReauth for CeremonyError {
    fn needs_reauth(&self) -> bool {
        self.api().is_some_and(NeedsReauth::needs_reauth)
    }
}

thread_local! {
    static PENDING: RefCell<Option<Sender<bool>>> = const { RefCell::new(None) };
}

/// Runs `call`; if it fails with `reauthentication_required`, asks the user to re-authenticate
/// and runs it once more. A cancelled dialog returns the original error.
pub async fn with_reauth<T, E, F, Fut>(ctx: AppCtx, call: F) -> Result<T, E>
where
    E: NeedsReauth,
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    match call().await {
        Err(e) if e.needs_reauth() => {
            if prompt(ctx).await {
                call().await
            } else {
                Err(e)
            }
        }
        other => other,
    }
}

/// Opens the dialog and resolves to `true` after a successful re-authentication, `false` when it
/// was cancelled.
pub async fn prompt(ctx: AppCtx) -> bool {
    let (tx, rx) = oneshot();
    // A second request replaces the first (the first resolves `false`).
    PENDING.with(|p| p.borrow_mut().replace(tx));
    ctx.reauth_open.set(true);
    rx.await.unwrap_or(false)
}

fn finish(ctx: AppCtx, ok: bool) {
    ctx.reauth_open.set(false);
    if let Some(tx) = PENDING.with(|p| p.borrow_mut().take()) {
        tx.send(ok);
    }
}

/// Drops a pending prompt (session lost).
pub fn cancel_pending() {
    PENDING.with(|p| p.borrow_mut().take());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Password,
    Totp,
    Passkey,
}

/// The dialog itself; the layout renders it once for the whole app.
pub fn reauth_dialog(ctx: AppCtx) -> If {
    super::dialog::modal(
        move || ctx.reauth_open.get(),
        || t!("ui.reauth.title"),
        move || finish(ctx, false),
        move || reauth_form(ctx),
    )
}

fn reauth_form(ctx: AppCtx) -> View {
    let me = ctx.me.get_untracked();
    let local = me
        .as_ref()
        .is_some_and(|m| m.user.auth_source == AuthSource::Local);
    let totp = me.as_ref().is_some_and(|m| m.user.totp_enabled);
    let passkey = me.as_ref().is_some_and(|m| m.user.passkey_count > 0);
    let mut methods = Vec::new();
    if local {
        methods.push(Method::Password);
    }
    if totp {
        methods.push(Method::Totp);
    }
    if passkey {
        methods.push(Method::Passkey);
    }
    let method = signal(methods.first().copied().unwrap_or(Method::Password));
    let secret = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        errors.clear();
        let chosen = method.get_untracked();
        let value = secret.get_untracked();
        spawn(async move {
            let result: Result<(), String> = match chosen {
                Method::Password => {
                    endpoints::reauth(ctx, &ReauthRequest::Password { password: value })
                        .await
                        .map(|_| ())
                        .map_err(|e| e.message())
                }
                Method::Totp => endpoints::reauth(ctx, &ReauthRequest::Totp { code: value })
                    .await
                    .map(|_| ())
                    .map_err(|e| e.message()),
                Method::Passkey => passkey_reauth(ctx).await.map_err(|e| e.message()),
            };
            busy.set(false);
            match result {
                Ok(()) => finish(ctx, true),
                Err(message) => {
                    secret.set(String::new());
                    errors.set_message(message);
                }
            }
        });
    };

    let mut choices = view().flex_row().gap_2();
    if methods.len() > 1 {
        for m in methods.iter().copied() {
            let caption = move || match m {
                Method::Password => t!("ui.reauth.use_password"),
                Method::Totp => t!("ui.reauth.use_totp"),
                Method::Passkey => t!("ui.reauth.use_passkey"),
            };
            choices = choices.child(button_with(Variant::Ghost, caption, None, move || {
                secret.set(String::new());
                errors.clear();
                method.set(m);
            }));
        }
    }

    view()
        .gap_3()
        .child(text(|| t!("ui.reauth.title")).text_size(px(19.0)))
        .child(text(|| t!("ui.reauth.text")).text_size(px(14.0)))
        .child(choices)
        .child(dynamic(move || match method.get() {
            Method::Password => password_field(|| t!("ui.reauth.password"), secret)
                .on_submit(submit)
                .width(380.0)
                .into_element(),
            Method::Totp => text_field(|| t!("ui.reauth.totp"), secret)
                .one_time_code()
                .max_length(7)
                .on_submit(submit)
                .width(380.0)
                .into_element(),
            Method::Passkey => text(|| t!("ui.reauth.passkey_hint"))
                .text_size(px(14.0))
                .into_element(),
        }))
        .child(errors.general())
        .child(
            view()
                .flex_row()
                .gap_2()
                .child(button_with(
                    Variant::Primary,
                    || t!("ui.reauth.confirm"),
                    Some(busy),
                    submit,
                ))
                .child(button_with(
                    Variant::Secondary,
                    || t!("common.cancel"),
                    None,
                    move || finish(ctx, false),
                )),
        )
}

async fn passkey_reauth(ctx: AppCtx) -> Result<(), CeremonyError> {
    let challenge = endpoints::reauth_passkey_start(ctx).await?;
    let finish = assert_passkey(challenge).await?;
    endpoints::reauth_passkey_finish(ctx, &finish).await?;
    Ok(())
}
