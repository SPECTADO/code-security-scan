//! `/account/security` — account security: password, TOTP, recovery codes, passkeys, sessions.
//!
//! One section per topic, each in its own file:
//! - [`password`]: `POST /me/password` (`endpoints::change_password`; no step-up, the current
//!   password is the proof; other sessions are revoked, so the session list reloads).
//! - [`totp`]: `POST /me/totp/enrol` + `/verify` (QR rendered locally with `ui::qr::qr_code`,
//!   recovery codes shown once), `POST /me/totp/disable` (+reauth; hidden for admins).
//! - [`recovery`]: `GET /me/recovery-codes`, `POST /me/recovery-codes/regenerate` (+reauth).
//! - [`passkeys`]: `GET /me/passkeys`, registration through `ui::passkey::register_passkey`
//!   (+reauth at `start`), `PATCH`/`DELETE /me/passkeys/{id}` (+reauth).
//! - [`sessions`]: `GET /me/sessions`, `DELETE /me/sessions/{id}`.
//!
//! Every `+reauth` call goes through `ui::reauth::with_reauth`, which opens the shell's
//! re-authentication dialog on `403 reauthentication_required` and retries once. Destructive
//! actions ask first with `ui::dialog::confirm`. Keys start with `account_security.`.

pub mod i18n;
mod passkeys;
mod password;
mod recovery;
mod sessions;
mod totp;

use api_types::auth::AuthMethod;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::{Variant, button_with, page};

/// Signals shared between the sections, and the page's owner.
#[derive(Clone, Copy)]
pub(crate) struct Shared {
    /// Bumped when another section changed the list of sessions (password change).
    pub sessions_reload: Signal<u32>,
    /// Bumped when the recovery-code status may have changed (TOTP enrolled/disabled).
    pub recovery_reload: Signal<u32>,
    /// The page's owner. Actions started from a button inside a `dynamic`/`show` branch run
    /// under it, so they are not cancelled when their own result re-renders that branch; they
    /// are still cancelled when the user leaves the page.
    owner: Owner,
}

impl Shared {
    /// Runs an action task owned by the page (see [`Shared::owner`]).
    pub fn spawn(&self, task: impl std::future::Future<Output = ()> + 'static) {
        self.owner.run(|| {
            spawn(task);
        });
    }
}

/// Builds the page. Called on every navigation to the route (untracked).
pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let shared = Shared {
        sessions_reload: signal(0),
        recovery_reload: signal(0),
        owner: Owner::current(),
    };
    page(
        || t!("account_security.title"),
        view()
            .gap_4()
            .child(text(|| t!("account_security.intro")).text_size(px(14.0)))
            .child(password::section_view(ctx, shared))
            .child(totp::section_view(ctx, shared))
            .child(recovery::section_view(ctx, shared))
            .child(passkeys::section_view(ctx, shared))
            .child(sessions::section_view(ctx, shared)),
    )
}

/// Re-reads `GET /me` so that `totp_enabled`, `passkey_count` and `recovery_codes_remaining`
/// (used here and by the re-auth dialog) are current. The locale is unchanged, so the signal is
/// set directly.
pub(crate) async fn refresh_me(ctx: AppCtx) {
    match endpoints::me(ctx).await {
        Ok(me) => ctx.me.set(Some(me)),
        Err(e) => ctx.toast_error(&e),
    }
}

/// Translated name of a sign-in method.
pub(crate) fn method_label(method: AuthMethod) -> String {
    match method {
        AuthMethod::Password => t!("account_security.method.password"),
        AuthMethod::Totp => t!("account_security.method.totp"),
        AuthMethod::RecoveryCode => t!("account_security.method.recovery_code"),
        AuthMethod::Passkey => t!("account_security.method.passkey"),
        AuthMethod::SetupToken => t!("account_security.method.setup_token"),
        AuthMethod::Oidc => t!("account_security.method.oidc"),
    }
}

/// Recovery codes shown exactly once, in a monospace box, with an "I have saved them" button.
pub(crate) fn codes_box(codes: Vec<String>, on_saved: impl Fn() + 'static) -> View {
    view()
        .gap_3()
        .child(
            text(|| t!("account_security.recovery.show_once"))
                .text_size(px(14.0))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(
            view()
                .p_3()
                .rounded(px(8.0))
                .bg(move || theme().muted)
                .child(
                    text(codes.join("\n"))
                        .font_family("monospace")
                        .text_size(px(15.0))
                        .selectable(true),
                ),
        )
        .child(view().flex_row().child(button_with(
            Variant::Primary,
            || t!("account_security.recovery.saved"),
            None,
            on_saved,
        )))
}

/// A row of action buttons, left-aligned.
pub(crate) fn actions() -> View {
    view().flex_row().items_center().gap_2()
}
