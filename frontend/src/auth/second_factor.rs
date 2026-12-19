//! `/login/second-factor` — session `pending_second_factor`: TOTP code, recovery code, or a
//! passkey (users only; never offered to admins).

use api_types::GlobalRole;
use api_types::auth::{RecoveryCodeLoginRequest, SecondFactorMethod, TotpLoginRequest};
use api_types::me::MeResponse;
use nsh_core::prelude::*;

use super::{auth_card, cancel_sign_in};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::passkey::{CeremonyError, assert_passkey};
use crate::ui::{FormErrors, Variant, button_with, text_field};

/// The methods to offer: the server's list from the last `LoginResponse`, or (after a reload,
/// when only `GET /me` is known) the same rule derived from the account.
pub fn offered_methods(
    from_login: &[SecondFactorMethod],
    me: Option<&MeResponse>,
) -> Vec<SecondFactorMethod> {
    if !from_login.is_empty() {
        return from_login.to_vec();
    }
    let Some(me) = me else {
        return Vec::new();
    };
    let mut methods = Vec::new();
    if me.user.totp_enabled {
        methods.push(SecondFactorMethod::Totp);
        if me.user.recovery_codes_remaining > 0 {
            methods.push(SecondFactorMethod::RecoveryCode);
        }
    }
    if me.user.role == GlobalRole::User && me.user.passkey_count > 0 {
        methods.push(SecondFactorMethod::Passkey);
    }
    methods
}

pub fn view_second_factor(ctx: AppCtx) -> impl IntoElement {
    let methods = offered_methods(
        &ctx.second_factor_methods.get_untracked(),
        ctx.me.get_untracked().as_ref(),
    );
    let method = signal(methods.first().copied().unwrap_or(SecondFactorMethod::Totp));
    let code = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let chosen = method.get_untracked();
        let value = code.get_untracked();
        if chosen != SecondFactorMethod::Passkey && value.trim().is_empty() {
            errors.set_message(t!("auth.enter_code"));
            return;
        }
        busy.set(true);
        spawn(async move {
            let result = match chosen {
                SecondFactorMethod::Totp => {
                    endpoints::login_totp(ctx, &TotpLoginRequest { code: value })
                        .await
                        .map_err(CeremonyError::Api)
                }
                SecondFactorMethod::RecoveryCode => {
                    endpoints::login_recovery_code(ctx, &RecoveryCodeLoginRequest { code: value })
                        .await
                        .map_err(CeremonyError::Api)
                }
                SecondFactorMethod::Passkey => {
                    async {
                        let challenge = endpoints::login_passkey_start(ctx).await?;
                        let finish = assert_passkey(challenge).await?;
                        Ok(endpoints::login_passkey_finish(ctx, &finish).await?)
                    }
                    .await
                }
            };
            busy.set(false);
            match result {
                Ok(resp) => ctx.apply_login(resp).await,
                Err(e) => {
                    code.set(String::new());
                    match e.api() {
                        Some(api) => errors.set(api),
                        None => errors.set_message(e.message()),
                    }
                }
            }
        });
    };

    let mut switcher = view().flex_row().gap_2();
    if methods.len() > 1 {
        for m in methods.iter().copied() {
            let caption = move || match m {
                SecondFactorMethod::Totp => t!("auth.use_totp"),
                SecondFactorMethod::RecoveryCode => t!("auth.use_recovery_code"),
                SecondFactorMethod::Passkey => t!("auth.use_passkey"),
            };
            switcher = switcher.child(button_with(Variant::Ghost, caption, None, move || {
                code.set(String::new());
                errors.clear();
                method.set(m);
            }));
        }
    }

    auth_card(
        || t!("auth.second_factor_title"),
        view()
            .gap_3()
            .child(dynamic(move || match method.get() {
                SecondFactorMethod::Totp => view()
                    .gap_3()
                    .child(
                        text_field(|| t!("auth.totp_code"), code)
                            .one_time_code()
                            .max_length(7)
                            .on_submit(submit),
                    )
                    .into_element(),
                SecondFactorMethod::RecoveryCode => view()
                    .gap_3()
                    .child(
                        text_field(|| t!("auth.recovery_code"), code)
                            .max_length(24)
                            .on_submit(submit),
                    )
                    .into_element(),
                SecondFactorMethod::Passkey => text(|| t!("auth.passkey_second_factor_hint"))
                    .text_size(px(14.0))
                    .into_element(),
            }))
            .child(errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("auth.verify"),
                Some(busy),
                submit,
            ))
            .child(switcher)
            .child(cancel_sign_in(ctx)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::Locale;
    use api_types::auth::{AuthMethod, SessionState};
    use api_types::me::{AuthSource, CurrentUser, SessionInfo};

    fn me(role: GlobalRole, totp: bool, codes: u32, passkeys: u32) -> MeResponse {
        let t = time::macros::datetime!(2026-12-18 10:00 UTC);
        MeResponse {
            user: CurrentUser {
                id: uuid::Uuid::nil(),
                username: "a".into(),
                display_name: "A".into(),
                email: None,
                role,
                locale: Locale::En,
                auth_source: AuthSource::Local,
                is_bootstrap_admin: false,
                totp_enabled: totp,
                passkey_count: passkeys,
                recovery_codes_remaining: codes,
                password_change_required: false,
            },
            session: SessionInfo {
                id: uuid::Uuid::nil(),
                state: SessionState::PendingSecondFactor,
                auth_methods: vec![AuthMethod::Password],
                created_at: t,
                expires_at: t,
            },
        }
    }

    #[test]
    fn derives_methods_like_the_contract() {
        use SecondFactorMethod::*;
        assert_eq!(offered_methods(&[Passkey], None), vec![Passkey]);
        assert_eq!(
            offered_methods(&[], Some(&me(GlobalRole::User, true, 3, 1))),
            vec![Totp, RecoveryCode, Passkey]
        );
        assert_eq!(
            offered_methods(&[], Some(&me(GlobalRole::User, true, 0, 0))),
            vec![Totp]
        );
        // Never a passkey for an admin.
        assert_eq!(
            offered_methods(&[], Some(&me(GlobalRole::Admin, true, 2, 2))),
            vec![Totp, RecoveryCode]
        );
        assert_eq!(
            offered_methods(&[], Some(&me(GlobalRole::User, false, 0, 2))),
            vec![Passkey]
        );
    }
}
