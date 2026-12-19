//! Recovery codes: status (`GET /me/recovery-codes`) and regeneration
//! (`POST /me/recovery-codes/regenerate`, +reauth). Codes exist only while TOTP is enabled.

use api_types::me::RecoveryCodesStatus;
use nsh_base::theme;
use nsh_core::prelude::*;

use super::totp::report;
use super::{Shared, actions, codes_box, refresh_me};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load, show};
use crate::ui::reauth::with_reauth;
use crate::ui::{Variant, button_with, muted_text, section};
use crate::util::format_time;

/// At or below this many remaining codes the page suggests generating new ones.
pub const LOW_CODES: u32 = 3;

pub(super) fn section_view(ctx: AppCtx, shared: Shared) -> View {
    let status = signal(Loadable::<RecoveryCodesStatus>::Loading);
    let fresh = signal(Option::<Vec<String>>::None);
    let busy = signal(false);
    let totp_enabled = move || ctx.me.get().is_some_and(|m| m.user.totp_enabled);

    effect(move || {
        shared.recovery_reload.get();
        if totp_enabled() {
            untracked(|| load(status, endpoints::recovery_codes_status(ctx)));
        }
    });

    let regenerate = move || {
        if busy.get_untracked() {
            return;
        }
        shared.spawn(async move {
            let yes = confirm(
                t!("account_security.recovery.regenerate_title"),
                t!("account_security.recovery.regenerate_text"),
                t!("account_security.recovery.regenerate"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            busy.set(true);
            let result = with_reauth(ctx, move || endpoints::recovery_codes_regenerate(ctx)).await;
            busy.set(false);
            match result {
                Ok(resp) => {
                    fresh.set(Some(resp.codes));
                    shared.recovery_reload.update(|n| *n += 1);
                    refresh_me(ctx).await;
                }
                Err(e) => report(ctx, &e),
            }
        });
    };

    let body = dynamic(move || {
        let enabled = totp_enabled();
        let showing_codes = fresh.get().is_some();
        untracked(|| {
            if showing_codes {
                return codes_box(fresh.get_untracked().unwrap_or_default(), move || {
                    fresh.set(None)
                })
                .into_element();
            }
            if !enabled {
                return muted_text(|| t!("account_security.recovery.needs_totp")).into_element();
            }
            view()
                .gap_3()
                .child(muted_text(|| t!("account_security.recovery.intro")))
                .child(show(status, move |s: RecoveryCodesStatus| {
                    let remaining = s.remaining;
                    let mut v = view().gap_1().child(
                        text(move || {
                            t!("account_security.recovery.remaining", remaining = remaining)
                        })
                        .text_size(px(14.0)),
                    );
                    if let Some(at) = s.generated_at {
                        let at = format_time(&at);
                        v = v.child(muted_text(move || {
                            t!("account_security.recovery.generated", at = at)
                        }));
                    }
                    if remaining <= LOW_CODES {
                        v = v.child(
                            text(|| t!("account_security.recovery.low"))
                                .text_size(px(14.0))
                                .text_color(move || theme().destructive),
                        );
                    }
                    v
                }))
                .child(actions().child(button_with(
                    Variant::Secondary,
                    || t!("account_security.recovery.regenerate"),
                    Some(busy),
                    regenerate,
                )))
                .into_element()
        })
    });

    section(|| t!("account_security.recovery.title"), body)
}
