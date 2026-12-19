//! `/account` — profile and language of the signed-in user.
//!
//! - Preferences: display name and UI language, saved with `PATCH /me` (`endpoints::update_me`).
//!   The answer is applied with `ctx.set_me`, which also switches the UI language.
//! - Account facts from `GET /me` (`ctx.me`): username, e-mail, role, sign-in source, bootstrap
//!   admin flag and the current session's start and expiry.
//!
//! Keys of this page start with `account_profile.` (see `i18n.rs`).

pub mod i18n;

use std::rc::Rc;

use api_types::me::{AuthSource, MeResponse, UpdateMeRequest};
use api_types::{GlobalRole, Locale};
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::route::Route;
use crate::ui::{
    FormErrors, Variant, badge, button_with, choice_field, link_button, muted_text, page, section,
    text_field,
};
use crate::util::format_time;

/// What a save request has to send, or `None` when nothing changed. `display_name` is trimmed.
pub fn changes(me: &MeResponse, display_name: &str, locale: Locale) -> Option<UpdateMeRequest> {
    let name = display_name.trim();
    let body = UpdateMeRequest {
        display_name: (name != me.user.display_name).then(|| name.to_owned()),
        locale: (locale != me.user.locale).then_some(locale),
    };
    (body.display_name.is_some() || body.locale.is_some()).then_some(body)
}

/// Builds the page. Called on every navigation to the route (untracked).
pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let initial = ctx.me.get_untracked();
    let display_name = signal(
        initial
            .as_ref()
            .map(|m| m.user.display_name.clone())
            .unwrap_or_default(),
    );
    let locale = signal(initial.as_ref().map(|m| m.user.locale).unwrap_or_default());
    let busy = signal(false);
    let errors = FormErrors::new();

    // The language can also change from the user menu; follow the saved value.
    effect(move || {
        if let Some(saved) = ctx.me.get().map(|m| m.user.locale) {
            untracked(|| locale.set(saved));
        }
    });

    let save = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let Some(me) = ctx.me.get_untracked() else {
            return;
        };
        if display_name.get_untracked().trim().is_empty() {
            errors.set_field("display_name", "required");
            errors.set_message(t!("error.validation_failed"));
            return;
        }
        let Some(body) = changes(&me, &display_name.get_untracked(), locale.get_untracked()) else {
            ctx.toast_success(t!("account_profile.no_changes"));
            return;
        };
        busy.set(true);
        spawn(async move {
            let result = endpoints::update_me(ctx, &body).await;
            busy.set(false);
            match result {
                Ok(me) => {
                    display_name.set(me.user.display_name.clone());
                    ctx.set_me(Some(me));
                    ctx.toast_success(t!("account_profile.saved"));
                }
                Err(e) => errors.set(&e),
            }
        });
    };

    let language_options: Vec<(Locale, Rc<dyn Fn() -> String>)> = vec![
        (Locale::En, Rc::new(|| t!("common.lang.en"))),
        (Locale::Cs, Rc::new(|| t!("common.lang.cs"))),
    ];

    let preferences = section(
        || t!("account_profile.preferences"),
        view()
            .gap_3()
            .child(
                text_field(|| t!("account_profile.display_name"), display_name)
                    .errors(errors, "display_name")
                    .on_submit(save),
            )
            .child(choice_field(
                || t!("account_profile.language"),
                locale,
                language_options,
            ))
            .child(muted_text(|| t!("account_profile.language_hint")))
            .child(errors.general())
            .child(view().flex_row().child(button_with(
                Variant::Primary,
                || t!("common.save"),
                Some(busy),
                save,
            ))),
    );

    page(
        || t!("account_profile.title"),
        view()
            .gap_4()
            .child(text(|| t!("account_profile.intro")).text_size(px(14.0)))
            .child(preferences)
            .child(section(
                || t!("account_profile.account"),
                dynamic(move || ctx.me.get().map(account_facts)),
            ))
            .child(link_button(
                || t!("account_profile.security_link"),
                move || ctx.navigate(Route::AccountSecurity),
            )),
    )
}

fn fact(label: &'static str, value: String) -> View {
    view()
        .flex_row()
        .gap_2()
        .child(muted_text(move || t!(label)).w(px(160.0)))
        .child(text(value).text_size(px(14.0)).selectable(true))
}

fn account_facts(me: MeResponse) -> View {
    let user = me.user;
    let role = user.role;
    let source = user.auth_source;
    let mut facts = view()
        .gap_2()
        .child(fact("account_profile.username", user.username.clone()))
        .child(fact(
            "account_profile.email",
            user.email.clone().unwrap_or_else(|| t!("common.none")),
        ))
        .child(fact(
            "account_profile.role",
            match role {
                GlobalRole::Admin => t!("common.role.admin"),
                GlobalRole::User => t!("common.role.user"),
            },
        ))
        .child(fact(
            "account_profile.auth_source",
            match source {
                AuthSource::Local => t!("account_profile.auth_source.local"),
                AuthSource::Oidc => t!("account_profile.auth_source.oidc"),
            },
        ))
        .child(fact(
            "account_profile.session_started",
            format_time(&me.session.created_at),
        ))
        .child(fact(
            "account_profile.session_expires",
            format_time(&me.session.expires_at),
        ));
    if user.is_bootstrap_admin {
        facts = facts.child(
            view()
                .flex_row()
                .child(badge(|| t!("account_profile.bootstrap_admin"))),
        );
    }
    facts
}

#[cfg(test)]
mod tests {
    use api_types::auth::{AuthMethod, SessionState};
    use api_types::me::{CurrentUser, SessionInfo};
    use time::OffsetDateTime;

    use super::*;

    fn me() -> MeResponse {
        let t = OffsetDateTime::UNIX_EPOCH;
        MeResponse {
            user: CurrentUser {
                id: uuid::Uuid::nil(),
                username: "alice".into(),
                display_name: "Alice".into(),
                email: None,
                role: GlobalRole::User,
                locale: Locale::En,
                auth_source: AuthSource::Local,
                is_bootstrap_admin: false,
                totp_enabled: false,
                passkey_count: 0,
                recovery_codes_remaining: 0,
                password_change_required: false,
            },
            session: SessionInfo {
                id: uuid::Uuid::nil(),
                state: SessionState::Full,
                auth_methods: vec![AuthMethod::Password],
                created_at: t,
                expires_at: t,
            },
        }
    }

    #[test]
    fn sends_only_changed_fields() {
        let me = me();
        assert_eq!(changes(&me, " Alice ", Locale::En), None);
        assert_eq!(
            changes(&me, "Alice N.", Locale::En),
            Some(UpdateMeRequest {
                display_name: Some("Alice N.".into()),
                locale: None
            })
        );
        assert_eq!(
            changes(&me, "Alice", Locale::Cs),
            Some(UpdateMeRequest {
                display_name: None,
                locale: Some(Locale::Cs)
            })
        );
    }
}
