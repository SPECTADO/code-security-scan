//! `/admin/users/:id` — one account: profile, role, status (disable, unlock), password and MFA
//! reset, delete.
//!
//! Every sensitive action goes through `with_reauth` (the API answers
//! `reauthentication_required` outside the 10 minute window and the dialog then asks for the
//! password, a TOTP code or a passkey). Controls the contract forbids for the account itself or
//! for the bootstrap admin are not drawn (the API still enforces the rules).

pub mod i18n;

use std::rc::Rc;

use api_types::users::{AdminResetPasswordRequest, UpdateUserRequest, User};
use api_types::{GlobalRole, Locale};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::api::{ApiError, endpoints};
use crate::app::AppCtx;
use crate::pages::admin::users::shared::{locale_label, non_blank, opt, role_label};
use crate::pages::admin::users::status_text;
use crate::route::Route;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, show};
use crate::ui::reauth::with_reauth;
use crate::ui::{
    FormErrors, Variant, button_with, choice_field, link_button, muted_text, page, password_field,
    section, text_field,
};
use crate::util::format_time;

type Refresh = Rc<dyn Fn()>;

pub fn screen(ctx: AppCtx, id: String) -> impl IntoElement {
    let user = signal(Loadable::<User>::Loading);
    let uuid = uuid::Uuid::parse_str(&id).ok();
    let refresh: Refresh = Rc::new(move || {
        let Some(uuid) = uuid else {
            user.set(Loadable::Failed(not_found()));
            return;
        };
        spawn(async move {
            user.set(match endpoints::get_user(ctx, uuid).await {
                Ok(u) => Loadable::Loaded(u),
                Err(e) => Loadable::Failed(e),
            });
        });
    });
    refresh();

    let title = move || match user.get() {
        Loadable::Loaded(u) => u.display_name,
        _ => t!("admin_user_detail.title"),
    };
    page(
        title,
        view()
            .gap_4()
            .child(link_button(
                || t!("admin_user_detail.back"),
                move || ctx.navigate(Route::AdminUsers),
            ))
            .child(show(user, move |u: User| body(ctx, u, refresh.clone()))),
    )
}

fn not_found() -> ApiError {
    ApiError::Api {
        status: 404,
        body: api_types::ApiErrorBody {
            code: api_types::ErrorCode::NotFound,
            message: "invalid user id".into(),
            fields: Vec::new(),
            retry_after_seconds: None,
            request_id: None,
        },
    }
}

/// Reports the outcome of an action: a toast, and on success a refresh.
fn finish<T>(
    ctx: AppCtx,
    busy: Signal<bool>,
    refresh: &Refresh,
    ok_text: String,
    result: Result<T, ApiError>,
) -> bool {
    busy.set(false);
    match result {
        Ok(_) => {
            ctx.toast_success(ok_text);
            refresh();
            true
        }
        Err(e) => {
            ctx.toast_error(&e);
            false
        }
    }
}

fn line(label: &'static str, value: String) -> View {
    view()
        .flex_row()
        .gap_2()
        .child(muted_text(move || t!(label)).w(px(170.0)))
        .child(text(value).text_size(px(14.0)))
}

fn yes_no(v: bool) -> String {
    if v { t!("common.yes") } else { t!("common.no") }
}

fn body(ctx: AppCtx, u: User, refresh: Refresh) -> View {
    let my_id = ctx.me.get_untracked().map(|m| m.user.id);
    let is_self = my_id == Some(u.id);
    let protected = u.is_bootstrap_admin;

    let info = section(
        || t!("admin_user_detail.account"),
        view()
            .gap_2()
            .child(line("admin_user_detail.username", u.username.clone()))
            .child(line("admin_user_detail.role", role_label(u.role)))
            .child(line("admin_user_detail.status", status_text(&u)))
            .child(line(
                "admin_user_detail.auth_source",
                format!("{:?}", u.auth_source).to_lowercase(),
            ))
            .child(line("admin_user_detail.totp", yes_no(u.totp_enabled)))
            .child(line(
                "admin_user_detail.passkeys",
                u.passkey_count.to_string(),
            ))
            .child(line(
                "admin_user_detail.last_login",
                u.last_login_at
                    .as_ref()
                    .map(format_time)
                    .unwrap_or_else(|| t!("admin_users.never")),
            ))
            .child(line(
                "admin_user_detail.created",
                format_time(&u.created_at),
            ))
            .child(when(
                move || protected,
                || muted_text(|| t!("admin_user_detail.bootstrap_note")),
            ))
            .child(when(
                move || is_self,
                || muted_text(|| t!("admin_user_detail.self_note")),
            )),
    );

    let mut content = view()
        .gap_4()
        .child(info)
        .child(profile_form(ctx, &u, &refresh));
    if !is_self && !protected {
        content = content.child(role_section(ctx, &u, &refresh));
        content = content.child(status_section(ctx, &u, &refresh));
    } else if u.locked_until.is_some() {
        content = content.child(status_section(ctx, &u, &refresh));
    }
    if !is_self {
        content = content.child(security_section(ctx, &u, &refresh));
    }
    if !is_self && !protected {
        content = content.child(delete_section(ctx, &u));
    }
    content
}

fn profile_form(ctx: AppCtx, u: &User, refresh: &Refresh) -> View {
    let id = u.id;
    let display_name = signal(u.display_name.clone());
    let email = signal(u.email.clone().unwrap_or_default());
    let locale = signal(u.locale);
    let busy = signal(false);
    let errors = FormErrors::new();
    let refresh = refresh.clone();
    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        busy.set(true);
        let body = UpdateUserRequest {
            display_name: Some(display_name.get_untracked().trim().to_owned()),
            email: Some(non_blank(&email.get_untracked())),
            locale: Some(locale.get_untracked()),
            ..UpdateUserRequest::default()
        };
        let refresh = refresh.clone();
        spawn(async move {
            let result = endpoints::update_user(ctx, id, &body).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("common.saved"));
                    refresh();
                }
                Err(e) => errors.set(&e),
            }
        });
    };
    section(
        || t!("admin_user_detail.profile"),
        view()
            .gap_3()
            .child(
                text_field(|| t!("admin_user_detail.display_name"), display_name)
                    .max_length(128)
                    .errors(errors, "display_name"),
            )
            .child(
                text_field(|| t!("admin_user_detail.email"), email)
                    .email()
                    .errors(errors, "email"),
            )
            .child(choice_field(
                || t!("admin_user_detail.locale"),
                locale,
                Locale::ALL
                    .into_iter()
                    .map(|l| opt(l, move || locale_label(l)))
                    .collect(),
            ))
            .child(errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("common.save"),
                Some(busy),
                submit,
            )),
    )
}

fn role_section(ctx: AppCtx, u: &User, refresh: &Refresh) -> View {
    let id = u.id;
    let current = u.role;
    let name = u.username.clone();
    let role = signal(u.role);
    let busy = signal(false);
    let refresh = refresh.clone();
    let apply = move || {
        let target = role.get_untracked();
        if target == current || busy.get_untracked() {
            return;
        }
        let name = name.clone();
        let refresh = refresh.clone();
        spawn(async move {
            let yes = confirm(
                t!("admin_user_detail.role_confirm_title"),
                t!(
                    "admin_user_detail.role_confirm_text",
                    name = name,
                    role = role_label(target)
                ),
                t!("admin_user_detail.role_change"),
                false,
            )
            .await;
            if !yes {
                return;
            }
            busy.set(true);
            let body = UpdateUserRequest {
                role: Some(target),
                ..UpdateUserRequest::default()
            };
            let result = with_reauth(ctx, || endpoints::update_user(ctx, id, &body)).await;
            finish(
                ctx,
                busy,
                &refresh,
                t!("admin_user_detail.role_changed"),
                result,
            );
        });
    };
    section(
        || t!("admin_user_detail.role_section"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_user_detail.role_hint")))
            .child(choice_field(
                || t!("admin_user_detail.role"),
                role,
                vec![
                    opt(GlobalRole::User, || role_label(GlobalRole::User)),
                    opt(GlobalRole::Admin, || role_label(GlobalRole::Admin)),
                ],
            ))
            .child(button_with(
                Variant::Secondary,
                || t!("admin_user_detail.role_change"),
                Some(busy),
                apply,
            )),
    )
}

fn status_section(ctx: AppCtx, u: &User, refresh: &Refresh) -> View {
    let id = u.id;
    let disabled = u.disabled;
    let locked = u.locked_until.is_some_and(|l| l > crate::clock::now_utc());
    let can_disable =
        !u.is_bootstrap_admin && ctx.me.get_untracked().map(|m| m.user.id) != Some(u.id);
    let name = u.username.clone();
    let busy = signal(false);

    let toggle = {
        let refresh = refresh.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            let refresh = refresh.clone();
            let name = name.clone();
            spawn(async move {
                if !disabled {
                    let yes = confirm(
                        t!("admin_user_detail.disable_title"),
                        t!("admin_user_detail.disable_text", name = name),
                        t!("admin_user_detail.disable"),
                        true,
                    )
                    .await;
                    if !yes {
                        return;
                    }
                }
                busy.set(true);
                let body = UpdateUserRequest {
                    disabled: Some(!disabled),
                    ..UpdateUserRequest::default()
                };
                let result = with_reauth(ctx, || endpoints::update_user(ctx, id, &body)).await;
                let ok = if disabled {
                    t!("admin_user_detail.enabled_done")
                } else {
                    t!("admin_user_detail.disabled_done")
                };
                finish(ctx, busy, &refresh, ok, result);
            });
        }
    };
    let unlock = {
        let refresh = refresh.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            busy.set(true);
            let refresh = refresh.clone();
            spawn(async move {
                let result = endpoints::unlock_user(ctx, id).await;
                finish(
                    ctx,
                    busy,
                    &refresh,
                    t!("admin_user_detail.unlocked_done"),
                    result,
                );
            });
        }
    };
    let mut buttons = view().flex_row().gap_2();
    if can_disable {
        buttons = buttons.child(button_with(
            if disabled {
                Variant::Primary
            } else {
                Variant::Destructive
            },
            move || {
                if disabled {
                    t!("admin_user_detail.enable")
                } else {
                    t!("admin_user_detail.disable")
                }
            },
            Some(busy),
            toggle,
        ));
    }
    if locked {
        buttons = buttons.child(button_with(
            Variant::Secondary,
            || t!("admin_user_detail.unlock"),
            Some(busy),
            unlock,
        ));
    }
    section(
        || t!("admin_user_detail.status_section"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_user_detail.status_hint")))
            .child(buttons),
    )
}

fn security_section(ctx: AppCtx, u: &User, refresh: &Refresh) -> View {
    let id = u.id;
    let name = u.username.clone();
    let resetting = signal(false);
    let new_password = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let reset_password = {
        let refresh = refresh.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            errors.clear();
            busy.set(true);
            let body = AdminResetPasswordRequest {
                new_password: new_password.get_untracked(),
            };
            let refresh = refresh.clone();
            spawn(async move {
                let result =
                    with_reauth(ctx, || endpoints::reset_user_password(ctx, id, &body)).await;
                busy.set(false);
                match result {
                    Ok(_) => {
                        ctx.toast_success(t!("admin_user_detail.password_reset_done"));
                        new_password.set(String::new());
                        resetting.set(false);
                        refresh();
                    }
                    Err(e) => errors.set(&e),
                }
            });
        }
    };
    let reset_mfa = {
        let refresh = refresh.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            let refresh = refresh.clone();
            let name = name.clone();
            spawn(async move {
                let yes = confirm(
                    t!("admin_user_detail.mfa_title"),
                    t!("admin_user_detail.mfa_text", name = name),
                    t!("admin_user_detail.mfa_reset"),
                    true,
                )
                .await;
                if !yes {
                    return;
                }
                busy.set(true);
                let result = with_reauth(ctx, || endpoints::reset_user_mfa(ctx, id)).await;
                finish(
                    ctx,
                    busy,
                    &refresh,
                    t!("admin_user_detail.mfa_reset_done"),
                    result,
                );
            });
        }
    };

    section(
        || t!("admin_user_detail.security_section"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_user_detail.security_hint")))
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Secondary,
                        || t!("admin_user_detail.password_reset"),
                        None,
                        move || resetting.update(|r| *r = !*r),
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("admin_user_detail.mfa_reset"),
                        Some(busy),
                        reset_mfa,
                    )),
            )
            .child(when(
                move || resetting.get(),
                move || {
                    view()
                        .gap_2()
                        .child(muted_text(|| t!("admin_user_detail.password_reset_hint")))
                        .child(
                            password_field(|| t!("admin_user_detail.new_password"), new_password)
                                .new_password()
                                .errors(errors, "new_password")
                                .on_submit(reset_password.clone()),
                        )
                        .child(errors.general())
                        .child(button_with(
                            Variant::Primary,
                            || t!("admin_user_detail.password_reset_apply"),
                            Some(busy),
                            reset_password.clone(),
                        ))
                },
            )),
    )
}

fn delete_section(ctx: AppCtx, u: &User) -> View {
    let id = u.id;
    let name = u.username.clone();
    let busy = signal(false);
    let delete = move || {
        if busy.get_untracked() {
            return;
        }
        let name = name.clone();
        spawn(async move {
            let yes = confirm(
                t!("admin_user_detail.delete_title"),
                t!("admin_user_detail.delete_text", name = name.clone()),
                t!("common.delete"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            busy.set(true);
            let result = with_reauth(ctx, || endpoints::delete_user(ctx, id)).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("admin_user_detail.deleted_done", name = name));
                    ctx.navigate(Route::AdminUsers);
                }
                Err(e) => ctx.toast_error(&e),
            }
        });
    };
    section(
        || t!("admin_user_detail.danger_section"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_user_detail.delete_hint")))
            .child(button_with(
                Variant::Destructive,
                || t!("admin_user_detail.delete"),
                Some(busy),
                delete,
            ))
            .border_color(move || theme().destructive),
    )
}
