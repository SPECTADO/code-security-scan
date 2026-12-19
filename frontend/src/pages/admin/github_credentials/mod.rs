//! `/admin/github-credentials` — named GitHub fine-grained tokens (admin only).
//!
//! The token is write-only: the form field never shows a stored value, the list shows only the
//! last four characters (`token_hint`) and the expiry. Creating a credential, replacing its
//! token and deleting it need step-up re-authentication (`with_reauth`); deleting fails with
//! `conflict` while projects use the credential (the API message is shown).

pub mod i18n;

use std::rc::Rc;

use api_types::github::{
    CreateGithubCredentialRequest, CredentialCheckStatus, GithubCredential,
    UpdateGithubCredentialRequest,
};
use nsh_core::prelude::*;

use crate::api::endpoints;
use crate::app::AppCtx;
use crate::pages::admin::users::shared::{BadDate, date_text, non_blank, parse_date};
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load};
use crate::ui::reauth::with_reauth;
use crate::ui::table::{column, data_table_view};
use crate::ui::{
    FormErrors, Variant, badge, button_with, muted_text, page, password_field, section, text_field,
};
use crate::util::format_time;

/// The translated check status.
pub fn check_label(status: CredentialCheckStatus) -> String {
    match status {
        CredentialCheckStatus::Unchecked => t!("admin_github_credentials.check_unchecked"),
        CredentialCheckStatus::Ok => t!("admin_github_credentials.check_ok"),
        CredentialCheckStatus::InsufficientPermissions => {
            t!("admin_github_credentials.check_insufficient")
        }
        CredentialCheckStatus::Invalid => t!("admin_github_credentials.check_invalid"),
        CredentialCheckStatus::Expired => t!("admin_github_credentials.check_expired"),
    }
}

/// "2027-06-01", with a warning mark when the expiry is near or past, or "no expiry".
pub fn expiry_text(c: &GithubCredential) -> String {
    match &c.expires_at {
        None => t!("admin_github_credentials.no_expiry"),
        Some(t) if c.expiry_warning => format!("{} ⚠", date_text(t)),
        Some(t) => date_text(t),
    }
}

/// The write-only token as shown: `…` plus its last characters.
pub fn hint_text(c: &GithubCredential) -> String {
    format!("…{}", c.token_hint)
}

pub fn screen(ctx: AppCtx) -> impl IntoElement {
    let result = signal(Loadable::<Vec<GithubCredential>>::Loading);
    let reload = signal(0u32);
    let creating = signal(false);
    let selected = signal(Option::<GithubCredential>::None);

    effect(move || {
        reload.get();
        untracked(|| load(result, endpoints::list_github_credentials(ctx)));
    });
    // Keep an open edit panel in step with a refreshed list (or close it when the item is gone).
    effect(move || {
        if let Loadable::Loaded(list) = result.get() {
            untracked(|| {
                if let Some(open) = selected.get() {
                    selected.set(list.into_iter().find(|c| c.id == open.id));
                }
            });
        }
    });

    let rows = move || match result.get() {
        Loadable::Loaded(list) => list,
        _ => Vec::new(),
    };
    let columns = vec![
        column(
            "name",
            || t!("admin_github_credentials.col_name"),
            |c: &GithubCredential| c.name.clone(),
        )
        .grow(1.0),
        column(
            "token",
            || t!("admin_github_credentials.col_token"),
            hint_text,
        )
        .width(110.0),
        column(
            "expires",
            || t!("admin_github_credentials.col_expires"),
            expiry_text,
        )
        .width(150.0),
        column(
            "status",
            || t!("admin_github_credentials.col_status"),
            |c: &GithubCredential| check_label(c.check_status),
        )
        .width(150.0),
        column(
            "projects",
            || t!("admin_github_credentials.col_projects"),
            |c: &GithubCredential| c.project_count.to_string(),
        )
        .width(100.0),
    ];
    let on_press: Rc<dyn Fn(GithubCredential)> = Rc::new(move |c: GithubCredential| {
        creating.set(false);
        selected.set(Some(c));
    });

    page(
        || t!("admin_github_credentials.title"),
        view()
            .gap_4()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(muted_text(|| t!("admin_github_credentials.intro")).flex_1())
                    .child(button_with(
                        Variant::Primary,
                        || t!("admin_github_credentials.new"),
                        None,
                        move || {
                            selected.set(None);
                            creating.set(true);
                        },
                    )),
            )
            .child(when(
                move || creating.get(),
                move || create_panel(ctx, creating, reload),
            ))
            .child(dynamic(move || {
                selected.get().map(|c| edit_panel(ctx, c, selected, reload))
            }))
            .child(dynamic(move || match result.get() {
                Loadable::Failed(e) => Some(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .child(text(e.message()).text_color(move || nsh_base::theme().destructive))
                        .child(button_with(
                            Variant::Secondary,
                            || t!("common.retry"),
                            None,
                            move || reload.update(|n| *n += 1),
                        )),
                ),
                _ => None,
            }))
            .child(when(
                move || matches!(result.get(), Loadable::Loading),
                crate::ui::loading,
            ))
            .child(data_table_view(columns, rows, Some(on_press))),
    )
}

fn create_panel(ctx: AppCtx, open: Signal<bool>, reload: Signal<u32>) -> View {
    let name = signal(String::new());
    let description = signal(String::new());
    let token = signal(String::new());
    let expires = signal(String::new());
    let busy = signal(false);
    let errors = FormErrors::new();

    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        errors.clear();
        let expires_at = match parse_date(&expires.get_untracked()) {
            Ok(v) => v,
            Err(BadDate) => {
                errors.set_field("expires_at", "invalid_format");
                return;
            }
        };
        let body = CreateGithubCredentialRequest {
            name: name.get_untracked().trim().to_owned(),
            description: non_blank(&description.get_untracked()),
            token: token.get_untracked().trim().to_owned(),
            expires_at,
        };
        busy.set(true);
        spawn(async move {
            let result = with_reauth(ctx, || endpoints::create_github_credential(ctx, &body)).await;
            busy.set(false);
            match result {
                Ok(c) => {
                    ctx.toast_success(t!("admin_github_credentials.created", name = c.name));
                    token.set(String::new());
                    open.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => errors.set(&e),
            }
        });
    };
    section(
        || t!("admin_github_credentials.new_title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("admin_github_credentials.token_hint")))
            .child(
                text_field(|| t!("admin_github_credentials.name"), name)
                    .max_length(64)
                    .errors(errors, "name"),
            )
            .child(
                text_field(|| t!("admin_github_credentials.description"), description)
                    .width(560.0)
                    .errors(errors, "description"),
            )
            .child(
                password_field(|| t!("admin_github_credentials.token"), token)
                    .width(560.0)
                    .errors(errors, "token"),
            )
            .child(
                text_field(|| t!("admin_github_credentials.expires"), expires)
                    .placeholder(|| "YYYY-MM-DD".to_owned())
                    .max_length(10)
                    .errors(errors, "expires_at")
                    .width(180.0),
            )
            .child(errors.general())
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Primary,
                        || t!("admin_github_credentials.create"),
                        Some(busy),
                        submit,
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.cancel"),
                        None,
                        move || {
                            token.set(String::new());
                            open.set(false)
                        },
                    )),
            ),
    )
}

fn edit_panel(
    ctx: AppCtx,
    c: GithubCredential,
    selected: Signal<Option<GithubCredential>>,
    reload: Signal<u32>,
) -> View {
    let id = c.id;
    let name = signal(c.name.clone());
    let description = signal(c.description.clone());
    let expires = signal(c.expires_at.as_ref().map(date_text).unwrap_or_default());
    let new_token = signal(String::new());
    let busy = signal(false);
    let details_errors = FormErrors::new();
    let token_errors = FormErrors::new();

    let save_details = move || {
        if busy.get_untracked() {
            return;
        }
        details_errors.clear();
        let expires_at = match parse_date(&expires.get_untracked()) {
            Ok(v) => v,
            Err(BadDate) => {
                details_errors.set_field("expires_at", "invalid_format");
                return;
            }
        };
        let body = UpdateGithubCredentialRequest {
            name: Some(name.get_untracked().trim().to_owned()),
            description: Some(description.get_untracked().trim().to_owned()),
            expires_at: Some(expires_at),
            ..UpdateGithubCredentialRequest::default()
        };
        busy.set(true);
        spawn(async move {
            let result = endpoints::update_github_credential(ctx, id, &body).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("common.saved"));
                    reload.update(|n| *n += 1);
                }
                Err(e) => details_errors.set(&e),
            }
        });
    };
    let replace_token = move || {
        if busy.get_untracked() {
            return;
        }
        token_errors.clear();
        let value = new_token.get_untracked().trim().to_owned();
        if value.is_empty() {
            token_errors.set_field("token", "required");
            return;
        }
        let body = UpdateGithubCredentialRequest {
            token: Some(value),
            ..UpdateGithubCredentialRequest::default()
        };
        busy.set(true);
        spawn(async move {
            let result =
                with_reauth(ctx, || endpoints::update_github_credential(ctx, id, &body)).await;
            busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("admin_github_credentials.token_replaced"));
                    new_token.set(String::new());
                    reload.update(|n| *n += 1);
                }
                Err(e) => token_errors.set(&e),
            }
        });
    };
    let delete = {
        let name = c.name.clone();
        move || {
            if busy.get_untracked() {
                return;
            }
            let name = name.clone();
            spawn(async move {
                let yes = confirm(
                    t!("admin_github_credentials.delete_title"),
                    t!("admin_github_credentials.delete_text", name = name.clone()),
                    t!("common.delete"),
                    true,
                )
                .await;
                if !yes {
                    return;
                }
                busy.set(true);
                let result =
                    with_reauth(ctx, || endpoints::delete_github_credential(ctx, id)).await;
                busy.set(false);
                match result {
                    Ok(_) => {
                        ctx.toast_success(t!("admin_github_credentials.deleted", name = name));
                        selected.set(None);
                        reload.update(|n| *n += 1);
                    }
                    Err(e) => ctx.toast_error(&e),
                }
            });
        }
    };

    let line = |label: &'static str, value: String| {
        view()
            .flex_row()
            .gap_2()
            .child(muted_text(move || t!(label)).w(px(150.0)))
            .child(text(value).text_size(px(14.0)))
    };
    section(
        {
            let name = c.name.clone();
            move || t!("admin_github_credentials.edit_title", name = name.clone())
        },
        view()
            .gap_3()
            .child(
                view()
                    .gap_1()
                    .child(line("admin_github_credentials.col_token", hint_text(&c)))
                    .child(line(
                        "admin_github_credentials.col_status",
                        check_label(c.check_status),
                    ))
                    .child(line(
                        "admin_github_credentials.col_projects",
                        c.project_count.to_string(),
                    ))
                    .child(line(
                        "admin_github_credentials.created_by",
                        c.created_by
                            .as_ref()
                            .map(|u| u.username.clone())
                            .unwrap_or_else(|| t!("common.none")),
                    ))
                    .child(line(
                        "admin_github_credentials.created_at",
                        format_time(&c.created_at),
                    ))
                    .child(when(
                        {
                            let warn = c.expiry_warning;
                            move || warn
                        },
                        || badge(|| t!("admin_github_credentials.expiry_warning")),
                    )),
            )
            .child(
                text_field(|| t!("admin_github_credentials.name"), name)
                    .max_length(64)
                    .errors(details_errors, "name"),
            )
            .child(
                text_field(|| t!("admin_github_credentials.description"), description)
                    .width(560.0)
                    .errors(details_errors, "description"),
            )
            .child(
                text_field(|| t!("admin_github_credentials.expires"), expires)
                    .placeholder(|| "YYYY-MM-DD".to_owned())
                    .max_length(10)
                    .errors(details_errors, "expires_at")
                    .width(180.0),
            )
            .child(details_errors.general())
            .child(button_with(
                Variant::Primary,
                || t!("admin_github_credentials.save_details"),
                Some(busy),
                save_details,
            ))
            .child(muted_text(|| t!("admin_github_credentials.replace_hint")))
            .child(
                password_field(|| t!("admin_github_credentials.new_token"), new_token)
                    .width(560.0)
                    .errors(token_errors, "token")
                    .on_submit(replace_token),
            )
            .child(token_errors.general())
            .child(
                view()
                    .flex_row()
                    .gap_2()
                    .child(button_with(
                        Variant::Secondary,
                        || t!("admin_github_credentials.replace"),
                        Some(busy),
                        replace_token,
                    ))
                    .child(view().flex_1())
                    .child(button_with(
                        Variant::Destructive,
                        || t!("common.delete"),
                        Some(busy),
                        delete,
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.close"),
                        None,
                        move || selected.set(None),
                    )),
            ),
    )
}
