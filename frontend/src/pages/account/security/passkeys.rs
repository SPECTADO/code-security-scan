//! Own passkeys: list (`GET /me/passkeys`), register (`ui::passkey::register_passkey`: start
//! needs +reauth, then `navigator.credentials.create`, then finish), rename
//! (`PATCH /me/passkeys/{id}`, +reauth) and delete (`DELETE /me/passkeys/{id}`, +reauth).

use api_types::passkeys::{Passkey, RenamePasskeyRequest};
use nsh_base::theme;
use nsh_core::prelude::*;
use uuid::Uuid;

use super::totp::report;
use super::{Shared, actions, refresh_me};
use crate::api::endpoints;
use crate::app::AppCtx;
use crate::ui::dialog::confirm;
use crate::ui::load::{Loadable, load, show};
use crate::ui::passkey::{self, register_passkey};
use crate::ui::reauth::{NeedsReauth, with_reauth};
use crate::ui::{FormErrors, Variant, badge, button_with, muted_text, section, text_field};
use crate::util::format_time;

/// Longest passkey name the contract accepts (`PasskeyRegisterStartRequest`, 1–64 chars).
pub const MAX_NAME: usize = 64;

/// Client-side check of a passkey name: the validation reason, or `None` when it is fine.
pub fn name_problem(name: &str) -> Option<&'static str> {
    let name = name.trim();
    if name.is_empty() {
        Some("required")
    } else if name.chars().count() > MAX_NAME {
        Some("too_long")
    } else {
        None
    }
}

pub(super) fn section_view(ctx: AppCtx, shared: Shared) -> View {
    let list = signal(Loadable::<Vec<Passkey>>::Loading);
    let reload = signal(0u32);
    let new_name = signal(String::new());
    let adding = signal(false);
    let add_errors = FormErrors::new();
    let editing = signal(Option::<Uuid>::None);
    let edit_name = signal(String::new());
    let edit_errors = FormErrors::new();
    let row_busy = signal(false);

    effect(move || {
        reload.get();
        untracked(|| load(list, endpoints::my_passkeys(ctx)));
    });

    let add = move || {
        if adding.get_untracked() {
            return;
        }
        add_errors.clear();
        let name = new_name.get_untracked().trim().to_owned();
        if let Some(reason) = name_problem(&name) {
            add_errors.set_field("name", reason);
            add_errors.set_message(t!("error.validation_failed"));
            return;
        }
        if !passkey::supported() {
            add_errors.set_message(t!("ui.passkey.unsupported"));
            return;
        }
        adding.set(true);
        shared.spawn(async move {
            let result = with_reauth(ctx, move || register_passkey(ctx, name.clone())).await;
            adding.set(false);
            match result {
                Ok(created) => {
                    new_name.set(String::new());
                    ctx.toast_success(t!("account_security.passkeys.added", name = created.name));
                    reload.update(|n| *n += 1);
                    refresh_me(ctx).await;
                }
                Err(e) if e.needs_reauth() => {}
                Err(e) => match e.api() {
                    Some(api) => add_errors.set(api),
                    None => add_errors.set_message(e.message()),
                },
            }
        });
    };

    let save_rename = move |id: Uuid| {
        if row_busy.get_untracked() {
            return;
        }
        edit_errors.clear();
        let name = edit_name.get_untracked().trim().to_owned();
        if let Some(reason) = name_problem(&name) {
            edit_errors.set_field("name", reason);
            return;
        }
        row_busy.set(true);
        shared.spawn(async move {
            let result = with_reauth(ctx, move || {
                let body = RenamePasskeyRequest { name: name.clone() };
                async move { endpoints::rename_passkey(ctx, id, &body).await }
            })
            .await;
            row_busy.set(false);
            match result {
                Ok(_) => {
                    editing.set(None);
                    ctx.toast_success(t!("account_security.passkeys.renamed"));
                    reload.update(|n| *n += 1);
                }
                Err(e) if e.needs_reauth() => {}
                Err(e) => edit_errors.set(&e),
            }
        });
    };

    let delete = move |p: Passkey| {
        if row_busy.get_untracked() {
            return;
        }
        shared.spawn(async move {
            let yes = confirm(
                t!("account_security.passkeys.delete_title"),
                t!("account_security.passkeys.delete_text", name = p.name),
                t!("common.delete"),
                true,
            )
            .await;
            if !yes {
                return;
            }
            row_busy.set(true);
            let id = p.id;
            let result = with_reauth(ctx, move || endpoints::delete_passkey(ctx, id)).await;
            row_busy.set(false);
            match result {
                Ok(_) => {
                    ctx.toast_success(t!("account_security.passkeys.deleted", name = p.name));
                    reload.update(|n| *n += 1);
                    refresh_me(ctx).await;
                }
                Err(e) => report(ctx, &e),
            }
        });
    };

    let rows = show(list, move |items: Vec<Passkey>| {
        if items.is_empty() {
            return muted_text(|| t!("account_security.passkeys.none")).into_element();
        }
        let mut column = view().gap_2();
        for p in items {
            column = column.child(row(
                p,
                editing,
                edit_name,
                edit_errors,
                row_busy,
                save_rename,
                delete,
            ));
        }
        column.into_element()
    });

    section(
        || t!("account_security.passkeys.title"),
        view()
            .gap_3()
            .child(muted_text(|| t!("account_security.passkeys.intro")))
            .child(when(
                move || ctx.is_admin(),
                || muted_text(|| t!("account_security.passkeys.admin_note")),
            ))
            .child(rows)
            .child(
                view()
                    .flex_row()
                    .items_end()
                    .gap_2()
                    .child(
                        text_field(|| t!("account_security.passkeys.name"), new_name)
                            .placeholder(|| t!("account_security.passkeys.name_placeholder"))
                            .max_length(MAX_NAME as u32)
                            .errors(add_errors, "name")
                            .on_submit(add),
                    )
                    .child(button_with(
                        Variant::Primary,
                        || t!("account_security.passkeys.add"),
                        Some(adding),
                        add,
                    )),
            )
            .child(add_errors.general()),
    )
}

fn row(
    p: Passkey,
    editing: Signal<Option<Uuid>>,
    edit_name: Signal<String>,
    edit_errors: FormErrors,
    busy: Signal<bool>,
    save_rename: impl Fn(Uuid) + Copy + 'static,
    delete: impl Fn(Passkey) + Copy + 'static,
) -> View {
    let id = p.id;
    let created = format_time(&p.created_at);
    let last_used = p.last_used_at.as_ref().map(format_time);
    let backed_up = p.backed_up;
    let name = p.name.clone();

    let facts = view()
        .gap_1()
        .flex_1()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    text(name.clone())
                        .text_size(px(15.0))
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(badge(move || {
                    if backed_up {
                        t!("account_security.passkeys.synced")
                    } else {
                        t!("account_security.passkeys.device_bound")
                    }
                })),
        )
        .child(muted_text(move || {
            let used = match &last_used {
                Some(at) => t!("account_security.passkeys.last_used", at = at),
                None => t!("account_security.passkeys.never_used"),
            };
            format!(
                "{} · {used}",
                t!("account_security.passkeys.created", at = created)
            )
        }));

    let editor = move || {
        view()
            .gap_2()
            .child(
                text_field(|| t!("account_security.passkeys.new_name"), edit_name)
                    .max_length(MAX_NAME as u32)
                    .errors(edit_errors, "name")
                    .on_submit(move || save_rename(id)),
            )
            .child(edit_errors.general())
            .child(
                actions()
                    .child(button_with(
                        Variant::Primary,
                        || t!("common.save"),
                        Some(busy),
                        move || save_rename(id),
                    ))
                    .child(button_with(
                        Variant::Secondary,
                        || t!("common.cancel"),
                        None,
                        move || editing.set(None),
                    )),
            )
    };

    let buttons = {
        let p = p.clone();
        move || {
            let p = p.clone();
            let name = p.name.clone();
            actions()
                .child(button_with(
                    Variant::Secondary,
                    || t!("account_security.passkeys.rename"),
                    None,
                    move || {
                        edit_errors.clear();
                        edit_name.set(name.clone());
                        editing.set(Some(id));
                    },
                ))
                .child(button_with(
                    Variant::Destructive,
                    || t!("common.delete"),
                    Some(busy),
                    move || delete(p.clone()),
                ))
        }
    };

    view()
        .gap_2()
        .p_3()
        .rounded(px(8.0))
        .border_1()
        .border_color(move || theme().border)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_3()
                .child(facts)
                .child(when(move || editing.get() != Some(id), buttons)),
        )
        .child(when(move || editing.get() == Some(id), editor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_passkey_names() {
        assert_eq!(name_problem("  "), Some("required"));
        assert_eq!(name_problem("MacBook Touch ID"), None);
        assert_eq!(name_problem(&"x".repeat(64)), None);
        assert_eq!(name_problem(&"ž".repeat(65)), Some("too_long"));
    }
}
