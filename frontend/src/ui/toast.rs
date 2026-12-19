//! Toast notifications. Pages call `ctx.toast_success(text)` / `ctx.toast_error(&err)`; the
//! layout renders the stack ([`toast_stack`]). Each toast removes itself after
//! [`crate::app::TOAST_DURATION`].

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::app::{AppCtx, TOAST_DURATION};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Success,
    Info,
    Error,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub text: String,
}

/// The stack of toasts (bottom right of the layout).
pub fn toast_stack(ctx: AppCtx) -> impl IntoElement {
    view()
        .absolute()
        .right(px(16.0))
        .bottom(px(16.0))
        .gap_2()
        .child(each(
            move || ctx.toasts.get(),
            |t: &Toast| t.id,
            move |t, _| {
                let toast = t.get_untracked();
                let id = toast.id;
                // Owned by this row: dropped with it when dismissed early.
                set_timeout(TOAST_DURATION, move || ctx.dismiss_toast(id));
                view()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .px_4()
                    .py_3()
                    .w(px(360.0))
                    .rounded(px(8.0))
                    .border_1()
                    .border_color(move || match toast.kind {
                        ToastKind::Error => theme().destructive,
                        _ => theme().border,
                    })
                    .bg(move || theme().popover)
                    .role(AccessibilityRole::Alert)
                    .child(
                        text(move || t.get().text)
                            .text_size(px(14.0))
                            .flex_1()
                            .text_color(move || match toast.kind {
                                ToastKind::Error => theme().destructive,
                                _ => theme().popover_foreground,
                            }),
                    )
                    .child(
                        view()
                            .on_press(move || ctx.dismiss_toast(id))
                            .label(|| SharedString::from(t!("common.close")))
                            .child(text("×").text_size(px(16.0))),
                    )
            },
        ))
}
