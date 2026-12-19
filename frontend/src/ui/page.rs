//! Page frame and small text helpers.

use nsh_base::theme;
use nsh_core::prelude::*;

/// The standard page frame: a title (reactive, e.g. `|| t!("admin_users.title")`) and content.
pub fn page(title: impl Fn() -> String + 'static, content: impl IntoElement) -> View {
    view()
        .gap_4()
        .p_6()
        .w_full()
        .child(
            text(title)
                .text_size(px(24.0))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(content)
}

/// A titled block inside a page (a card with a border).
pub fn section(title: impl Fn() -> String + 'static, content: impl IntoElement) -> View {
    view()
        .gap_3()
        .p_4()
        .rounded(px(8.0))
        .border_1()
        .border_color(move || theme().border)
        .child(
            text(title)
                .text_size(px(17.0))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(content)
}

/// A line of error text, shown only while `error` holds a message.
pub fn error_text(error: Signal<Option<String>>) -> AnyElement {
    dynamic(move || {
        error.get().map(|e| {
            text(e)
                .text_size(px(14.0))
                .text_color(move || theme().destructive)
        })
    })
}

/// "Loading…".
pub fn loading() -> Text {
    muted_text(|| t!("common.loading"))
}

/// Secondary text.
pub fn muted_text(content: impl Fn() -> String + 'static) -> Text {
    text(content)
        .text_size(px(13.0))
        .text_color(move || theme().muted_foreground)
}

/// A small label with a tinted background (role, status).
pub fn badge(content: impl Fn() -> String + 'static) -> View {
    view()
        .px_2()
        .py_1()
        .rounded(px(6.0))
        .bg(move || theme().muted)
        .child(text(content).text_size(px(12.0)))
}
