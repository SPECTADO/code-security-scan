//! Buttons.

use nsh_base::theme;
use nsh_core::prelude::*;

/// Visual weight of a button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Primary,
    Secondary,
    Destructive,
    /// Text-only (links, quiet actions).
    Ghost,
}

/// A primary button. `label` is reactive (call `t!` inside it so it follows the locale).
pub fn button(label: impl Fn() -> String + 'static, on_press: impl Fn() + 'static) -> View {
    button_with(Variant::Primary, label, None, on_press)
}

/// A button of any variant. While `busy` is `Some(signal)` holding `true`, presses are ignored
/// and the button is dimmed (use it while a request runs).
pub fn button_with(
    variant: Variant,
    label: impl Fn() -> String + 'static,
    busy: Option<Signal<bool>>,
    on_press: impl Fn() + 'static,
) -> View {
    let is_busy = move || busy.is_some_and(|b| b.get());
    let bg = move || {
        let t = theme();
        match variant {
            Variant::Primary => t.primary,
            Variant::Secondary => t.secondary,
            Variant::Destructive => t.destructive,
            Variant::Ghost => t.background,
        }
    };
    let fg = move || {
        let t = theme();
        match variant {
            Variant::Primary => t.primary_foreground,
            Variant::Secondary => t.secondary_foreground,
            Variant::Destructive => t.primary_foreground,
            Variant::Ghost => t.primary,
        }
    };
    view()
        .px_4()
        .py_2()
        .rounded(px(8.0))
        .items_center()
        .bg(bg)
        .border_1()
        .border_color(move || theme().border)
        .opacity(move || if is_busy() { 0.5_f32 } else { 1.0_f32 })
        .active(|s| s.opacity(0.6))
        .role(AccessibilityRole::Button)
        .on_press(move || {
            if !is_busy() {
                on_press();
            }
        })
        .child(text(label).text_size(px(14.0)).text_color(fg))
}

/// A text link that opens a route (or runs an action).
pub fn link_button(label: impl Fn() -> String + 'static, on_press: impl Fn() + 'static) -> View {
    view()
        .py_1()
        .role(AccessibilityRole::Link)
        .on_press(on_press)
        .child(
            text(label)
                .text_size(px(14.0))
                .text_color(move || theme().primary),
        )
}
