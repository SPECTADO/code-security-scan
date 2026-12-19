//! Dialogs: a confirmation through nsh-base's `AlertDialog`, and a custom modal through nsh-base's
//! `Dialog` (used by the re-authentication dialog).
//!
//! ```ignore
//! spawn(async move {
//!     if confirm(t!("projects.archive_title"), t!("projects.archive_text"), t!("projects.archive"), true).await {
//!         // call the API
//!     }
//! });
//! ```

use nsh_base::{alert_dialog, dialog, theme};
use nsh_core::prelude::*;

/// Asks a yes/no question. `destructive` draws the confirm action as destructive. Resolves to
/// `true` only when the user chose the confirm action.
pub async fn confirm(
    title: String,
    description: String,
    confirm_label: String,
    destructive: bool,
) -> bool {
    let mut options = alert_dialog()
        .title(title)
        .description(description)
        .cancel("cancel", t!("common.cancel"))
        .close_on_escape(true);
    options = if destructive {
        options.destructive("confirm", confirm_label)
    } else {
        options.action("confirm", confirm_label)
    };
    matches!(options.show().await, Ok(r) if r.action.as_deref() == Some("confirm"))
}

/// A centered modal with a backdrop, shown while `open` is `true`. `on_cancel` runs on Escape or
/// a press on the backdrop. `content` is built each time the modal opens.
pub fn modal<E: IntoElement>(
    open: impl Fn() -> bool + 'static,
    label: impl Fn() -> String + 'static,
    on_cancel: impl Fn() + Clone + 'static,
    content: impl Fn() -> E + Clone + 'static,
) -> If {
    let label = std::rc::Rc::new(label);
    when(open, move || {
        let on_cancel = on_cancel.clone();
        let on_backdrop = on_cancel.clone();
        let content = content.clone();
        let label = label.clone();
        dialog()
            .label(move || SharedString::from(label()))
            .on_cancel(on_cancel)
            .child(
                view()
                    .absolute()
                    .inset_0()
                    .items_center()
                    .justify_center()
                    .bg(rgba(0x0000_0088))
                    .on_press(on_backdrop)
                    .child(
                        view()
                            .gap_4()
                            .p_6()
                            .w(px(440.0))
                            .rounded(px(12.0))
                            .bg(move || theme().popover)
                            .text_color(move || theme().popover_foreground)
                            .border_1()
                            .border_color(move || theme().border)
                            // Presses inside the card must not reach the backdrop.
                            .on_press(|| {})
                            .child(content()),
                    ),
            )
    })
}
