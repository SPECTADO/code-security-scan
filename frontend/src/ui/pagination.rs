//! Offset pagination controls for `Page<T>` lists (`?page=&per_page=`).

use nsh_core::prelude::*;

use super::button::{Variant, button_with};

/// Number of pages for `total` items (at least 1).
pub fn page_count(total: u64, per_page: u32) -> u32 {
    let per_page = u64::from(per_page.max(1));
    total.div_ceil(per_page).max(1) as u32
}

/// "Previous · Page 2 of 5 · Next". Changing `page` is the caller's cue to reload (e.g. an
/// `effect` that calls `load(..)` with the new page).
pub fn pager(page: Signal<u32>, per_page: u32, total: Signal<u64>) -> View {
    let pages = move || page_count(total.get(), per_page);
    view()
        .flex_row()
        .items_center()
        .gap_3()
        .child(when(
            move || page.get() > 1,
            move || {
                button_with(
                    Variant::Secondary,
                    || t!("common.previous"),
                    None,
                    move || page.update(|p| *p = p.saturating_sub(1).max(1)),
                )
            },
        ))
        .child(
            text(move || t!("common.page_of", page = page.get(), pages = pages()))
                .text_size(px(14.0)),
        )
        .child(when(
            move || page.get() < pages(),
            move || {
                button_with(
                    Variant::Secondary,
                    || t!("common.next"),
                    None,
                    move || page.update(|p| *p += 1),
                )
            },
        ))
        .child(super::page::muted_text(move || {
            t!("common.total", total = total.get())
        }))
}

#[cfg(test)]
mod tests {
    use super::page_count;

    #[test]
    fn counts_pages() {
        assert_eq!(page_count(0, 50), 1);
        assert_eq!(page_count(50, 50), 1);
        assert_eq!(page_count(51, 50), 2);
        assert_eq!(page_count(10, 0), 10);
    }
}
