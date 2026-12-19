//! A typed table over nsh-base's `DataTable`: declare columns with a cell-text function, pass the
//! rows reactively, get the pressed row back as your own type.
//!
//! ```ignore
//! let columns = vec![
//!     column("name", || t!("projects.col_name"), |p: &Project| p.name.clone()).grow(1.0),
//!     column("repo", || t!("projects.col_repo"), |p: &Project| p.repo_url.clone()).width(320.0),
//! ];
//! data_table_view(columns, move || rows.get(), Some(Rc::new(move |p: Project| open(p))))
//! ```
//!
//! Cells are text (sorting, selection of several rows and custom cell views are available on the
//! underlying `DataTable` if a page needs them; use `nsh_base::data_table()` directly then).

use std::rc::Rc;

use nsh_base::{DataTableColumn, DataTablePress, DataTableRows, data_table, theme};
use nsh_core::prelude::*;

/// Height of one body row, in points.
pub const ROW_HEIGHT: f32 = 36.0;
/// Rows shown before the table scrolls.
pub const MAX_VISIBLE_ROWS: usize = 15;

/// One column: a unique `key`, a reactive title, and the text of each cell.
pub struct Column<T> {
    key: &'static str,
    title: Rc<dyn Fn() -> String>,
    cell: Rc<dyn Fn(&T) -> String>,
    width: f32,
    grow: Option<f32>,
}

pub fn column<T>(
    key: &'static str,
    title: impl Fn() -> String + 'static,
    cell: impl Fn(&T) -> String + 'static,
) -> Column<T> {
    Column {
        key,
        title: Rc::new(title),
        cell: Rc::new(cell),
        width: 160.0,
        grow: None,
    }
}

impl<T> Column<T> {
    pub fn width(mut self, points: f32) -> Self {
        self.width = points;
        self
    }

    /// Share of the free width (CSS `flex-grow`).
    pub fn grow(mut self, share: f32) -> Self {
        self.grow = Some(share);
        self
    }
}

/// A read-only table of `rows()` (reactive). `on_row_press` receives the pressed row.
///
/// nsh-base 0.10.1's `DataTable` keeps the column titles it drew first: a new `columns` value
/// updates its state, but the title cells read that state untracked and are never redrawn. The
/// table is therefore made again whenever the language changes ([`track_language`]), so titles (and
/// translated cell texts) follow the locale without a reload.
pub fn data_table_view<T: Clone + 'static>(
    columns: Vec<Column<T>>,
    rows: impl Fn() -> Vec<T> + Clone + 'static,
    on_row_press: Option<Rc<dyn Fn(T)>>,
) -> View {
    let columns = Rc::new(columns);
    let table = {
        let rows = rows.clone();
        dynamic(move || {
            // Subscribe to the language only; the table itself is built untracked so that a
            // change of rows reaches it through its own reactive props, not by a rebuild.
            track_language();
            let columns = columns.clone();
            let rows = rows.clone();
            let on_row_press = on_row_press.clone();
            untracked(move || build_table(columns, rows, on_row_press))
        })
    };
    let empty = {
        let rows = rows.clone();
        move || rows().is_empty()
    };
    view()
        .gap_2()
        .w_full()
        .child(
            view()
                .w_full()
                .rounded(px(8.0))
                .border_1()
                .border_color(move || theme().border)
                .child(table),
        )
        .child(when(empty, || {
            super::page::muted_text(|| t!("common.empty"))
        }))
}

/// Subscribes the caller to the language the app shows: `t!` reads the locale, the user's
/// preferred languages and the installed translations, exactly what decides a title's text.
fn track_language() {
    let _ = t!("common.empty");
}

fn build_table<T: Clone + 'static>(
    columns: Rc<Vec<Column<T>>>,
    rows: impl Fn() -> Vec<T> + Clone + 'static,
    on_row_press: Option<Rc<dyn Fn(T)>>,
) -> impl IntoElement {
    let defs = {
        let columns = columns.clone();
        move || {
            columns
                .iter()
                .map(|c| {
                    let mut d = DataTableColumn::default();
                    d.key = c.key.to_owned().into();
                    d.title = Some((c.title)().into());
                    d.width = Some(Points(c.width));
                    d.grow = c.grow;
                    d
                })
                .collect::<Vec<_>>()
        }
    };
    let data = {
        let columns = columns.clone();
        let rows = rows.clone();
        move || {
            let rows = rows();
            let mut data = DataTableRows::new(rows.len());
            for c in columns.iter() {
                data = data.texts(c.key, rows.iter().map(|r| (c.cell)(r)));
            }
            data
        }
    };
    let height = {
        let rows = rows.clone();
        move || {
            let n = rows().len().clamp(1, MAX_VISIBLE_ROWS);
            px(ROW_HEIGHT * (n as f32 + 1.0) + 4.0)
        }
    };
    let mut table = data_table()
        .w_full()
        .h(height)
        .columns(defs)
        .data(data)
        .row_height(Points(ROW_HEIGHT))
        .column_selectable(false)
        .movable_columns(false)
        .stripe(true);
    if let Some(on_press) = on_row_press {
        let rows = rows.clone();
        table = table.on_row_press(move |p: &DataTablePress| {
            if let Some(row) = rows().get(p.row as usize) {
                on_press(row.clone());
            }
        });
    }
    table
}
