//! Reusable building blocks. Page modules use these instead of styling raw elements, so the app
//! looks and behaves the same everywhere. See `frontend/README.md` § "Building blocks".
//!
//! | block | module | what it is |
//! |---|---|---|
//! | buttons | [`button`] | `button`, `button_with(Variant, …)`, `link_button` |
//! | form fields | [`form`] | `text_field`, `password_field`, `choice_field`, `FormErrors` |
//! | page frame | [`page`] | `page`, `section`, `error_text`, `loading`, `muted_text`, `badge` |
//! | data table | [`table`] | `data_table_view` over nsh-base `DataTable` |
//! | dialogs | [`dialog`] | `confirm` (nsh-base `AlertDialog`), `modal` (nsh-base `Dialog`) |
//! | step-up | [`reauth`] | `with_reauth(ctx, || call)` retries after the re-auth dialog |
//! | pagination | [`pagination`] | `pager(page, per_page, total)` |
//! | toasts | [`toast`] | `ctx.toast_success(..)`, `ctx.toast_error(&err)`; stack in the layout |
//! | data loading | [`load`] | `Loadable<T>` + `load(signal, fut)` + `show(signal, |v| view)` |
//! | passkeys | [`passkey`] | `assert_passkey`, `register_passkey` ceremony helpers |
//! | QR code | [`qr`] | `qr_code(text, size)` rendered locally as SVG |

pub mod button;
pub mod dialog;
pub mod form;
pub mod i18n;
pub mod load;
pub mod page;
pub mod pagination;
pub mod passkey;
pub mod qr;
pub mod reauth;
pub mod table;
pub mod toast;

pub use button::{Variant, button, button_with, link_button};
pub use form::{FormErrors, choice_field, password_field, text_field};
pub use load::{Loadable, load};
pub use page::{badge, error_text, loading, muted_text, page, section};
