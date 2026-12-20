//! The typed "not implemented in this package yet" error of the stage-2 skeletons (work package
//! WP1, `docs/design/stage2.md` § 29). Every stub returns it instead of panicking, so a call that
//! reaches unfinished code fails with `501 not_implemented` and names the package that owns it.

use std::fmt;

use api_types::ErrorCode;

use crate::AppError;

/// `item` (a method, function or trait method) is not implemented yet; `package` implements it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotImplemented {
    /// Owning work package, e.g. `"WP5"`.
    pub package: &'static str,
    /// What is missing, e.g. `"scans.start"` or `"repo::scans::insert"`.
    pub item: &'static str,
}

impl NotImplemented {
    pub const fn new(package: &'static str, item: &'static str) -> Self {
        Self { package, item }
    }
}

impl fmt::Display for NotImplemented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not implemented yet (work package {})",
            self.item, self.package
        )
    }
}

impl std::error::Error for NotImplemented {}

impl From<NotImplemented> for AppError {
    fn from(e: NotImplemented) -> Self {
        AppError::client(ErrorCode::NotImplemented, e.to_string())
    }
}

/// Body of a stub: marks every argument as used and returns `Err(NotImplemented.into())`.
///
/// ```ignore
/// pub async fn insert(conn: &mut PgConnection, new: &NewScan) -> AppResult<ScanRow> {
///     app_core::stub!("WP5", "repo::scans::insert", conn, new)
/// }
/// ```
#[macro_export]
macro_rules! stub {
    ($package:literal, $item:literal $(, $arg:expr)* $(,)?) => {{
        $( let _ = &$arg; )*
        Err($crate::NotImplemented::new($package, $item).into())
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_to_501_and_names_the_package() {
        let e: AppError = NotImplemented::new("WP8", "scans.start").into();
        assert_eq!(e.code(), ErrorCode::NotImplemented);
        assert_eq!(ErrorCode::NotImplemented.http_status(), 501);
        assert!(e.to_string().contains("scans.start"));
        assert!(e.to_string().contains("WP8"));
    }

    #[test]
    fn stub_macro_returns_the_error() {
        fn f(a: u32, b: &str) -> Result<(), AppError> {
            crate::stub!("WP1", "test::f", a, b)
        }
        assert!(matches!(
            f(1, "x"),
            Err(AppError::Client {
                code: ErrorCode::NotImplemented,
                ..
            })
        ));
    }
}
