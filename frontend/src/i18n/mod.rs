//! Translations: one dictionary per module, installed together at startup.
//!
//! Every module (layout, auth screens, each page) owns a `Dict` in its own `i18n.rs`. A dictionary
//! has a key prefix; all its keys start with `<prefix>.` so modules never collide (checked by the
//! unit tests below for every registered dictionary). Text is looked up with NSH's `t!` macro:
//! `t!("admin_users.title")`, with arguments `t!("common.page_of", page = 1, pages = 3)` for
//! `%{page}` placeholders. Locales: English (`en`) and Czech (`cs`); add a column per new locale.

use std::collections::HashMap;

use nsh_core::prelude::add_translations;

pub mod common;

/// A module's translations: `(key, English, Czech)`; every key starts with `prefix` + `.`.
pub struct Dict {
    pub prefix: &'static str,
    pub entries: &'static [(&'static str, &'static str, &'static str)],
}

/// The locale codes the UI ships, in the order of the dictionary columns.
pub const LOCALES: [&str; 2] = ["en", "cs"];

/// Every dictionary of the app. Page dictionaries are listed in `pages::DICTS`.
pub fn all_dicts() -> Vec<&'static Dict> {
    let mut dicts: Vec<&'static Dict> = vec![
        &common::COMMON,
        &common::ERRORS,
        &crate::layout::i18n::DICT,
        &crate::auth::i18n::DICT,
        &crate::ui::i18n::DICT,
    ];
    dicts.extend_from_slice(crate::pages::DICTS);
    dicts
}

/// Installs all dictionaries into NSH's translation store.
pub fn install() {
    let mut en = HashMap::new();
    let mut cs = HashMap::new();
    for dict in all_dicts() {
        for (key, e, c) in dict.entries {
            en.insert((*key).to_owned(), (*e).to_owned());
            cs.insert((*key).to_owned(), (*c).to_owned());
        }
    }
    add_translations(HashMap::from([
        ("en".to_owned(), en),
        ("cs".to_owned(), cs),
    ]));
}

/// Switches the UI language now (no reload). `code` is a locale code such as `"cs"`.
pub fn apply_locale(code: &str) {
    nsh_core::prelude::set_locale(nsh_core::platform::Locale::parse(code));
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn keys_are_prefixed_unique_and_translated() {
        let mut seen = HashSet::new();
        let mut prefixes = HashSet::new();
        for dict in all_dicts() {
            assert!(
                prefixes.insert(dict.prefix),
                "prefix {} used twice",
                dict.prefix
            );
            for (key, en, cs) in dict.entries {
                assert!(
                    key.starts_with(&format!("{}.", dict.prefix)),
                    "{key} must start with {}.",
                    dict.prefix
                );
                assert!(seen.insert(*key), "duplicate key {key}");
                assert!(
                    !en.is_empty() && !cs.is_empty(),
                    "{key} has an empty translation"
                );
                // Placeholders must match between languages.
                let placeholders = |s: &str| {
                    let mut out: Vec<String> = s
                        .split("%{")
                        .skip(1)
                        .filter_map(|p| p.split('}').next().map(str::to_owned))
                        .collect();
                    out.sort();
                    out
                };
                assert_eq!(
                    placeholders(en),
                    placeholders(cs),
                    "placeholders differ in {key}"
                );
            }
        }
    }

    #[test]
    fn every_error_code_has_a_message() {
        use api_types::ErrorCode::*;
        let keys: HashSet<&str> = common::ERRORS.entries.iter().map(|(k, _, _)| *k).collect();
        for code in [
            BadRequest,
            ValidationFailed,
            PasswordPolicy,
            Unauthenticated,
            InvalidCredentials,
            InvalidTotp,
            InvalidRecoveryCode,
            PasskeyFailed,
            InvalidSetupToken,
            Forbidden,
            SecondFactorRequired,
            TotpEnrolmentRequired,
            PasswordChangeRequired,
            CsrfRejected,
            ReauthenticationRequired,
            NotFound,
            Conflict,
            SetupAlreadyCompleted,
            LastAdmin,
            BootstrapAdminProtected,
            AccountLocked,
            TooManyRequests,
            RequestTimeout,
            PayloadTooLarge,
            Internal,
            NotImplemented,
            ServiceUnavailable,
        ] {
            let key = format!("error.{}", code.as_str());
            assert!(keys.contains(key.as_str()), "missing {key}");
        }
    }
}
