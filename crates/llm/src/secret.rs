//! The decrypted API key of a connector (§ 4.8): held only for the duration of the scan or job,
//! sent only to the connector's own host as a sensitive header, never printed.

use std::fmt;

/// A decrypted connector key. `Debug` and `Display` print `«redacted»`; the only way to read
/// it is [`ApiKey::expose`], used when the request header is built.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// The key itself, for the request header only.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// Replaces every occurrence of the key in `text` (provider error messages sometimes echo
    /// it), so no message the layer returns or stores can carry it.
    pub(crate) fn scrub(&self, text: &str) -> String {
        if self.0.len() < 4 {
            return text.to_owned();
        }
        text.replace(&self.0, "«redacted»")
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(«redacted»)")
    }
}

impl fmt::Display for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("«redacted»")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_printed() {
        let k = ApiKey::new("sk-very-secret-123");
        assert!(!format!("{k:?}").contains("secret"));
        assert!(!format!("{k}").contains("secret"));
        assert_eq!(
            k.scrub("bad key sk-very-secret-123 given"),
            "bad key «redacted» given"
        );
    }
}
