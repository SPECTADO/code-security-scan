//! Shared request/response types for the `/api/v1` REST and WebSocket API.
//!
//! This crate is the single Rust source of truth for the wire contract described in
//! `docs/api/stage1.md` (operations), `docs/api/ws-protocol.md` (WebSocket transport) and, for
//! stage 2, `docs/design/stage2.md` § 21 (modules `llm`, `settings`, `scans`, `findings`,
//! `threat_models`) and § 30, § 31 (modules `llm_setup`, `profile`). It
//! depends on serde only (plus `uuid`/`time` for typed fields); keep it free of server-side
//! logic. The web UI's TypeScript types are kept in sync with it (`docs/frontend.md`).
//!
//! Conventions:
//! - JSON field names are `snake_case`; enum values are `snake_case` strings.
//! - Timestamps are RFC 3339 strings ([`Timestamp`]).
//! - IDs are UUIDs, except audit log entries, which use a monotonically increasing `i64`.
//! - Optional fields in PATCH bodies: absent means "leave unchanged". A nullable field that can be
//!   cleared uses `Option<Option<T>>` with [`double_option`].

pub mod audit;
pub mod auth;
pub mod common;
pub mod config;
pub mod error;
pub mod findings;
pub mod github;
pub mod llm;
pub mod llm_activity;
pub mod llm_setup;
pub mod me;
pub mod members;
pub mod passkeys;
pub mod profile;
pub mod projects;
pub mod scans;
pub mod settings;
pub mod setup;
pub mod threat_models;
pub mod users;
pub mod ws;

pub use common::*;
pub use error::{ApiErrorBody, ErrorCode, ErrorEnvelope, FieldError};

/// RFC 3339 timestamp as used on the wire.
pub type Timestamp = time::OffsetDateTime;

/// URL prefix of the versioned API.
pub const API_PREFIX: &str = "/api/v1";

/// Custom header every state-changing request (POST/PUT/PATCH/DELETE) must carry, in addition to
/// a same-origin `Origin` header. A cross-site form cannot set it. See ADR 0004.
pub const CLIENT_HEADER_NAME: &str = "x-requested-with";
/// Required value of [`CLIENT_HEADER_NAME`].
pub const CLIENT_HEADER_VALUE: &str = "code-security-scan";

/// Session cookie name when the cookie is `Secure` (production; `__Host-` prefix pins it to the
/// exact origin, path `/`, no `Domain`).
pub const SESSION_COOKIE_SECURE: &str = "__Host-css_session";
/// Session cookie name for local development over plain HTTP (`COOKIE_SECURE=false`).
pub const SESSION_COOKIE_INSECURE: &str = "css_session";

/// A closed string enumeration as used on the wire and in `text` + `CHECK` columns: the enum
/// (serialised as the given strings), `ALL` (every value, in declaration order), `as_str` and
/// `parse` (`None` for an unknown value). Used by the stage-2 modules and by `app_core::domain`.
///
/// ```
/// api_types::wire_enum! {
///     /// Example.
///     pub enum Colour { Red => "red", DarkBlue => "dark_blue" }
/// }
/// assert_eq!(Colour::parse("dark_blue"), Some(Colour::DarkBlue));
/// assert_eq!(serde_json::to_string(&Colour::Red).unwrap(), "\"red\"");
/// ```
#[macro_export]
macro_rules! wire_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
        $vis enum $name {
            $( #[serde(rename = $value)] $variant, )+
        }

        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The wire (and database) string.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( $name::$variant => $value, )+
                }
            }

            /// The value for a wire string; `None` when unknown.
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $( $value => Some($name::$variant), )+
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

/// Serde helper for a `Vec` of RFC 3339 timestamps.
pub mod rfc3339_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::Timestamp;

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Wrapped(#[serde(with = "time::serde::rfc3339")] Timestamp);

    pub fn serialize<S: Serializer>(value: &[Timestamp], serializer: S) -> Result<S::Ok, S::Error> {
        let v: Vec<Wrapped> = value.iter().copied().map(Wrapped).collect();
        v.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Timestamp>, D::Error> {
        Ok(Vec::<Wrapped>::deserialize(deserializer)?
            .into_iter()
            .map(|w| w.0)
            .collect())
    }
}

/// Serde helper for PATCH fields that can be explicitly set to `null`:
/// absent -> `None`, `null` -> `Some(None)`, value -> `Some(Some(v))`.
///
/// Use as `#[serde(default, with = "crate::double_option", skip_serializing_if = "Option::is_none")]`.
pub mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T, S>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        match value {
            None => serializer.serialize_none(),
            Some(inner) => inner.serialize(serializer),
        }
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}
