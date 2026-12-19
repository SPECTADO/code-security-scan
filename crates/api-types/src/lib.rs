//! Shared request/response types for the `/api/v1` REST and WebSocket API.
//!
//! This crate is the single Rust source of truth for the wire contract described in
//! `docs/api/stage1.md` (operations) and `docs/api/ws-protocol.md` (WebSocket transport). It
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
pub mod github;
pub mod me;
pub mod members;
pub mod passkeys;
pub mod projects;
pub mod setup;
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
