//! `app-core`: shared server-side foundation used by `api`, `worker` and `cli`.
//!
//! | module      | responsibility                                                     |
//! |-------------|--------------------------------------------------------------------|
//! | [`config`]  | typed configuration from environment variables                     |
//! | [`db`]      | PostgreSQL pool and embedded migrations                            |
//! | [`crypto`]  | master keyring and AEAD encryption (XChaCha20-Poly1305)             |
//! | [`secrets`] | encrypted values stored in the `secrets` table                     |
//! | [`audit`]   | append-only audit log writer/reader                                |
//! | [`error`]   | [`AppError`], the error type every layer returns                   |
//! | [`token`]   | opaque random tokens and their hashes (sessions, setup tokens)     |
//! | [`jobs`]    | Postgres job queue (`FOR UPDATE SKIP LOCKED`)                      |
//! | [`repo`]    | data access for users, projects, members, GitHub credentials       |
//! | [`telemetry`] | tracing subscriber setup                                         |
//!
//! Authentication tables (credentials, sessions, challenges, setup tokens, login attempts) are
//! owned by the `auth` crate, not by [`repo`]. The exceptions are deletions that must stay
//! consistent across tables: [`repo::credentials`] (credential removal without orphaned secrets)
//! and [`repo::users::soft_delete`] (which also revokes the user's sessions).

pub mod audit;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod jobs;
pub mod repo;
pub mod secrets;
pub mod telemetry;
pub mod token;

pub use error::{AppError, AppResult};

/// Per-request metadata carried into services for audit and throttling.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    /// Client IP as seen by the API (from the trusted reverse proxy header when configured).
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}
