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
//! | [`repo`]    | data access for users, projects, members, GitHub credentials, and  |
//! |             | the stage-2 repositories (signatures from WP1)                     |
//! | [`telemetry`] | tracing subscriber setup                                         |
//! | [`domain`]  | stage-2 domain enums (re-exported wire enums) and internal types   |
//! | [`events`]  | stage-2 event schema, `pg_notify` publishing and validation        |
//! | [`net_policy`] | outbound address and base-URL policy (SSRF protection)          |
//! | [`findings`] | findings engine signatures (severity, CVSS, fingerprints, ...)    |
//! | [`availability`] | which scan types can run: required agent groups, usable models |
//! | [`continuation`] | continuing an unfinished scan: eligibility, continuable scan, chain |
//! | [`packs`]   | check packs of the targeted scan: loader, plan, unit selection, order |
//! | [`not_implemented`] | the typed error of stage-2 skeletons                       |
//!
//! Authentication tables (credentials, sessions, challenges, setup tokens, login attempts) are
//! owned by the `auth` crate, not by [`repo`]. The exceptions are deletions that must stay
//! consistent across tables: [`repo::credentials`] (credential removal without orphaned secrets)
//! and [`repo::users::soft_delete`] (which also revokes the user's sessions).

pub mod audit;
pub mod availability;
pub mod config;
pub mod continuation;
pub mod crypto;
pub mod db;
pub mod domain;
pub mod error;
pub mod events;
pub mod findings;
pub mod jobs;
pub mod llm_health;
pub mod llm_setup;
pub mod net_policy;
pub mod not_implemented;
pub mod packs;
pub mod profile;
pub mod repo;
pub mod repo_access;
pub mod secrets;
pub mod telemetry;
pub mod threat_prelim;
pub mod token;
pub mod tree;

pub use error::{AppError, AppResult};
pub use not_implemented::NotImplemented;

/// Per-request metadata carried into services for audit and throttling.
#[derive(Debug, Clone, Default)]
pub struct RequestContext {
    /// Client IP as seen by the API (from the trusted reverse proxy header when configured).
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}
