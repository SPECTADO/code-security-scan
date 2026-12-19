//! `api` library: the HTTP API under `/api/v1` (router, guards, handlers). The `api` binary in
//! `main.rs` loads configuration and serves [`routes::router`]; the integration tests in
//! `tests/` spawn the same router on a random port.

pub mod dto;
pub mod error;
pub mod extract;
pub mod github_check;
pub mod middleware;
pub mod rbac;
pub mod routes;
pub mod state;
pub mod validate;

pub use routes::router;
pub use state::AppState;
