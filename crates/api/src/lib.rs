//! `api` library: the API under `/api/v1` — REST for the session flows ([`routes`]), the
//! WebSocket RPC transport ([`ws`]) and the transport-neutral operations both call ([`ops`]).
//! The `api` binary in `main.rs` loads configuration and serves [`routes::router`]; the
//! integration tests in `tests/` spawn the same router on a random port.

pub mod dto;
pub mod error;
pub mod events_listener;
pub mod extract;
pub mod github_check;
pub mod middleware;
pub mod ops;
pub mod rbac;
pub mod routes;
pub mod state;
pub mod validate;
pub mod ws;

pub use routes::router;
pub use state::AppState;
