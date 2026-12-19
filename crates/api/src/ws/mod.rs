//! `GET /api/v1/ws` — the WebSocket transport `css.v1` (`docs/api/ws-protocol.md`, ADR 0024).
//!
//! - [`upgrade`]: the handshake checks (TLS by middleware, `Origin`, a `full` session, the
//!   subprotocol, the per-user socket limit) before any upgrade.
//! - [`connection`]: one task per socket — envelope parsing, limits, per-request
//!   authorisation and dispatch, subscriptions, per-event authorisation, heartbeat and the
//!   session re-validation that closes the socket (`4001`) when the session ends.
//! - [`methods`]: the method catalogue that maps names to [`crate::ops`].

pub mod connection;
pub mod methods;

pub use connection::upgrade;
