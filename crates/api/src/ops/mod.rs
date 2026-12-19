//! Operation layer: one transport-neutral function per operation (`docs/api/ws-protocol.md`
//! § 10). Signature: `(state, who, ctx, params) -> AppResult<result>`.
//!
//! Each operation performs its own guard on the [`Authenticated`](crate::extract::Authenticated)
//! it receives — session state ([`require_full`](crate::extract::Authenticated::require_full)),
//! global role ([`require_admin`](crate::extract::Authenticated::require_admin)), project access
//! ([`crate::rbac::require_project`], `404` for non-members) and step-up re-authentication
//! ([`require_recent_auth`](crate::extract::Authenticated::require_recent_auth)) — before it
//! validates input or writes anything. The order of checks is the REST order of `stage1.md`:
//! session -> role -> project access -> step-up -> validation -> write. The WebSocket dispatcher
//! ([`crate::ws::methods`]) and the remaining REST handlers call these functions; no permission
//! check lives only in a transport.

pub mod audit;
pub mod github;
pub mod me;
pub mod members;
pub mod passkeys;
pub mod projects;
pub mod users;
