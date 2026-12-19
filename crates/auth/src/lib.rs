//! `auth`: local authentication for the API and the CLI.
//!
//! | module       | content                                                                |
//! |--------------|------------------------------------------------------------------------|
//! | [`flow`]     | the login state machine as pure functions (ADR 0012)                   |
//! | [`password`] | argon2id hashing, password policy                                      |
//! | [`totp`]     | RFC 6238 secrets, `otpauth://` URIs, verification with replay guard    |
//! | [`recovery`] | single-use recovery codes                                              |
//! | [`passkey`]  | WebAuthn ceremonies via `webauthn-rs`                                  |
//! | [`session`]  | session model and store (opaque cookie token, hash in DB)              |
//! | [`throttle`] | login throttling and account lockout policy                            |
//! | [`oidc`]     | extension point for external SSO (stage 4) — trait only                 |
//! | [`service`]  | [`AuthService`]: the flows the HTTP handlers and the CLI call          |
//! | `store`      | (internal) credential, challenge and lockout-counter queries           |
//!
//! The crate owns these tables: `password_credentials`, `totp_credentials`, `recovery_codes`,
//! `passkey_credentials`, `webauthn_challenges`, `sessions`, `setup_tokens`, `login_attempts`.
//! Everything returns [`app_core::AppError`]; HTTP concerns (cookies, headers) stay in `api`.

pub mod flow;
pub mod oidc;
pub mod passkey;
pub mod password;
pub mod recovery;
pub mod service;
pub mod session;
mod store;
pub mod throttle;
pub mod totp;

pub use service::{AuthService, LoginOutcome, ReauthOutcome};
pub use session::{Session, SessionState};
