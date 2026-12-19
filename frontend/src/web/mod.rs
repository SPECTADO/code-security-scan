//! Browser-only glue (ADR 0013): WebSocket and WebAuthn through `web-sys`, because NSH 0.10.1 has
//! no Rust API for either on the web target.
//!
//! The bridge is **queue plus spawn**: JavaScript callbacks only store a value and wake a waker;
//! an NSH task (`spawn`) awaits it on the engine thread and updates signals there. No signal is
//! ever touched from a JavaScript callback (that crashes the engine: "no reactive runtime").
//!
//! The real implementations compile for `wasm32` only. Other targets (host unit tests; native
//! builds are out of scope) get stubs with the same interface that report "unsupported".

pub mod base64url;

#[cfg(target_arch = "wasm32")]
mod promise;

#[cfg(target_arch = "wasm32")]
pub mod ws;

#[cfg(target_arch = "wasm32")]
pub mod webauthn;

#[cfg(not(target_arch = "wasm32"))]
pub mod ws {
    //! Stub: no WebSocket outside the browser.
    use crate::app::{AppCtx, WsStatus};

    pub fn connect(ctx: AppCtx) {
        ctx.ws_status.set(WsStatus::Idle);
    }
    pub fn disconnect() {}
    pub async fn pump(_ctx: AppCtx) {}
}

#[cfg(not(target_arch = "wasm32"))]
pub mod webauthn {
    //! Stub: no WebAuthn outside the browser.
    pub use super::webauthn_types::PasskeyError;

    pub fn supported() -> bool {
        false
    }
    pub async fn get_assertion(
        _options: &serde_json::Value,
    ) -> Result<serde_json::Value, PasskeyError> {
        Err(PasskeyError::Unsupported)
    }
    pub async fn create_credential(
        _options: &serde_json::Value,
    ) -> Result<serde_json::Value, PasskeyError> {
        Err(PasskeyError::Unsupported)
    }
}

pub mod webauthn_types {
    //! Errors shared by the real and the stub WebAuthn module.

    /// Why a passkey ceremony did not produce a credential.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum PasskeyError {
        /// The browser has no WebAuthn (`navigator.credentials` / `PublicKeyCredential`).
        Unsupported,
        /// The user cancelled, or the authenticator refused (`NotAllowedError`).
        Cancelled,
        /// The server's options could not be used.
        BadOptions(String),
        /// Any other browser error (name: message).
        Browser(String),
    }

    impl PasskeyError {
        /// A translated message (keys in `ui::i18n`).
        pub fn message(&self) -> String {
            use nsh_core::prelude::*;
            match self {
                PasskeyError::Unsupported => t!("ui.passkey.unsupported"),
                PasskeyError::Cancelled => t!("ui.passkey.cancelled"),
                PasskeyError::BadOptions(d) | PasskeyError::Browser(d) => {
                    t!("ui.passkey.failed", detail = d)
                }
            }
        }
    }
}
