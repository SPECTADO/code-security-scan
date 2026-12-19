//! Login, second factor, passwordless passkey login and logout.
//!
//! A login is a small state machine carried by the session cookie. The first factor (password or
//! passwordless passkey) creates a session, possibly in a *pending* state; further steps upgrade
//! the same session until it is `full`. Only `full` sessions can call ordinary endpoints. The
//! pending states are always passed in this order: second factor -> password change -> TOTP
//! enrolment. Admins must pass TOTP (or one of their recovery codes) at every login; a passkey is
//! never a second factor for an admin. See `docs/api/stage1.md` section "Login" and ADR 0012.
//!
//! Step-up re-authentication ([`ReauthRequest`], `/auth/reauth*`) marks a `full` session as
//! recently re-authenticated for [`REAUTH_WINDOW_SECS`]; sensitive actions answer
//! `403 reauthentication_required` outside that window.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::me::MeResponse;

/// How long a successful re-authentication (or reaching `full`) unlocks sensitive actions, in
/// seconds (10 minutes). Tracked server-side on the session.
pub const REAUTH_WINDOW_SECS: u64 = 600;

/// State of the session identified by the cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// First factor accepted; a second factor is still required. Users: TOTP, recovery code or
    /// passkey (after a password). Admins: TOTP or recovery code, after a password **or** a
    /// passwordless passkey.
    PendingSecondFactor,
    /// Account must enrol TOTP before getting a full session (admins without confirmed TOTP
    /// always; users without confirmed TOTP when `MFA_REQUIRED_FOR_USERS=true`).
    PendingTotpEnrolment,
    /// Account must set a new password (admin-created or admin-reset password). Comes after the
    /// second factor, so a temporary password alone never allows a write.
    PendingPasswordChange,
    /// Fully authenticated.
    Full,
}

/// How the current session was authenticated (in order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    Totp,
    RecoveryCode,
    Passkey,
    SetupToken,
    /// Reserved for stage 4 (external SSO).
    Oidc,
}

/// Methods available to complete a `pending_second_factor` session.
///
/// Users: `totp` and `recovery_code` when TOTP is confirmed (recovery code only while codes
/// remain), `passkey` when at least one passkey is registered. Admins: never `passkey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondFactorMethod {
    Totp,
    RecoveryCode,
    Passkey,
}

/// Result of every login step (`/auth/login*`, `/auth/passkey/finish`, `/setup`,
/// `/me/password`, `/me/totp/verify`). The cookie is (re)set by the server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginResponse {
    /// `full` means logged in; anything else tells the UI which step to show next.
    pub status: SessionState,
    /// Non-empty only when `status == pending_second_factor`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub second_factor_methods: Vec<SecondFactorMethod>,
    /// Present only when `status == full`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub me: Option<MeResponse>,
}

/// `POST /auth/login` — password step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordLoginRequest {
    pub username: String,
    pub password: String,
}

/// `POST /auth/login/totp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpLoginRequest {
    /// 6 digits; spaces are ignored.
    pub code: String,
}

/// `POST /auth/login/recovery-code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCodeLoginRequest {
    /// Case-insensitive; dashes and spaces are ignored.
    pub code: String,
}

/// Response of every WebAuthn "start" endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyChallengeResponse {
    /// Server-side ceremony state id; send it back with the finish request. Valid 5 minutes.
    pub challenge_id: uuid::Uuid,
    /// WebAuthn options as produced by the server (`CreationChallengeResponse` or
    /// `RequestChallengeResponse` JSON, i.e. `{"publicKey": {...}}` with base64url binary
    /// fields). Pass to `navigator.credentials.create/get` after base64url decoding.
    pub options: serde_json::Value,
}

/// Body of every WebAuthn "finish" endpoint for authentication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyFinishRequest {
    pub challenge_id: uuid::Uuid,
    /// The `PublicKeyCredential` returned by the browser, serialised with base64url binary
    /// fields (`RegisterPublicKeyCredential` / `PublicKeyCredential` JSON).
    pub credential: serde_json::Value,
}

/// `POST /auth/reauth` — step-up re-authentication of the current `full` session with the
/// password or a TOTP code. The passkey variant uses `/auth/reauth/passkey/start|finish` with
/// [`PasskeyFinishRequest`]. Recovery codes are not accepted for re-authentication.
///
/// Wire form: `{"method":"password","password":"…"}` or `{"method":"totp","code":"123456"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ReauthRequest {
    /// Current password (local accounts).
    Password { password: String },
    /// Current TOTP code (only when TOTP is confirmed); spaces are ignored, replay-protected.
    Totp { code: String },
}

/// Response of `POST /auth/reauth` and `POST /auth/reauth/passkey/finish`. The session cookie is
/// rotated; the session state stays `full`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReauthResponse {
    /// Sensitive actions are allowed until this instant (now + [`REAUTH_WINDOW_SECS`]).
    #[serde(with = "time::serde::rfc3339")]
    pub reauthenticated_until: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reauth_request_is_tagged_by_method() {
        let pw: ReauthRequest =
            serde_json::from_str(r#"{"method":"password","password":"secret"}"#).unwrap();
        assert_eq!(
            pw,
            ReauthRequest::Password {
                password: "secret".into()
            }
        );
        let totp = ReauthRequest::Totp {
            code: "123456".into(),
        };
        assert_eq!(
            serde_json::to_string(&totp).unwrap(),
            r#"{"method":"totp","code":"123456"}"#
        );
        assert!(
            serde_json::from_str::<ReauthRequest>(r#"{"method":"recovery_code","code":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn reauth_response_uses_rfc3339() {
        let r = ReauthResponse {
            reauthenticated_until: time::macros::datetime!(2026-12-18 10:10:00 UTC),
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"reauthenticated_until":"2026-12-18T10:10:00Z"}"#
        );
    }
}
