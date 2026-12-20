//! Error envelope and stable machine-readable error codes.
//!
//! Every non-2xx response has the body `{"error": {...}}` ([`ErrorEnvelope`]). Clients switch on
//! [`ErrorCode`], never on `message` (which is English, for logs and developers).

use serde::{Deserialize, Serialize};

/// Body of every error response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ApiErrorBody,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    /// Human-readable English message. Not localised; the UI maps `code` to its own text.
    pub message: String,
    /// Per-field validation problems (only for `validation_failed`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldError>,
    /// Seconds until the client may retry (`too_many_requests`, `account_locked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Correlates with server logs (`x-request-id` response header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// JSON field name, e.g. `"password"` or `"members[2].level"`.
    pub field: String,
    /// Machine-readable reason, e.g. `"too_short"`, `"required"`, `"invalid_format"`, `"taken"`.
    pub reason: String,
}

/// Stable error codes. HTTP status for each is fixed (see [`ErrorCode::http_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    // 400
    /// Malformed JSON, wrong content type, bad query parameter.
    BadRequest,
    /// Body parsed but failed validation; see `fields`.
    ValidationFailed,
    /// WebSocket request whose `method` is not in the catalogue.
    UnknownMethod,
    /// New password violates the password policy.
    PasswordPolicy,
    // 401
    /// No valid session (or session expired/revoked).
    Unauthenticated,
    /// Wrong username/password. Deliberately does not reveal which one.
    InvalidCredentials,
    /// Wrong or replayed TOTP code.
    InvalidTotp,
    /// Unknown or already used recovery code.
    InvalidRecoveryCode,
    /// WebAuthn ceremony failed or challenge expired.
    PasskeyFailed,
    /// Setup token missing, wrong, expired or used.
    InvalidSetupToken,
    // 403
    /// Authenticated but not allowed (global role too low, or project level too low for a
    /// project the caller can see).
    Forbidden,
    /// The session is pending: a second factor must be completed first.
    SecondFactorRequired,
    /// The session is pending: TOTP enrolment must be completed first.
    TotpEnrolmentRequired,
    /// The session is pending: the password must be changed first.
    PasswordChangeRequired,
    /// Missing/foreign `Origin` or missing client header on a state-changing request.
    CsrfRejected,
    /// Sensitive action, but the session has no successful re-authentication (password, TOTP or
    /// passkey via `/auth/reauth*`) within the last `REAUTH_WINDOW_SECS` (10 min). Re-authenticate
    /// and retry the same request.
    ReauthenticationRequired,
    /// The request did not arrive over TLS (no `X-Forwarded-Proto: https` from the proxy) while
    /// `ALLOW_UNSECURE_WEB` is off.
    TlsRequired,
    // 404
    /// Resource does not exist **or the caller may not know it exists** (non-member projects).
    NotFound,
    // 408
    /// The request did not complete within `REQUEST_TIMEOUT_SECS` (e.g. a body sent too slowly).
    RequestTimeout,
    // 409
    /// Unique constraint or state conflict (e.g. username taken, credential in use).
    Conflict,
    /// Setup was already completed; the setup endpoint is closed.
    SetupAlreadyCompleted,
    /// Operation would leave the system without an active admin (enabled, role admin, confirmed
    /// TOTP).
    LastAdmin,
    /// The bootstrap (main) admin cannot be deleted, disabled or demoted.
    BootstrapAdminProtected,
    // 413
    /// The request body is larger than `REQUEST_BODY_LIMIT_BYTES`.
    PayloadTooLarge,
    // 423
    /// Account temporarily locked after repeated failures; see `retry_after_seconds`.
    AccountLocked,
    // 429
    /// Throttled; see `retry_after_seconds`.
    TooManyRequests,
    // 500
    Internal,
    // 501
    /// An operation in the contract that this build does not implement yet. The stage-1 API never
    /// returns it; the stage-2 skeletons (`docs/design/stage2.md` § 29, WP1) return it from every
    /// stage-2 method after the access guard, until the owning work package fills it in.
    NotImplemented,
    // 503
    /// Database or another dependency unavailable.
    ServiceUnavailable,
}

impl ErrorCode {
    /// HTTP status code that always accompanies this error code.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest
            | Self::ValidationFailed
            | Self::UnknownMethod
            | Self::PasswordPolicy => 400,
            Self::Unauthenticated
            | Self::InvalidCredentials
            | Self::InvalidTotp
            | Self::InvalidRecoveryCode
            | Self::PasskeyFailed
            | Self::InvalidSetupToken => 401,
            Self::Forbidden
            | Self::SecondFactorRequired
            | Self::TotpEnrolmentRequired
            | Self::PasswordChangeRequired
            | Self::CsrfRejected
            | Self::ReauthenticationRequired
            | Self::TlsRequired => 403,
            Self::NotFound => 404,
            Self::RequestTimeout => 408,
            Self::Conflict
            | Self::SetupAlreadyCompleted
            | Self::LastAdmin
            | Self::BootstrapAdminProtected => 409,
            Self::PayloadTooLarge => 413,
            Self::AccountLocked => 423,
            Self::TooManyRequests => 429,
            Self::Internal => 500,
            Self::NotImplemented => 501,
            Self::ServiceUnavailable => 503,
        }
    }

    /// The `snake_case` wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::ValidationFailed => "validation_failed",
            Self::UnknownMethod => "unknown_method",
            Self::PasswordPolicy => "password_policy",
            Self::Unauthenticated => "unauthenticated",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidTotp => "invalid_totp",
            Self::InvalidRecoveryCode => "invalid_recovery_code",
            Self::PasskeyFailed => "passkey_failed",
            Self::InvalidSetupToken => "invalid_setup_token",
            Self::Forbidden => "forbidden",
            Self::SecondFactorRequired => "second_factor_required",
            Self::TotpEnrolmentRequired => "totp_enrolment_required",
            Self::PasswordChangeRequired => "password_change_required",
            Self::CsrfRejected => "csrf_rejected",
            Self::ReauthenticationRequired => "reauthentication_required",
            Self::TlsRequired => "tls_required",
            Self::NotFound => "not_found",
            Self::RequestTimeout => "request_timeout",
            Self::PayloadTooLarge => "payload_too_large",
            Self::Conflict => "conflict",
            Self::SetupAlreadyCompleted => "setup_already_completed",
            Self::LastAdmin => "last_admin",
            Self::BootstrapAdminProtected => "bootstrap_admin_protected",
            Self::AccountLocked => "account_locked",
            Self::TooManyRequests => "too_many_requests",
            Self::Internal => "internal",
            Self::NotImplemented => "not_implemented",
            Self::ServiceUnavailable => "service_unavailable",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_serialises_as_snake_case() {
        let json = serde_json::to_string(&ErrorCode::TotpEnrolmentRequired).unwrap();
        assert_eq!(json, "\"totp_enrolment_required\"");
        assert_eq!(
            ErrorCode::TotpEnrolmentRequired.as_str(),
            "totp_enrolment_required"
        );
    }

    #[test]
    fn as_str_matches_serde() {
        for code in [
            ErrorCode::ReauthenticationRequired,
            ErrorCode::BootstrapAdminProtected,
            ErrorCode::LastAdmin,
            ErrorCode::RequestTimeout,
            ErrorCode::PayloadTooLarge,
            ErrorCode::UnknownMethod,
            ErrorCode::TlsRequired,
        ] {
            assert_eq!(
                serde_json::to_string(&code).unwrap(),
                format!("\"{}\"", code.as_str())
            );
        }
        assert_eq!(ErrorCode::ReauthenticationRequired.http_status(), 403);
        assert_eq!(ErrorCode::BootstrapAdminProtected.http_status(), 409);
        assert_eq!(ErrorCode::RequestTimeout.http_status(), 408);
        assert_eq!(ErrorCode::PayloadTooLarge.http_status(), 413);
        assert_eq!(ErrorCode::UnknownMethod.http_status(), 400);
        assert_eq!(ErrorCode::TlsRequired.http_status(), 403);
    }

    #[test]
    fn envelope_omits_empty_optionals() {
        let env = ErrorEnvelope {
            error: ApiErrorBody {
                code: ErrorCode::NotFound,
                message: "not found".into(),
                fields: vec![],
                retry_after_seconds: None,
                request_id: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"error":{"code":"not_found","message":"not found"}}"#
        );
    }
}
