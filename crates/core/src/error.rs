//! The error model shared by all server crates.
//!
//! Services return [`AppError`]; the `api` crate maps it to the JSON envelope from
//! `api_types::error` via [`AppError::code`]. Internal details (SQL errors, crypto failures) are
//! logged but never sent to clients.

use api_types::{ErrorCode, FieldError};

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// An expected, client-visible error with a stable code.
    #[error("{code:?}: {message}")]
    Client {
        code: ErrorCode,
        message: String,
        fields: Vec<FieldError>,
        retry_after_seconds: Option<u64>,
    },
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn client(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Client {
            code,
            message: message.into(),
            fields: Vec::new(),
            retry_after_seconds: None,
        }
    }

    pub fn not_found() -> Self {
        Self::client(ErrorCode::NotFound, "resource not found")
    }

    pub fn forbidden() -> Self {
        Self::client(ErrorCode::Forbidden, "not allowed")
    }

    pub fn unauthenticated() -> Self {
        Self::client(ErrorCode::Unauthenticated, "authentication required")
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::client(ErrorCode::Conflict, message)
    }

    /// `409 bootstrap_admin_protected`.
    pub fn bootstrap_admin_protected() -> Self {
        Self::client(
            ErrorCode::BootstrapAdminProtected,
            "the bootstrap admin cannot be deleted, disabled or demoted",
        )
    }

    /// `409 last_admin`.
    pub fn last_admin() -> Self {
        Self::client(
            ErrorCode::LastAdmin,
            "the change would leave no active admin",
        )
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::client(ErrorCode::BadRequest, message)
    }

    /// `validation_failed` with per-field reasons.
    pub fn validation(fields: Vec<FieldError>) -> Self {
        Self::Client {
            code: ErrorCode::ValidationFailed,
            message: "validation failed".into(),
            fields,
            retry_after_seconds: None,
        }
    }

    /// Single-field shorthand for [`AppError::validation`].
    pub fn invalid_field(field: &str, reason: &str) -> Self {
        Self::validation(vec![FieldError {
            field: field.into(),
            reason: reason.into(),
        }])
    }

    pub fn throttled(code: ErrorCode, retry_after_seconds: u64) -> Self {
        Self::Client {
            code,
            message: "too many attempts".into(),
            fields: Vec::new(),
            retry_after_seconds: Some(retry_after_seconds),
        }
    }

    /// Stable wire code for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Client { code, .. } => *code,
            Self::Database(
                sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_),
            ) => ErrorCode::ServiceUnavailable,
            Self::Database(_)
            | Self::Migration(_)
            | Self::Crypto(_)
            | Self::Config(_)
            | Self::Internal(_) => ErrorCode::Internal,
        }
    }

    /// Message safe to show to clients (internal details are replaced).
    pub fn public_message(&self) -> String {
        match self {
            Self::Client { message, .. } => message.clone(),
            _ => match self.code() {
                ErrorCode::ServiceUnavailable => "service temporarily unavailable".into(),
                _ => "internal server error".into(),
            },
        }
    }

    /// Whether this error should be logged at error level (server-side faults).
    pub fn is_server_fault(&self) -> bool {
        self.code().http_status() >= 500
    }
}

/// `true` when `err` is a unique-constraint violation, optionally on a specific constraint/index.
pub fn is_unique_violation(err: &sqlx::Error, constraint: Option<&str>) -> bool {
    match err {
        sqlx::Error::Database(db) if db.is_unique_violation() => match constraint {
            Some(name) => db.constraint() == Some(name),
            None => true,
        },
        _ => false,
    }
}

/// `true` when `err` is a foreign-key violation (e.g. deleting a credential still in use).
pub fn is_foreign_key_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.is_foreign_key_violation())
}

/// Name of the violated constraint, when the database reported one.
pub fn constraint_name(err: &sqlx::Error) -> Option<&str> {
    match err {
        sqlx::Error::Database(db) => db.constraint(),
        _ => None,
    }
}

/// `true` when `err` is a CHECK violation, optionally on a specific constraint. The integrity
/// triggers (migration `20261218000002`) raise check violations with a named constraint too.
pub fn is_check_violation(err: &sqlx::Error, constraint: Option<&str>) -> bool {
    match err {
        sqlx::Error::Database(db) if db.is_check_violation() => match constraint {
            Some(name) => db.constraint() == Some(name),
            None => true,
        },
        _ => false,
    }
}

/// Constraint raised by the database when the bootstrap admin would be deleted, disabled or
/// demoted.
pub const BOOTSTRAP_ADMIN_CONSTRAINT: &str = "users_bootstrap_admin_protected";

/// Maps the bootstrap-admin trigger error to `409 bootstrap_admin_protected`; other errors pass
/// through as database errors.
pub fn map_bootstrap_admin(err: sqlx::Error) -> AppError {
    if is_check_violation(&err, Some(BOOTSTRAP_ADMIN_CONSTRAINT)) {
        AppError::bootstrap_admin_protected()
    } else {
        AppError::Database(err)
    }
}
