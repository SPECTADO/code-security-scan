//! Maps [`AppError`] to the JSON error envelope and HTTP status.

use api_types::{ApiErrorBody, ErrorCode, ErrorEnvelope};
use app_core::AppError;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

pub type ApiResult<T> = Result<T, ApiError>;

tokio::task_local! {
    /// The `x-request-id` of the request being handled, set by
    /// [`crate::middleware::request_id_scope`] so every error envelope can carry it.
    pub static REQUEST_ID: Option<String>;
}

/// The current request's id, if the response is produced inside the request scope.
fn current_request_id() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok().flatten()
}

/// Wrapper so we can implement `IntoResponse` for the core error type.
#[derive(Debug)]
pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        Self(e)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self(e.into())
    }
}

impl ApiError {
    pub fn code(code: ErrorCode, message: impl Into<String>) -> Self {
        Self(AppError::client(code, message))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let err = self.0;
        let code = err.code();
        if err.is_server_fault() {
            tracing::error!(error = %err, "request failed");
        } else {
            tracing::debug!(error = %err, "request rejected");
        }
        let (fields, retry_after_seconds) = match &err {
            AppError::Client {
                fields,
                retry_after_seconds,
                ..
            } => (fields.clone(), *retry_after_seconds),
            _ => (Vec::new(), None),
        };
        let body = ErrorEnvelope {
            error: ApiErrorBody {
                code,
                message: err.public_message(),
                fields,
                retry_after_seconds,
                request_id: current_request_id(),
            },
        };
        let status =
            StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut res = (status, Json(body)).into_response();
        if let Some(secs) = retry_after_seconds
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        res
    }
}

impl From<JsonRejection> for ApiError {
    fn from(r: JsonRejection) -> Self {
        if r.status() == StatusCode::PAYLOAD_TOO_LARGE {
            return Self::code(ErrorCode::PayloadTooLarge, "request body too large");
        }
        Self::code(
            ErrorCode::BadRequest,
            format!("invalid JSON body: {}", r.body_text()),
        )
    }
}

impl From<QueryRejection> for ApiError {
    fn from(r: QueryRejection) -> Self {
        Self::code(
            ErrorCode::BadRequest,
            format!("invalid query: {}", r.body_text()),
        )
    }
}

impl From<PathRejection> for ApiError {
    fn from(_: PathRejection) -> Self {
        // Malformed ids are indistinguishable from missing resources.
        Self(AppError::not_found())
    }
}

/// Fallback for unknown `/api/v1/*` routes.
pub async fn not_found() -> ApiError {
    ApiError(AppError::not_found())
}
