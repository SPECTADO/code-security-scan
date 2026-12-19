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

/// Logs `err` (server faults at `error`, client errors at `debug`) and builds the public error
/// body shared by the REST envelope and WebSocket responses. Never includes request data.
pub fn error_body(err: &AppError, request_id: Option<String>) -> ApiErrorBody {
    if err.is_server_fault() {
        tracing::error!(error = %err, request_id = request_id.as_deref(), "request failed");
    } else {
        tracing::debug!(error = %err, request_id = request_id.as_deref(), "request rejected");
    }
    let (fields, retry_after_seconds) = match err {
        AppError::Client {
            fields,
            retry_after_seconds,
            ..
        } => (fields.clone(), *retry_after_seconds),
        _ => (Vec::new(), None),
    };
    ApiErrorBody {
        code: err.code(),
        message: err.public_message(),
        fields,
        retry_after_seconds,
        request_id,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = error_body(&self.0, current_request_id());
        let status = StatusCode::from_u16(body.code.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after_seconds = body.retry_after_seconds;
        let mut res = (status, Json(ErrorEnvelope { error: body })).into_response();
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
