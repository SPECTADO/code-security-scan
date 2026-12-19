//! Typed client for the `/api/v1` REST contract (`docs/api/stage1.md`), built on NSH's `fetch`.
//!
//! - URLs are absolute (`<page origin>/api/v1/...`): NSH's Rust `fetch` needs absolute URLs.
//! - Every write (`POST/PUT/PATCH/DELETE`) sends `x-requested-with: code-security-scan`; the
//!   browser adds the same-origin `Origin` and the session cookie by itself.
//! - Errors are decoded from the contract's envelope into [`ApiError`]; pages switch on
//!   [`ApiError::code`] and show [`ApiError::message`].
//! - Session reactions are central: `401 unauthenticated` drops the session and goes to `/login`
//!   (remembering the page), the pending-state `403`s re-read `GET /me` and route to the step.
//!   `403 reauthentication_required` is left to [`crate::ui::reauth::with_reauth`].
//!
//! Page code calls the typed functions in [`endpoints`]; [`request`] is the generic primitive.

pub mod endpoints;

use api_types::{
    ApiErrorBody, CLIENT_HEADER_NAME, CLIENT_HEADER_VALUE, ErrorCode, ErrorEnvelope, FieldError,
};
use nsh_core::platform::HttpCache;
use nsh_core::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::app::AppCtx;

/// HTTP methods used by the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// A failed API call.
#[derive(Clone, Debug, PartialEq)]
pub enum ApiError {
    /// The request did not reach the server (or the browser refused it).
    Network(String),
    /// The server answered with the contract's error envelope.
    Api { status: u16, body: ApiErrorBody },
    /// The server answered something that is not the contract (wrong status or body).
    Unexpected { status: u16, detail: String },
}

impl ApiError {
    /// The contract error code, when the server sent an envelope.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            ApiError::Api { body, .. } => Some(body.code),
            _ => None,
        }
    }

    pub fn is(&self, code: ErrorCode) -> bool {
        self.code() == Some(code)
    }

    /// Per-field validation problems (`validation_failed`, `password_policy`).
    pub fn fields(&self) -> &[FieldError] {
        match self {
            ApiError::Api { body, .. } => &body.fields,
            _ => &[],
        }
    }

    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            ApiError::Api { body, .. } => body.retry_after_seconds,
            _ => None,
        }
    }

    /// A translated, user-facing message (call inside a reactive closure to follow the locale).
    pub fn message(&self) -> String {
        match self {
            ApiError::Network(detail) => t!("common.network_error", detail = detail),
            ApiError::Unexpected { status, .. } => t!("common.unexpected", status = status),
            ApiError::Api { body, .. } => {
                let mut text = t!(&format!("error.{}", body.code.as_str()));
                if let Some(seconds) = body.retry_after_seconds {
                    text.push(' ');
                    text.push_str(&t!("common.retry_after", seconds = seconds));
                }
                text
            }
        }
    }

    /// The translated message for one field's error, if the server reported one for `field`.
    pub fn field_message(&self, field: &str) -> Option<String> {
        self.fields()
            .iter()
            .find(|f| f.field == field)
            .map(|f| reason_message(&f.reason))
    }
}

/// Translates a validation reason (`required`, `taken`, …) from the contract.
pub fn reason_message(reason: &str) -> String {
    const KNOWN: &[&str] = &[
        "required",
        "invalid_format",
        "too_long",
        "too_short",
        "taken",
        "same_as_username",
        "too_simple",
        "not_available",
        "admin_has_access",
        "mismatch",
        "not_found",
    ];
    if KNOWN.contains(&reason) {
        t!(&format!("common.reason.{reason}"))
    } else {
        t!("common.reason.unknown", reason = reason)
    }
}

/// How the client reacts to session errors for one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionHandling {
    /// Default: `401 unauthenticated` ends the session in the UI, pending-state `403`s re-route.
    Global,
    /// The caller handles everything itself (startup `GET /me`, login steps, logout).
    Local,
}

/// The absolute URL of an API path such as `/projects?page=2`.
pub fn url(ctx: AppCtx, path: &str) -> String {
    format!(
        "{}{}{}",
        ctx.origin.get_untracked(),
        api_types::API_PREFIX,
        path
    )
}

/// Sends one request and decodes the JSON answer as `T`.
pub async fn request<T: DeserializeOwned>(
    ctx: AppCtx,
    method: Method,
    path: &str,
    body: Option<String>,
    handling: SessionHandling,
) -> Result<T, ApiError> {
    let mut req = HttpRequest::new(method.as_str(), url(ctx, path))
        .header("accept", "application/json")
        .cache(HttpCache::NoStore);
    if method != Method::Get {
        req = req.header(CLIENT_HEADER_NAME, CLIENT_HEADER_VALUE);
    }
    if let Some(body) = body {
        req = req.header("content-type", "application/json").body(body);
    }
    let result = match fetch(req).await {
        Err(e) => Err(ApiError::Network(e)),
        Ok(response) => decode(response.status(), &response.text()),
    };
    if let (Err(err), SessionHandling::Global) = (&result, handling) {
        react_to_session_error(ctx, err);
    }
    result
}

/// Decodes a response: 2xx bodies as `T`, others as the error envelope.
pub fn decode<T: DeserializeOwned>(status: u16, text: &str) -> Result<T, ApiError> {
    if (200..300).contains(&status) {
        serde_json::from_str(text).map_err(|e| ApiError::Unexpected {
            status,
            detail: format!("invalid body: {e}"),
        })
    } else {
        match serde_json::from_str::<ErrorEnvelope>(text) {
            Ok(envelope) => Err(ApiError::Api {
                status,
                body: envelope.error,
            }),
            Err(_) => Err(ApiError::Unexpected {
                status,
                detail: text.chars().take(200).collect(),
            }),
        }
    }
}

fn react_to_session_error(ctx: AppCtx, err: &ApiError) {
    match err.code() {
        Some(ErrorCode::Unauthenticated) => ctx.session_lost(),
        Some(
            ErrorCode::SecondFactorRequired
            | ErrorCode::PasswordChangeRequired
            | ErrorCode::TotpEnrolmentRequired,
        ) => ctx.refresh_session(),
        _ => {}
    }
}

/// `GET` with global session handling.
pub async fn get<T: DeserializeOwned>(ctx: AppCtx, path: &str) -> Result<T, ApiError> {
    request(ctx, Method::Get, path, None, SessionHandling::Global).await
}

/// A write with a JSON body and global session handling.
pub async fn send<B: Serialize, T: DeserializeOwned>(
    ctx: AppCtx,
    method: Method,
    path: &str,
    body: &B,
) -> Result<T, ApiError> {
    let json = serde_json::to_string(body).map_err(|e| ApiError::Unexpected {
        status: 0,
        detail: format!("cannot encode request: {e}"),
    })?;
    request(ctx, method, path, Some(json), SessionHandling::Global).await
}

/// A write without a body (the contract's "No body" endpoints) and global session handling.
pub async fn send_empty<T: DeserializeOwned>(
    ctx: AppCtx,
    method: Method,
    path: &str,
) -> Result<T, ApiError> {
    request(ctx, method, path, None, SessionHandling::Global).await
}

/// Builds `?a=1&b=x` from optional pairs (absent values are skipped), percent-encoding values.
pub fn query(pairs: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", encode_component(v))))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// Percent-encodes a query or path component (RFC 3986 unreserved characters stay).
pub fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_envelopes_and_bodies() {
        let ok: Result<api_types::OkResponse, _> = decode(200, r#"{"ok":true}"#);
        assert_eq!(ok.unwrap(), api_types::OkResponse::OK);
        let err: Result<api_types::OkResponse, _> = decode(
            400,
            r#"{"error":{"code":"validation_failed","message":"x","fields":[{"field":"username","reason":"taken"}]}}"#,
        );
        let err = err.unwrap_err();
        assert!(err.is(ErrorCode::ValidationFailed));
        assert_eq!(err.fields()[0].reason, "taken");
        let odd: Result<api_types::OkResponse, _> = decode(502, "<html>bad gateway</html>");
        assert!(matches!(odd, Err(ApiError::Unexpected { status: 502, .. })));
        let bad_body: Result<api_types::OkResponse, _> = decode(200, "{}");
        assert!(matches!(
            bad_body,
            Err(ApiError::Unexpected { status: 200, .. })
        ));
    }

    #[test]
    fn builds_queries() {
        assert_eq!(query(&[("q", None)]), "");
        assert_eq!(
            query(&[
                ("q", Some("a b&c".into())),
                ("page", Some("2".into())),
                ("x", None)
            ]),
            "?q=a%20b%26c&page=2"
        );
    }
}
