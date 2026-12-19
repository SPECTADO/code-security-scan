//! Cross-cutting HTTP middleware: TLS enforcement, CSRF defence, security headers, request ids.

use api_types::{CLIENT_HEADER_NAME, CLIENT_HEADER_VALUE, ErrorCode};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tower_http::request_id::{MakeRequestId, RequestId};

use crate::error::ApiError;
use crate::state::AppState;

/// State-changing requests (anything but GET/HEAD/OPTIONS) must carry
/// 1. an `Origin` header equal to `PUBLIC_ORIGIN`, and
/// 2. the custom header `x-requested-with: code-security-scan`.
///
/// Together with `SameSite=Strict` cookies this blocks cross-site request forgery. The
/// WebSocket upgrade (a GET) checks `Origin` itself in [`crate::ws::upgrade`].
pub async fn csrf_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    if !origin_allowed(&state, req.headers()) {
        return ApiError::code(ErrorCode::CsrfRejected, "missing or foreign Origin")
            .into_response();
    }
    let client_header_ok = req
        .headers()
        .get(CLIENT_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == CLIENT_HEADER_VALUE);
    if !client_header_ok {
        return ApiError::code(ErrorCode::CsrfRejected, "missing client header").into_response();
    }
    next.run(req).await
}

/// Paths answered without the TLS check: the proxy's health probe and the public configuration
/// the UI reads to explain an insecure setup (ADR 0025).
const TLS_EXEMPT: [&str; 2] = ["/api/v1/health", "/api/v1/config"];

/// TLS enforcement (ADR 0025, `docs/api/ws-protocol.md` § 9). Unless `ALLOW_UNSECURE_WEB=true`,
/// every request except [`TLS_EXEMPT`] — the WebSocket upgrade included — must carry exactly one
/// `X-Forwarded-Proto: https`, set (and, from clients, overwritten) by the TLS-terminating proxy;
/// otherwise `403 tls_required`. A proxy accidentally run on plain HTTP therefore fails closed.
pub async fn tls_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if state.config.allow_unsecure_web || TLS_EXEMPT.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let mut proto = req.headers().get_all("x-forwarded-proto").iter();
    let https = matches!(
        (proto.next(), proto.next()),
        (Some(v), None) if v.to_str().is_ok_and(|v| v.trim().eq_ignore_ascii_case("https"))
    );
    if !https {
        return ApiError::code(
            ErrorCode::TlsRequired,
            "the request did not arrive over TLS",
        )
        .into_response();
    }
    next.run(req).await
}

/// `true` when the `Origin` header matches `PUBLIC_ORIGIN` exactly.
pub fn origin_allowed(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == state.config.origin_header_value())
}

/// Security headers for every API response. (The frontend's CSP is set by the proxy/frontend.)
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    res
}

/// Makes the request id (set or propagated by `SetRequestIdLayer`, which runs first) available to
/// [`ApiError`] so the error envelope's `request_id` matches the `x-request-id` header.
pub async fn request_id_scope(req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    crate::error::REQUEST_ID.scope(id, next.run(req)).await
}

/// Longest accepted client `x-request-id`.
pub const REQUEST_ID_MAX: usize = 64;

/// `true` for a request id the API keeps: 1–[`REQUEST_ID_MAX`] characters of
/// `[A-Za-z0-9._-]` (covers UUIDs and common proxy ids).
pub fn request_id_acceptable(id: &str) -> bool {
    (1..=REQUEST_ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Drops an incoming `x-request-id` that is not [`request_id_acceptable`], so
/// `SetRequestIdLayer` (which runs next) generates a fresh UUID instead. Keeps oversized or
/// odd client values out of the audit log, logs and error envelopes.
pub async fn sanitise_request_id(mut req: Request, next: Next) -> Response {
    let keep = req
        .headers()
        .get_all("x-request-id")
        .iter()
        .map(|v| v.to_str().ok().is_some_and(request_id_acceptable))
        .collect::<Vec<_>>();
    if keep.len() > 1 || keep.first() == Some(&false) {
        req.headers_mut().remove("x-request-id");
    }
    next.run(req).await
}

/// Request timeout (`REQUEST_TIMEOUT_SECS`) answered with the error envelope
/// (`408 request_timeout`). Runs inside [`security_headers`] and [`request_id_scope`], so the
/// response carries `cache-control: no-store` and the request id like every other.
pub async fn request_timeout(State(state): State<AppState>, req: Request, next: Next) -> Response {
    match tokio::time::timeout(state.config.request_timeout, next.run(req)).await {
        Ok(res) => res,
        Err(_) => ApiError::code(ErrorCode::RequestTimeout, "request timed out").into_response(),
    }
}

/// Bodies over `REQUEST_BODY_LIMIT_BYTES`: a declared `content-length` above the limit is
/// answered here with the envelope (`413 payload_too_large`); streamed bodies are cut by
/// `RequestBodyLimitLayer` and surface through the JSON extractor as the same code.
pub async fn body_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > state.config.body_limit_bytes as u64) {
        return ApiError::code(ErrorCode::PayloadTooLarge, "request body too large")
            .into_response();
    }
    next.run(req).await
}

/// Generates `x-request-id` values (UUID v4) when the proxy did not send one.
#[derive(Clone, Copy, Default)]
pub struct MakeUuidRequestId;

impl MakeRequestId for MakeUuidRequestId {
    fn make_request_id<B>(&mut self, _req: &axum::http::Request<B>) -> Option<RequestId> {
        HeaderValue::from_str(&uuid::Uuid::new_v4().to_string())
            .ok()
            .map(RequestId::new)
    }
}
