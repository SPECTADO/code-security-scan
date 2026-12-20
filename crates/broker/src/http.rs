//! Plain-HTTP client plumbing (hyper) for the Docker API, the css-egress control API and the
//! worker's broker client. Every peer is on an internal network; no TLS, no proxies, no
//! redirects. Response bodies are read with a size cap or streamed.

use std::io;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt as _};
use http_body_util::{BodyExt as _, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Frame, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::io::AsyncRead;
use tokio_util::io::{ReaderStream, StreamReader};

/// Request body type.
pub type Body = UnsyncBoxBody<Bytes, io::Error>;

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("invalid endpoint {0}")]
    Endpoint(String),
    #[error("connection: {0}")]
    Connect(String),
    #[error("timeout")]
    Timeout,
    #[error("response body larger than {0} bytes")]
    TooLarge(usize),
    #[error("response body: {0}")]
    Body(String),
}

/// A plain-HTTP endpoint (`http://host:port` or Docker's `tcp://host:port`).
#[derive(Clone)]
pub struct Endpoint {
    authority: String,
    client: HyperClient<HttpConnector, Body>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("authority", &self.authority)
            .finish()
    }
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, HttpError> {
        let rest = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("tcp://"))
            .ok_or_else(|| HttpError::Endpoint(url.into()))?;
        let authority = rest.trim_end_matches('/');
        if authority.is_empty() || authority.contains('/') || authority.contains('@') {
            return Err(HttpError::Endpoint(url.into()));
        }
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        connector.set_nodelay(true);
        let client = HyperClient::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(connector);
        Ok(Self {
            authority: authority.to_string(),
            client,
        })
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Sends a request; `path_and_query` starts with `/`.
    pub async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Body,
        timeout: Option<Duration>,
    ) -> Result<Response<Incoming>, HttpError> {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("http://{}{}", self.authority, path_and_query));
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = b
            .body(body)
            .map_err(|e| HttpError::Endpoint(e.to_string()))?;
        let fut = self.client.request(req);
        let res = match timeout {
            Some(t) => tokio::time::timeout(t, fut)
                .await
                .map_err(|_| HttpError::Timeout)?,
            None => fut.await,
        };
        res.map_err(|e| HttpError::Connect(e.to_string()))
    }
}

pub fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn json<T: serde::Serialize>(value: &T) -> Body {
    full(serde_json::to_vec(value).expect("serialisable"))
}

/// A streamed request body from a reader.
pub fn reader(r: impl AsyncRead + Send + 'static) -> Body {
    let stream = ReaderStream::with_capacity(r, 64 * 1024).map_ok(Frame::data);
    StreamBody::new(stream).boxed_unsync()
}

/// Reads a whole response body, refusing more than `max` bytes.
pub async fn read_capped(resp: Response<Incoming>, max: usize) -> Result<Bytes, HttpError> {
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| HttpError::Body(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > max {
                return Err(HttpError::TooLarge(max));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.into())
}

/// A response body as an `AsyncRead`.
pub fn body_reader(resp: Response<Incoming>) -> impl AsyncRead + Send + Unpin + 'static {
    let stream =
        http_body_util::BodyDataStream::new(resp.into_body()).map(|r| r.map_err(io::Error::other));
    StreamReader::new(stream)
}

/// Status and a short text of an error response (for messages; never echoes large bodies).
pub async fn error_text(resp: Response<Incoming>) -> (StatusCode, String) {
    let status = resp.status();
    let text = match read_capped(resp, 16 * 1024).await {
        Ok(b) => {
            let s = String::from_utf8_lossy(&b).to_string();
            serde_json::from_str::<serde_json::Value>(&s)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_owned))
                .unwrap_or(s)
        }
        Err(e) => e.to_string(),
    };
    let mut text = text.trim().to_string();
    if text.len() > 512 {
        let mut cut = 512;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    (status, text)
}

/// Percent-encodes a query or path value.
pub fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
