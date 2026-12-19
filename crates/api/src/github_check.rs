//! Optional live check of a GitHub token when it is saved (`POST /github-credentials`, or
//! `PATCH` with a new `token`).
//!
//! Off by default. With `GITHUB_TOKEN_CHECK=true` the API calls `GET {GITHUB_API_BASE}/user`
//! with the token and classifies the answer by its HTTP status and JSON shape:
//!
//! | answer                                             | stored `check_status`      |
//! |----------------------------------------------------|----------------------------|
//! | `200` with a JSON object holding `login` and `id`  | `ok`                       |
//! | `401`                                              | `invalid`                  |
//! | `403`                                              | `insufficient_permissions` |
//! | unreachable, timeout, other status or other shape  | stays `unchecked`          |
//!
//! The check never blocks saving: an unreachable API simply leaves the credential `unchecked`.
//! The token is sent only to `GITHUB_API_BASE` (HTTPS with the webpki roots, or plain HTTP for a
//! local test double) and is never logged. The full permission check of stage 2 replaces this.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use app_core::{AppError, AppResult};
use url::Url;

/// Largest response we read (the `/user` document is a few KiB).
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// `GITHUB_TOKEN_CHECK`, `GITHUB_API_BASE`, `GITHUB_TOKEN_CHECK_TIMEOUT_SECS`.
#[derive(Debug, Clone)]
pub struct GithubCheckConfig {
    /// Base URL of the REST API, e.g. `https://api.github.com` or
    /// `https://ghe.example.com/api/v3`.
    pub api_base: Url,
    /// Connect, read and write timeout of the check.
    pub timeout: Duration,
}

impl GithubCheckConfig {
    /// `None` unless `GITHUB_TOKEN_CHECK` is true. `GITHUB_API_BASE` defaults to
    /// `https://api.github.com`, `GITHUB_TOKEN_CHECK_TIMEOUT_SECS` to 5.
    pub fn from_env() -> AppResult<Option<Self>> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
        let enabled = match var("GITHUB_TOKEN_CHECK")
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("0" | "false" | "no" | "off") => false,
            Some("1" | "true" | "yes" | "on") => true,
            Some(_) => {
                return Err(AppError::Config(
                    "GITHUB_TOKEN_CHECK must be true or false".into(),
                ));
            }
        };
        if !enabled {
            return Ok(None);
        }
        let base = var("GITHUB_API_BASE").unwrap_or_else(|| "https://api.github.com".into());
        let timeout_secs: u64 = match var("GITHUB_TOKEN_CHECK_TIMEOUT_SECS") {
            None => 5,
            Some(v) => v.trim().parse().map_err(|_| {
                AppError::Config("GITHUB_TOKEN_CHECK_TIMEOUT_SECS has an invalid value".into())
            })?,
        };
        Self::new(&base, Duration::from_secs(timeout_secs.max(1))).map(Some)
    }

    /// Validates the base URL (absolute `http`/`https`, with a host, no credentials).
    pub fn new(api_base: &str, timeout: Duration) -> AppResult<Self> {
        let url: Url = api_base
            .parse()
            .map_err(|_| AppError::Config("GITHUB_API_BASE must be an absolute URL".into()))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(AppError::Config(
                "GITHUB_API_BASE must be an http(s) URL with a host and no credentials".into(),
            ));
        }
        Ok(Self {
            api_base: url,
            timeout,
        })
    }
}

/// Result of a live check.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckResult {
    /// GitHub answered; store `status` as `check_status` and `details` as `check_details`.
    Checked {
        status: &'static str,
        details: serde_json::Value,
    },
    /// Not reachable or not a recognisable answer; the credential stays `unchecked`.
    Inconclusive(String),
}

/// Runs the check off the async runtime (blocking socket I/O with timeouts).
pub async fn check_token(cfg: Arc<GithubCheckConfig>, token: String) -> CheckResult {
    if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return CheckResult::Inconclusive("token contains control characters".into());
    }
    let res = tokio::task::spawn_blocking(move || fetch_user(&cfg, &token)).await;
    match res {
        Ok(Ok((status, body))) => match classify(status, &body) {
            Some((status, details)) => CheckResult::Checked { status, details },
            None => CheckResult::Inconclusive(format!("unexpected answer (HTTP {status})")),
        },
        Ok(Err(e)) => CheckResult::Inconclusive(e),
        Err(e) => CheckResult::Inconclusive(format!("check task failed: {e}")),
    }
}

/// Pure classification of the `/user` answer (see the module table).
pub fn classify(status: u16, body: &[u8]) -> Option<(&'static str, serde_json::Value)> {
    match status {
        200 => {
            let v: serde_json::Value = serde_json::from_slice(body).ok()?;
            let login = v.get("login")?.as_str()?;
            v.get("id")?.as_u64()?;
            Some((
                "ok",
                serde_json::json!({ "http_status": 200, "login": login }),
            ))
        }
        401 => Some(("invalid", serde_json::json!({ "http_status": 401 }))),
        403 => Some((
            "insufficient_permissions",
            serde_json::json!({ "http_status": 403 }),
        )),
        _ => None,
    }
}

fn user_url(base: &Url) -> String {
    format!("{}/user", base.as_str().trim_end_matches('/'))
}

fn fetch_user(cfg: &GithubCheckConfig, token: &str) -> Result<(u16, Vec<u8>), String> {
    let url: Url = user_url(&cfg.api_base)
        .parse()
        .map_err(|_| "invalid GITHUB_API_BASE".to_owned())?;
    let host = url
        .host_str()
        .ok_or("GITHUB_API_BASE has no host")?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or("GITHUB_API_BASE has no port")?;
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: code-security-scan\r\n\
         Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n\
         Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );

    let tcp = connect(&host, port, cfg.timeout)?;
    let mut raw = Vec::new();
    if url.scheme() == "https" {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // *ring* is the provider the workspace already uses (through sqlx). rustls 0.23.48
        // deprecates it only for lacking post-quantum key exchange; the aws-lc-rs provider would
        // add new packages and a C toolchain (ADR 0010). Revisit with the stage-2 GitHub client.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS setup failed: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "invalid TLS server name".to_owned())?;
        let conn = rustls::ClientConnection::new(Arc::new(config), name)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("request failed: {e}"))?;
        read_response(&mut tls, &mut raw)?;
    } else {
        let mut tcp = tcp;
        tcp.write_all(request.as_bytes())
            .map_err(|e| format!("request failed: {e}"))?;
        read_response(&mut tcp, &mut raw)?;
    }
    parse_response(&raw).ok_or_else(|| "malformed HTTP response".to_owned())
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?;
    let mut last = format!("no address for {host}");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))
                    .and_then(|()| s.set_write_timeout(Some(timeout)))
                    .map_err(|e| format!("socket setup failed: {e}"))?;
                return Ok(s);
            }
            Err(e) => last = format!("cannot connect to {host}:{port}: {e}"),
        }
    }
    Err(last)
}

/// Reads until EOF (`Connection: close`), capped at [`MAX_RESPONSE_BYTES`]. A TLS peer that
/// closes without `close_notify` still yields what was received.
fn read_response<R: Read>(r: &mut R, out: &mut Vec<u8>) -> Result<(), String> {
    match r.take(MAX_RESPONSE_BYTES).read_to_end(out) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => Ok(()),
        Err(e) => Err(format!("reading the response failed: {e}")),
    }
}

/// Splits a raw HTTP/1.x response into status and (de-chunked) body.
pub fn parse_response(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..head_end]).ok()?;
    let body = &raw[head_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        } else if name == "content-length" {
            content_length = value.parse().ok();
        }
    }
    let body = if chunked {
        dechunk(body)?
    } else if let Some(n) = content_length {
        body.get(..n)?.to_vec()
    } else {
        body.to_vec()
    };
    Some((status, body))
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_status_and_shape() {
        let ok = classify(200, br#"{"login":"octocat","id":1,"type":"User"}"#).unwrap();
        assert_eq!(ok.0, "ok");
        assert_eq!(ok.1["login"], "octocat");
        assert_eq!(classify(401, b"").unwrap().0, "invalid");
        assert_eq!(classify(403, b"{}").unwrap().0, "insufficient_permissions");
        // Not the GitHub /user shape: inconclusive.
        assert!(classify(200, br#"{"hello":"world"}"#).is_none());
        assert!(classify(200, b"<html>").is_none());
        assert!(classify(500, b"").is_none());
    }

    #[test]
    fn parses_plain_and_chunked_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX: y\r\n\r\nbodyEXTRA";
        assert_eq!(parse_response(plain), Some((200, b"body".to_vec())));
        let chunked =
            b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked), Some((401, b"abcde".to_vec())));
        assert_eq!(parse_response(b"garbage"), None);
        assert_eq!(parse_response(b"SMTP 200\r\n\r\n"), None);
    }

    #[test]
    fn config_rejects_bad_base_urls() {
        assert!(GithubCheckConfig::new("https://api.github.com", Duration::from_secs(5)).is_ok());
        assert!(GithubCheckConfig::new("ftp://x", Duration::from_secs(5)).is_err());
        assert!(GithubCheckConfig::new("https://u:p@x.com", Duration::from_secs(5)).is_err());
        assert!(GithubCheckConfig::new("not a url", Duration::from_secs(5)).is_err());
        assert_eq!(
            user_url(&"https://ghe.example.com/api/v3/".parse().unwrap()),
            "https://ghe.example.com/api/v3/user"
        );
    }
}
