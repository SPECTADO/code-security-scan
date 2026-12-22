//! `github.repo_visibility`: is a project's GitHub repository public? (ADR 0039,
//! `docs/design/stage2.md` § 7.6a.)
//!
//! A project whose repository is public needs no GitHub credential. The worker (the only service
//! with GitHub egress) asks GitHub **anonymously**, never with a token, through the git
//! smart-HTTP discovery endpoint the clone itself uses:
//!
//! `GET https://github.com/<owner>/<repo>.git/info/refs?service=git-upload-pack`
//!
//! | answer                                                                      | visibility           |
//! |-----------------------------------------------------------------------------|----------------------|
//! | `200`, `application/x-git-upload-pack-advertisement`, pkt-line service line | `public`             |
//! | `401` or `404`                                                              | `private_or_missing` |
//! | redirect to the same origin (a renamed repository), at most 3               | followed             |
//! | redirect to another host, any other status or shape, network or TLS error   | `unknown`            |
//!
//! Why this endpoint and not the REST API (`GET api.github.com/repos/<owner>/<repo>`): anonymous
//! REST calls are limited to 60 per hour per IP address, shared by everything behind the
//! deployment's address, while the check runs on every project change and every scan start; the
//! git endpoint is not under that limit, needs no second egress host, and answers exactly the
//! question that matters ("does an anonymous clone work?"). Its 401 does not tell private from
//! missing, hence the combined value.
//!
//! The host is fixed to `github.com` (ADR 0021); every resolved address passes
//! [`app_core::net_policy::check_address`] (public unicast only) and the connection goes to the
//! checked address. Redirects to another origin are refused. An `unknown` result is stored and the
//! attempt fails, so the queue retries with backoff; a scan start re-checks anyway (WP5).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use api_types::audit::actions;
use api_types::ws::stage2_events;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::RepoVisibility;
use app_core::domain::jobs::ProjectJob;
use app_core::jobs::Job;
use app_core::net_policy;
use app_core::repo::projects::{self, VisibilityRecorded};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};

/// The only host the check talks to (ADR 0021).
pub const GITHUB_ORIGIN: &str = "https://github.com";
/// Redirects followed within the origin (renamed or transferred repositories).
const MAX_REDIRECTS: usize = 3;
/// Bytes read at most: the status line, headers and the first pkt-lines are enough; the ref list
/// of a large repository can be megabytes and is never read.
const MAX_READ_BYTES: usize = 64 * 1024;
/// The first pkt-line of a smart-HTTP `git-upload-pack` advertisement.
const SERVICE_LINE: &[u8] = b"001e# service=git-upload-pack\n";
/// How often the URL may change under a running check before the attempt gives up.
const MAX_STALE_ROUNDS: usize = 3;

/// The answer of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Public,
    PrivateOrMissing,
    /// GitHub could not be asked or gave no recognisable answer; the reason is for logs only.
    Unknown(String),
}

impl Probe {
    pub fn visibility(&self) -> RepoVisibility {
        match self {
            Probe::Public => RepoVisibility::Public,
            Probe::PrivateOrMissing => RepoVisibility::PrivateOrMissing,
            Probe::Unknown(_) => RepoVisibility::Unknown,
        }
    }
}

/// `owner` and `repo` of `https://github.com/<owner>/<repo>[.git]` (the form ADR 0021 stores);
/// `None` for anything else (another host, credentials, a deeper path, odd characters).
pub fn parse_github_repo(repo_url: &str) -> Option<(String, String)> {
    let url = Url::parse(repo_url).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("github.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let mut parts = url.path().trim_matches('/').split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    (ok(owner) && ok(repo)).then(|| (owner.to_owned(), repo.to_owned()))
}

/// Performs the anonymous check against a fixed origin.
#[derive(Debug, Clone)]
pub struct VisibilityChecker {
    origin: Url,
    transport: HttpTransport,
}

/// The blocking HTTP/1.1 client of the worker's GitHub checks (this anonymous one and the token
/// check of `crate::repo_access`): one `GET` per connection, every resolved address checked by
/// [`net_policy::check_address`] before the connection goes to it, HTTPS with the webpki roots,
/// at most [`MAX_READ_BYTES`] read. Error texts never contain request headers (a token travels
/// only in the request).
#[derive(Debug, Clone)]
pub(crate) struct HttpTransport {
    pub(crate) timeout: Duration,
    /// Tests only: admit loopback addresses and plain HTTP (the fake server). Production refuses
    /// every non-public address.
    pub(crate) allow_private_network: bool,
    /// Addresses of the deployment's own services, always refused.
    pub(crate) own_services: Vec<IpAddr>,
}

impl HttpTransport {
    pub(crate) fn production() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            allow_private_network: false,
            own_services: Vec::new(),
        }
    }

    /// A transport for a local fake server. Tests only.
    #[cfg(test)]
    pub(crate) fn local() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            allow_private_network: true,
            own_services: Vec::new(),
        }
    }

    /// One `GET` (HTTP/1.1, `Connection: close`) to a checked address. `headers` are extra
    /// request header lines, each ending in `\r\n`.
    pub(crate) fn get(&self, url: &Url, headers: &str) -> Result<Response, String> {
        let host = url.host_str().ok_or("no host")?.to_owned();
        let port = url.port_or_known_default().ok_or("no port")?;
        if url.scheme() != "https" && !self.allow_private_network {
            return Err("plain HTTP refused".into());
        }
        let tcp = self.connect(&host, port)?;
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\n{headers}Connection: close\r\n\r\n"
        );
        let mut raw = Vec::new();
        if url.scheme() == "https" {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            // The `ring` provider already used by the workspace (see crates/api/src/github_check.rs
            // for why it is kept over aws-lc-rs).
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
            read_head(&mut tls, &mut raw)?;
        } else {
            // Plain HTTP exists only for the local test server (checked above).
            let mut tcp = tcp;
            tcp.write_all(request.as_bytes())
                .map_err(|e| format!("request failed: {e}"))?;
            read_head(&mut tcp, &mut raw)?;
        }
        parse_response(&raw).ok_or_else(|| "malformed HTTP response".to_owned())
    }

    /// Resolves `host`, keeps only the addresses the net policy admits and connects to the first
    /// that answers (no second lookup: no DNS rebinding between check and connect).
    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .collect();
        let mut last = format!("no address for {host}");
        for addr in addrs {
            if let Err(e) =
                net_policy::check_address(addr.ip(), self.allow_private_network, &self.own_services)
            {
                last = format!("address of {host} refused: {e}");
                continue;
            }
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(self.timeout))
                        .and_then(|()| s.set_write_timeout(Some(self.timeout)))
                        .map_err(|e| format!("socket setup failed: {e}"))?;
                    return Ok(s);
                }
                Err(e) => last = format!("cannot connect to {host}:{port}: {e}"),
            }
        }
        Err(last)
    }
}

impl VisibilityChecker {
    /// The production checker: `https://github.com`, public addresses only.
    pub fn github() -> Self {
        Self {
            origin: Url::parse(GITHUB_ORIGIN).expect("static URL"),
            transport: HttpTransport::production(),
        }
    }

    /// A checker for a local fake server (`http://127.0.0.1:<port>`). Tests only.
    #[cfg(test)]
    fn local(origin: &str) -> Self {
        Self {
            origin: Url::parse(origin).expect("test origin"),
            transport: HttpTransport::local(),
        }
    }

    /// Checks `owner/repo`. Never sends a credential; runs off the async runtime.
    pub async fn probe(self: &Arc<Self>, owner: &str, repo: &str) -> Probe {
        let this = self.clone();
        let path = format!("/{owner}/{repo}.git/info/refs?service=git-upload-pack");
        match tokio::task::spawn_blocking(move || this.probe_blocking(&path)).await {
            Ok(p) => p,
            Err(e) => Probe::Unknown(format!("check task failed: {e}")),
        }
    }

    fn probe_blocking(&self, first_path: &str) -> Probe {
        let deadline = Instant::now() + self.transport.timeout * 2;
        let mut url = match self.origin.join(first_path) {
            Ok(u) => u,
            Err(_) => return Probe::Unknown("invalid repository path".into()),
        };
        for _ in 0..=MAX_REDIRECTS {
            if Instant::now() >= deadline {
                return Probe::Unknown("timed out".into());
            }
            let response = match self.get(&url) {
                Ok(r) => r,
                Err(e) => return Probe::Unknown(e),
            };
            match classify(&response) {
                Classified::Done(p) => return p,
                Classified::Redirect(location) => match url.join(&location) {
                    Ok(next) if same_origin(&next, &self.origin) => url = next,
                    Ok(_) => {
                        return Probe::Unknown("redirect to another host refused".into());
                    }
                    Err(_) => return Probe::Unknown("invalid redirect location".into()),
                },
            }
        }
        Probe::Unknown("too many redirects".into())
    }

    /// One anonymous `GET`. No Authorization header, ever: the point is what an anonymous client
    /// sees.
    fn get(&self, url: &Url) -> Result<Response, String> {
        self.transport.get(
            url,
            "User-Agent: git/2 (code-security-scan visibility check)\r\nAccept: */*\r\n",
        )
    }
}

pub(crate) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
        && a.username().is_empty()
        && a.password().is_none()
}

/// Reads until EOF or [`MAX_READ_BYTES`]; a peer closing without TLS `close_notify` still yields
/// what was received.
fn read_head<R: Read>(r: &mut R, out: &mut Vec<u8>) -> Result<(), String> {
    match r.take(MAX_READ_BYTES as u64).read_to_end(out) {
        Ok(_) => Ok(()),
        Err(_) if !out.is_empty() => Ok(()),
        Err(e) => Err(format!("reading the response failed: {e}")),
    }
}

/// Status, the headers the checks need and the start of the (de-chunked) body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) content_type: Option<String>,
    pub(crate) location: Option<String>,
    /// Every header, the name in lower case, in the order received.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body_prefix: Vec<u8>,
}

impl Response {
    /// The first value of header `name` (lower case).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn parse_response(raw: &[u8]) -> Option<Response> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..head_end]).ok()?;
    let body = &raw[head_end + 4..];
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let (mut content_type, mut location, mut chunked) = (None, None, false);
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        let name = name.trim().to_ascii_lowercase();
        headers.push((name.clone(), value.to_owned()));
        match name.as_str() {
            "content-type" => content_type = Some(value.to_ascii_lowercase()),
            "location" => location = Some(value.to_owned()),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }
    let body_prefix = if chunked {
        dechunk_prefix(body)
    } else {
        body.to_vec()
    };
    Some(Response {
        status,
        content_type,
        location,
        headers,
        body_prefix,
    })
}

/// De-chunks as much of a (possibly truncated) chunked body as is present.
fn dechunk_prefix(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line_end) = data.windows(2).position(|w| w == b"\r\n") {
        let Some(size) = std::str::from_utf8(&data[..line_end])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok())
        else {
            break;
        };
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(data.len());
        out.extend_from_slice(&data[..take]);
        if take < size || data.len() < size + 2 {
            break;
        }
        data = &data[size + 2..];
    }
    out
}

enum Classified {
    Done(Probe),
    Redirect(String),
}

fn classify(r: &Response) -> Classified {
    match r.status {
        200 => {
            let advert = r.content_type.as_deref().is_some_and(|c| {
                c.split(';').next().map(str::trim)
                    == Some("application/x-git-upload-pack-advertisement")
            });
            if advert && r.body_prefix.starts_with(SERVICE_LINE) {
                Classified::Done(Probe::Public)
            } else {
                Classified::Done(Probe::Unknown(
                    "HTTP 200 without a git advertisement".into(),
                ))
            }
        }
        401 | 404 => Classified::Done(Probe::PrivateOrMissing),
        301 | 302 | 303 | 307 | 308 => match &r.location {
            Some(l) if !l.is_empty() => Classified::Redirect(l.clone()),
            _ => Classified::Done(Probe::Unknown("redirect without a location".into())),
        },
        s => Classified::Done(Probe::Unknown(format!("unexpected HTTP {s}"))),
    }
}

/// The job handler. Checks the project's current `repo_url`, stores the answer only if the URL
/// is still the same (else checks the new one), audits a change between known values, publishes
/// `project.repo_visibility.updated`, and fails the attempt when GitHub could not be asked.
pub struct RepoVisibilityJob {
    pub checker: Arc<VisibilityChecker>,
}

impl RepoVisibilityJob {
    pub fn github() -> Self {
        Self {
            checker: Arc::new(VisibilityChecker::github()),
        }
    }

    /// Checks one project and stores the result; `Ok(None)` when there is nothing to check
    /// (gone, archived, a benchmark project). Usable outside the queue, e.g. at scan start.
    pub async fn check_project(
        &self,
        pool: &PgPool,
        project_id: Uuid,
    ) -> anyhow::Result<Option<Probe>> {
        for _ in 0..MAX_STALE_ROUNDS {
            let url = {
                let mut conn = pool.acquire().await?;
                match projects::visibility_target(&mut conn, project_id).await? {
                    Some(u) => u,
                    None => return Ok(None),
                }
            };
            let probe = match parse_github_repo(&url) {
                Some((owner, repo)) => self.checker.probe(&owner, &repo).await,
                None => Probe::Unknown("repo_url is not a github.com repository".into()),
            };
            let after = probe.visibility();
            let mut tx = pool.begin().await?;
            match projects::record_visibility(&mut tx, project_id, &url, after).await? {
                VisibilityRecorded::Stale => {
                    tx.rollback().await?;
                    continue;
                }
                VisibilityRecorded::Stored { before } => {
                    if before != after && after != RepoVisibility::Unknown {
                        audit::record(
                            &mut *tx,
                            &RequestContext::default(),
                            &AuditEvent::new(
                                Actor::system(),
                                actions::PROJECT_REPO_VISIBILITY_CHANGE,
                            )
                            .target("project", project_id)
                            .summary(serde_json::json!({
                                "before": before.as_str(),
                                "after": after.as_str(),
                            })),
                        )
                        .await?;
                    }
                    // § 31.10: storing `public` may make the project ready (automatic scan).
                    projects::note_visibility_readiness(&mut tx, project_id, before).await?;
                    app_core::events::publish(
                        &mut tx,
                        stage2_events::PROJECT_REPO_VISIBILITY_UPDATED,
                        Some(project_id),
                        serde_json::json!({}),
                    )
                    .await?;
                    tx.commit().await?;
                    return Ok(Some(probe));
                }
            }
        }
        anyhow::bail!("repo_url changed {MAX_STALE_ROUNDS} times during the check")
    }
}

#[async_trait::async_trait]
impl JobHandler for RepoVisibilityJob {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: ProjectJob =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        match self.check_project(&ctx.pool, p.project_id).await? {
            None => Ok(Some(
                serde_json::json!({ "skipped": "no github project to check" }),
            )),
            Some(Probe::Unknown(reason)) => {
                // Stored as `unknown`; failing the attempt makes the queue retry with backoff.
                tracing::warn!(project_id = %p.project_id, %reason, "repository visibility unknown");
                anyhow::bail!("GitHub could not be asked: {reason}")
            }
            Some(probe) => Ok(Some(
                serde_json::json!({ "visibility": probe.visibility().as_str() }),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// A canned answer of the fake server, with the request it saw.
    struct FakeServer {
        origin: String,
        requests: Arc<Mutex<Vec<String>>>,
    }

    /// Serves `answers` in order, one per connection, on 127.0.0.1.
    fn fake_server(answers: Vec<Vec<u8>>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&req).into_owned());
                let _ = s.write_all(&answer);
            }
        });
        FakeServer { origin, requests }
    }

    fn advert(chunked: bool) -> Vec<u8> {
        let body = b"001e# service=git-upload-pack\n0000003fabcdef refs/heads/main\n0000";
        if chunked {
            let mut v = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            v.extend_from_slice(format!("{:x}\r\n", 20).as_bytes());
            v.extend_from_slice(&body[..20]);
            v.extend_from_slice(b"\r\n");
            v.extend_from_slice(format!("{:x}\r\n", body.len() - 20).as_bytes());
            v.extend_from_slice(&body[20..]);
            v.extend_from_slice(b"\r\n0\r\n\r\n");
            v
        } else {
            let mut v = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            v.extend_from_slice(body);
            v
        }
    }

    fn status(code: u16, extra: &str) -> Vec<u8> {
        format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: 0\r\n\r\n").into_bytes()
    }

    async fn probe(answers: Vec<Vec<u8>>) -> (Probe, Vec<String>) {
        let server = fake_server(answers);
        let checker = Arc::new(VisibilityChecker::local(&server.origin));
        let p = checker.probe("acme", "shop").await;
        let reqs = server.requests.lock().unwrap().clone();
        (p, reqs)
    }

    #[tokio::test]
    async fn public_repository_is_recognised_without_any_credential() {
        for chunked in [false, true] {
            let (p, reqs) = probe(vec![advert(chunked)]).await;
            assert_eq!(p, Probe::Public, "chunked = {chunked}");
            assert_eq!(reqs.len(), 1);
            assert!(
                reqs[0].starts_with(
                    "GET /acme/shop.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                ),
                "{}",
                reqs[0]
            );
            assert!(!reqs[0].to_ascii_lowercase().contains("authorization"));
        }
    }

    #[tokio::test]
    async fn private_or_missing_repository() {
        for code in [401, 404] {
            let (p, _) = probe(vec![status(
                code,
                "WWW-Authenticate: Basic realm=\"GitHub\"\r\n",
            )])
            .await;
            assert_eq!(p, Probe::PrivateOrMissing, "HTTP {code}");
        }
    }

    #[tokio::test]
    async fn unreachable_or_unrecognised_is_unknown() {
        // Nothing listens on the port any more.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let checker = Arc::new(VisibilityChecker::local(&format!(
            "http://127.0.0.1:{port}"
        )));
        assert!(matches!(
            checker.probe("acme", "shop").await,
            Probe::Unknown(_)
        ));
        // Rate limited, server error, a captive portal page, garbage.
        for answer in [
            status(429, ""),
            status(503, ""),
            status(403, ""),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\n<html"
                .to_vec(),
            b"not http at all".to_vec(),
        ] {
            let (p, _) = probe(vec![answer]).await;
            assert!(matches!(p, Probe::Unknown(_)), "{p:?}");
        }
    }

    #[tokio::test]
    async fn redirect_to_another_host_is_refused() {
        let (p, reqs) = probe(vec![status(
            301,
            "Location: https://evil.example/acme/shop.git/info/refs?service=git-upload-pack\r\n",
        )])
        .await;
        assert_eq!(p, Probe::Unknown("redirect to another host refused".into()));
        assert_eq!(reqs.len(), 1, "the other host is never contacted");
    }

    #[tokio::test]
    async fn redirect_within_the_origin_is_followed_a_few_times() {
        let moved = status(
            301,
            "Location: /acme/renamed.git/info/refs?service=git-upload-pack\r\n",
        );
        let (p, reqs) = probe(vec![moved.clone(), advert(false)]).await;
        assert_eq!(p, Probe::Public);
        assert!(reqs[1].starts_with("GET /acme/renamed.git/info/refs"));
        let (p, _) = probe(vec![moved; 5]).await;
        assert_eq!(p, Probe::Unknown("too many redirects".into()));
    }

    #[test]
    fn production_checker_refuses_plain_http_and_private_addresses() {
        let c = VisibilityChecker::github();
        assert_eq!(c.origin.as_str(), "https://github.com/");
        assert!(!c.transport.allow_private_network);
        let mut local = c.clone();
        local.origin = Url::parse("http://127.0.0.1:1").unwrap();
        let err = local.get(&local.origin.clone()).unwrap_err();
        assert!(err.contains("refused"), "{err}");
    }

    #[test]
    fn only_github_repository_urls_are_checked() {
        assert_eq!(
            parse_github_repo("https://github.com/acme/shop"),
            Some(("acme".into(), "shop".into()))
        );
        assert_eq!(
            parse_github_repo("https://github.com/acme/shop.git/"),
            Some(("acme".into(), "shop".into()))
        );
        for bad in [
            "http://github.com/acme/shop",
            "https://gitlab.com/acme/shop",
            "https://github.com.evil.example/acme/shop",
            "https://user:pw@github.com/acme/shop",
            "https://github.com:8443/acme/shop",
            "https://github.com/acme",
            "https://github.com/acme/shop/tree/main",
            "https://github.com/acme/shop?x=1",
            "https://github.com/acme/..",
            "https://github.com/ac%20me/shop",
        ] {
            assert_eq!(parse_github_repo(bad), None, "{bad}");
        }
    }

    #[test]
    fn truncated_chunked_bodies_yield_their_prefix() {
        assert_eq!(dechunk_prefix(b"5\r\nhello\r\n3\r\nwor"), b"hellowor");
        assert_eq!(dechunk_prefix(b"zz\r\n"), b"");
        assert_eq!(dechunk_prefix(b"0\r\n\r\n"), b"");
    }

    /// End to end with PostgreSQL: the job stores the result for the current URL only, audits a
    /// change, publishes the event and fails (for a retry) when GitHub cannot be asked.
    #[tokio::test]
    async fn job_stores_audits_and_retries() {
        let Some(url) = app_core::db::test_database_url() else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        app_core::db::migrate(&pool).await.unwrap();
        let slug = format!("vis-{}", Uuid::new_v4().simple());
        let project: Uuid = sqlx::query_scalar(
            "INSERT INTO projects (slug, name, repo_url) VALUES ($1, 'Vis', 'https://github.com/acme/shop') RETURNING id",
        )
        .bind(&slug)
        .fetch_one(&pool)
        .await
        .unwrap();
        let job = |project_id: Uuid| Job {
            id: Uuid::new_v4(),
            queue: "default".into(),
            kind: app_core::domain::jobs::GITHUB_REPO_VISIBILITY.into(),
            payload: serde_json::json!({ "project_id": project_id }),
            attempts: 1,
            max_attempts: 6,
            created_at: time::OffsetDateTime::now_utc(),
        };
        let ctx = JobContext {
            pool: pool.clone(),
            worker_id: "w-test".into(),
        };
        let row = |pool: PgPool| async move {
            sqlx::query_as::<_, (String, bool)>(
                "SELECT repo_visibility, repo_visibility_checked_at IS NOT NULL FROM projects WHERE id = $1",
            )
            .bind(project)
            .fetch_one(&pool)
            .await
            .unwrap()
        };

        // Public: stored, audited (unknown -> public), result reported.
        let server = fake_server(vec![advert(false)]);
        let handler = RepoVisibilityJob {
            checker: Arc::new(VisibilityChecker::local(&server.origin)),
        };
        let mut listener = sqlx::postgres::PgListener::connect(&url).await.unwrap();
        listener.listen(app_core::events::CHANNEL).await.unwrap();
        let out = handler.run(&ctx, &job(project)).await.unwrap().unwrap();
        assert_eq!(out["visibility"], "public");
        assert_eq!(row(pool.clone()).await, ("public".into(), true));
        let note = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let n = listener.recv().await.unwrap();
                let e = app_core::events::parse(n.payload()).unwrap();
                if e.project_id == Some(project) {
                    return e;
                }
            }
        })
        .await
        .expect("event published");
        assert_eq!(
            note.spec.name,
            stage2_events::PROJECT_REPO_VISIBILITY_UPDATED
        );
        let audits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action = $1 AND target_id = $2 \
             AND summary = '{\"before\": \"unknown\", \"after\": \"public\"}'::jsonb",
        )
        .bind(actions::PROJECT_REPO_VISIBILITY_CHANGE)
        .bind(project.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 1);

        // The repository turned private.
        let server = fake_server(vec![status(401, "")]);
        let handler = RepoVisibilityJob {
            checker: Arc::new(VisibilityChecker::local(&server.origin)),
        };
        let out = handler.run(&ctx, &job(project)).await.unwrap().unwrap();
        assert_eq!(out["visibility"], "private_or_missing");
        assert_eq!(row(pool.clone()).await, ("private_or_missing".into(), true));

        // GitHub unreachable: stored as unknown, and the attempt fails so the queue retries.
        let handler = RepoVisibilityJob {
            checker: Arc::new(VisibilityChecker::local("http://127.0.0.1:1")),
        };
        let err = handler.run(&ctx, &job(project)).await.unwrap_err();
        assert!(
            err.to_string().contains("GitHub could not be asked"),
            "{err:#}"
        );
        assert_eq!(row(pool.clone()).await.0, "unknown");

        // A result for a URL that is no longer the project's is never stored.
        let stale = projects::record_visibility(
            &mut pool.acquire().await.unwrap(),
            project,
            "https://github.com/acme/old-name",
            RepoVisibility::Public,
        )
        .await
        .unwrap();
        assert_eq!(stale, VisibilityRecorded::Stale);
        assert_eq!(row(pool.clone()).await.0, "unknown");

        // Benchmark projects and unknown ids have nothing to check.
        let out = handler
            .run(&ctx, &job(Uuid::new_v4()))
            .await
            .unwrap()
            .unwrap();
        assert!(out.get("skipped").is_some());
        sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
    }
}
