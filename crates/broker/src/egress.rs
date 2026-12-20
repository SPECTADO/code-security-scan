//! `css-egress` (`docs/design/stage2.md` § 7.5): the CONNECT-only allow-list proxy of the
//! sandbox install and build steps, and its control API for the broker.
//!
//! - Only `CONNECT host:443` with `Proxy-Authorization: Basic <registration>:<secret>`; any other
//!   method, port or form is refused.
//! - The registration (one per step, registered by the broker) names the allowed hosts and an
//!   expiry; an unknown, revoked or expired registration or a wrong secret is refused (407).
//! - The host must be a DNS name (never an IP literal in any notation) matching the allow-list;
//!   the proxy resolves it itself, refuses the connection if **any** answer is not a public
//!   unicast address (private, loopback, link-local, metadata, ...), and connects only to the
//!   checked addresses (no second lookup).
//! - Tunnels close when their registration is revoked or expires. Each tunnel is logged with
//!   registration, host, bytes and duration; never the secret.
//!
//! The control API (`PUT`/`DELETE /v1/sandboxes/{id}`, bearer token) is served on a separate
//! listener bound to the `egress_ctl` network address only.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::validate;

/// The only port a tunnel may reach.
pub const ALLOWED_PORT: u16 = 443;
/// Longest accepted request head.
pub const MAX_HEAD: usize = 8 * 1024;
/// Longest registration lifetime the control API accepts.
pub const MAX_LIFETIME_SECS: i64 = 4 * 3600;
/// Most hosts per registration.
pub const MAX_HOSTS: usize = 128;

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// `PUT /v1/sandboxes/{id}` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationRequest {
    /// Lowercase hex SHA-256 of the secret the sandbox presents.
    pub credential_hash: String,
    /// Allow-list: host names and `*.` patterns.
    pub hosts: Vec<String>,
    /// Unix seconds.
    pub expires_at: i64,
}

#[derive(Debug)]
struct Registration {
    hash: [u8; 32],
    hosts: Vec<String>,
    expires_at: i64,
    revoke: watch::Sender<bool>,
}

/// The registrations, keyed by id.
#[derive(Debug, Default)]
pub struct Registrations {
    map: Mutex<HashMap<String, Arc<Registration>>>,
}

/// Why a request is refused (the HTTP status sent back).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadRequest,
    MethodNotAllowed,
    ProxyAuthRequired,
    Forbidden,
    BadGateway,
    TooMany,
}

impl Refusal {
    fn status_line(self) -> &'static str {
        match self {
            Refusal::BadRequest => "400 Bad Request",
            Refusal::MethodNotAllowed => "405 Method Not Allowed",
            Refusal::ProxyAuthRequired => "407 Proxy Authentication Required",
            Refusal::Forbidden => "403 Forbidden",
            Refusal::BadGateway => "502 Bad Gateway",
            Refusal::TooMany => "503 Service Unavailable",
        }
    }

    fn response(self) -> String {
        let mut r = format!(
            "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n",
            self.status_line()
        );
        if self == Refusal::ProxyAuthRequired {
            r.push_str("Proxy-Authenticate: Basic realm=\"css-egress\"\r\n");
        }
        if self == Refusal::MethodNotAllowed {
            r.push_str("Allow: CONNECT\r\n");
        }
        r.push_str("\r\n");
        r
    }
}

/// A parsed CONNECT request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    /// Normalised host name.
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub secret: Option<String>,
}

/// Parses a request head (`...\r\n\r\n` excluded). Refuses everything but a CONNECT to a DNS
/// name on port 443.
pub fn parse_connect(head: &[u8]) -> Result<ConnectRequest, Refusal> {
    let text = std::str::from_utf8(head).map_err(|_| Refusal::BadRequest)?;
    let mut lines = text.split("\r\n");
    let first = lines.next().ok_or(Refusal::BadRequest)?;
    let mut parts = first.split(' ');
    let (method, target, version) = (
        parts.next().ok_or(Refusal::BadRequest)?,
        parts.next().ok_or(Refusal::BadRequest)?,
        parts.next().ok_or(Refusal::BadRequest)?,
    );
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Refusal::BadRequest);
    }
    if method != "CONNECT" {
        return Err(Refusal::MethodNotAllowed);
    }
    let (host, port) = target.rsplit_once(':').ok_or(Refusal::BadRequest)?;
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p: &u16| p.to_string() == port)
        .ok_or(Refusal::BadRequest)?;
    let host = validate::normalise_host(host);
    if !validate::is_hostname(&host) {
        // IP literals ("[::1]", "127.0.0.1", "2130706433"), userinfo, ports in the host, ...
        return Err(Refusal::Forbidden);
    }
    if port != ALLOWED_PORT {
        return Err(Refusal::Forbidden);
    }
    let mut user = None;
    let mut secret = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Refusal::BadRequest);
        };
        if name.eq_ignore_ascii_case("proxy-authorization") {
            let value = value.trim();
            let b64 = value
                .strip_prefix("Basic ")
                .or_else(|| value.strip_prefix("basic "))
                .ok_or(Refusal::ProxyAuthRequired)?;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| Refusal::ProxyAuthRequired)?;
            let raw = String::from_utf8(raw).map_err(|_| Refusal::ProxyAuthRequired)?;
            let (u, s) = raw.split_once(':').ok_or(Refusal::ProxyAuthRequired)?;
            user = Some(u.to_string());
            secret = Some(s.to_string());
        }
    }
    Ok(ConnectRequest {
        host,
        port,
        user,
        secret,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Registrations {
    /// Adds or replaces a registration (a replaced one is revoked).
    pub fn register(
        &self,
        id: &str,
        req: &RegistrationRequest,
        now: i64,
    ) -> Result<(), &'static str> {
        if !valid_id(id) {
            return Err("invalid id");
        }
        let hash: [u8; 32] = hex::decode(&req.credential_hash)
            .ok()
            .and_then(|h| h.try_into().ok())
            .filter(|_| req.credential_hash.bytes().all(|b| !b.is_ascii_uppercase()))
            .ok_or("credential_hash must be 64 lowercase hex digits")?;
        if req.hosts.len() > MAX_HOSTS || !req.hosts.iter().all(|h| validate::is_host_pattern(h)) {
            return Err("invalid hosts");
        }
        if req.expires_at <= now || req.expires_at > now + MAX_LIFETIME_SECS {
            return Err("expires_at out of range");
        }
        let (tx, _) = watch::channel(false);
        let reg = Arc::new(Registration {
            hash,
            hosts: req.hosts.clone(),
            expires_at: req.expires_at,
            revoke: tx,
        });
        if let Some(old) = self.map.lock().expect("lock").insert(id.to_string(), reg) {
            let _ = old.revoke.send(true);
        }
        Ok(())
    }

    /// Removes a registration and closes its tunnels.
    pub fn revoke(&self, id: &str) -> bool {
        match self.map.lock().expect("lock").remove(id) {
            Some(r) => {
                let _ = r.revoke.send(true);
                true
            }
            None => false,
        }
    }

    /// Drops expired registrations (their tunnels close on their own deadline).
    pub fn prune(&self, now: i64) -> usize {
        let mut m = self.map.lock().expect("lock");
        let before = m.len();
        m.retain(|_, r| {
            let keep = r.expires_at > now;
            if !keep {
                let _ = r.revoke.send(true);
            }
            keep
        });
        before - m.len()
    }

    pub fn len(&self) -> usize {
        self.map.lock().expect("lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Decides a CONNECT request: the registration exists, has not expired, the secret
    /// matches (constant time) and the host is allowed.
    fn authorise(
        &self,
        req: &ConnectRequest,
        now: i64,
    ) -> Result<(String, Arc<Registration>), Refusal> {
        let (Some(user), Some(secret)) = (&req.user, &req.secret) else {
            return Err(Refusal::ProxyAuthRequired);
        };
        let reg = self
            .map
            .lock()
            .expect("lock")
            .get(user)
            .cloned()
            .ok_or(Refusal::ProxyAuthRequired)?;
        let presented = sha2::Sha256::digest(secret.as_bytes());
        if !bool::from(presented.as_slice().ct_eq(&reg.hash)) {
            return Err(Refusal::ProxyAuthRequired);
        }
        if reg.expires_at <= now || *reg.revoke.borrow() {
            return Err(Refusal::ProxyAuthRequired);
        }
        if !reg
            .hosts
            .iter()
            .any(|p| validate::host_matches(p, &req.host))
        {
            return Err(Refusal::Forbidden);
        }
        Ok((user.clone(), reg))
    }
}

/// Name resolution (injectable for tests).
#[async_trait::async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

/// The system resolver.
#[derive(Debug, Default)]
pub struct SystemResolver;

#[async_trait::async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// Which resolved addresses may be reached. Production: public unicast only
/// (`net_policy::check_address`, no private networks); tests may widen it to loopback.
pub type AddressPolicy = fn(IpAddr) -> bool;

/// The production policy.
pub fn public_only(ip: IpAddr) -> bool {
    app_core::net_policy::check_address(ip, false, &[]).is_ok()
}

/// The proxy.
pub struct Egress {
    pub registrations: Registrations,
    resolver: Arc<dyn Resolver>,
    policy: AddressPolicy,
    connections: Semaphore,
    pub header_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Egress {
    pub fn new(resolver: Arc<dyn Resolver>, policy: AddressPolicy, max_connections: usize) -> Self {
        Self {
            registrations: Registrations::default(),
            resolver,
            policy,
            connections: Semaphore::new(max_connections),
            header_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
        }
    }

    /// Accepts proxy connections until the listener fails.
    pub async fn serve_proxy(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let this = self.clone();
            tokio::spawn(async move {
                this.handle(stream, peer).await;
            });
        }
    }

    /// Prunes expired registrations every `every`.
    pub async fn prune_loop(self: Arc<Self>, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            let n = self.registrations.prune(now_unix());
            if n > 0 {
                tracing::info!(expired = n, "egress registrations expired");
            }
        }
    }

    async fn handle(&self, mut stream: TcpStream, peer: SocketAddr) {
        let Ok(_permit) = self.connections.try_acquire() else {
            let _ = stream
                .write_all(Refusal::TooMany.response().as_bytes())
                .await;
            return;
        };
        let started = Instant::now();
        let (head, leftover) =
            match tokio::time::timeout(self.header_timeout, read_head(&mut stream)).await {
                Ok(Ok(h)) => h,
                _ => {
                    let _ = stream
                        .write_all(Refusal::BadRequest.response().as_bytes())
                        .await;
                    return;
                }
            };
        let req = match parse_connect(&head) {
            Ok(r) => r,
            Err(r) => return refuse(&mut stream, peer, r, "request", "", "").await,
        };
        let (id, reg) = match self.registrations.authorise(&req, now_unix()) {
            Ok(x) => x,
            Err(r) => {
                let reg = req.user.clone().unwrap_or_default();
                let reg: String = reg.chars().take(64).collect();
                return refuse(&mut stream, peer, r, "not allowed", &req.host, &reg).await;
            }
        };
        let addrs = match tokio::time::timeout(
            self.connect_timeout,
            self.resolver.resolve(&req.host, req.port),
        )
        .await
        {
            Ok(Ok(a)) if !a.is_empty() => a,
            _ => {
                return refuse(
                    &mut stream,
                    peer,
                    Refusal::BadGateway,
                    "resolution failed",
                    &req.host,
                    &id,
                )
                .await;
            }
        };
        if let Some(bad) = addrs.iter().find(|a| !(self.policy)(a.ip())) {
            let why = format!("address {} not allowed", bad.ip());
            return refuse(&mut stream, peer, Refusal::Forbidden, &why, &req.host, &id).await;
        }
        let mut upstream = None;
        for a in &addrs {
            if let Ok(Ok(s)) =
                tokio::time::timeout(self.connect_timeout, TcpStream::connect(a)).await
            {
                upstream = Some(s);
                break;
            }
        }
        let Some(mut upstream) = upstream else {
            return refuse(
                &mut stream,
                peer,
                Refusal::BadGateway,
                "connect failed",
                &req.host,
                &id,
            )
            .await;
        };
        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
            return;
        }
        let mut revoked = reg.revoke.subscribe();
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(reg.expires_at.saturating_sub(now_unix()).max(0) as u64);
        let outcome = tokio::select! {
            r = tokio::io::copy_bidirectional(&mut stream, &mut upstream) => match r {
                Ok((up, down)) => format!("closed up={up} down={down}"),
                Err(e) => format!("error {e}"),
            },
            _ = revoked.wait_for(|v| *v) => "revoked".to_string(),
            _ = tokio::time::sleep_until(deadline) => "expired".to_string(),
        };
        tracing::info!(
            registration = %id,
            host = %req.host,
            outcome = %outcome,
            duration_ms = started.elapsed().as_millis() as u64,
            "egress tunnel"
        );
    }

    /// The control API router (`PUT`/`DELETE /v1/sandboxes/{id}`, `GET /health`).
    pub fn control_router(self: Arc<Self>, token: String) -> Router {
        let state = CtlState {
            egress: self,
            token: Arc::new(token),
        };
        Router::new()
            .route("/v1/sandboxes/{id}", put(ctl_put).delete(ctl_delete))
            .route("/health", get(|| async { "ok" }))
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(state)
    }
}

async fn refuse(
    stream: &mut TcpStream,
    peer: SocketAddr,
    r: Refusal,
    why: &str,
    host: &str,
    reg: &str,
) {
    tracing::warn!(%peer, registration = reg, host, reason = why, "egress refused");
    let _ = stream.write_all(r.response().as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Reads up to the end of the request head; returns the head (without the blank line) and any
/// bytes already received after it.
async fn read_head(stream: &mut TcpStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf[i + 4..].to_vec();
            buf.truncate(i);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
}

#[derive(Clone)]
struct CtlState {
    egress: Arc<Egress>,
    token: Arc<String>,
}

fn authorised(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| crate::token_matches(t, token))
}

fn json_error(status: StatusCode, message: &str) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({ "error": status.as_u16(), "message": message })),
    )
        .into_response()
}

async fn ctl_put(
    State(st): State<CtlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<RegistrationRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    if !authorised(&headers, &st.token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorised");
    }
    let Ok(Json(req)) = body else {
        return json_error(StatusCode::BAD_REQUEST, "invalid body");
    };
    match st.egress.registrations.register(&id, &req, now_unix()) {
        Ok(()) => {
            tracing::info!(registration = %id, hosts = req.hosts.len(), "egress registration");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(m) => json_error(StatusCode::BAD_REQUEST, m),
    }
}

async fn ctl_delete(
    State(st): State<CtlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    if !authorised(&headers, &st.token) {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorised");
    }
    if st.egress.registrations.revoke(&id) {
        tracing::info!(registration = %id, "egress registration revoked");
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(user: &str, secret: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
    }

    fn head(target: &str, auth: Option<&str>) -> Vec<u8> {
        let mut h = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}");
        if let Some(a) = auth {
            h.push_str(&format!("\r\nProxy-Authorization: Basic {a}"));
        }
        h.into_bytes()
    }

    #[test]
    fn only_connect_to_dns_names_on_443_is_parsed() {
        let r = parse_connect(&head(
            "Registry.NPMJS.org.:443",
            Some(&basic("r1", "s:e:c")),
        ))
        .unwrap();
        assert_eq!(r.host, "registry.npmjs.org");
        assert_eq!(r.port, 443);
        assert_eq!(
            (r.user.as_deref(), r.secret.as_deref()),
            (Some("r1"), Some("s:e:c"))
        );
        let cases: &[(&[u8], Refusal)] = &[
            (
                b"GET http://registry.npmjs.org/ HTTP/1.1",
                Refusal::MethodNotAllowed,
            ),
            (b"POST / HTTP/1.1", Refusal::MethodNotAllowed),
            (
                b"CONNECT registry.npmjs.org:80 HTTP/1.1",
                Refusal::Forbidden,
            ),
            (
                b"CONNECT registry.npmjs.org:22 HTTP/1.1",
                Refusal::Forbidden,
            ),
            (
                b"CONNECT registry.npmjs.org:0443 HTTP/1.1",
                Refusal::BadRequest,
            ),
            (b"CONNECT registry.npmjs.org HTTP/1.1", Refusal::BadRequest),
            (b"CONNECT 127.0.0.1:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT 10.0.0.5:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT 169.254.169.254:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT [::1]:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT [fd00:ec2::254]:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT 2130706433:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT 0x7f.1:443 HTTP/1.1", Refusal::Forbidden),
            (b"CONNECT localhost:443 HTTP/1.1", Refusal::Forbidden),
            (
                b"CONNECT user@registry.npmjs.org:443 HTTP/1.1",
                Refusal::Forbidden,
            ),
            (
                b"CONNECT registry.npmjs.org:443 HTTP/2.0",
                Refusal::BadRequest,
            ),
            (
                b"CONNECT  registry.npmjs.org:443 HTTP/1.1",
                Refusal::BadRequest,
            ),
            (
                b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nbroken header",
                Refusal::BadRequest,
            ),
            (
                b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nProxy-Authorization: Bearer x",
                Refusal::ProxyAuthRequired,
            ),
            (
                b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nProxy-Authorization: Basic !!",
                Refusal::ProxyAuthRequired,
            ),
            (b"\xff\xfe", Refusal::BadRequest),
        ];
        for (h, expect) in cases {
            assert_eq!(
                parse_connect(h),
                Err(*expect),
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }

    fn hash(s: &str) -> String {
        hex::encode(sha2::Sha256::digest(s.as_bytes()))
    }

    fn req(host: &str, user: Option<&str>, secret: Option<&str>) -> ConnectRequest {
        ConnectRequest {
            host: host.into(),
            port: 443,
            user: user.map(Into::into),
            secret: secret.map(Into::into),
        }
    }

    #[test]
    fn registrations_decide_credentials_hosts_and_expiry() {
        let r = Registrations::default();
        let now = 1_000_000;
        let reg = RegistrationRequest {
            credential_hash: hash("secret"),
            hosts: vec!["registry.npmjs.org".into(), "*.example.com".into()],
            expires_at: now + 60,
        };
        r.register("step1", &reg, now).unwrap();
        assert!(
            r.authorise(
                &req("registry.npmjs.org", Some("step1"), Some("secret")),
                now
            )
            .is_ok()
        );
        assert!(
            r.authorise(&req("a.example.com", Some("step1"), Some("secret")), now)
                .is_ok()
        );
        let deny = |h: &str, u: Option<&str>, s: Option<&str>, t: i64| {
            r.authorise(&req(h, u, s), t).unwrap_err()
        };
        assert_eq!(
            deny("example.com", Some("step1"), Some("secret"), now),
            Refusal::Forbidden
        );
        assert_eq!(
            deny("evil.org", Some("step1"), Some("secret"), now),
            Refusal::Forbidden
        );
        assert_eq!(
            deny("registry.npmjs.org", Some("step1"), Some("wrong"), now),
            Refusal::ProxyAuthRequired
        );
        assert_eq!(
            deny("registry.npmjs.org", Some("step2"), Some("secret"), now),
            Refusal::ProxyAuthRequired
        );
        assert_eq!(
            deny("registry.npmjs.org", None, None, now),
            Refusal::ProxyAuthRequired
        );
        assert_eq!(
            deny(
                "registry.npmjs.org",
                Some("step1"),
                Some("secret"),
                now + 60
            ),
            Refusal::ProxyAuthRequired,
            "expired"
        );
        assert!(r.revoke("step1"));
        assert_eq!(
            deny("registry.npmjs.org", Some("step1"), Some("secret"), now),
            Refusal::ProxyAuthRequired,
            "revoked"
        );
        // Registration input is validated.
        for (id, bad) in [
            (
                "step1",
                RegistrationRequest {
                    credential_hash: "abc".into(),
                    ..reg.clone()
                },
            ),
            (
                "step1",
                RegistrationRequest {
                    credential_hash: hash("x").to_uppercase(),
                    ..reg.clone()
                },
            ),
            (
                "step1",
                RegistrationRequest {
                    hosts: vec!["10.0.0.1".into()],
                    ..reg.clone()
                },
            ),
            (
                "step1",
                RegistrationRequest {
                    hosts: vec!["*".into()],
                    ..reg.clone()
                },
            ),
            (
                "step1",
                RegistrationRequest {
                    expires_at: now,
                    ..reg.clone()
                },
            ),
            (
                "step1",
                RegistrationRequest {
                    expires_at: now + MAX_LIFETIME_SECS + 1,
                    ..reg.clone()
                },
            ),
            ("bad id!", reg.clone()),
            ("", reg.clone()),
        ] {
            assert!(r.register(id, &bad, now).is_err(), "{id} {bad:?}");
        }
        r.register("a", &reg, now).unwrap();
        r.register(
            "b",
            &RegistrationRequest {
                expires_at: now + 10,
                ..reg.clone()
            },
            now,
        )
        .unwrap();
        assert_eq!(r.prune(now + 10), 1);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn the_production_policy_refuses_non_public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.17.0.2",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fd00:ec2::254",
            "fc00::1",
            "fe80::1",
            "0.0.0.0",
            "::ffff:127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(!public_only(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["104.16.1.1", "2606:4700::1111"] {
            assert!(public_only(ip.parse().unwrap()), "{ip}");
        }
    }
}
