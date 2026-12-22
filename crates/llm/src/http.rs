//! Outbound HTTP for connectors under the SSRF policy of § 4.8.
//!
//! - Every address a host name resolves to is checked with [`app_core::net_policy::check_address`]
//!   inside the DNS resolver handed to the HTTP client, and the connection goes to exactly those
//!   checked addresses: there is no second lookup, so DNS rebinding cannot swap the target after
//!   the check. One refused address refuses the whole name.
//! - A host that is an IP literal is never given to a resolver (the connector skips resolution),
//!   so it is checked here before every request.
//! - Redirects are never followed, no proxy is used, response bodies are capped.
//! - The deployment's own service addresses ([`StackAddresses`]) are always refused.
//! - With `LLM_LOCALHOST_IS_DOCKER_HOST` on (ADR 0056), a loopback host (`localhost`,
//!   `127.0.0.1`, `[::1]`) is dialled at [`DOCKER_HOST_NAME`] instead ([`dial_target`]); the name
//!   goes through the same checked resolver, so the policy applies to the address really dialled.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use app_core::net_policy::{self, AddressRefused};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use url::Url;

/// Response bodies above this size are refused (§ 4.2).
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The name of the machine that runs Docker, as seen from a container (Docker Desktop provides
/// it; `docker-compose.yml` maps it to `host-gateway` for the worker on Linux; ADR 0056).
pub const DOCKER_HOST_NAME: &str = "host.docker.internal";

/// `LLM_LOCALHOST_IS_DOCKER_HOST` of this process (ADR 0056), read once. The worker reads it at
/// start as well and refuses an invalid value there; here an invalid value counts as off.
pub fn localhost_is_docker_host() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| app_core::config::llm_localhost_is_docker_host().unwrap_or(false))
}

/// Where a request for `url` is really sent (ADR 0056). `None`: to `url` itself. With the
/// setting on and a loopback host (`localhost`, `127.0.0.1`, `[::1]`), `url` with the host
/// replaced by [`DOCKER_HOST_NAME`] (scheme, port, path kept) and the `Host` header the admin's
/// URL would have sent (`localhost:11434`; a local server may accept only a loopback `Host`, as
/// Ollama does while it listens on loopback). Any other host, or the setting off: `None`.
pub fn dial_target(url: &Url, localhost_is_docker_host: bool) -> Option<(Url, HeaderValue)> {
    if !localhost_is_docker_host {
        return None;
    }
    let loopback = match url.host()? {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(v4) => v4 == Ipv4Addr::LOCALHOST,
        url::Host::Ipv6(v6) => v6 == Ipv6Addr::LOCALHOST,
    };
    if !loopback {
        return None;
    }
    let host = url.host_str()?;
    let header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let header = HeaderValue::from_str(&header).ok()?;
    let mut dial = url.clone();
    dial.set_host(Some(DOCKER_HOST_NAME)).ok()?;
    Some((dial, header))
}

/// The addresses of the deployment's own services (postgres, scan-broker, css-egress, api),
/// resolved by the worker at start and refreshed every few minutes. Shared by every connector,
/// so a refresh applies to clients already built.
#[derive(Debug, Clone, Default)]
pub struct StackAddresses(Arc<RwLock<Vec<IpAddr>>>);

impl StackAddresses {
    pub fn new(addresses: Vec<IpAddr>) -> Self {
        Self(Arc::new(RwLock::new(addresses)))
    }

    /// Replaces the list (the worker's periodic re-resolution).
    pub fn set(&self, addresses: Vec<IpAddr>) {
        let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
        *guard = addresses;
    }

    pub fn snapshot(&self) -> Vec<IpAddr> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Name resolution used by the policy resolver; replaceable in tests (a name that resolves to a
/// chosen address, a name whose answer changes between lookups).
pub trait Lookup: Send + Sync {
    fn lookup(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;
}

/// The system resolver (`getaddrinfo` through tokio).
#[derive(Debug, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
        let host = host.to_owned();
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

/// The policy refused an address; found again in the client error's source chain.
#[derive(Debug, Clone, thiserror::Error)]
#[error("refused by the outbound network policy: {0}")]
pub struct PolicyRefused(pub String);

fn check_all(
    host: &str,
    addrs: &[IpAddr],
    allow_private: bool,
    stack: &[IpAddr],
) -> Result<(), PolicyRefused> {
    if addrs.is_empty() {
        return Err(PolicyRefused(format!("{host} resolved to no address")));
    }
    for ip in addrs {
        if let Err(e) = net_policy::check_address(*ip, allow_private, stack) {
            let why = match e {
                AddressRefused::OwnService => "an address of this deployment's own services".into(),
                AddressRefused::Class(c) => format!("a {c:?} address"),
            };
            return Err(PolicyRefused(format!("{host} resolves to {why}")));
        }
    }
    Ok(())
}

struct PolicyResolver {
    lookup: Arc<dyn Lookup>,
    allow_private: bool,
    stack: StackAddresses,
}

impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let lookup = self.lookup.clone();
        let allow_private = self.allow_private;
        let stack = self.stack.clone();
        Box::pin(async move {
            let addrs = lookup.lookup(&host).await?;
            check_all(&host, &addrs, allow_private, &stack.snapshot())?;
            let out: reqwest::dns::Addrs =
                Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(out)
        })
    }
}

/// Transport settings of one connector.
#[derive(Debug, Clone)]
pub struct HttpSettings {
    pub allow_private_network: bool,
    /// Dial loopback hosts at [`DOCKER_HOST_NAME`] ([`dial_target`], ADR 0056).
    pub localhost_is_docker_host: bool,
    pub timeout: Duration,
    pub max_body_bytes: usize,
}

/// A failed exchange, classified for the retry rules of § 4.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The network policy refused the target.
    Blocked(String),
    Timeout,
    /// Connection failed (refused, reset, TLS, DNS failure).
    Connect(String),
    TooLarge,
    Other(String),
}

/// A received response (any status).
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    /// How long the provider asked to wait ([`retry_after`]): `retry-after-ms`, else
    /// `Retry-After` in seconds or as an HTTP date.
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// HTTP client bound to one connector's policy.
pub struct HttpTransport {
    client: reqwest::Client,
    allow_private: bool,
    localhost_is_docker_host: bool,
    stack: StackAddresses,
    max_body: usize,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport")
            .field("allow_private", &self.allow_private)
            .field("localhost_is_docker_host", &self.localhost_is_docker_host)
            .finish_non_exhaustive()
    }
}

fn tls_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // ring is the provider already used across the workspace (crates/api, crates/worker); its
    // deprecation note concerns post-quantum key exchange only.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

impl HttpTransport {
    pub fn new(
        settings: &HttpSettings,
        stack: StackAddresses,
        lookup: Arc<dyn Lookup>,
    ) -> Result<Self, TransportError> {
        let resolver = PolicyResolver {
            lookup,
            allow_private: settings.allow_private_network,
            stack: stack.clone(),
        };
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(settings.timeout)
            .connect_timeout(settings.timeout.min(Duration::from_secs(15)))
            .dns_resolver(resolver)
            .tls_backend_preconfigured(tls_config())
            .user_agent("code-security-scan")
            .build()
            .map_err(|e| TransportError::Other(format!("http client: {}", e.without_url())))?;
        Ok(Self {
            client,
            allow_private: settings.allow_private_network,
            localhost_is_docker_host: settings.localhost_is_docker_host,
            stack,
            max_body: settings.max_body_bytes,
        })
    }

    /// Checks a literal IP host (resolved names are checked by the resolver).
    fn precheck(&self, url: &Url) -> Result<(), TransportError> {
        match url.host() {
            Some(url::Host::Ipv4(v4)) => check_all(
                &v4.to_string(),
                &[IpAddr::V4(v4)],
                self.allow_private,
                &self.stack.snapshot(),
            )
            .map_err(|e| TransportError::Blocked(e.to_string())),
            Some(url::Host::Ipv6(v6)) => check_all(
                &v6.to_string(),
                &[IpAddr::V6(v6)],
                self.allow_private,
                &self.stack.snapshot(),
            )
            .map_err(|e| TransportError::Blocked(e.to_string())),
            Some(url::Host::Domain(_)) => Ok(()),
            None => Err(TransportError::Blocked("URL without a host".into())),
        }
    }

    /// The URL a request for `url` is sent to and the headers it carries: the one place where
    /// the loopback routing of ADR 0056 happens, for every request of every connector (connection
    /// test, model listing, evaluation, scans). A loopback host needs the private-network opt-in
    /// whether it is routed or not; the routed name is resolved and checked like any other.
    fn target(
        &self,
        url: &Url,
        mut headers: HeaderMap,
    ) -> Result<(Url, HeaderMap), TransportError> {
        let Some((dial, host)) = dial_target(url, self.localhost_is_docker_host) else {
            self.precheck(url)?;
            return Ok((url.clone(), headers));
        };
        if !self.allow_private {
            return Err(TransportError::Blocked(
                "a loopback address needs the connector's private-network opt-in".into(),
            ));
        }
        self.precheck(&dial)?;
        headers.insert(reqwest::header::HOST, host);
        Ok((dial, headers))
    }

    pub async fn post_json(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: &Value,
    ) -> Result<Reply, TransportError> {
        let (url, mut headers) = self.target(url, headers)?;
        let bytes = serde_json::to_vec(body).map_err(|e| TransportError::Other(e.to_string()))?;
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let req = self.client.post(url).headers(headers).body(bytes);
        self.send(req).await
    }

    pub async fn get(&self, url: &Url, headers: HeaderMap) -> Result<Reply, TransportError> {
        let (url, headers) = self.target(url, headers)?;
        self.send(self.client.get(url).headers(headers)).await
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Reply, TransportError> {
        let mut resp = req.send().await.map_err(classify)?;
        let status = resp.status().as_u16();
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let retry_after = retry_after(
            header("retry-after-ms").as_deref(),
            header("retry-after").as_deref(),
            time::OffsetDateTime::now_utc(),
        );
        if resp
            .content_length()
            .is_some_and(|n| n > self.max_body as u64)
        {
            return Err(TransportError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(classify)? {
            if body.len() + chunk.len() > self.max_body {
                return Err(TransportError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            retry_after,
            body,
        })
    }
}

/// The wait a provider asked for (ADR 0055): `retry-after-ms` (milliseconds, sent by OpenAI and
/// gateways built on its SDK) first, else `Retry-After` as delay-seconds or as an HTTP date
/// (RFC 9110 § 10.2.3; a date in the past is no wait). An unreadable value is ignored.
pub fn retry_after(
    ms: Option<&str>,
    header: Option<&str>,
    now: time::OffsetDateTime,
) -> Option<Duration> {
    if let Some(ms) = ms.and_then(|v| v.trim().parse::<f64>().ok())
        && ms.is_finite()
        && ms >= 0.0
    {
        return Some(Duration::from_millis(ms.min(u64::MAX as f64) as u64));
    }
    let v = header?.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = time::OffsetDateTime::parse(v, &time::format_description::well_known::Rfc2822).ok()?;
    let wait = at - now;
    Some(if wait.is_negative() {
        Duration::ZERO
    } else {
        wait.unsigned_abs()
    })
}

/// A header carrying a secret: marked sensitive so no debug output of the request prints it.
pub fn secret_header(name: &'static str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    let mut v = HeaderValue::from_str(value).ok()?;
    v.set_sensitive(true);
    Some((HeaderName::from_static(name), v))
}

fn classify(e: reqwest::Error) -> TransportError {
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
    while let Some(s) = src {
        if let Some(p) = s.downcast_ref::<PolicyRefused>() {
            return TransportError::Blocked(p.to_string());
        }
        src = s.source();
    }
    if e.is_timeout() {
        TransportError::Timeout
    } else if e.is_connect() {
        TransportError::Connect("connection failed".into())
    } else if e.is_body() || e.is_decode() {
        TransportError::Connect("response body interrupted".into())
    } else if e.is_request() {
        TransportError::Connect("request failed".into())
    } else {
        TransportError::Other("http error".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_reads_every_form() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_445_412_480).unwrap(); // 2015-10-21 07:28:00 UTC
        assert_eq!(
            retry_after(None, Some("7"), now),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            retry_after(Some("1500"), Some("7"), now),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            retry_after(None, Some("Wed, 21 Oct 2015 07:29:00 GMT"), now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            retry_after(None, Some("Wed, 21 Oct 2015 07:27:00 GMT"), now),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after(None, Some("soon"), now), None);
        assert_eq!(retry_after(Some("x"), None, now), None);
        assert_eq!(retry_after(None, None, now), None);
    }

    fn dial(url: &str, on: bool) -> Option<(String, String)> {
        dial_target(&Url::parse(url).unwrap(), on)
            .map(|(u, h)| (u.to_string(), h.to_str().unwrap().to_owned()))
    }

    #[test]
    fn loopback_hosts_are_dialled_at_the_docker_host_only_when_on() {
        for (url, dialled, host) in [
            (
                "http://localhost:11434/api/chat",
                "http://host.docker.internal:11434/api/chat",
                "localhost:11434",
            ),
            (
                "http://LOCALHOST:11434",
                "http://host.docker.internal:11434/",
                "localhost:11434",
            ),
            (
                "http://127.0.0.1:8080/v1/models",
                "http://host.docker.internal:8080/v1/models",
                "127.0.0.1:8080",
            ),
            (
                "http://[::1]:1234/v1",
                "http://host.docker.internal:1234/v1",
                "[::1]:1234",
            ),
            // default ports: none in the dialled URL or the Host header, as reqwest would send
            (
                "http://localhost/v1",
                "http://host.docker.internal/v1",
                "localhost",
            ),
            (
                "https://127.0.0.1/v1",
                "https://host.docker.internal/v1",
                "127.0.0.1",
            ),
        ] {
            assert_eq!(
                dial(url, true),
                Some((dialled.to_owned(), host.to_owned())),
                "{url}"
            );
            assert_eq!(dial(url, false), None, "off: {url}");
        }
    }

    #[test]
    fn other_hosts_are_never_routed() {
        for url in [
            "https://api.openai.com/v1",
            "http://ollama:11434",
            "http://127.0.0.2:11434",
            "http://10.0.0.5:11434",
            "http://[::2]:11434",
            "http://[::ffff:127.0.0.1]:11434",
            "http://localhost.example.com:11434",
            "http://my-localhost:11434",
            "http://host.docker.internal:11434",
        ] {
            assert_eq!(dial(url, true), None, "{url}");
        }
    }

    fn transport(allow_private: bool, on: bool, stack: Vec<IpAddr>) -> HttpTransport {
        HttpTransport::new(
            &HttpSettings {
                allow_private_network: allow_private,
                localhost_is_docker_host: on,
                timeout: Duration::from_secs(1),
                max_body_bytes: MAX_BODY_BYTES,
            },
            StackAddresses::new(stack),
            Arc::new(SystemLookup),
        )
        .unwrap()
    }

    #[test]
    fn routing_keeps_the_policy() {
        let url = Url::parse("http://localhost:11434/api/tags").unwrap();
        // Without the private-network opt-in a routed loopback host is refused, as it is unrouted.
        assert!(matches!(
            transport(false, true, vec![]).target(&url, HeaderMap::new()),
            Err(TransportError::Blocked(_))
        ));
        // With it: the request goes to the Docker host name (checked by the resolver at
        // connect time) and keeps the admin's Host header.
        let (dial, headers) = transport(true, true, vec![])
            .target(&url, HeaderMap::new())
            .unwrap();
        assert_eq!(dial.as_str(), "http://host.docker.internal:11434/api/tags");
        assert_eq!(headers[reqwest::header::HOST], "localhost:11434");
        // Off: unchanged, and a loopback literal still meets the literal check.
        let (dial, headers) = transport(true, false, vec![])
            .target(&url, HeaderMap::new())
            .unwrap();
        assert_eq!(dial, url);
        assert!(headers.get(reqwest::header::HOST).is_none());
        let lo = Url::parse("http://127.0.0.1:11434").unwrap();
        let own = vec!["127.0.0.1".parse().unwrap()];
        assert!(matches!(
            transport(true, false, own).target(&lo, HeaderMap::new()),
            Err(TransportError::Blocked(_))
        ));
    }

    #[test]
    fn any_refused_address_refuses_the_name() {
        let pub_ip: IpAddr = "93.184.215.14".parse().unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(check_all("x", &[pub_ip], false, &[]).is_ok());
        assert!(check_all("x", &[pub_ip, lo], false, &[]).is_err());
        assert!(check_all("x", &[], true, &[]).is_err());
        assert!(check_all("x", &[lo], true, &[lo]).is_err());
    }
}
