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

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use app_core::net_policy::{self, AddressRefused};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use url::Url;

/// Response bodies above this size are refused (§ 4.2).
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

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
    stack: StackAddresses,
    max_body: usize,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport")
            .field("allow_private", &self.allow_private)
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

    pub async fn post_json(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: &Value,
    ) -> Result<Reply, TransportError> {
        self.precheck(url)?;
        let bytes = serde_json::to_vec(body).map_err(|e| TransportError::Other(e.to_string()))?;
        let mut headers = headers;
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let req = self.client.post(url.clone()).headers(headers).body(bytes);
        self.send(req).await
    }

    pub async fn get(&self, url: &Url, headers: HeaderMap) -> Result<Reply, TransportError> {
        self.precheck(url)?;
        self.send(self.client.get(url.clone()).headers(headers))
            .await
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
