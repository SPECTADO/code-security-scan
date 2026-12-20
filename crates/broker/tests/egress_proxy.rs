//! css-egress over real TCP: CONNECT allow-list, credentials, expiry, revocation, DNS answers
//! in private ranges, and the control API (`docs/design/stage2.md` § 7.5).

#![allow(clippy::type_complexity)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use broker::egress::{Egress, RegistrationRequest, Resolver, public_only};
use sha2::Digest as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Maps host names to fixed answers (the upstream echo server, or private addresses).
struct FakeResolver(HashMap<String, Vec<SocketAddr>>);

#[async_trait::async_trait]
impl Resolver for FakeResolver {
    async fn resolve(&self, host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.0
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"))
    }
}

fn loopback_ok(ip: IpAddr) -> bool {
    ip.is_loopback() || public_only(ip)
}

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

struct Setup {
    egress: Arc<Egress>,
    proxy: SocketAddr,
}

async fn setup(policy: broker::egress::AddressPolicy) -> Setup {
    let echo = echo_server().await;
    let mut m = HashMap::new();
    m.insert("allowed.example.com".to_string(), vec![echo]);
    m.insert("other.example.com".to_string(), vec![echo]);
    m.insert(
        "internal.example.com".to_string(),
        vec!["10.0.0.7:443".parse().unwrap()],
    );
    m.insert(
        "metadata.example.com".to_string(),
        vec!["169.254.169.254:443".parse().unwrap()],
    );
    m.insert(
        "mixed.example.com".to_string(),
        vec![
            "104.16.1.1:443".parse().unwrap(),
            "192.168.1.1:443".parse().unwrap(),
        ],
    );
    m.insert(
        "v6local.example.com".to_string(),
        vec!["[fd00::1]:443".parse().unwrap()],
    );
    let egress = Arc::new(Egress::new(Arc::new(FakeResolver(m)), policy, 16));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = l.local_addr().unwrap();
    tokio::spawn(egress.clone().serve_proxy(l));
    Setup { egress, proxy }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn register(e: &Egress, id: &str, secret: &str, hosts: &[&str], ttl: i64) {
    e.registrations
        .register(
            id,
            &RegistrationRequest {
                credential_hash: hex::encode(sha2::Sha256::digest(secret.as_bytes())),
                hosts: hosts.iter().map(|h| h.to_string()).collect(),
                expires_at: now() + ttl,
            },
            now(),
        )
        .unwrap();
}

async fn connect(
    proxy: SocketAddr,
    target: &str,
    cred: Option<(&str, &str)>,
    extra: &[u8],
) -> (String, TcpStream) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((u, p)) = cred {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {b}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(extra);
    s.write_all(&bytes).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await {
            Ok(Ok(1)) => head.push(b[0]),
            _ => break,
        }
    }
    let status = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    (status, s)
}

async fn roundtrip(s: &mut TcpStream, data: &[u8]) -> Vec<u8> {
    s.write_all(data).await.unwrap();
    let mut out = vec![0u8; data.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}

#[tokio::test]
async fn allowed_host_is_tunnelled_including_pipelined_bytes() {
    let st = setup(loopback_ok).await;
    register(&st.egress, "step1", "s3cret", &["allowed.example.com"], 60);
    let (status, mut s) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("step1", "s3cret")),
        b"early",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let mut early = [0u8; 5];
    s.read_exact(&mut early).await.unwrap();
    assert_eq!(
        &early, b"early",
        "bytes sent with the CONNECT reach the upstream"
    );
    assert_eq!(roundtrip(&mut s, b"hello").await, b"hello");
}

#[tokio::test]
async fn refusals_cover_credentials_hosts_ports_and_methods() {
    let st = setup(loopback_ok).await;
    register(&st.egress, "step1", "s3cret", &["allowed.example.com"], 60);
    let cases: &[(&str, Option<(&str, &str)>, &str)] = &[
        ("allowed.example.com:443", None, "407"),
        ("allowed.example.com:443", Some(("step1", "wrong")), "407"),
        (
            "allowed.example.com:443",
            Some(("unknown", "s3cret")),
            "407",
        ),
        ("other.example.com:443", Some(("step1", "s3cret")), "403"),
        ("allowed.example.com:80", Some(("step1", "s3cret")), "403"),
        ("allowed.example.com:22", Some(("step1", "s3cret")), "403"),
        ("127.0.0.1:443", Some(("step1", "s3cret")), "403"),
        ("[::1]:443", Some(("step1", "s3cret")), "403"),
        ("169.254.169.254:443", Some(("step1", "s3cret")), "403"),
        ("2130706433:443", Some(("step1", "s3cret")), "403"),
    ];
    for (target, cred, code) in cases {
        let (status, _) = connect(st.proxy, target, *cred, b"").await;
        assert!(
            status.starts_with(&format!("HTTP/1.1 {code}")),
            "{target} {cred:?}: {status}"
        );
    }
    let mut s = TcpStream::connect(st.proxy).await.unwrap();
    s.write_all(b"GET http://allowed.example.com/ HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 405"), "{out}");
}

#[tokio::test]
async fn private_dns_answers_are_refused() {
    let st = setup(public_only).await;
    register(&st.egress, "step1", "s3cret", &["*.example.com"], 60);
    for host in [
        "internal.example.com",
        "metadata.example.com",
        "mixed.example.com",
        "v6local.example.com",
        "allowed.example.com",
    ] {
        // allowed.example.com resolves to the loopback echo server: refused by the
        // production policy as well.
        let (status, _) = connect(
            st.proxy,
            &format!("{host}:443"),
            Some(("step1", "s3cret")),
            b"",
        )
        .await;
        assert!(status.starts_with("HTTP/1.1 403"), "{host}: {status}");
    }
    let (status, _) = connect(
        st.proxy,
        "unknown.example.com:443",
        Some(("step1", "s3cret")),
        b"",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 502"), "{status}");
}

#[tokio::test]
async fn expired_and_revoked_credentials_are_refused_and_tunnels_close() {
    let st = setup(loopback_ok).await;
    register(&st.egress, "short", "s3cret", &["allowed.example.com"], 1);
    register(&st.egress, "long", "s3cret", &["allowed.example.com"], 60);
    let (status, mut open) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("long", "s3cret")),
        b"",
    )
    .await;
    assert!(status.contains("200"));
    assert_eq!(roundtrip(&mut open, b"x").await, b"x");
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (status, _) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("short", "s3cret")),
        b"",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 407"), "expired: {status}");
    // Revoking closes the open tunnel.
    assert!(st.egress.registrations.revoke("long"));
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), open.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "tunnel closed after revocation");
    let (status, _) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("long", "s3cret")),
        b"",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 407"), "revoked: {status}");
}

#[tokio::test]
async fn control_api_requires_the_token() {
    let st = setup(loopback_ok).await;
    let token = "t".repeat(40);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctl = l.local_addr().unwrap();
    let router = st.egress.clone().control_router(token.clone());
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let ep = broker::http::Endpoint::parse(&format!("http://{ctl}")).unwrap();
    let body = serde_json::json!({
        "credential_hash": hex::encode(sha2::Sha256::digest(b"pw")),
        "hosts": ["allowed.example.com"],
        "expires_at": now() + 60,
    });
    let put = |auth: Option<String>, body: serde_json::Value| {
        let ep = ep.clone();
        async move {
            let mut h = vec![("content-type", "application/json".to_string())];
            if let Some(a) = auth {
                h.push(("authorization", a));
            }
            let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
            ep.send(
                hyper::Method::PUT,
                "/v1/sandboxes/reg-1",
                &h,
                broker::http::json(&body),
                None,
            )
            .await
            .unwrap()
            .status()
            .as_u16()
        }
    };
    assert_eq!(put(None, body.clone()).await, 401);
    assert_eq!(put(Some("Bearer wrong".into()), body.clone()).await, 401);
    let mut bad = body.clone();
    bad["hosts"] = serde_json::json!(["10.0.0.1"]);
    assert_eq!(put(Some(format!("Bearer {token}")), bad).await, 400);
    let mut extra = body.clone();
    extra["allow_private"] = serde_json::json!(true);
    assert_eq!(
        put(Some(format!("Bearer {token}")), extra).await,
        400,
        "unknown fields are refused"
    );
    assert_eq!(put(Some(format!("Bearer {token}")), body).await, 204);
    let (status, _) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("reg-1", "pw")),
        b"",
    )
    .await;
    assert!(status.contains("200"), "{status}");
    let auth = format!("Bearer {token}");
    let del = ep
        .send(
            hyper::Method::DELETE,
            "/v1/sandboxes/reg-1",
            &[("authorization", auth.as_str())],
            broker::http::empty(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);
    let (status, _) = connect(
        st.proxy,
        "allowed.example.com:443",
        Some(("reg-1", "pw")),
        b"",
    )
    .await;
    assert!(status.starts_with("HTTP/1.1 407"), "{status}");
    let health = ep
        .send(
            hyper::Method::GET,
            "/health",
            &[],
            broker::http::empty(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 200);
}
