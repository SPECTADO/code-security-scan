//! SSRF policy at connection time (§ 4.8): private, loopback, metadata and IPv6 addresses are
//! refused unless the connector allows private networks; the deployment's own service
//! addresses are refused even then; the connection goes to the address that was checked (no
//! DNS rebinding); redirects are not followed; bodies are capped.

mod common;

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_types::llm::{AgentGroup, LlmConnectorKind};
use common::*;
use llm::{ApiKey, CallContext, ConnectorHandle, LlmError, Lookup, StackAddresses};
use serde_json::json;
use tokio_util::sync::CancellationToken;

/// Answers each lookup with the next list (the last repeats) and counts lookups.
struct ScriptedDns {
    answers: Mutex<Vec<Vec<IpAddr>>>,
    count: AtomicUsize,
}

impl ScriptedDns {
    fn new(answers: Vec<Vec<&str>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(
                answers
                    .into_iter()
                    .map(|a| a.into_iter().map(|s| s.parse().unwrap()).collect())
                    .collect(),
            ),
            count: AtomicUsize::new(0),
        })
    }
}

impl Lookup for ScriptedDns {
    fn lookup(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
        let i = self.count.fetch_add(1, Ordering::SeqCst);
        let a = self.answers.lock().unwrap();
        let v = a[i.min(a.len() - 1)].clone();
        Box::pin(async move { Ok(v) })
    }
}

fn cx() -> CallContext {
    CallContext {
        scan_id: None,
        task_id: None,
        group: AgentGroup::Critic,
        cancel: CancellationToken::new(),
        repair: false,
    }
}

fn ok_body() -> serde_json::Value {
    json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "hi"}}]})
}

async fn call(h: &ConnectorHandle) -> Result<llm::ChatResponse, LlmError> {
    h.chat_model("m", caps(true))
        .unwrap()
        .complete(&request(None), &cx())
        .await
}

fn build(
    base: &str,
    allow_private: bool,
    stack: Vec<&str>,
    dns: Option<Arc<ScriptedDns>>,
) -> Result<ConnectorHandle, LlmError> {
    let mut cfg = config(LlmConnectorKind::OpenaiCompat, base);
    cfg.allow_private_network = allow_private;
    cfg.timeout = Duration::from_secs(3);
    let stack = StackAddresses::new(stack.into_iter().map(|s| s.parse().unwrap()).collect());
    match dns {
        Some(d) => ConnectorHandle::with_lookup(cfg, Some(ApiKey::new(KEY)), stack, d),
        None => ConnectorHandle::new(cfg, Some(ApiKey::new(KEY)), stack),
    }
}

#[tokio::test]
async fn literal_private_addresses_are_refused_without_connecting() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    // https so the base URL passes input validation without the private opt-in
    for host in [
        "127.0.0.1",
        "[::1]",
        "10.0.0.8",
        "192.168.1.10",
        "169.254.169.254",
        "[fd00:ec2::254]",
        "[::ffff:127.0.0.1]",
        "100.64.0.1",
        "[fe80::1]",
    ] {
        let h = build(&format!("https://{host}:{port}"), false, vec![], None).unwrap();
        let e = call(&h).await.unwrap_err();
        assert!(matches!(e, LlmError::Blocked(_)), "{host}: {e:?}");
    }
    assert!(server.requests().is_empty(), "no request may leave");
}

#[tokio::test]
async fn names_resolving_to_private_or_metadata_addresses_are_refused() {
    for addrs in [
        vec!["127.0.0.1"],
        vec!["10.1.2.3"],
        vec!["169.254.169.254"],
        vec!["::1"],
        vec!["fd12::1"],
        vec!["93.184.215.14", "127.0.0.1"],
    ] {
        let dns = ScriptedDns::new(vec![addrs.clone()]);
        let h = build("https://llm.example.test", false, vec![], Some(dns.clone())).unwrap();
        let e = call(&h).await.unwrap_err();
        assert!(matches!(e, LlmError::Blocked(_)), "{addrs:?}: {e:?}");
        assert_eq!(dns.count.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn private_opt_in_connects_to_the_checked_address_but_never_to_metadata() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    // A name the system resolver does not know: only the checked answer can be used.
    let dns = ScriptedDns::new(vec![vec!["127.0.0.1"]]);
    let h = build(
        &format!("http://ollama.internal.test:{port}"),
        true,
        vec![],
        Some(dns),
    )
    .unwrap();
    call(&h).await.unwrap();
    assert_eq!(server.requests().len(), 1);

    let dns = ScriptedDns::new(vec![vec!["169.254.169.254"]]);
    let h = build(
        &format!("http://meta.internal.test:{port}"),
        true,
        vec![],
        Some(dns),
    )
    .unwrap();
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
    let h = build("http://[fd00:ec2::254]:80", true, vec![], None).unwrap();
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
}

#[tokio::test]
async fn own_service_addresses_are_refused_even_with_the_private_opt_in() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    let h = build(
        &format!("http://127.0.0.1:{port}"),
        true,
        vec!["127.0.0.1"],
        None,
    )
    .unwrap();
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
    let dns = ScriptedDns::new(vec![vec!["127.0.0.1"]]);
    let h = build(
        &format!("http://postgres.test:{port}"),
        true,
        vec!["127.0.0.1"],
        Some(dns),
    )
    .unwrap();
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn the_stack_address_list_can_be_refreshed_for_built_clients() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    let mut cfg = config(
        LlmConnectorKind::OpenaiCompat,
        &format!("http://127.0.0.1:{port}"),
    );
    cfg.allow_private_network = true;
    let stack = StackAddresses::default();
    let h = ConnectorHandle::new(cfg, None, stack.clone()).unwrap();
    call(&h).await.unwrap();
    stack.set(vec!["127.0.0.1".parse().unwrap()]);
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
}

#[tokio::test]
async fn dns_rebinding_cannot_redirect_a_later_connection() {
    // First lookup: the fake server's address (allowed). Second lookup (a new connection, the
    // server closes each one): an address of the stack. The second request is refused before
    // any connection, and every connection used exactly the address its own lookup returned.
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    let dns = ScriptedDns::new(vec![vec!["127.0.0.1"], vec!["127.0.0.2"]]);
    let h = build(
        &format!("http://rebind.test:{port}"),
        true,
        vec!["127.0.0.2"],
        Some(dns.clone()),
    )
    .unwrap();
    call(&h).await.unwrap();
    let e = call(&h).await.unwrap_err();
    assert!(matches!(e, LlmError::Blocked(_)), "{e:?}");
    assert_eq!(
        dns.count.load(Ordering::SeqCst),
        2,
        "one lookup per connection, no second lookup"
    );
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let target = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let server = FakeServer::start(vec![
        Answer::raw(307, "").header("Location", &format!("{}/chat/completions", target.base())),
    ])
    .await;
    let h = handle(LlmConnectorKind::OpenaiCompat, &server);
    let e = call(&h).await.unwrap_err();
    assert!(matches!(e, LlmError::Rejected { status: 307, .. }), "{e:?}");
    assert!(target.requests().is_empty());
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let big = format!("{{\"pad\": \"{}\"}}", "x".repeat(4096));
    let server = FakeServer::start(vec![Answer::raw(200, &big)]).await;
    let mut cfg = config(LlmConnectorKind::OpenaiCompat, &server.base());
    cfg.max_body_bytes = 1024;
    let h = ConnectorHandle::new(cfg, None, StackAddresses::default()).unwrap();
    assert!(matches!(
        call(&h).await,
        Err(LlmError::Rejected { status: 0, .. })
    ));
}

#[tokio::test]
async fn base_urls_failing_input_rules_cannot_be_built() {
    for (url, private) in [
        ("http://api.example.test", false),
        ("https://u:p@api.example.test", false),
        ("https://api.example.test/?x=1", false),
        ("ftp://x.test", true),
    ] {
        assert!(
            matches!(build(url, private, vec![], None), Err(LlmError::Blocked(_))),
            "{url}"
        );
    }
}

/// Records every name asked and answers each with the same addresses.
struct NamedDns {
    answer: Vec<IpAddr>,
    asked: Mutex<Vec<String>>,
}

impl NamedDns {
    fn new(answer: Vec<&str>) -> Arc<Self> {
        Arc::new(Self {
            answer: answer.into_iter().map(|s| s.parse().unwrap()).collect(),
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Lookup for NamedDns {
    fn lookup(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>> {
        self.asked.lock().unwrap().push(host.to_owned());
        let v = self.answer.clone();
        Box::pin(async move { Ok(v) })
    }
}

fn build_routed(
    base: &str,
    allow_private: bool,
    on: bool,
    stack: Vec<&str>,
    dns: Arc<NamedDns>,
) -> ConnectorHandle {
    let mut cfg = config(LlmConnectorKind::OpenaiCompat, base);
    cfg.allow_private_network = allow_private;
    cfg.localhost_is_docker_host = on;
    cfg.timeout = Duration::from_secs(3);
    let stack = StackAddresses::new(stack.into_iter().map(|s| s.parse().unwrap()).collect());
    ConnectorHandle::with_lookup(cfg, Some(ApiKey::new(KEY)), stack, dns).unwrap()
}

/// ADR 0056: with `LLM_LOCALHOST_IS_DOCKER_HOST` on, each loopback form of the base URL is dialled
/// at `host.docker.internal` (here resolved to the fake server) and keeps the admin's Host header.
#[tokio::test]
async fn loopback_hosts_are_dialled_at_the_docker_host_when_on() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let dns = NamedDns::new(vec!["127.0.0.1"]);
        let h = build_routed(
            &format!("http://{host}:{port}/v1"),
            true,
            true,
            vec![],
            dns.clone(),
        );
        call(&h).await.unwrap();
        assert_eq!(dns.asked(), vec!["host.docker.internal"], "{host}");
        let seen = server.requests();
        let last = seen.last().unwrap();
        assert_eq!(last.headers["host"], format!("{host}:{port}"), "{host}");
        assert_eq!(last.path, "/v1/chat/completions");
    }
    assert_eq!(server.requests().len(), 3);
}

/// Off (the default), `localhost` is resolved as itself and never as the Docker host.
#[tokio::test]
async fn loopback_hosts_are_not_routed_when_off() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    let dns = NamedDns::new(vec!["127.0.0.1"]);
    let h = build_routed(
        &format!("http://localhost:{port}"),
        true,
        false,
        vec![],
        dns.clone(),
    );
    call(&h).await.unwrap();
    assert_eq!(dns.asked(), vec!["localhost"]);
    // Other hosts are untouched when on.
    let dns = NamedDns::new(vec!["127.0.0.1"]);
    let h = build_routed(
        &format!("http://ollama.test:{port}"),
        true,
        true,
        vec![],
        dns.clone(),
    );
    call(&h).await.unwrap();
    assert_eq!(dns.asked(), vec!["ollama.test"]);
}

/// The routing is no way around the policy: the Docker host's addresses are checked like any
/// other (metadata and the stack's own services refused even with the opt-in), and a loopback
/// address still needs the private-network opt-in.
#[tokio::test]
async fn routing_to_the_docker_host_keeps_the_address_policy() {
    let server = FakeServer::start(vec![Answer::json(200, ok_body())]).await;
    let port = server.addr.port();
    let base = format!("https://localhost:{port}");
    // https so the base URL passes input validation without the private opt-in
    let dns = NamedDns::new(vec!["127.0.0.1"]);
    let h = build_routed(&base, false, true, vec![], dns.clone());
    assert!(matches!(call(&h).await, Err(LlmError::Blocked(_))));
    assert!(dns.asked().is_empty(), "refused before any lookup");

    for (answer, stack) in [
        (vec!["169.254.169.254"], vec![]),
        (vec!["fd00:ec2::254"], vec![]),
        (vec!["0.0.0.0"], vec![]),
        (vec!["127.0.0.1"], vec!["127.0.0.1"]),
        (vec!["172.17.0.1", "169.254.169.254"], vec![]),
    ] {
        let dns = NamedDns::new(answer.clone());
        let h = build_routed(
            &format!("http://localhost:{port}"),
            true,
            true,
            stack,
            dns.clone(),
        );
        let e = call(&h).await.unwrap_err();
        assert!(matches!(e, LlmError::Blocked(_)), "{answer:?}: {e:?}");
        assert_eq!(dns.asked(), vec!["host.docker.internal"]);
    }
    assert!(server.requests().is_empty(), "no request may leave");
}
