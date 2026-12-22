//! Shared test helpers: a scripted local HTTP server with recorded-shape provider answers, a
//! capturing call recorder, and connector/model builders. No test talks to a real provider and
//! no real key is used.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_types::llm::{AgentGroup, LlmConnectorKind};
use app_core::repo::llm_models::Prices;
use app_core::repo::scans::NewLlmCall;
use llm::{
    ApiKey, CallRecorder, Capabilities, ChatRequest, ConnectorConfig, ConnectorHandle, LlmError,
    Message, ModelHandle, PromptRef, ResolvedGroup, ResolvedModel, RetryPolicy, Role,
    StackAddresses,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

/// A fake key: never a real one.
pub const KEY: &str = "sk-test-NOT-A-REAL-KEY-7f3a9c";

#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub delay: Duration,
}

impl Answer {
    pub fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            headers: vec![],
            body: body.to_string(),
            delay: Duration::ZERO,
        }
    }

    pub fn raw(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![],
            body: body.to_owned(),
            delay: Duration::ZERO,
        }
    }

    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }

    pub fn delayed(mut self, d: Duration) -> Self {
        self.delay = d;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

/// How a [`FakeServer`] answers: `f(index, request body)`.
type Handler = Arc<dyn Fn(usize, &Value) -> Answer + Send + Sync>;

/// A local HTTP/1.1 server answering from a script (the last answer repeats).
pub struct FakeServer {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl FakeServer {
    pub async fn start(answers: Vec<Answer>) -> Self {
        Self::start_on("127.0.0.1:0", answers).await
    }

    pub async fn start_on(bind: &str, answers: Vec<Answer>) -> Self {
        let answers = Arc::new(answers);
        Self::serve(
            bind,
            Arc::new(move |i: usize, _: &Value| answers[i.min(answers.len() - 1)].clone()),
        )
        .await
    }

    /// A server that answers from the request: `f(index, body)` (index counts from 0).
    pub async fn start_fn(f: impl Fn(usize, &Value) -> Answer + Send + Sync + 'static) -> Self {
        Self::serve("127.0.0.1:0", Arc::new(f)).await
    }

    async fn serve(bind: &str, answers: Handler) -> Self {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let next = Arc::new(Mutex::new(0usize));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let seen = seen2.clone();
                let answers = answers.clone();
                let next = next.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let head_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(i) = find(&buf, b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split(' ');
                    let method = parts.next().unwrap_or("").to_owned();
                    let path = parts.next().unwrap_or("").to_owned();
                    let mut headers = HashMap::new();
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_bytes = &buf[head_end..(head_end + len).min(buf.len())];
                    let body = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
                    let i = {
                        let mut n = next.lock().unwrap();
                        let i = *n;
                        *n += 1;
                        i
                    };
                    let a = answers(i, &body);
                    seen.lock().unwrap().push(Seen {
                        method,
                        path,
                        headers,
                        body,
                    });
                    tokio::time::sleep(a.delay).await;
                    let mut out = format!(
                        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                        a.status,
                        a.body.len()
                    );
                    for (k, v) in &a.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    out.push_str(&a.body);
                    let _ = sock.write_all(out.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Self { addr, seen }
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub fn config(kind: LlmConnectorKind, base: &str) -> ConnectorConfig {
    ConnectorConfig {
        id: Uuid::new_v4(),
        kind,
        base_url: base.to_owned(),
        allow_private_network: true,
        localhost_is_docker_host: false,
        systemone_path: (kind == LlmConnectorKind::Systemone).then(|| "/v1/systemone".to_owned()),
        anthropic_version: (kind == LlmConnectorKind::Anthropic).then(|| "2026-10-21".to_owned()),
        timeout: Duration::from_secs(5),
        max_concurrency: 4,
        max_body_bytes: llm::http::MAX_BODY_BYTES,
    }
}

pub fn handle(kind: LlmConnectorKind, server: &FakeServer) -> ConnectorHandle {
    ConnectorHandle::new(
        config(kind, &server.base()),
        Some(ApiKey::new(KEY)),
        StackAddresses::default(),
    )
    .unwrap()
}

pub fn caps(json_schema: bool) -> Capabilities {
    Capabilities {
        tools: true,
        json_schema,
        sampling: true,
        seed: true,
        context_tokens: 32_000,
        max_output_tokens: 8_000,
    }
}

pub fn prices() -> Prices {
    Prices {
        input: Some(3_000_000),
        output: Some(15_000_000),
        cache_read: Some(300_000),
        cache_write: Some(3_750_000),
    }
}

pub fn resolved(h: &ConnectorHandle, name: &str, caps: Capabilities) -> ResolvedModel {
    let handle = match h.config().kind {
        LlmConnectorKind::Systemone => ModelHandle::Decision(h.decision_model(name).unwrap()),
        _ => ModelHandle::Chat(h.chat_model(name, caps.clone()).unwrap()),
    };
    ResolvedModel {
        id: Uuid::new_v4(),
        connector_id: h.config().id,
        model_name: name.to_owned(),
        prices: prices(),
        capabilities: caps,
        handle,
    }
}

pub fn group(
    g: AgentGroup,
    models: Vec<ResolvedModel>,
    ensemble: Vec<ResolvedModel>,
) -> ResolvedGroup {
    ResolvedGroup {
        group: g,
        models,
        ensemble,
        max_iterations: 20,
        max_output_tokens: None,
    }
}

pub fn prompt() -> PromptRef {
    PromptRef {
        id: "critic".into(),
        version: "1.0".into(),
        hash: "a".repeat(64),
    }
}

pub fn request(schema: Option<Value>) -> ChatRequest {
    ChatRequest {
        system: "You are a careful reviewer.".into(),
        messages: vec![Message {
            role: Role::User,
            content: vec![llm::ContentBlock::Text {
                text: "Review the unit.".into(),
            }],
        }],
        tools: vec![],
        output_schema: schema,
        max_output_tokens: 1000,
        prompt: prompt(),
    }
}

pub fn fast_policy() -> RetryPolicy {
    RetryPolicy {
        attempts_per_model: 3,
        backoff_base: Duration::from_millis(5),
        backoff_cap: Duration::from_millis(20),
        retry_after_cap: Duration::from_millis(1500),
        budget_poll: Duration::from_millis(5),
        budget_max_wait: Duration::from_secs(5),
    }
}

/// Captures recorded calls and debug payloads.
#[derive(Default)]
pub struct Recorder(
    pub Mutex<Vec<NewLlmCall>>,
    pub Mutex<Vec<(Value, Option<Value>)>>,
);

impl Recorder {
    pub fn calls(&self) -> Vec<NewLlmCall> {
        self.0.lock().unwrap().clone()
    }

    pub fn payloads(&self) -> Vec<(Value, Option<Value>)> {
        self.1.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl CallRecorder for Recorder {
    async fn record(
        &self,
        call: NewLlmCall,
        payload: Option<(Value, Option<Value>)>,
    ) -> Result<i64, LlmError> {
        if let Some(p) = payload {
            self.1.lock().unwrap().push(p);
        }
        let mut v = self.0.lock().unwrap();
        v.push(call);
        Ok(v.len() as i64)
    }
}

/// `Debug` and `Display` of an error never contain the test key.
pub fn assert_no_key<T: std::fmt::Debug>(v: &T) {
    let s = format!("{v:?}");
    assert!(!s.contains(KEY), "key leaked: {s}");
}
