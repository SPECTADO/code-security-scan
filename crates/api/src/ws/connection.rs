//! One WebSocket connection: handshake, request dispatch, subscriptions and session lifecycle.
//!
//! Security rules (`docs/api/ws-protocol.md` § 4-7):
//! - Every request is authorised when it arrives: the session is loaded by id (live, `full`,
//!   not idle, user enabled; `last_seen_at` refreshed) and the user and role re-read, then the
//!   operation runs its own guard ([`crate::ops`]). Role and membership are never cached across
//!   requests.
//! - Heartbeats and subscription management check the session without refreshing
//!   `last_seen_at`, so an unused tab still reaches the idle timeout.
//! - The session is also re-validated every [`AppState::ws_revalidate`] and at once on own
//!   access events; when it ended the socket gets `session.ended` and is closed with `4001`.
//! - Events reach a socket only when their audience matches at delivery time and a
//!   subscription (or the implicit `user` topic) covers them.
//! - Raw frames and params are never logged (they carry passwords and tokens).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use api_types::ws::{
    self as proto, Hello, Limits, PingParams, PongResult, ServerMessage, SubscribeParams,
    SubscribeResult, UnsubscribeParams, close,
};
use api_types::{ErrorCode, OkResponse};
use app_core::{AppError, AppResult, RequestContext};
use axum::extract::State;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

use super::methods;
use crate::error::{ApiError, error_body};
use crate::extract::{Authenticated, ClientContext, authenticate_headers, load_authenticated};
use crate::middleware::origin_allowed;
use crate::rbac::{self, Need};
use crate::state::{AppState, Audience, BroadcastEvent, SocketSlot};

/// The server sends a WebSocket ping this often; the client calls `system.ping` as often.
const HEARTBEAT: Duration = Duration::from_secs(25);
/// A connection with no frame from the client for this long is dropped.
const CLIENT_SILENCE: Duration = Duration::from_secs(60);
/// Window of the protocol-error and rejection counters.
const COUNTER_WINDOW: Duration = Duration::from_secs(60);
/// Protocol errors within [`COUNTER_WINDOW`] before the socket is closed with `1008`.
const MAX_PROTOCOL_ERRORS: usize = 10;
/// `too_many_requests` responses within [`COUNTER_WINDOW`] before the socket is closed `4008`.
const MAX_REJECTED: usize = 200;
/// How long a socket whose session ended waits for its in-flight requests before closing.
const END_GRACE: Duration = Duration::from_secs(2);

/// `GET /ws` — upgrade checks in protocol order; any failure answers HTTP before the upgrade.
/// (The TLS check runs earlier, in [`crate::middleware::tls_guard`].)
pub async fn upgrade(
    State(state): State<AppState>,
    ClientContext(ctx): ClientContext,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    match prepare(&state, &headers).await {
        Ok((who, slot)) => {
            let Ok(ws) = ws else {
                return ApiError::code(ErrorCode::BadRequest, "not a WebSocket upgrade")
                    .into_response();
            };
            // The library limit sits above the protocol limit so an oversized message can
            // still be answered with close code 1009 by the connection task.
            let library_limit = state.config.ws.max_message_bytes.saturating_mul(4);
            ws.protocols([proto::PROTOCOL])
                .max_message_size(library_limit)
                .max_frame_size(library_limit)
                .on_upgrade(move |socket| async move {
                    Connection::new(state, &who, ctx, slot)
                        .run(socket, &who)
                        .await;
                })
        }
        Err(e) => ApiError(e).into_response(),
    }
}

/// Handshake checks 2-6 of § 2: `Origin`, live session, `full`, subprotocol, socket limit.
async fn prepare(state: &AppState, headers: &HeaderMap) -> AppResult<(Authenticated, SocketSlot)> {
    // Browsers always send Origin on WebSocket handshakes; cross-site sockets are refused
    // (the cookie alone is not enough: cross-site WebSocket hijacking).
    if !origin_allowed(state, headers) {
        return Err(AppError::client(
            ErrorCode::CsrfRejected,
            "missing or foreign Origin",
        ));
    }
    let who = authenticate_headers(headers, state).await?;
    // Pending sessions never get a socket; they finish the login over REST.
    who.require_full()?;
    let offered = headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim() == proto::PROTOCOL);
    if !offered {
        return Err(AppError::bad_request(format!(
            "the subprotocol {} is required",
            proto::PROTOCOL
        )));
    }
    let slot = state
        .ws_sockets
        .acquire(who.user.id, state.config.ws.max_sockets_per_user)
        .ok_or_else(|| AppError::throttled(ErrorCode::TooManyRequests, 30))?;
    Ok((who, slot))
}

/// A subscribable topic (§ 7). The `user` topic is implicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Topic {
    Projects,
    Project(Uuid),
    Admin,
}

impl Topic {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "projects" => Some(Self::Projects),
            "admin" => Some(Self::Admin),
            _ => s
                .strip_prefix("project:")
                .and_then(|id| id.parse().ok())
                .map(Self::Project),
        }
    }

    fn name(self) -> String {
        match self {
            Self::Projects => "projects".into(),
            Self::Admin => "admin".into(),
            Self::Project(id) => format!("project:{id}"),
        }
    }

    /// Whether an event (already past the audience check) belongs to this topic.
    fn covers(self, ev: &BroadcastEvent) -> bool {
        let name = ev.name.as_str();
        match self {
            Self::Projects => matches!(
                name,
                "project.created"
                    | "project.updated"
                    | "project.archived"
                    | "project.restored"
                    | "project.deleted"
                    | "project.repo_visibility.updated"
                    | "project.repo_access.updated"
            ),
            // Stage-2 events (`docs/design/stage2.md` § 21.2) follow their closed schema in
            // `app_core::events`: project events on `project:<id>`, admin events and the
            // project events also meant for admins (pending approvals) on `admin`.
            Self::Project(id) => {
                ev.project_id == Some(id)
                    && (matches!(
                        name,
                        "project.updated"
                            | "project.archived"
                            | "project.restored"
                            | "project.member.set"
                            | "project.member.removed"
                    ) || app_core::events::spec(name).is_some_and(|s| s.project_scoped))
            }
            Self::Admin => {
                name.starts_with("user.")
                    || name.starts_with("github_credential.")
                    || matches!(name, "project.member.set" | "project.member.removed")
                    || app_core::events::spec(name).is_some_and(|s| {
                        matches!(
                            s.audience,
                            app_core::events::Audience::Admins
                                | app_core::events::Audience::ProjectAndAdmins
                        )
                    })
            }
        }
    }
}

/// Request token bucket (§ 6 limits).
struct TokenBucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate: u32, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            rate: f64::from(rate),
            burst: f64::from(burst),
            last: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Counts events within [`COUNTER_WINDOW`].
#[derive(Default)]
struct WindowCounter(VecDeque<Instant>);

impl WindowCounter {
    fn hit(&mut self) -> usize {
        let now = Instant::now();
        while self
            .0
            .front()
            .is_some_and(|t| now.duration_since(*t) > COUNTER_WINDOW)
        {
            self.0.pop_front();
        }
        self.0.push_back(now);
        self.0.len()
    }
}

/// A finished request, sent from its task to the connection loop.
struct Outgoing {
    id: String,
    response: proto::Response,
    /// The request found the session ended: close with `4001` (reason if known).
    ended: Option<Option<&'static str>>,
}

/// What the loop does after handling something.
enum Flow {
    Continue,
    /// Close with this code and reason text.
    Close(u16, &'static str),
    /// The peer is gone; stop without a close frame.
    Stop,
}

/// What one connection knows about its user; refreshed on every re-validation.
struct Connection {
    state: AppState,
    session_id: Uuid,
    user_id: Uuid,
    is_admin: bool,
    ip: Option<IpAddr>,
    user_agent: Option<String>,
    /// Cached project visibility for the audience filter, cleared on every re-validation.
    memberships: HashMap<Uuid, bool>,
    /// Subscription id -> topic (ordered for a stable delivery order).
    subs: BTreeMap<String, Topic>,
    next_sub: u64,
    in_flight: HashSet<String>,
    bucket: TokenBucket,
    rejected: WindowCounter,
    protocol_errors: WindowCounter,
    /// The session ended: reason (if known) and the moment to close at the latest.
    ending: Option<(Option<&'static str>, Instant)>,
    _slot: SocketSlot,
}

fn valid_request_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn new_request_id() -> String {
    Uuid::new_v4().to_string()
}

fn ok_response(id: String, result: impl serde::Serialize) -> proto::Response {
    match serde_json::to_value(result) {
        Ok(v) => proto::Response {
            id,
            ok: true,
            result: Some(v),
            error: None,
        },
        Err(e) => err_response(
            id,
            &AppError::Internal(format!("encoding a result: {e}")),
            new_request_id(),
        ),
    }
}

fn err_response(id: String, err: &AppError, request_id: String) -> proto::Response {
    proto::Response {
        id,
        ok: false,
        result: None,
        error: Some(error_body(err, Some(request_id))),
    }
}

async fn send(socket: &mut WebSocket, msg: &ServerMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(text) => socket.send(Message::Text(text.into())).await.is_ok(),
        Err(_) => false,
    }
}

fn event(
    name: &str,
    topic: Option<String>,
    subscription_id: Option<String>,
    data: Value,
) -> ServerMessage {
    ServerMessage::Event(proto::Event {
        event: name.into(),
        topic,
        subscription_id,
        data,
        occurred_at: OffsetDateTime::now_utc(),
    })
}

/// Informational reason why the session ended (`None` when unknown).
async fn end_reason(state: &AppState, session_id: Uuid) -> Option<&'static str> {
    state
        .auth
        .session_end_reason(session_id)
        .await
        .ok()
        .flatten()
}

/// Runs one operation for a request: per-request session check (refreshing `last_seen_at`),
/// user and role re-read, then the operation with its own guard, within the request timeout.
async fn execute(
    state: AppState,
    session_id: Uuid,
    user_id: Uuid,
    ctx: RequestContext,
    id: String,
    method: String,
    params: Value,
) -> Outgoing {
    let started = std::time::Instant::now();
    let request_id = ctx.request_id.clone().unwrap_or_else(new_request_id);
    let unauthenticated = AppError::unauthenticated();
    let who = match state.auth.resolve_session_by_id(session_id, user_id).await {
        Ok(Some(session)) => match load_authenticated(&state, session).await {
            Ok(who) => who,
            Err(e) => {
                let ended = (e.code() == ErrorCode::Unauthenticated).then_some(Some(
                    end_reason(&state, session_id)
                        .await
                        .unwrap_or("account_disabled"),
                ));
                return Outgoing {
                    response: err_response(id.clone(), &e, request_id),
                    id,
                    ended,
                };
            }
        },
        Ok(None) => {
            return Outgoing {
                response: err_response(id.clone(), &unauthenticated, request_id),
                id,
                ended: Some(end_reason(&state, session_id).await),
            };
        }
        Err(e) => {
            return Outgoing {
                response: err_response(id.clone(), &e, request_id),
                id,
                ended: None,
            };
        }
    };
    let result = match tokio::time::timeout(
        state.config.request_timeout,
        methods::dispatch(&state, &who, &ctx, &method, params),
    )
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => Err(AppError::client(ErrorCode::UnknownMethod, "unknown method")),
        Err(_) => Err(AppError::client(
            ErrorCode::RequestTimeout,
            "request timed out",
        )),
    };
    let outcome = match &result {
        Ok(_) => "ok",
        Err(e) => e.code().as_str(),
    };
    // Method, request id, outcome and duration only — never params or results.
    tracing::debug!(
        method = %method,
        request_id = %request_id,
        outcome,
        duration_ms = started.elapsed().as_millis() as u64,
        "ws request"
    );
    match result {
        Ok(v) => Outgoing {
            response: proto::Response {
                id: id.clone(),
                ok: true,
                result: Some(v),
                error: None,
            },
            id,
            ended: None,
        },
        Err(e) => {
            // The operation found its own session gone (e.g. it was revoked meanwhile).
            let ended = if e.code() == ErrorCode::Unauthenticated {
                Some(end_reason(&state, session_id).await)
            } else {
                None
            };
            Outgoing {
                response: err_response(id.clone(), &e, request_id),
                id,
                ended,
            }
        }
    }
}

impl Connection {
    fn new(state: AppState, who: &Authenticated, ctx: RequestContext, slot: SocketSlot) -> Self {
        let limits = &state.config.ws;
        let bucket = TokenBucket::new(limits.rate_per_sec, limits.rate_burst);
        Self {
            session_id: who.session.id,
            user_id: who.user.id,
            is_admin: who.is_admin(),
            ip: ctx.ip,
            user_agent: ctx.user_agent,
            memberships: HashMap::new(),
            subs: BTreeMap::new(),
            next_sub: 0,
            in_flight: HashSet::new(),
            bucket,
            rejected: WindowCounter::default(),
            protocol_errors: WindowCounter::default(),
            ending: None,
            _slot: slot,
            state,
        }
    }

    /// Request context for audit entries: client IP and user agent captured at the upgrade,
    /// a fresh request id per request.
    fn request_context(&self) -> RequestContext {
        RequestContext {
            ip: self.ip,
            user_agent: self.user_agent.clone(),
            request_id: Some(new_request_id()),
        }
    }

    fn hello(&self, who: &Authenticated) -> Hello {
        let now = OffsetDateTime::now_utc();
        let window = time::Duration::seconds(api_types::auth::REAUTH_WINDOW_SECS as i64);
        let limits = &self.state.config.ws;
        Hello {
            protocol: proto::PROTOCOL.into(),
            user_id: self.user_id,
            session_id: self.session_id,
            server_time: now,
            reauthenticated_until: who
                .session
                .reauthenticated_at
                .filter(|at| *at <= now)
                .map(|at| at + window)
                .filter(|until| *until > now),
            heartbeat_secs: HEARTBEAT.as_secs(),
            limits: Limits {
                max_message_bytes: limits.max_message_bytes,
                max_in_flight: limits.max_in_flight,
                max_subscriptions: limits.max_subscriptions,
            },
        }
    }

    async fn run(mut self, mut socket: WebSocket, who: &Authenticated) {
        let (out_tx, mut out_rx) = mpsc::channel::<Outgoing>(self.state.config.ws.max_in_flight);
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut events = self.state.events.subscribe();
        let every = self.state.ws_revalidate;
        let mut revalidate = tokio::time::interval_at(Instant::now() + every, every);
        let mut heartbeat = tokio::time::interval_at(Instant::now() + HEARTBEAT, HEARTBEAT);
        let mut last_rx = Instant::now();

        if !send(&mut socket, &ServerMessage::Hello(self.hello(who))).await {
            return;
        }

        let flow = loop {
            let deadline = self.ending.map(|(_, at)| at);
            let flow = tokio::select! {
                incoming = socket.recv() => match incoming {
                    Some(Ok(msg)) => {
                        last_rx = Instant::now();
                        self.on_frame(&mut socket, msg, &out_tx, &mut tasks).await
                    }
                    _ => Flow::Stop,
                },
                Some(out) = out_rx.recv() => {
                    self.in_flight.remove(&out.id);
                    if !send(&mut socket, &ServerMessage::Response(out.response)).await {
                        Flow::Stop
                    } else {
                        if let Some(reason) = out.ended {
                            self.begin_end(reason);
                        }
                        Flow::Continue
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => Flow::Continue,
                ev = events.recv(), if self.ending.is_none() => match ev {
                    Ok(ev) => self.on_event(&mut socket, ev).await,
                    Err(RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "WebSocket client lagged; events dropped");
                        if send(&mut socket, &event("events.lagged", None, None, Value::Object(Default::default()))).await {
                            Flow::Continue
                        } else {
                            Flow::Stop
                        }
                    }
                    Err(RecvError::Closed) => Flow::Close(close::TRY_AGAIN_LATER, "event bus closed"),
                },
                _ = revalidate.tick(), if self.ending.is_none() => {
                    self.revalidate(&mut socket).await
                }
                _ = heartbeat.tick() => {
                    let alive = last_rx.elapsed() <= CLIENT_SILENCE
                        && socket.send(Message::Ping(Default::default())).await.is_ok();
                    if alive { Flow::Continue } else { Flow::Stop }
                }
                _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                    Flow::Close(close::SESSION_ENDED, "session ended")
                }
            };
            match flow {
                Flow::Continue => {
                    if self.ending.is_some() && self.in_flight.is_empty() {
                        break Flow::Close(close::SESSION_ENDED, "session ended");
                    }
                }
                other => break other,
            }
        };

        tasks.abort_all();
        if let Flow::Close(code, reason) = flow {
            if code == close::SESSION_ENDED
                && let Some((Some(why), _)) = self.ending
            {
                let _ = send(
                    &mut socket,
                    &event(
                        "session.ended",
                        Some("user".into()),
                        None,
                        serde_json::json!({ "reason": why }),
                    ),
                )
                .await;
            }
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
        }
    }

    /// Marks the session as ended; the loop closes with `4001` once no request is in flight
    /// (at the latest after [`END_GRACE`]).
    fn begin_end(&mut self, reason: Option<&'static str>) {
        if self.ending.is_none() {
            self.ending = Some((reason, Instant::now() + END_GRACE));
        }
    }

    async fn on_frame(
        &mut self,
        socket: &mut WebSocket,
        msg: Message,
        out_tx: &mpsc::Sender<Outgoing>,
        tasks: &mut JoinSet<()>,
    ) -> Flow {
        match msg {
            Message::Text(text) => {
                if text.len() > self.state.config.ws.max_message_bytes {
                    return Flow::Close(close::TOO_BIG, "message too large");
                }
                self.on_text(socket, text.as_str(), out_tx, tasks).await
            }
            Message::Binary(_) => {
                self.protocol_error(socket, "binary frames are not part of the protocol")
                    .await
            }
            Message::Close(_) => Flow::Stop,
            // Ping frames are answered by the library.
            Message::Ping(_) | Message::Pong(_) => Flow::Continue,
        }
    }

    /// A frame that cannot be attributed to a request.
    async fn protocol_error(&mut self, socket: &mut WebSocket, message: &str) -> Flow {
        let body = error_body(&AppError::bad_request(message), None);
        if !send(socket, &ServerMessage::Error { error: body }).await {
            return Flow::Stop;
        }
        if self.protocol_errors.hit() >= MAX_PROTOCOL_ERRORS {
            return Flow::Close(close::POLICY, "too many invalid messages");
        }
        Flow::Continue
    }

    async fn respond(&mut self, socket: &mut WebSocket, response: proto::Response) -> Flow {
        if send(socket, &ServerMessage::Response(response)).await {
            Flow::Continue
        } else {
            Flow::Stop
        }
    }

    async fn respond_err(&mut self, socket: &mut WebSocket, id: String, err: AppError) -> Flow {
        let response = err_response(id, &err, new_request_id());
        self.respond(socket, response).await
    }

    /// A `too_many_requests` response; sustained flooding closes the socket with `4008`.
    async fn reject(&mut self, socket: &mut WebSocket, id: String, err: AppError) -> Flow {
        if let Flow::Stop = self.respond_err(socket, id, err).await {
            return Flow::Stop;
        }
        if self.rejected.hit() >= MAX_REJECTED {
            return Flow::Close(close::FLOODING, "too many requests");
        }
        Flow::Continue
    }

    async fn on_text(
        &mut self,
        socket: &mut WebSocket,
        text: &str,
        out_tx: &mpsc::Sender<Outgoing>,
        tasks: &mut JoinSet<()>,
    ) -> Flow {
        let Ok(v) = serde_json::from_str::<Value>(text) else {
            return self.protocol_error(socket, "invalid message").await;
        };
        if v.get("type").and_then(Value::as_str) != Some("request") {
            return self.protocol_error(socket, "invalid message").await;
        }
        let Some(id) = v
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| valid_request_id(id))
            .map(str::to_owned)
        else {
            return self.protocol_error(socket, "invalid message").await;
        };
        let Some(method) = v.get("method").and_then(Value::as_str).map(str::to_owned) else {
            return self
                .respond_err(socket, id, AppError::bad_request("missing method"))
                .await;
        };
        let params = v.get("params").cloned().unwrap_or(Value::Null);

        if !self.bucket.take() {
            return self
                .reject(
                    socket,
                    id,
                    AppError::throttled(ErrorCode::TooManyRequests, 1),
                )
                .await;
        }
        if self.in_flight.contains(&id) {
            return self
                .respond_err(socket, id, AppError::bad_request("duplicate request id"))
                .await;
        }
        if !methods::is_known(&method) {
            return self
                .respond_err(
                    socket,
                    id,
                    AppError::client(ErrorCode::UnknownMethod, "unknown method"),
                )
                .await;
        }
        if self.ending.is_some() {
            return self
                .respond_err(socket, id, AppError::unauthenticated())
                .await;
        }
        match method.as_str() {
            "system.ping" => self.ping(socket, id, params).await,
            "events.subscribe" => self.subscribe(socket, id, params).await,
            "events.unsubscribe" => self.unsubscribe(socket, id, params).await,
            _ => {
                if self.in_flight.len() >= self.state.config.ws.max_in_flight {
                    return self
                        .reject(
                            socket,
                            id,
                            AppError::throttled(ErrorCode::TooManyRequests, 1),
                        )
                        .await;
                }
                self.in_flight.insert(id.clone());
                let state = self.state.clone();
                let ctx = self.request_context();
                let (session_id, user_id) = (self.session_id, self.user_id);
                let out_tx = out_tx.clone();
                tasks.spawn(async move {
                    let out = execute(state, session_id, user_id, ctx, id, method, params).await;
                    let _ = out_tx.send(out).await;
                });
                Flow::Continue
            }
        }
    }

    /// Checks the session without refreshing `last_seen_at` and re-reads the role.
    /// `Ok(None)` when the session ended.
    async fn check(&mut self) -> AppResult<Option<Authenticated>> {
        let Some(session) = self
            .state
            .auth
            .check_session_by_id(self.session_id, self.user_id)
            .await?
        else {
            return Ok(None);
        };
        match load_authenticated(&self.state, session).await {
            Ok(who) => {
                self.is_admin = who.is_admin();
                Ok(Some(who))
            }
            Err(e) if e.code() == ErrorCode::Unauthenticated => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Session check for a connection method; on failure answers `unauthenticated` and
    /// starts closing the socket.
    async fn check_for_request(
        &mut self,
        socket: &mut WebSocket,
        id: &str,
    ) -> Result<Authenticated, Flow> {
        match self.check().await {
            Ok(Some(who)) => Ok(who),
            Ok(None) => {
                let flow = self
                    .respond_err(socket, id.to_owned(), AppError::unauthenticated())
                    .await;
                let reason = end_reason(&self.state, self.session_id).await;
                self.begin_end(reason);
                Err(flow)
            }
            Err(e) => Err(self.respond_err(socket, id.to_owned(), e).await),
        }
    }

    /// `system.ping` (user; no activity refresh).
    async fn ping(&mut self, socket: &mut WebSocket, id: String, params: Value) -> Flow {
        let p: PingParams = match methods::decode_params(params) {
            Ok(p) => p,
            Err(e) => return self.respond_err(socket, id, e).await,
        };
        if let Err(flow) = self.check_for_request(socket, &id).await {
            return flow;
        }
        let pong = PongResult {
            nonce: p.nonce,
            server_time: OffsetDateTime::now_utc(),
        };
        self.respond(socket, ok_response(id, pong)).await
    }

    /// `events.subscribe` (per topic: `projects` any user, `project:<id>` readable project
    /// else `not_found`, `admin` admins else `forbidden`).
    async fn subscribe(&mut self, socket: &mut WebSocket, id: String, params: Value) -> Flow {
        let p: SubscribeParams = match methods::decode_params(params) {
            Ok(p) => p,
            Err(e) => return self.respond_err(socket, id, e).await,
        };
        let who = match self.check_for_request(socket, &id).await {
            Ok(who) => who,
            Err(flow) => return flow,
        };
        let Some(topic) = Topic::parse(&p.topic) else {
            return self
                .respond_err(
                    socket,
                    id,
                    AppError::invalid_field("topic", "invalid_format"),
                )
                .await;
        };
        let allowed = match topic {
            Topic::Projects => Ok(()),
            Topic::Admin => who.require_admin(),
            Topic::Project(pid) => rbac::require_project(&self.state, &who, pid, Need::Read)
                .await
                .map(|_| ()),
        };
        if let Err(e) = allowed {
            return self.respond_err(socket, id, e).await;
        }
        if let Some((sid, _)) = self.subs.iter().find(|(_, t)| **t == topic) {
            let result = SubscribeResult {
                subscription_id: sid.clone(),
                topic: topic.name(),
            };
            return self.respond(socket, ok_response(id, result)).await;
        }
        if self.subs.len() >= self.state.config.ws.max_subscriptions {
            return self
                .respond_err(
                    socket,
                    id,
                    AppError::client(ErrorCode::TooManyRequests, "too many subscriptions"),
                )
                .await;
        }
        self.next_sub += 1;
        let sid = format!("s-{}", self.next_sub);
        self.subs.insert(sid.clone(), topic);
        let result = SubscribeResult {
            subscription_id: sid,
            topic: topic.name(),
        };
        self.respond(socket, ok_response(id, result)).await
    }

    /// `events.unsubscribe` (user). Unknown subscription -> `not_found`.
    async fn unsubscribe(&mut self, socket: &mut WebSocket, id: String, params: Value) -> Flow {
        let p: UnsubscribeParams = match methods::decode_params(params) {
            Ok(p) => p,
            Err(e) => return self.respond_err(socket, id, e).await,
        };
        if let Err(flow) = self.check_for_request(socket, &id).await {
            return flow;
        }
        if self.subs.remove(&p.subscription_id).is_none() {
            return self.respond_err(socket, id, AppError::not_found()).await;
        }
        self.respond(socket, ok_response(id, OkResponse::OK)).await
    }

    /// Audience filter at delivery time. Project membership is looked up once per project and
    /// cached until the next re-validation (cleared on every own access event). Membership of an
    /// archived project still counts here, so members learn about `project.archived`.
    async fn may_see(&mut self, audience: &Audience) -> bool {
        match audience {
            Audience::User(id) => *id == self.user_id,
            Audience::Session(id) => *id == self.session_id,
            Audience::Admins => self.is_admin,
            Audience::Everyone => true,
            Audience::Project(project_id) => {
                if self.is_admin {
                    return true;
                }
                if let Some(v) = self.memberships.get(project_id) {
                    return *v;
                }
                let member: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM project_members m
                        JOIN users u ON u.id = m.user_id
                             AND u.deleted_at IS NULL AND u.disabled_at IS NULL
                        WHERE m.project_id = $1 AND m.user_id = $2)",
                )
                .bind(project_id)
                .bind(self.user_id)
                .fetch_one(&self.state.pool)
                .await
                .unwrap_or(false);
                self.memberships.insert(*project_id, member);
                member
            }
        }
    }

    /// `true` for an own event that changes what this user may see or ends a session.
    fn affects_access(&self, ev: &BroadcastEvent) -> bool {
        matches!(ev.audience, Audience::User(id) if id == self.user_id)
            && matches!(
                ev.name.as_str(),
                "project.access.changed" | "session.revoked"
            )
    }

    /// Re-validates the session (and clears the membership cache); starts closing the socket
    /// when it ended. `hint` is the reason carried by the triggering event (e.g. `logout`)
    /// when it names this session. Returns `true` while the session is alive.
    async fn revalidate_session(&mut self, hint: Option<&'static str>) -> bool {
        self.memberships.clear();
        match self.check().await {
            Ok(Some(_)) => true,
            Ok(None) => {
                let reason = match hint {
                    Some(h) => Some(h),
                    None => end_reason(&self.state, self.session_id).await,
                };
                self.begin_end(reason);
                false
            }
            Err(e) => {
                // A database outage ends the socket; the client calls GET /me and reconnects.
                tracing::warn!(error = %e, "WebSocket session re-validation failed");
                self.begin_end(None);
                false
            }
        }
    }

    /// Periodic re-validation of the session and the subscriptions.
    async fn revalidate(&mut self, socket: &mut WebSocket) -> Flow {
        if self.revalidate_session(None).await {
            self.recheck_subscriptions(socket, None).await
        } else {
            Flow::Continue
        }
    }

    /// Drops subscriptions whose topic the user can no longer read (`subscription.ended`);
    /// `only` limits the check to one project.
    async fn recheck_subscriptions(&mut self, socket: &mut WebSocket, only: Option<Uuid>) -> Flow {
        let mut ended = Vec::new();
        for (sid, topic) in &self.subs {
            let keep = match *topic {
                Topic::Projects => true,
                Topic::Admin => self.is_admin,
                Topic::Project(pid) => {
                    if only.is_some_and(|o| o != pid) {
                        true
                    } else if self.is_admin {
                        app_core::repo::projects::find_active(&self.state.pool, pid)
                            .await
                            .map(|p| p.is_some())
                            .unwrap_or(false)
                    } else {
                        app_core::repo::members::level_for(&self.state.pool, pid, self.user_id)
                            .await
                            .map(|l| l.is_some())
                            .unwrap_or(false)
                    }
                }
            };
            if !keep {
                let reason = if *topic == Topic::Admin {
                    "forbidden"
                } else {
                    "not_found"
                };
                ended.push((sid.clone(), reason));
            }
        }
        for (sid, reason) in ended {
            self.subs.remove(&sid);
            let msg = event(
                "subscription.ended",
                None,
                Some(sid),
                serde_json::json!({ "reason": reason }),
            );
            if !send(socket, &msg).await {
                return Flow::Stop;
            }
        }
        Flow::Continue
    }

    async fn on_event(&mut self, socket: &mut WebSocket, ev: BroadcastEvent) -> Flow {
        // A change of this user's access (membership, role, revoked sessions) re-validates at
        // once instead of at the next tick, so cached visibility never outlives the change.
        let access_changed = self.affects_access(&ev);
        if access_changed {
            let names_this_session = ev
                .data
                .get("session_id")
                .and_then(Value::as_str)
                .is_some_and(|s| s == self.session_id.to_string());
            let hint = match ev.data.get("reason").and_then(Value::as_str) {
                Some("logout") if names_this_session => Some("logout"),
                _ => None,
            };
            if !self.revalidate_session(hint).await {
                return Flow::Continue;
            }
        }
        if self.may_see(&ev.audience).await {
            match ev.audience {
                // `events.lagged` from the LISTEN bridge: outside any topic, like the bus lag.
                Audience::Everyone => {
                    let msg = event(&ev.name, None, None, ev.data.clone());
                    if !send(socket, &msg).await {
                        return Flow::Stop;
                    }
                }
                Audience::User(_) | Audience::Session(_) => {
                    let msg = event(&ev.name, Some("user".into()), None, ev.data.clone());
                    if !send(socket, &msg).await {
                        return Flow::Stop;
                    }
                }
                Audience::Admins | Audience::Project(_) => {
                    let targets: Vec<(String, Topic)> = self
                        .subs
                        .iter()
                        .filter(|(_, t)| t.covers(&ev))
                        .map(|(s, t)| (s.clone(), *t))
                        .collect();
                    for (sid, topic) in targets {
                        let msg = event(&ev.name, Some(topic.name()), Some(sid), ev.data.clone());
                        if !send(socket, &msg).await {
                            return Flow::Stop;
                        }
                    }
                }
            }
        }
        // Subscriptions whose topic is no longer readable end after the event that caused it.
        if access_changed {
            return self.recheck_subscriptions(socket, None).await;
        }
        if ev.name == "project.archived"
            && let Some(pid) = ev.project_id
            && self.subs.values().any(|t| *t == Topic::Project(pid))
        {
            return self.recheck_subscriptions(socket, Some(pid)).await;
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(name: &str, audience: Audience, project_id: Option<Uuid>) -> BroadcastEvent {
        BroadcastEvent {
            audience,
            name: name.into(),
            project_id,
            data: serde_json::json!({ "project_id": project_id }),
            occurred_at: time::OffsetDateTime::now_utc(),
        }
    }

    /// § 35.2 / `docs/api/ws-protocol.md`: `project.restored` and `project.deleted` reach the
    /// `projects` topic, `project.restored` also `project:<id>`; the access events of § 35.1
    /// reach theirs. Without a topic an event is dropped silently.
    #[test]
    fn archive_and_access_events_have_a_topic() {
        let p = Uuid::new_v4();
        let restored = event("project.restored", Audience::Project(p), Some(p));
        let deleted = event("project.deleted", Audience::Admins, Some(p));
        let access = event("project.repo_access.updated", Audience::Project(p), Some(p));
        let cred = event("github_credential.access_updated", Audience::Admins, None);
        assert!(Topic::Projects.covers(&restored));
        assert!(Topic::Projects.covers(&deleted));
        assert!(Topic::Project(p).covers(&restored));
        assert!(!Topic::Project(Uuid::new_v4()).covers(&restored));
        assert!(Topic::Projects.covers(&access));
        assert!(Topic::Project(p).covers(&access));
        assert!(Topic::Admin.covers(&cred));
        assert!(!Topic::Projects.covers(&cred));
    }
}
