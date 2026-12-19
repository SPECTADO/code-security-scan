//! Shared application state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_core::config::ApiConfig;
use app_core::crypto::Keyring;
use auth::AuthService;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::github_check::GithubCheckConfig;

/// Who may receive a WebSocket event. The WS task filters on this at delivery time; never
/// broadcast without an audience check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// Every socket of this user (implicit `user` topic).
    User(Uuid),
    /// Only the sockets of this session (implicit `user` topic), e.g. `session.reauthenticated`.
    Session(Uuid),
    Admins,
    /// Members of a project (and admins). Membership is re-checked by the WS task.
    Project(Uuid),
}

/// An event on the in-process bus. `data` is an invalidation hint (ids and changed field
/// names), never a secret and never data the recipient could not read through an RPC.
#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    pub audience: Audience,
    /// Event name, e.g. `project.updated`.
    pub name: String,
    /// The project the event is about (from `data.project_id`), for `project:<id>` topics.
    pub project_id: Option<Uuid>,
    pub data: serde_json::Value,
    pub occurred_at: OffsetDateTime,
}

/// Default interval at which an open WebSocket re-validates its session.
pub const WS_REVALIDATE_EVERY: Duration = Duration::from_secs(60);

/// Open WebSockets per user (`WS_MAX_SOCKETS_PER_USER`).
#[derive(Debug, Default)]
pub struct SocketCounter {
    open: Mutex<HashMap<Uuid, usize>>,
}

/// One counted socket; dropping it frees the slot.
#[derive(Debug)]
pub struct SocketSlot {
    counter: Arc<SocketCounter>,
    user_id: Uuid,
}

impl SocketCounter {
    /// Takes a slot for `user_id` unless `max` sockets are already open.
    pub fn acquire(self: &Arc<Self>, user_id: Uuid, max: usize) -> Option<SocketSlot> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(user_id).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(SocketSlot {
            counter: self.clone(),
            user_id,
        })
    }
}

impl Drop for SocketSlot {
    fn drop(&mut self) {
        let mut open = self.counter.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.user_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.user_id);
            }
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<ApiConfig>,
    pub keyring: Arc<Keyring>,
    pub auth: AuthService,
    /// In-process event bus for `/api/v1/ws`. Stage 2+ will feed it from Postgres
    /// `LISTEN/NOTIFY` so worker events reach every API replica.
    pub events: broadcast::Sender<BroadcastEvent>,
    /// Optional live check of GitHub tokens on save (`GITHUB_TOKEN_CHECK`); `None` = off.
    pub github_check: Option<Arc<GithubCheckConfig>>,
    /// How often an open WebSocket re-validates its session ([`WS_REVALIDATE_EVERY`]).
    pub ws_revalidate: Duration,
    /// Open WebSockets per user.
    pub ws_sockets: Arc<SocketCounter>,
}

impl AppState {
    pub fn new(
        pool: PgPool,
        config: Arc<ApiConfig>,
        keyring: Arc<Keyring>,
    ) -> app_core::AppResult<Self> {
        let auth = AuthService::new(pool.clone(), keyring.clone(), config.clone())?;
        let (events, _) = broadcast::channel(1024);
        Ok(Self {
            pool,
            config,
            keyring,
            auth,
            events,
            github_check: None,
            ws_revalidate: WS_REVALIDATE_EVERY,
            ws_sockets: Arc::default(),
        })
    }

    /// Enables (or disables with `None`) the live GitHub token check.
    pub fn with_github_check(mut self, check: Option<GithubCheckConfig>) -> Self {
        self.github_check = check.map(Arc::new);
        self
    }

    /// Overrides the WebSocket session re-validation interval (tests use a short one).
    pub fn with_ws_revalidate(mut self, every: Duration) -> Self {
        self.ws_revalidate = every;
        self
    }

    /// Publishes an event to the WebSocket bus. `data` must never contain secrets; the WS task
    /// delivers the event only to sockets whose user matches `audience` and that subscribed to
    /// a topic covering it (`docs/api/ws-protocol.md` § 7). Having no subscriber is not an
    /// error.
    pub fn publish(&self, audience: Audience, name: &str, data: serde_json::Value) {
        let project_id = data
            .get("project_id")
            .and_then(|v| v.as_str())
            .and_then(|v| v.parse().ok());
        let _ = self.events.send(BroadcastEvent {
            audience,
            name: name.into(),
            project_id,
            data,
            occurred_at: OffsetDateTime::now_utc(),
        });
    }
}
