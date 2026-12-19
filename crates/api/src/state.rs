//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use app_core::config::ApiConfig;
use app_core::crypto::Keyring;
use auth::AuthService;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::github_check::GithubCheckConfig;

/// Who may receive a WebSocket event. The WS task filters on this; never broadcast without an
/// audience check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    User(Uuid),
    Admins,
    /// Members of a project (and admins). Membership is re-checked by the WS task.
    Project(Uuid),
}

#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    pub audience: Audience,
    pub event: api_types::ws::ServerEvent,
}

/// Default interval at which an open WebSocket re-validates its session.
pub const WS_REVALIDATE_EVERY: Duration = Duration::from_secs(60);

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

    /// Publishes a `system` event to the WebSocket bus. Payloads must never contain secrets;
    /// the WS task delivers the event only to connections whose user matches `audience`.
    /// Having no subscriber is not an error.
    pub fn publish(&self, audience: Audience, name: &str, payload: serde_json::Value) {
        let _ = self.events.send(BroadcastEvent {
            audience,
            event: api_types::ws::ServerEvent {
                topic: "system".into(),
                name: name.into(),
                payload,
                occurred_at: OffsetDateTime::now_utc(),
            },
        });
    }
}
