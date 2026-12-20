//! Shared application state.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_core::config::ApiConfig;
use app_core::crypto::Keyring;
use app_core::events::{self as stage_events, EventSpec};
use auth::AuthService;
use sqlx::{PgConnection, PgPool};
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
    /// Every socket, outside any topic. Only for `events.lagged` (no data): the LISTEN bridge
    /// sends it after it lost its database connection, so clients refetch.
    Everyone,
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

/// The event name of the "refetch everything" hint (`docs/api/ws-protocol.md` § 7).
pub const EVENTS_LAGGED: &str = "events.lagged";

/// Most remembered ids of events this replica published itself (§ 21.2: the LISTEN bridge drops
/// their echo).
const OWN_EVENTS_CAP: usize = 4096;

/// Ids of stage-2 events this replica already delivered in-process; the LISTEN bridge drops
/// their `pg_notify` echo once.
#[derive(Debug, Default)]
pub struct OwnEvents {
    inner: Mutex<(HashSet<Uuid>, VecDeque<Uuid>)>,
}

impl OwnEvents {
    /// Remembers `id` (the oldest id is forgotten beyond the cap).
    pub fn remember(&self, id: Uuid) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.insert(id) {
            g.1.push_back(id);
            while g.1.len() > OWN_EVENTS_CAP {
                if let Some(old) = g.1.pop_front() {
                    g.0.remove(&old);
                }
            }
        }
    }

    /// `true` (and forgets it) when `id` is one of ours.
    pub fn take(&self, id: Uuid) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.remove(&id) {
            g.1.retain(|x| *x != id);
            true
        } else {
            false
        }
    }
}

/// A stage-2 event whose `pg_notify` is part of an open transaction; [`AppState::emit`] delivers
/// it in-process after the commit.
#[derive(Debug, Clone)]
#[must_use = "emit the event after the commit"]
pub struct PendingEvent {
    spec: &'static EventSpec,
    project_id: Option<Uuid>,
    data: serde_json::Map<String, serde_json::Value>,
}

/// The bus event of a validated stage-2 event. The audience comes from the event name only
/// (`app_core::events`): project events (including the ones also meant for admins) go to
/// `Audience::Project`, whose members and every admin may see them; the `admin` topic then
/// carries the admin part (`ws::connection`).
pub fn stage2_broadcast(
    spec: &'static EventSpec,
    project_id: Option<Uuid>,
    mut data: serde_json::Map<String, serde_json::Value>,
) -> Option<BroadcastEvent> {
    let audience = match (spec.audience, project_id) {
        (stage_events::Audience::Admins, None) => Audience::Admins,
        (stage_events::Audience::Project | stage_events::Audience::ProjectAndAdmins, Some(p)) => {
            data.insert("project_id".into(), p.to_string().into());
            Audience::Project(p)
        }
        _ => return None,
    };
    Some(BroadcastEvent {
        audience,
        name: spec.name.into(),
        project_id,
        data: serde_json::Value::Object(data),
        occurred_at: OffsetDateTime::now_utc(),
    })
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
    /// Stage-2 events this replica published (their LISTEN echo is dropped).
    pub own_events: Arc<OwnEvents>,
    /// The LISTEN bridge (`crate::events_listener`); stops when the last clone of the state is
    /// dropped or the pool is closed.
    listener: Option<Arc<crate::events_listener::ListenerHandle>>,
}

impl AppState {
    pub fn new(
        pool: PgPool,
        config: Arc<ApiConfig>,
        keyring: Arc<Keyring>,
    ) -> app_core::AppResult<Self> {
        let auth = AuthService::new(pool.clone(), keyring.clone(), config.clone())?;
        let (events, _) = broadcast::channel(1024);
        let own_events: Arc<OwnEvents> = Arc::default();
        // The LISTEN bridge of worker events (ADR 0036, § 6.7) starts with the state when a Tokio
        // runtime is running (the server and the tests); its task holds only the bus sender, the
        // own-event set and a pool handle, never the state itself.
        let listener = tokio::runtime::Handle::try_current().ok().map(|_| {
            Arc::new(crate::events_listener::spawn(
                pool.clone(),
                events.clone(),
                own_events.clone(),
            ))
        });
        Ok(Self {
            pool,
            config,
            keyring,
            auth,
            events,
            github_check: None,
            ws_revalidate: WS_REVALIDATE_EVERY,
            ws_sockets: Arc::default(),
            own_events,
            listener,
        })
    }

    /// Whether the LISTEN bridge holds its database connection (tests wait for it).
    pub fn listener_ready(&self) -> bool {
        self.listener.as_ref().is_some_and(|l| l.is_listening())
    }

    /// Writes a stage-2 event with `pg_notify` inside the caller's transaction (other replicas
    /// receive it on commit) and returns it for [`Self::emit`] after the commit. `data` holds the
    /// event's fields without `project_id`; a payload outside the event's closed schema is an
    /// internal error, never sent.
    pub async fn notify(
        &self,
        conn: &mut PgConnection,
        name: &str,
        project_id: Option<Uuid>,
        data: serde_json::Value,
    ) -> app_core::AppResult<PendingEvent> {
        let spec = stage_events::spec(name)
            .ok_or_else(|| app_core::AppError::Internal(format!("unknown event {name}")))?;
        let event_id = stage_events::publish(conn, name, project_id, data.clone()).await?;
        // Remembered before the commit, so the echo can never overtake the in-process delivery.
        self.own_events.remember(event_id);
        let data = match data {
            serde_json::Value::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        Ok(PendingEvent {
            spec,
            project_id,
            data,
        })
    }

    /// Delivers events written with [`Self::notify`] to this replica's sockets (call after the
    /// commit; a rolled-back transaction's events are simply dropped).
    pub fn emit(&self, events: impl IntoIterator<Item = PendingEvent>) {
        for ev in events {
            if let Some(b) = stage2_broadcast(ev.spec, ev.project_id, ev.data) {
                let _ = self.events.send(b);
            }
        }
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
