//! The LISTEN bridge (ADR 0036, `docs/design/stage2.md` § 6.7, § 21.2): one `LISTEN css_events`
//! connection per API replica turns worker (and other replicas') `pg_notify` payloads into bus
//! events for the WebSocket tasks.
//!
//! - Every payload is parsed with [`app_core::events::parse`] against a closed schema
//!   (allow-listed names, typed fields, no unknown keys, at most 1 KiB). Anything else is dropped
//!   and logged by error kind only (never the payload text, which could carry anything).
//! - The audience is derived from the event name ([`crate::state::stage2_broadcast`]), never from
//!   the payload, so a faulty or compromised worker can at most send spurious invalidation hints
//!   to the members of a project; the per-event authorisation of the socket task does the rest.
//! - Events this replica published itself were already delivered in-process; their echo is
//!   dropped by `event_id` ([`OwnEvents`]).
//! - After a lost connection the bridge reconnects (backoff 1 s doubling to 30 s) and sends
//!   `events.lagged` to every socket, because notifications sent meanwhile are lost.
//!
//! The bridge uses its own one-connection pool built from the API pool's options (so it never
//! takes a slot of the request pool) and stops when the API pool is closed or the last clone of
//! the [`crate::AppState`] is dropped.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use app_core::events::{self, CHANNEL};
use sqlx::PgPool;
use sqlx::postgres::{PgListener, PgPoolOptions};
use time::OffsetDateTime;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::state::{Audience, BroadcastEvent, EVENTS_LAGGED, OwnEvents, stage2_broadcast};

/// Shortest and longest pause before a reconnect attempt.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The running bridge; aborts its task when dropped.
#[derive(Debug)]
pub struct ListenerHandle {
    task: JoinHandle<()>,
    listening: Arc<AtomicBool>,
}

impl ListenerHandle {
    /// Whether the bridge currently holds its `LISTEN` connection.
    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts the bridge on the current Tokio runtime.
pub fn spawn(
    pool: PgPool,
    bus: broadcast::Sender<BroadcastEvent>,
    own: Arc<OwnEvents>,
) -> ListenerHandle {
    let listening = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(run(pool, bus, own, listening.clone()));
    ListenerHandle { task, listening }
}

/// What the bridge does with one notification payload.
#[derive(Debug)]
pub enum Outcome {
    /// Deliver this bus event.
    Deliver(BroadcastEvent),
    /// Our own event, already delivered in-process.
    OwnEcho,
    /// Refused by the closed schema (the reason is logged, the payload is not).
    Dropped(String),
}

/// Decides what happens to a payload (pure apart from the own-event set; unit-tested).
pub fn handle(payload: &str, own: &OwnEvents) -> Outcome {
    match events::parse(payload) {
        Ok(ev) => {
            if own.take(ev.event_id) {
                return Outcome::OwnEcho;
            }
            match stage2_broadcast(ev.spec, ev.project_id, ev.data) {
                Some(b) => Outcome::Deliver(b),
                None => Outcome::Dropped("audience without project".into()),
            }
        }
        Err(e) => Outcome::Dropped(e.to_string()),
    }
}

fn lagged() -> BroadcastEvent {
    BroadcastEvent {
        audience: Audience::Everyone,
        name: EVENTS_LAGGED.into(),
        project_id: None,
        data: serde_json::Value::Object(Default::default()),
        occurred_at: OffsetDateTime::now_utc(),
    }
}

async fn connect(pool: &PgPool) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(CHANNEL).await?;
    Ok(listener)
}

async fn run(
    api_pool: PgPool,
    bus: broadcast::Sender<BroadcastEvent>,
    own: Arc<OwnEvents>,
    listening: Arc<AtomicBool>,
) {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_lazy_with((*api_pool.connect_options()).clone());
    let closed = api_pool.close_event();
    tokio::pin!(closed);
    let mut backoff = BACKOFF_MIN;
    let mut connected_before = false;
    loop {
        let mut listener = tokio::select! {
            _ = &mut closed => break,
            r = connect(&pool) => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, retry_in_secs = backoff.as_secs(), "event bridge: LISTEN failed");
                    tokio::select! {
                        _ = &mut closed => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    continue;
                }
            },
        };
        listening.store(true, Ordering::Release);
        backoff = BACKOFF_MIN;
        if connected_before {
            tracing::info!("event bridge: LISTEN re-established; clients refetch");
            let _ = bus.send(lagged());
        }
        connected_before = true;
        loop {
            tokio::select! {
                _ = &mut closed => {
                    listening.store(false, Ordering::Release);
                    drop(listener);
                    pool.close().await;
                    return;
                }
                r = listener.try_recv() => match r {
                    Ok(Some(n)) => match handle(n.payload(), &own) {
                        Outcome::Deliver(ev) => {
                            let _ = bus.send(ev);
                        }
                        Outcome::OwnEcho => {}
                        Outcome::Dropped(why) => {
                            tracing::warn!(reason = %why, bytes = n.payload().len(), "event bridge: notification dropped");
                        }
                    },
                    // The connection was lost and re-established (with LISTEN); notifications in
                    // between are gone.
                    Ok(None) => {
                        tracing::warn!("event bridge: connection lost and re-established; clients refetch");
                        let _ = bus.send(lagged());
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "event bridge: connection lost");
                        listening.store(false, Ordering::Release);
                        break;
                    }
                },
            }
        }
    }
    listening.store(false, Ordering::Release);
    pool.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::ws::stage2_events as names;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn worker_events_become_project_events_and_admin_events_stay_admin() {
        let own = OwnEvents::default();
        let p = Uuid::new_v4();
        let (_, payload) =
            events::build(names::PROJECT_REPO_VISIBILITY_UPDATED, Some(p), json!({})).unwrap();
        let Outcome::Deliver(ev) = handle(&payload, &own) else {
            panic!("not delivered")
        };
        assert_eq!(ev.audience, Audience::Project(p));
        assert_eq!(ev.project_id, Some(p));
        assert_eq!(ev.name, names::PROJECT_REPO_VISIBILITY_UPDATED);
        assert_eq!(ev.data, json!({"project_id": p.to_string()}));

        let c = Uuid::new_v4();
        let (_, payload) = events::build(
            names::LLM_CONNECTOR_TESTED,
            None,
            json!({"connector_id": c}),
        )
        .unwrap();
        let Outcome::Deliver(ev) = handle(&payload, &own) else {
            panic!("not delivered")
        };
        assert_eq!(ev.audience, Audience::Admins);
        assert_eq!(ev.data, json!({"connector_id": c.to_string()}));
    }

    #[test]
    fn own_echo_is_dropped_once() {
        let own = OwnEvents::default();
        let (id, payload) = events::build(
            names::SCAN_CREATED,
            Some(Uuid::new_v4()),
            json!({"scan_id": Uuid::new_v4()}),
        )
        .unwrap();
        own.remember(id);
        assert!(matches!(handle(&payload, &own), Outcome::OwnEcho));
        assert!(matches!(handle(&payload, &own), Outcome::Deliver(_)));
    }

    #[test]
    fn malformed_or_unknown_payloads_are_dropped() {
        let own = OwnEvents::default();
        let p = Uuid::new_v4().to_string();
        let id = Uuid::new_v4().to_string();
        for bad in [
            "not json".to_owned(),
            "[]".to_owned(),
            json!({"event": "user.deleted", "event_id": id, "project_id": p}).to_string(),
            json!({"event": "session.revoked", "event_id": id}).to_string(),
            json!({"event": "scan.created", "event_id": id, "project_id": p, "scan_id": id, "audience": "admins"}).to_string(),
            json!({"event": "llm_connector.tested", "event_id": id, "project_id": p, "connector_id": id}).to_string(),
            "x".repeat(5000),
        ] {
            assert!(matches!(handle(&bad, &own), Outcome::Dropped(_)), "{bad}");
        }
    }

    #[test]
    fn the_own_event_set_is_bounded() {
        let own = OwnEvents::default();
        let first = Uuid::new_v4();
        own.remember(first);
        for _ in 0..5000 {
            own.remember(Uuid::new_v4());
        }
        assert!(!own.take(first));
    }
}
