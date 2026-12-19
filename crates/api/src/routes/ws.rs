//! `GET /api/v1/ws` — authenticated WebSocket (full session, same-origin `Origin`).
//!
//! Stage 1: `hello` on connect, `ping`/`pong`, and forwarding of in-process events
//! ([`crate::state::BroadcastEvent`]) whose audience matches the user: own events, admin events
//! for admins, project events for admins and current members. The session is re-validated every
//! [`AppState::ws_revalidate`] (60 s by default) by its id — so a cookie rotation (re-auth, login
//! step) does not end the socket, but logout, revocation, expiry, idle timeout, a disabled or
//! deleted account do (an `unauthenticated` error frame is sent first). The user's role and
//! project memberships are re-read at the same time, and immediately when an own
//! `project.access.changed` / `session.revoked` event arrives.

use std::collections::HashMap;

use api_types::ErrorCode;
use api_types::ws::{ClientMessage, ServerMessage};
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::Response;
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extract::FullSession;
use crate::middleware::origin_allowed;
use crate::state::{AppState, Audience};

/// Own events after which the connection re-validates immediately (role and memberships are
/// re-read, a revoked session ends the socket).
const ACCESS_EVENTS: [&str; 2] = ["project.access.changed", "session.revoked"];

/// Largest accepted client message (contract: 64 KiB).
const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// `GET /ws` (full session).
pub async fn upgrade(
    State(state): State<AppState>,
    FullSession(who): FullSession,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    // Browsers always send Origin on WebSocket handshakes; cross-site sockets are refused.
    if !origin_allowed(&state, &headers) {
        return Err(ApiError::code(
            ErrorCode::CsrfRejected,
            "missing or foreign Origin",
        ));
    }
    let conn = Connection {
        session_id: who.session.id,
        user_id: who.user.id,
        is_admin: who.is_admin(),
        memberships: HashMap::new(),
    };
    Ok(ws
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| run(socket, state, conn)))
}

/// What one connection knows about its user; refreshed on every re-validation.
struct Connection {
    session_id: Uuid,
    user_id: Uuid,
    is_admin: bool,
    /// Cached project visibility (`true` = member of a live project).
    memberships: HashMap<Uuid, bool>,
}

impl Connection {
    /// Audience filter. Project membership is looked up once per project and cached until the
    /// next re-validation.
    async fn may_see(&mut self, state: &AppState, audience: &Audience) -> bool {
        match audience {
            Audience::User(id) => *id == self.user_id,
            Audience::Admins => self.is_admin,
            Audience::Project(project_id) => {
                if self.is_admin {
                    return true;
                }
                if let Some(v) = self.memberships.get(project_id) {
                    return *v;
                }
                let member =
                    app_core::repo::members::level_for(&state.pool, *project_id, self.user_id)
                        .await
                        .map(|l| l.is_some())
                        .unwrap_or(false);
                self.memberships.insert(*project_id, member);
                member
            }
        }
    }

    /// `true` for an own event that changes what this user may see.
    fn affects_access(&self, ev: &crate::state::BroadcastEvent) -> bool {
        matches!(ev.audience, Audience::User(id) if id == self.user_id)
            && ACCESS_EVENTS.contains(&ev.event.name.as_str())
    }

    /// `true` while the session is live, `full`, not idle and its user enabled; refreshes the
    /// role and clears the membership cache.
    async fn revalidate(&mut self, state: &AppState) -> bool {
        let role: Result<Option<String>, sqlx::Error> = sqlx::query_scalar(
            "SELECT u.role FROM sessions s
             JOIN users u ON u.id = s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL
             WHERE s.id = $1 AND s.user_id = $2 AND s.state = 'full' AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND s.last_seen_at > now() - make_interval(secs => $3)",
        )
        .bind(self.session_id)
        .bind(self.user_id)
        .bind(state.config.sessions.idle_timeout.as_secs_f64())
        .fetch_optional(&state.pool)
        .await;
        match role {
            Ok(Some(role)) => {
                self.is_admin = role == "admin";
                self.memberships.clear();
                true
            }
            Ok(None) => false,
            Err(e) => {
                // A database outage ends the socket; the client reconnects and authenticates.
                tracing::warn!(error = %e, "WebSocket session re-validation failed");
                false
            }
        }
    }
}

async fn send(socket: &mut WebSocket, msg: &ServerMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(text) => socket.send(Message::Text(text.into())).await.is_ok(),
        Err(_) => false,
    }
}

async fn run(mut socket: WebSocket, state: AppState, mut conn: Connection) {
    let mut events = state.events.subscribe();
    let mut revalidate = tokio::time::interval(state.ws_revalidate);
    revalidate.tick().await; // the first tick fires immediately

    if !send(
        &mut socket,
        &ServerMessage::Hello {
            user_id: conn.user_id,
            server_time: OffsetDateTime::now_utc(),
        },
    )
    .await
    {
        return;
    }

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else { break };
                match msg {
                    Message::Text(text) => {
                        let reply = match serde_json::from_str::<ClientMessage>(text.as_str()) {
                            Ok(ClientMessage::Ping { nonce }) => ServerMessage::Pong {
                                nonce,
                                server_time: OffsetDateTime::now_utc(),
                            },
                            Err(_) => ServerMessage::Error {
                                code: ErrorCode::BadRequest,
                                message: "unknown message".into(),
                            },
                        };
                        if !send(&mut socket, &reply).await { break; }
                    }
                    Message::Binary(_) => {
                        let reply = ServerMessage::Error {
                            code: ErrorCode::BadRequest,
                            message: "binary frames are not part of the protocol".into(),
                        };
                        if !send(&mut socket, &reply).await { break; }
                    }
                    Message::Close(_) => break,
                    // Ping/Pong frames are answered by the library.
                    Message::Ping(_) | Message::Pong(_) => {}
                }
            }
            ev = events.recv() => {
                match ev {
                    Ok(ev) => {
                        // A change of this user's access (membership, role, revoked sessions)
                        // re-validates at once instead of at the next tick, so cached
                        // visibility never outlives the change.
                        if conn.affects_access(&ev) && !conn.revalidate(&state).await {
                            let _ = send(&mut socket, &ServerMessage::Error {
                                code: ErrorCode::Unauthenticated,
                                message: "session ended".into(),
                            }).await;
                            break;
                        }
                        if conn.may_see(&state, &ev.audience).await
                            && !send(&mut socket, &ServerMessage::Event(ev.event)).await
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "WebSocket client lagged; events dropped");
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            _ = revalidate.tick() => {
                if !conn.revalidate(&state).await {
                    let _ = send(&mut socket, &ServerMessage::Error {
                        code: ErrorCode::Unauthenticated,
                        message: "session ended".into(),
                    }).await;
                    break;
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}
