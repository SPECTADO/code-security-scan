//! WebSocket protocol at `GET /api/v1/ws` (authenticated, full session, same-origin).
//!
//! Text frames carrying JSON, tagged by `type`. Stage 1 only implements `hello`, `ping`/`pong`
//! and a generic `event` envelope; later stages add topics (scan progress, findings).

use serde::{Deserialize, Serialize};

use crate::Timestamp;

/// Client -> server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Ping {
        #[serde(default)]
        nonce: Option<String>,
    },
}

/// Server -> client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// First message after the upgrade.
    Hello {
        user_id: uuid::Uuid,
        #[serde(with = "time::serde::rfc3339")]
        server_time: Timestamp,
    },
    Pong {
        nonce: Option<String>,
        #[serde(with = "time::serde::rfc3339")]
        server_time: Timestamp,
    },
    /// A server event the user is allowed to see.
    Event(ServerEvent),
    /// Protocol error; the server may close the socket afterwards.
    Error {
        code: crate::ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerEvent {
    /// E.g. `"system"`, later `"project:<id>:scans"`.
    pub topic: String,
    /// Event name within the topic, e.g. `"session.revoked"`.
    pub name: String,
    pub payload: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
}
