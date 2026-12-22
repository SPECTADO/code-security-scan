//! WebSocket protocol `css.v1` at `GET /api/v1/ws` (authenticated, full session, same-origin).
//! Normative description: `docs/api/ws-protocol.md`.
//!
//! Text frames carrying one JSON object each, tagged by `type`. The client sends `request`s
//! (RPC with a correlation id); the server answers each with exactly one `response` and streams
//! `event`s for the implicit `user` topic and for the topics the client subscribed to.

use serde::{Deserialize, Serialize};

use crate::{ApiErrorBody, Timestamp};

/// Subprotocol the client must offer (`new WebSocket(url, ["css.v1"])`).
pub const PROTOCOL: &str = "css.v1";
/// Path of the upgrade endpoint.
pub const WS_PATH: &str = "/api/v1/ws";

/// Close codes used by the server (§ 6 of the protocol).
pub mod close {
    /// Normal close.
    pub const NORMAL: u16 = 1000;
    /// Server shutting down.
    pub const GOING_AWAY: u16 = 1001;
    /// Protocol violation (binary frames, repeated invalid messages).
    pub const POLICY: u16 = 1008;
    /// Client message larger than the limit.
    pub const TOO_BIG: u16 = 1009;
    /// Internal error.
    pub const INTERNAL: u16 = 1011;
    /// Server overloaded (event bus closed).
    pub const TRY_AGAIN_LATER: u16 = 1013;
    /// The session ended; call `GET /me` before reconnecting.
    pub const SESSION_ENDED: u16 = 4001;
    /// Sustained flooding after `too_many_requests` responses.
    pub const FLOODING: u16 = 4008;
}

/// Client -> server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Request(Request),
}

/// One RPC call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Correlation id: 1-64 characters of `[A-Za-z0-9._-]`, unique among in-flight requests.
    pub id: String,
    /// A method name from the catalogue (`ws-protocol.md` § 8).
    pub method: String,
    /// Method parameters (an object); absent means `{}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// Server -> client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// First message after the upgrade.
    Hello(Hello),
    /// The answer to one request.
    Response(Response),
    /// A server event the user is allowed to see.
    Event(Event),
    /// A frame that cannot be attributed to a request (invalid JSON, missing `type`/`id`,
    /// binary frame).
    Error { error: ApiErrorBody },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    /// Always [`PROTOCOL`].
    pub protocol: String,
    pub user_id: uuid::Uuid,
    pub session_id: uuid::Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub server_time: Timestamp,
    /// End of the step-up window; `null` when it is closed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub reauthenticated_until: Option<Timestamp>,
    /// The client sends `system.ping` this often.
    pub heartbeat_secs: u64,
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_message_bytes: usize,
    pub max_in_flight: usize,
    pub max_subscriptions: usize,
}

/// `ok: true` carries `result`; `ok: false` carries `error` (the REST `ApiErrorBody`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

/// A server event: an invalidation hint carrying ids and changed field names, never secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Event name, e.g. `"project.updated"`.
    pub event: String,
    /// `user`, `projects`, `project:<uuid>` or `admin`; absent for connection notices
    /// (`subscription.ended`, `events.lagged`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// The subscription that delivered the event; absent for the implicit `user` topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    pub data: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
}

/// `system.ping` params.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingParams {
    #[serde(default)]
    pub nonce: Option<String>,
}

/// `system.ping` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PongResult {
    pub nonce: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub server_time: Timestamp,
}

/// `events.subscribe` params. Topics: `projects`, `project:<uuid>`, `admin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeParams {
    pub topic: String,
}

/// `events.subscribe` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeResult {
    pub subscription_id: String,
    pub topic: String,
}

/// `events.unsubscribe` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeParams {
    pub subscription_id: String,
}

/// Stage-2 event names (`docs/design/stage2.md` § 21.2): invalidation hints with ids only. The
/// payload fields are checked against a closed schema by `app_core::events` (the worker publishes
/// through `pg_notify`, the API validates every payload and derives the audience from the name).
pub mod stage2_events {
    /// `{project_id, scan_id, continues_scan_id?}`; `continues_scan_id` names the earlier scan
    /// when the new scan is a continuation (§ 32.10).
    pub const SCAN_CREATED: &str = "scan.created";
    /// `{project_id, scan_id, status, phase}`.
    pub const SCAN_UPDATED: &str = "scan.updated";
    /// `{project_id, scan_id, phase, done, total}`, at most one per scan per 2 s.
    pub const SCAN_PROGRESS: &str = "scan.progress";
    /// `{project_id, scan_id, status}`.
    pub const SCAN_FINISHED: &str = "scan.finished";
    /// `{project_id, finding_id}`.
    pub const FINDING_CREATED: &str = "finding.created";
    /// `{project_id, finding_id, changed}`.
    pub const FINDING_UPDATED: &str = "finding.updated";
    /// `{project_id, finding_id}`.
    pub const FINDING_COMMENTED: &str = "finding.commented";
    /// `{project_id, version_id}`; also to admins.
    pub const THREAT_MODEL_PROPOSED: &str = "threat_model.proposed";
    /// `{project_id, version_id}`.
    pub const THREAT_MODEL_UPDATED: &str = "threat_model.updated";
    /// `{project_id, change_request_id}`.
    pub const THREAT_MODEL_CHANGE_REQUEST_UPDATED: &str = "threat_model.change_request.updated";
    /// `{project_id, finding_id, request_id}`; also to admins.
    pub const SEVERITY_OVERRIDE_UPDATED: &str = "severity_override.updated";
    /// `{project_id}`.
    pub const PROJECT_SCAN_CONFIG_UPDATED: &str = "project.scan_config.updated";
    /// `{project_id, schedule_id}`.
    pub const PROJECT_SCHEDULE_UPDATED: &str = "project.schedule.updated";
    /// `{project_id}`: the worker stored a new visibility check (ADR 0039); delivered on the
    /// `projects` and `project:<id>` topics.
    pub const PROJECT_REPO_VISIBILITY_UPDATED: &str = "project.repo_visibility.updated";
    /// `{connector_id}` (admins).
    pub const LLM_CONNECTOR_CREATED: &str = "llm_connector.created";
    /// `{connector_id}` (admins).
    pub const LLM_CONNECTOR_UPDATED: &str = "llm_connector.updated";
    /// `{connector_id}` (admins).
    pub const LLM_CONNECTOR_DELETED: &str = "llm_connector.deleted";
    /// `{connector_id}` (admins).
    pub const LLM_CONNECTOR_TESTED: &str = "llm_connector.tested";
    /// `{connector_id, model_id}` (admins).
    pub const LLM_MODEL_UPDATED: &str = "llm_model.updated";
    /// `{project_id?}` (admins).
    pub const AGENT_CONFIG_UPDATED: &str = "agent_config.updated";
    /// `{}` (admins).
    pub const SCAN_SETTINGS_UPDATED: &str = "scan_settings.updated";
    /// `{connector_id}` (admins): `llm.list_models` stored a new provider model list (§ 30.3).
    pub const LLM_CONNECTOR_MODELS_LISTED: &str = "llm_connector.models_listed";
    /// `{run_id}` (admins): a probe run changed status or recorded results (§ 30.7).
    pub const LLM_PROBE_UPDATED: &str = "llm_probe.updated";
    /// `{proposal_id?}` (admins): a proposal changed status or was applied (§ 34.13; renamed
    /// from `llm_setup.updated`).
    pub const LLM_ASSIGNMENT_UPDATED: &str = "llm_assignment.updated";
    /// `{connector_id, model_id?}` (admins): a health transition or a put back of a model
    /// (`model_id` set) or of a connector (§ 34.18).
    pub const LLM_HEALTH_CHANGED: &str = "llm_health.changed";
    /// `{}` (admins): the LLM settings or the decision model changed (§ 34.18).
    pub const LLM_SETTINGS_UPDATED: &str = "llm_settings.updated";
    /// `{project_id, profile_id}`: a profile version was created or its model layer changed
    /// (§ 31.11).
    pub const PROJECT_PROFILE_UPDATED: &str = "project.profile.updated";
    /// `{project_id}`: the repository access check of a project stored a result (§ 35.1);
    /// refetch `projects.get` / `projects.list` and `scans.availability`.
    pub const PROJECT_REPO_ACCESS_UPDATED: &str = "project.repo_access.updated";
    /// `{credential_id}` (admins): a credential's check or the access state of one of its
    /// projects changed (§ 35.1); refetch `github_credentials.list` / `.get`.
    pub const GITHUB_CREDENTIAL_ACCESS_UPDATED: &str = "github_credential.access_updated";

    /// Every stage-2 event name.
    pub const ALL: &[&str] = &[
        SCAN_CREATED,
        SCAN_UPDATED,
        SCAN_PROGRESS,
        SCAN_FINISHED,
        FINDING_CREATED,
        FINDING_UPDATED,
        FINDING_COMMENTED,
        THREAT_MODEL_PROPOSED,
        THREAT_MODEL_UPDATED,
        THREAT_MODEL_CHANGE_REQUEST_UPDATED,
        SEVERITY_OVERRIDE_UPDATED,
        PROJECT_SCAN_CONFIG_UPDATED,
        PROJECT_SCHEDULE_UPDATED,
        PROJECT_REPO_VISIBILITY_UPDATED,
        LLM_CONNECTOR_CREATED,
        LLM_CONNECTOR_UPDATED,
        LLM_CONNECTOR_DELETED,
        LLM_CONNECTOR_TESTED,
        LLM_MODEL_UPDATED,
        AGENT_CONFIG_UPDATED,
        SCAN_SETTINGS_UPDATED,
        LLM_CONNECTOR_MODELS_LISTED,
        LLM_PROBE_UPDATED,
        LLM_ASSIGNMENT_UPDATED,
        LLM_HEALTH_CHANGED,
        LLM_SETTINGS_UPDATED,
        PROJECT_PROFILE_UPDATED,
        PROJECT_REPO_ACCESS_UPDATED,
        GITHUB_CREDENTIAL_ACCESS_UPDATED,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_match_the_protocol_document() {
        let req: ClientMessage = serde_json::from_str(
            r#"{"type":"request","id":"r-42","method":"projects.get","params":{"id":"x"}}"#,
        )
        .unwrap();
        let ClientMessage::Request(r) = req;
        assert_eq!(r.id, "r-42");
        assert_eq!(r.method, "projects.get");

        let ok = ServerMessage::Response(Response {
            id: "r-1".into(),
            ok: true,
            result: Some(serde_json::json!({"ok":true})),
            error: None,
        });
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#"{"type":"response","id":"r-1","ok":true,"result":{"ok":true}}"#
        );
        let err = ServerMessage::Error {
            error: ApiErrorBody {
                code: crate::ErrorCode::BadRequest,
                message: "invalid message".into(),
                fields: vec![],
                retry_after_seconds: None,
                request_id: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&err).unwrap(),
            r#"{"type":"error","error":{"code":"bad_request","message":"invalid message"}}"#
        );
    }

    /// Wire contract of the optional timestamps of responses: the key is always written,
    /// `null` when empty, and a reader may rely on it. `with = "time::serde::rfc3339::option"`
    /// without `default` therefore requires the key; the committed wire-contract fixture lists
    /// these fields as not omittable, and adding `default` would change it.
    #[test]
    fn optional_timestamps_are_written_as_null_and_required() {
        let base = serde_json::json!({
            "protocol": PROTOCOL,
            "user_id": uuid::Uuid::nil(),
            "session_id": uuid::Uuid::nil(),
            "server_time": "2026-01-01T00:00:00Z",
            "heartbeat_secs": 25,
            "limits": {"max_message_bytes": 1, "max_in_flight": 1, "max_subscriptions": 1}
        });
        let err = serde_json::from_value::<Hello>(base.clone()).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing field `reauthenticated_until`"),
            "{err}"
        );
        let mut with_null = base;
        with_null["reauthenticated_until"] = serde_json::Value::Null;
        let hello: Hello = serde_json::from_value(with_null).expect("null");
        assert_eq!(hello.reauthenticated_until, None);
        let written = serde_json::to_value(&hello).unwrap();
        assert_eq!(written["reauthenticated_until"], serde_json::Value::Null);
    }
}
