//! Stage-2 event helper (`docs/design/stage2.md` § 6.7, § 21.2).
//!
//! The worker publishes invalidation hints with `pg_notify('css_events', payload)` inside the
//! transaction that changes the state, so an event never describes uncommitted state; the API
//! publishes its own the same way (multi-replica correctness) and ignores its echo by
//! `event_id`. The API's single `LISTEN css_events` connection parses every payload with
//! [`parse`] against a closed schema: allow-listed event names, `uuid`, integer, enum and
//! field-name-list fields only, no unknown keys, at most [`MAX_PAYLOAD_BYTES`]. The audience is
//! derived from the event name ([`Audience`]), never from the payload, so a faulty or compromised
//! worker can at most send spurious hints to the members of a project.
//!
//! Payload: `{"event": "<name>", "event_id": "<uuid>", "project_id": "<uuid>", ...fields}`.

use api_types::scans::{ScanPhase, ScanStatus};
use api_types::ws::stage2_events as names;
use serde_json::{Map, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{AppError, AppResult};

/// The notification channel.
pub const CHANNEL: &str = "css_events";
/// Largest accepted payload (PostgreSQL allows 8000 bytes; hints stay far below).
pub const MAX_PAYLOAD_BYTES: usize = 1024;
/// Most names in a `changed` field list.
const MAX_FIELD_NAMES: usize = 32;

/// Who receives an event (derived from its name only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// Members of the project (and admins through their implicit access).
    Project,
    /// Admins only.
    Admins,
    /// The project's members and every admin (pending approvals).
    ProjectAndAdmins,
}

/// Type of one payload field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    Uuid,
    /// Non-negative integer.
    Count,
    ScanStatus,
    ScanPhase,
    /// List of snake_case field names (`finding.updated` `changed`).
    Names,
}

/// The closed schema of one event.
#[derive(Debug)]
pub struct EventSpec {
    pub name: &'static str,
    pub audience: Audience,
    /// Whether `project_id` is required (project audiences) or forbidden (admin events).
    pub project_scoped: bool,
    /// `(field, type, required)`; `project_id` and `event_id` are implicit.
    pub fields: &'static [(&'static str, FieldType, bool)],
}

use Audience::{Admins, Project, ProjectAndAdmins};
use FieldType as F;

/// Every stage-2 event (§ 21.2).
pub const SPECS: &[EventSpec] = &[
    EventSpec {
        name: names::SCAN_CREATED,
        audience: Project,
        project_scoped: true,
        // `continues_scan_id`: the earlier scan of a continuation (§ 32.10).
        fields: &[
            ("scan_id", F::Uuid, true),
            ("continues_scan_id", F::Uuid, false),
        ],
    },
    EventSpec {
        name: names::SCAN_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[
            ("scan_id", F::Uuid, true),
            ("status", F::ScanStatus, true),
            ("phase", F::ScanPhase, true),
        ],
    },
    EventSpec {
        name: names::SCAN_PROGRESS,
        audience: Project,
        project_scoped: true,
        fields: &[
            ("scan_id", F::Uuid, true),
            ("phase", F::ScanPhase, true),
            ("done", F::Count, true),
            ("total", F::Count, true),
        ],
    },
    EventSpec {
        name: names::SCAN_FINISHED,
        audience: Project,
        project_scoped: true,
        fields: &[("scan_id", F::Uuid, true), ("status", F::ScanStatus, true)],
    },
    EventSpec {
        name: names::FINDING_CREATED,
        audience: Project,
        project_scoped: true,
        fields: &[("finding_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::FINDING_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[("finding_id", F::Uuid, true), ("changed", F::Names, false)],
    },
    EventSpec {
        name: names::FINDING_COMMENTED,
        audience: Project,
        project_scoped: true,
        fields: &[("finding_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::THREAT_MODEL_PROPOSED,
        audience: ProjectAndAdmins,
        project_scoped: true,
        fields: &[("version_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::THREAT_MODEL_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[("version_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::THREAT_MODEL_CHANGE_REQUEST_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[("change_request_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::SEVERITY_OVERRIDE_UPDATED,
        audience: ProjectAndAdmins,
        project_scoped: true,
        fields: &[("finding_id", F::Uuid, true), ("request_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::PROJECT_SCAN_CONFIG_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[],
    },
    EventSpec {
        name: names::PROJECT_SCHEDULE_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[("schedule_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::PROJECT_REPO_VISIBILITY_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[],
    },
    EventSpec {
        name: names::LLM_CONNECTOR_CREATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::LLM_CONNECTOR_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::LLM_CONNECTOR_DELETED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::LLM_CONNECTOR_TESTED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::LLM_MODEL_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true), ("model_id", F::Uuid, true)],
    },
    // A project override names its project in `scope_project_id`; the event still goes to admins only.
    EventSpec {
        name: names::AGENT_CONFIG_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("scope_project_id", F::Uuid, false)],
    },
    EventSpec {
        name: names::SCAN_SETTINGS_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[],
    },
    // LLM setup wizard (§ 30.13)
    EventSpec {
        name: names::LLM_CONNECTOR_MODELS_LISTED,
        audience: Admins,
        project_scoped: false,
        fields: &[("connector_id", F::Uuid, true)],
    },
    EventSpec {
        name: names::LLM_PROBE_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("run_id", F::Uuid, true)],
    },
    // Model failover and LLM settings (§ 34.18)
    EventSpec {
        name: names::LLM_ASSIGNMENT_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("proposal_id", F::Uuid, false)],
    },
    EventSpec {
        name: names::LLM_HEALTH_CHANGED,
        audience: Admins,
        project_scoped: false,
        fields: &[
            ("connector_id", F::Uuid, true),
            ("model_id", F::Uuid, false),
        ],
    },
    EventSpec {
        name: names::LLM_SETTINGS_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[],
    },
    // Project profile (§ 31.11)
    EventSpec {
        name: names::PROJECT_PROFILE_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[("profile_id", F::Uuid, true)],
    },
    // Repository access check (§ 35.1)
    EventSpec {
        name: names::PROJECT_REPO_ACCESS_UPDATED,
        audience: Project,
        project_scoped: true,
        fields: &[],
    },
    EventSpec {
        name: names::GITHUB_CREDENTIAL_ACCESS_UPDATED,
        audience: Admins,
        project_scoped: false,
        fields: &[("credential_id", F::Uuid, true)],
    },
];

/// The schema of `name`; `None` for a name that is not a stage-2 event.
pub fn spec(name: &str) -> Option<&'static EventSpec> {
    SPECS.iter().find(|s| s.name == name)
}

/// A validated event.
#[derive(Debug, Clone, PartialEq)]
pub struct StageEvent {
    pub event_id: Uuid,
    pub spec: &'static EventSpec,
    pub project_id: Option<Uuid>,
    /// The fields of the payload without `event`, `event_id` and `project_id`.
    pub data: Map<String, Value>,
}

impl PartialEq for EventSpec {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

/// Why a payload was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EventError {
    #[error("payload larger than {MAX_PAYLOAD_BYTES} bytes")]
    TooLarge,
    #[error("payload is not a JSON object")]
    NotAnObject,
    #[error("unknown event {0:?}")]
    UnknownEvent(String),
    #[error("field {0:?}: {1}")]
    Field(String, &'static str),
}

impl From<EventError> for AppError {
    fn from(e: EventError) -> Self {
        AppError::Internal(format!("invalid event: {e}"))
    }
}

fn check_field(t: FieldType, v: &Value) -> Result<(), &'static str> {
    let ok = match t {
        F::Uuid => v.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok()),
        F::Count => v.as_u64().is_some(),
        F::ScanStatus => v.as_str().and_then(ScanStatus::parse).is_some(),
        F::ScanPhase => v.as_str().and_then(ScanPhase::parse).is_some(),
        F::Names => v.as_array().is_some_and(|a| {
            a.len() <= MAX_FIELD_NAMES
                && a.iter().all(|n| {
                    n.as_str().is_some_and(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && s.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    })
                })
        }),
    };
    if ok {
        Ok(())
    } else {
        Err("wrong type or value")
    }
}

fn validate(obj: &Map<String, Value>) -> Result<StageEvent, EventError> {
    let name = obj
        .get("event")
        .and_then(Value::as_str)
        .ok_or(EventError::Field("event".into(), "missing"))?;
    let spec =
        spec(name).ok_or_else(|| EventError::UnknownEvent(name.chars().take(64).collect()))?;
    let event_id = obj
        .get("event_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(EventError::Field(
            "event_id".into(),
            "missing or not a uuid",
        ))?;
    let project_id = match (obj.get("project_id"), spec.project_scoped) {
        (Some(v), true) => Some(
            v.as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(EventError::Field("project_id".into(), "not a uuid"))?,
        ),
        (None, true) => return Err(EventError::Field("project_id".into(), "missing")),
        (Some(_), false) => {
            return Err(EventError::Field(
                "project_id".into(),
                "not allowed for an admin event",
            ));
        }
        (None, false) => None,
    };
    let mut data = Map::new();
    for (k, v) in obj {
        if matches!(k.as_str(), "event" | "event_id" | "project_id") {
            continue;
        }
        let (_, t, _) = spec
            .fields
            .iter()
            .find(|(f, _, _)| f == k)
            .ok_or_else(|| EventError::Field(k.chars().take(64).collect(), "unknown field"))?;
        check_field(*t, v).map_err(|why| EventError::Field(k.clone(), why))?;
        data.insert(k.clone(), v.clone());
    }
    for (f, _, required) in spec.fields {
        if *required && !data.contains_key(*f) {
            return Err(EventError::Field((*f).into(), "missing"));
        }
    }
    Ok(StageEvent {
        event_id,
        spec,
        project_id,
        data,
    })
}

/// Parses and validates a notification payload.
pub fn parse(payload: &str) -> Result<StageEvent, EventError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(EventError::TooLarge);
    }
    let v: Value = serde_json::from_str(payload).map_err(|_| EventError::NotAnObject)?;
    let obj = v.as_object().ok_or(EventError::NotAnObject)?;
    validate(obj)
}

/// Builds a validated payload with a fresh `event_id`. `data` must be an object of the event's
/// fields (without `project_id`).
pub fn build(
    name: &str,
    project_id: Option<Uuid>,
    data: Value,
) -> Result<(Uuid, String), EventError> {
    let Value::Object(mut obj) = data else {
        return Err(EventError::NotAnObject);
    };
    let event_id = Uuid::new_v4();
    obj.insert("event".into(), Value::String(name.to_owned()));
    obj.insert("event_id".into(), Value::String(event_id.to_string()));
    if let Some(p) = project_id {
        obj.insert("project_id".into(), Value::String(p.to_string()));
    }
    validate(&obj)?;
    let payload = Value::Object(obj).to_string();
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(EventError::TooLarge);
    }
    Ok((event_id, payload))
}

/// Publishes an event on [`CHANNEL`] inside the caller's transaction (delivered on commit).
/// Returns the `event_id` (the API remembers it to drop its own echo).
pub async fn publish(
    conn: &mut PgConnection,
    name: &str,
    project_id: Option<Uuid>,
    data: Value,
) -> AppResult<Uuid> {
    let (event_id, payload) = build(name, project_id, data)?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(payload)
        .execute(conn)
        .await?;
    Ok(event_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_stage2_event_name_has_a_schema() {
        for n in names::ALL {
            assert!(spec(n).is_some(), "{n}");
        }
        assert_eq!(SPECS.len(), names::ALL.len());
    }

    #[test]
    fn round_trip_of_a_progress_hint() {
        let p = Uuid::new_v4();
        let s = Uuid::new_v4();
        let (id, payload) = build(
            names::SCAN_PROGRESS,
            Some(p),
            json!({"scan_id": s, "phase": "hunt", "done": 3, "total": 10}),
        )
        .unwrap();
        let e = parse(&payload).unwrap();
        assert_eq!(e.event_id, id);
        assert_eq!(e.project_id, Some(p));
        assert_eq!(e.spec.audience, Audience::Project);
        assert_eq!(e.data["done"], 3);
    }

    #[test]
    fn a_continuation_names_the_earlier_scan_in_scan_created() {
        let (p, s, earlier) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let (_, payload) = build(
            names::SCAN_CREATED,
            Some(p),
            json!({"scan_id": s, "continues_scan_id": earlier}),
        )
        .unwrap();
        assert_eq!(
            parse(&payload).unwrap().data["continues_scan_id"],
            json!(earlier)
        );
        // Optional: an ordinary scan omits it; a malformed id is refused.
        assert!(build(names::SCAN_CREATED, Some(p), json!({"scan_id": s})).is_ok());
        assert!(
            build(
                names::SCAN_CREATED,
                Some(p),
                json!({"scan_id": s, "continues_scan_id": "x"})
            )
            .is_err()
        );
    }

    #[test]
    fn audiences_come_from_the_name() {
        assert_eq!(
            spec(names::THREAT_MODEL_PROPOSED).unwrap().audience,
            Audience::ProjectAndAdmins
        );
        assert_eq!(
            spec(names::LLM_CONNECTOR_TESTED).unwrap().audience,
            Audience::Admins
        );
    }

    #[test]
    fn refuses_anything_outside_the_schema() {
        let p = Uuid::new_v4().to_string();
        let id = Uuid::new_v4().to_string();
        let s = Uuid::new_v4().to_string();
        let bad = [
            json!({"event": "user.deleted", "event_id": id, "project_id": p}),
            json!({"event": "scan.created", "event_id": id}),
            json!({"event": "scan.created", "event_id": id, "project_id": p}),
            json!({"event": "scan.created", "event_id": "x", "project_id": p, "scan_id": s}),
            json!({"event": "scan.created", "event_id": id, "project_id": p, "scan_id": s, "audience": "admins"}),
            json!({"event": "scan.updated", "event_id": id, "project_id": p, "scan_id": s, "status": "hacked", "phase": "hunt"}),
            json!({"event": "scan.progress", "event_id": id, "project_id": p, "scan_id": s, "phase": "hunt", "done": -1, "total": 1}),
            json!({"event": "finding.updated", "event_id": id, "project_id": p, "finding_id": s, "changed": ["Bad Name"]}),
            json!({"event": "llm_connector.tested", "event_id": id, "project_id": p, "connector_id": s}),
        ];
        for b in bad {
            assert!(parse(&b.to_string()).is_err(), "{b}");
        }
        assert_eq!(parse("[]"), Err(EventError::NotAnObject));
        assert_eq!(parse(&"x".repeat(2000)), Err(EventError::TooLarge));
    }
}
