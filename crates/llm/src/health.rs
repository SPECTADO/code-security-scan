//! Instance-wide model health as the LLM layer sees it (`docs/design/stage2.md` § 34.4-§ 34.7,
//! ADR 0049 D26).
//!
//! - [`signal_of`]: the health signal of one attempt (§ 34.4) from its result.
//! - [`HealthGate`]: what [`crate::LlmClient`] asks before a call (is the model available, or may
//!   this call be its trial) and tells after every attempt (the signal), plus the scan's model
//!   events (§ 34.17). The worker implements it over the database with a cached view
//!   (`worker::llm_health`); [`MemoryGate`] implements the same rules in memory for tests and
//!   tools.
//! - [`is_out_of_rotation`]: whether a call failed because no model of its group was available
//!   (replaces the per-scan circuit breaker of ADR 0040 / § 33.4); the class says whether the
//!   cause was a hard refusal (`llm refused`) or soft failures (`llm unreachable`).
//!
//! A gate that cannot reach its store fails open: the call is made (and recorded) as without
//! health, so health never stops a scan by itself.

use std::collections::HashMap;
use std::sync::Mutex;

use api_types::llm::{AgentGroup, HealthCause, HealthState, LlmErrorClass, ModelRole};
use api_types::scans::ModelSwitchKind;
pub use app_core::llm_health::Signal;
use app_core::llm_health::{self as rules, HealthRow, Kind, Reason};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::LlmError;
use crate::provider_error::{CallFailure, classify};

/// The signal of one attempt (§ 34.4): `None` = the provider answered successfully.
pub fn signal_of(failed: Option<&LlmError>) -> Signal {
    match failed {
        None => Signal::Answered,
        // The model answered: with a refusal, or with output that did not match the schema.
        Some(LlmError::Refused | LlmError::SchemaInvalid(_)) => Signal::Answered,
        Some(e) => match classify(e) {
            Some(f) => Signal::of_class(f.class),
            // Cancelled, a budget denial, not implemented: says nothing about the provider.
            None => Signal::Neutral,
        },
    }
}

/// The signal of one attempt when the caller knows whether another attempt on the same model
/// follows (§ 34.4, ADR 0055): a `rate_limited` answer is neutral while the call still retries,
/// but counts as a **soft** failure when the call gives up on the model because of it (its
/// retries are used up, it was the trial's one attempt, or the provider's `Retry-After` is
/// longer than the client waits). Three such give-ups in a row take the model out with the
/// usual backoff, so a rate limit that never lifts cannot make a scan spin. Every other result
/// has the signal of [`signal_of`].
pub fn signal_of_attempt(failed: Option<&LlmError>, gives_up: bool) -> Signal {
    match failed {
        Some(LlmError::RateLimited { .. }) if gives_up => Signal::Soft,
        other => signal_of(other),
    }
}

/// Whether a call failed because every model of its group was out of rotation (§ 34.7 step 4).
pub fn is_out_of_rotation(e: &LlmError) -> bool {
    matches!(e, LlmError::OutOfRotation { .. })
}

/// The class of an [`LlmError::OutOfRotation`]; `None` for any other error.
pub fn out_of_rotation_class(e: &LlmError) -> Option<LlmErrorClass> {
    match e {
        LlmError::OutOfRotation { class } => Some(*class),
        _ => None,
    }
}

/// A model as health knows it: its own row and its connector's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GateModel {
    pub model_id: Uuid,
    pub connector_id: Uuid,
}

/// Why a model is not available (the row that decides it, § 34.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutInfo {
    pub cause: HealthCause,
    pub class: LlmErrorClass,
    pub http_status: Option<i16>,
    /// A trial is due from this time.
    pub out_until: Option<OffsetDateTime>,
    /// `out_since` of the deciding row: one out episode (deduplicates the scan's events).
    pub episode: OffsetDateTime,
    /// Taken out by a hard refusal (`insufficient_credit`, `auth`, `model_not_found`).
    pub hard: bool,
}

impl OutInfo {
    /// The out info of the deciding row of a model, `None` while both rows are healthy.
    pub fn of(model: &HealthRow, connector: &HealthRow) -> Option<Self> {
        let (row, cause) = if !connector.is_healthy()
            && (model.is_healthy()
                || rules::worse(model.out_state(), connector.out_state()) == connector.out_state())
        {
            (connector, HealthCause::Connector)
        } else if !model.is_healthy() {
            (model, HealthCause::Model)
        } else {
            return None;
        };
        let reason = row.reason.as_ref()?;
        Some(Self {
            cause,
            class: reason.class,
            http_status: reason.http_status,
            out_until: row.out_until,
            episode: row.out_since.unwrap_or(OffsetDateTime::UNIX_EPOCH),
            hard: row.is_hard(),
        })
    }
}

/// The trial tokens a call claimed (§ 34.5): the connector's, the model's, or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrialClaim {
    pub connector: Option<Uuid>,
    pub model: Option<Uuid>,
}

impl TrialClaim {
    pub fn is_trial(&self) -> bool {
        self.connector.is_some() || self.model.is_some()
    }
}

/// What the gate answers before a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Both rows are healthy: call with the normal retry rules.
    Available,
    /// This call won the trial claim of every row that is not healthy: one attempt, no retries.
    Trial(TrialClaim),
    /// Not available and no trial could be claimed: skipped without a request, a reservation or
    /// a recorded call.
    Out(OutInfo),
}

/// A model named in a scan model event (names are snapshots, § 34.17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventModel {
    pub id: Uuid,
    pub name: String,
    pub role: Option<ModelRole>,
}

/// One scan model event (`scan_model_events`, § 34.17). Never provider text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEvent {
    pub group: AgentGroup,
    pub kind: ModelSwitchKind,
    pub from: Option<EventModel>,
    pub to: Option<EventModel>,
    pub error_class: Option<LlmErrorClass>,
    pub http_status: Option<i16>,
    pub cause: Option<HealthCause>,
    pub out_until: Option<OffsetDateTime>,
    /// The out episode that caused the event (`OffsetDateTime::UNIX_EPOCH` when the model left
    /// was not out of rotation, e.g. a model refusal: one such event per scan).
    pub episode: OffsetDateTime,
}

/// Instance-wide health behind the client (§ 34.5).
#[async_trait::async_trait]
pub trait HealthGate: Send + Sync {
    /// Whether `m` may be called now; claims its trial when one is due (connector row first,
    /// then the model row; a failed second claim releases the first).
    async fn admit(&self, m: GateModel) -> Admission;
    /// Whether `m` is still available (checked before every retry): the cached view only, no
    /// claim.
    async fn available(&self, m: GateModel) -> bool;
    /// Applies one attempt's signal (§ 34.4); with `trial` the attempt was the trial call.
    async fn report(
        &self,
        m: GateModel,
        signal: Signal,
        failure: Option<&CallFailure>,
        trial: TrialClaim,
    );
    /// Why `m` is out now (`None` while available), after the reports this process made.
    async fn out_info(&self, m: GateModel) -> Option<OutInfo>;
    /// Records a scan model event (deduplicated per scan, group, kind, models and episode; at
    /// most 200 per scan).
    async fn scan_event(&self, scan_id: Uuid, ev: ModelEvent);
}

/// The reason stored on a health row from a classified failure.
pub fn reason_of(f: &CallFailure) -> Reason {
    Reason {
        class: f.class,
        http_status: f.http_status.and_then(|s| i16::try_from(s).ok()),
        message: f.message.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// In memory

#[derive(Default)]
struct MemoryState {
    models: HashMap<Uuid, HealthRow>,
    connectors: HashMap<Uuid, HealthRow>,
    events: Vec<(Uuid, ModelEvent)>,
    offset: time::Duration,
    claims: u32,
}

/// [`HealthGate`] over the rules of `app_core::llm_health` kept in memory (tests and tools): the
/// same transitions as the database, one process only.
#[derive(Default)]
pub struct MemoryGate {
    state: Mutex<MemoryState>,
}

impl MemoryGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut MemoryState) -> R) -> R {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    fn now(s: &MemoryState) -> OffsetDateTime {
        OffsetDateTime::now_utc() + s.offset
    }

    /// Moves this gate's clock forward (a trial becomes due).
    pub fn advance(&self, d: time::Duration) {
        self.with(|s| s.offset += d);
    }

    /// The model's own row.
    pub fn model(&self, id: Uuid) -> HealthRow {
        self.with(|s| s.models.get(&id).cloned().unwrap_or_default())
    }

    /// The connector's row.
    pub fn connector(&self, id: Uuid) -> HealthRow {
        self.with(|s| s.connectors.get(&id).cloned().unwrap_or_default())
    }

    /// Every event recorded, in order.
    pub fn events(&self) -> Vec<(Uuid, ModelEvent)> {
        self.with(|s| s.events.clone())
    }

    /// Trial claims granted so far.
    pub fn claims(&self) -> u32 {
        self.with(|s| s.claims)
    }

    /// Puts a model or connector row back (an admin's put back).
    pub fn put_back(&self, id: Uuid) {
        self.with(|s| {
            let now = Self::now(s);
            for map in [&mut s.models, &mut s.connectors] {
                if let Some(r) = map.get_mut(&id)
                    && !r.is_healthy()
                {
                    *r = rules::back(api_types::llm::HealthBackVia::Admin, None, now);
                }
            }
        });
    }

    fn claim(row: &mut HealthRow, now: OffsetDateTime) -> Option<Uuid> {
        if !row.trial_due(now) {
            return None;
        }
        let token = Uuid::new_v4();
        row.state = HealthState::Trial;
        row.trial_token = Some(token);
        row.trial_lease_until = Some(now + time::Duration::minutes(11));
        Some(token)
    }

    fn release(row: &mut HealthRow, token: Uuid, now: OffsetDateTime, kind: Kind) {
        if let Some((r, _)) = rules::apply_any(kind, row, Signal::Neutral, None, Some(token), now) {
            *row = r;
        }
    }
}

#[async_trait::async_trait]
impl HealthGate for MemoryGate {
    async fn admit(&self, m: GateModel) -> Admission {
        self.with(|s| {
            let now = Self::now(s);
            let c = s
                .connectors
                .get(&m.connector_id)
                .cloned()
                .unwrap_or_default();
            let mo = s.models.get(&m.model_id).cloned().unwrap_or_default();
            if c.is_healthy() && mo.is_healthy() {
                return Admission::Available;
            }
            let out = || {
                OutInfo::of(&mo, &c)
                    .map(Admission::Out)
                    .unwrap_or(Admission::Available)
            };
            if (!c.is_healthy() && !c.trial_due(now)) || (!mo.is_healthy() && !mo.trial_due(now)) {
                return out();
            }
            let mut claim = TrialClaim::default();
            if !c.is_healthy() {
                let row = s.connectors.entry(m.connector_id).or_default();
                match Self::claim(row, now) {
                    Some(t) => claim.connector = Some(t),
                    None => return out(),
                }
            }
            if !mo.is_healthy() {
                let row = s.models.entry(m.model_id).or_default();
                match Self::claim(row, now) {
                    Some(t) => claim.model = Some(t),
                    None => {
                        if let Some(t) = claim.connector {
                            let row = s.connectors.entry(m.connector_id).or_default();
                            Self::release(row, t, now, Kind::Connector);
                        }
                        return out();
                    }
                }
            }
            s.claims += 1;
            Admission::Trial(claim)
        })
    }

    async fn available(&self, m: GateModel) -> bool {
        self.with(|s| {
            s.connectors
                .get(&m.connector_id)
                .is_none_or(HealthRow::is_healthy)
                && s.models.get(&m.model_id).is_none_or(HealthRow::is_healthy)
        })
    }

    async fn report(
        &self,
        m: GateModel,
        signal: Signal,
        failure: Option<&CallFailure>,
        trial: TrialClaim,
    ) {
        let reason = failure.map(reason_of);
        self.with(|s| {
            let now = Self::now(s);
            let c = s.connectors.entry(m.connector_id).or_default();
            if let Some((r, _)) = rules::apply_any(
                Kind::Connector,
                c,
                signal,
                reason.as_ref(),
                trial.connector,
                now,
            ) {
                *c = r;
            }
            let mo = s.models.entry(m.model_id).or_default();
            if let Some((r, _)) =
                rules::apply_any(Kind::Model, mo, signal, reason.as_ref(), trial.model, now)
            {
                *mo = r;
            }
        });
    }

    async fn out_info(&self, m: GateModel) -> Option<OutInfo> {
        self.with(|s| {
            let c = s
                .connectors
                .get(&m.connector_id)
                .cloned()
                .unwrap_or_default();
            let mo = s.models.get(&m.model_id).cloned().unwrap_or_default();
            OutInfo::of(&mo, &c)
        })
    }

    async fn scan_event(&self, scan_id: Uuid, ev: ModelEvent) {
        self.with(|s| {
            let dup = s.events.iter().any(|(sid, e)| {
                *sid == scan_id
                    && e.group == ev.group
                    && e.kind == ev.kind
                    && e.from.as_ref().map(|m| m.id) == ev.from.as_ref().map(|m| m.id)
                    && e.to.as_ref().map(|m| m.id) == ev.to.as_ref().map(|m| m.id)
                    && e.episode == ev.episode
            });
            let count = s.events.iter().filter(|(sid, _)| *sid == scan_id).count();
            if !dup && count < 200 {
                s.events.push((scan_id, ev));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_of_results() {
        assert_eq!(signal_of(None), Signal::Answered);
        assert_eq!(signal_of(Some(&LlmError::Refused)), Signal::Answered);
        assert_eq!(
            signal_of(Some(&LlmError::SchemaInvalid("x".into()))),
            Signal::Answered
        );
        assert_eq!(signal_of(Some(&LlmError::Cancelled)), Signal::Neutral);
        assert_eq!(
            signal_of(Some(&LlmError::Rejected {
                status: 402,
                message: "no credit".into()
            })),
            Signal::HardConnector
        );
        assert_eq!(
            signal_of(Some(&LlmError::Rejected {
                status: 404,
                message: "no such model".into()
            })),
            Signal::HardModel
        );
        assert_eq!(
            signal_of(Some(&LlmError::Transient("HTTP 503: overloaded".into()))),
            Signal::Soft
        );
        assert_eq!(
            signal_of(Some(&LlmError::Transient("timeout".into()))),
            Signal::Soft
        );
        assert_eq!(
            signal_of(Some(&LlmError::RateLimited {
                retry_after_ms: None,
                message: "slow down".into()
            })),
            Signal::Neutral
        );
        assert_eq!(
            signal_of(Some(&LlmError::Rejected {
                status: 400,
                message: "bad".into()
            })),
            Signal::Answered
        );
        // A local refusal (status 0) and a blocked target are ours: neutral.
        assert_eq!(
            signal_of(Some(&LlmError::Rejected {
                status: 0,
                message: "decision engine".into()
            })),
            Signal::Neutral
        );
        assert_eq!(
            signal_of(Some(&LlmError::Blocked("private".into()))),
            Signal::Neutral
        );
        // § 34.14: a decision model asked on chat counts against nothing: the provider's 400
        // is an answer (resets, never counts), the local refusal is neutral.
        assert_eq!(
            signal_of(Some(&LlmError::DecisionModel { status: 400 })),
            Signal::Answered
        );
        assert_eq!(
            signal_of(Some(&LlmError::DecisionModel { status: 0 })),
            Signal::Neutral
        );
        // ADR 0055: a rate limit counts only when the call gives up on the model because of it.
        let limited = LlmError::RateLimited {
            retry_after_ms: None,
            message: "slow down".into(),
        };
        assert_eq!(signal_of_attempt(Some(&limited), false), Signal::Neutral);
        assert_eq!(signal_of_attempt(Some(&limited), true), Signal::Soft);
        assert_eq!(
            signal_of_attempt(Some(&LlmError::Transient("timeout".into())), false),
            Signal::Soft
        );
        assert_eq!(
            signal_of_attempt(
                Some(&LlmError::Rejected {
                    status: 400,
                    message: "bad".into()
                }),
                true
            ),
            Signal::Answered
        );
        assert_eq!(signal_of_attempt(None, true), Signal::Answered);
        assert!(is_out_of_rotation(&LlmError::OutOfRotation {
            class: LlmErrorClass::Auth
        }));
        assert!(!is_out_of_rotation(&LlmError::Refused));
    }
}
