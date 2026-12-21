//! Instance-wide model health in the worker (`docs/design/stage2.md` § 34.5, ADR 0049 D26).
//!
//! - [`HealthView`]: every health row that is not `healthy` (or has soft failures), read with
//!   one statement per table at most every [`DEFAULT_REFRESH`] and at once after a transition
//!   this worker made. Calls check the view, not the database; a stale view costs at most a few
//!   seconds of calls to a model another worker took out, and their failures do not count
//!   (§ 34.4).
//! - [`DbGate`]: the [`llm::HealthGate`] over the view and `app_core::repo::llm_health` (trial
//!   claims, signals) and `repo::scans::insert_model_event` (scan model events).
//!
//! The gate fails open: when the database cannot be read or written, the call is made as without
//! health and a warning is logged.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use app_core::llm_health::{HealthRow, Kind, Signal};
use app_core::repo::llm_health::{self as repo, Snapshot};
use app_core::repo::scans::{self, NewModelEvent};
use llm::health::{Admission, GateModel, HealthGate, ModelEvent, OutInfo, TrialClaim, reason_of};
use llm::provider_error::CallFailure;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// How often the view is read at most (§ 34.5).
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(5);

struct Cached {
    at: Instant,
    snapshot: Arc<Snapshot>,
}

/// The cached health rows of one worker process (one per [`crate::scan::ScanEnv`]).
pub struct HealthView {
    pool: PgPool,
    refresh: Duration,
    cached: Mutex<Option<Cached>>,
    /// Serialises refreshes so a burst of calls reads the tables once.
    reading: tokio::sync::Mutex<()>,
}

impl HealthView {
    pub fn new(pool: PgPool, refresh: Duration) -> Self {
        Self {
            pool,
            refresh,
            cached: Mutex::new(None),
            reading: tokio::sync::Mutex::new(()),
        }
    }

    fn fresh(&self) -> Option<Arc<Snapshot>> {
        let g = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref()
            .filter(|c| c.at.elapsed() < self.refresh)
            .map(|c| c.snapshot.clone())
    }

    /// The current rows (read again when older than the refresh period). On a read error the
    /// last rows (or none) are used.
    pub async fn get(&self) -> Arc<Snapshot> {
        if let Some(s) = self.fresh() {
            return s;
        }
        let _reading = self.reading.lock().await;
        if let Some(s) = self.fresh() {
            return s;
        }
        match repo::snapshot(&self.pool).await {
            Ok(s) => {
                let s = Arc::new(s);
                *self.cached.lock().unwrap_or_else(|e| e.into_inner()) = Some(Cached {
                    at: Instant::now(),
                    snapshot: s.clone(),
                });
                s
            }
            Err(e) => {
                tracing::warn!(error = %e, "model health not read; calls proceed without it");
                self.cached
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|c| c.snapshot.clone())
                    .unwrap_or_default()
            }
        }
    }

    /// The next [`HealthView::get`] reads the tables (after a transition this worker made).
    pub fn invalidate(&self) {
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The database's time now, estimated from the time of the read.
    pub fn now_of(&self, s: &Snapshot) -> OffsetDateTime {
        let elapsed = self
            .cached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(Duration::ZERO, |c| c.at.elapsed());
        s.now.unwrap_or_else(OffsetDateTime::now_utc)
            + time::Duration::try_from(elapsed).unwrap_or(time::Duration::ZERO)
    }

    /// Whether every model of a group's chain is out of rotation with no trial due now
    /// (§ 34.8 "group exhausted"); `chain` lists `(model, connector)`. An empty chain is not
    /// exhausted. Returns the deciding model (first hard out, else the first) and its out info.
    pub async fn exhausted(&self, chain: &[(Uuid, Uuid)]) -> Option<(Uuid, OutInfo)> {
        if chain.is_empty() {
            return None;
        }
        let s = self.get().await;
        let now = self.now_of(&s);
        let mut outs = Vec::new();
        for (model, connector) in chain {
            let m = s.model(*model);
            let c = s.connector(*connector);
            let blocked = |r: &HealthRow| {
                !r.is_healthy()
                    && r.state != api_types::llm::HealthState::Trial
                    && r.out_until.is_some_and(|u| u > now)
            };
            if !(blocked(&m) || blocked(&c)) {
                return None;
            }
            outs.push((*model, OutInfo::of(&m, &c)?));
        }
        outs.iter().find(|(_, o)| o.hard).or(outs.first()).cloned()
    }
}

/// [`HealthGate`] over the database (one per scan client; `scan_id` is given per event).
pub struct DbGate {
    pub view: Arc<HealthView>,
    pub pool: PgPool,
}

impl DbGate {
    pub fn new(view: Arc<HealthView>, pool: PgPool) -> Self {
        Self { view, pool }
    }

    async fn record(
        &self,
        kind: Kind,
        id: Uuid,
        signal: Signal,
        reason: Option<&app_core::llm_health::Reason>,
        trial: Option<Uuid>,
    ) {
        match repo::record(&self.pool, kind, id, signal, reason, trial).await {
            Ok(Some(r)) => {
                if let Some(t) = r.transition {
                    tracing::warn!(
                        target: "llm",
                        subject = ?kind,
                        id = %id,
                        transition = ?t,
                        state = %r.row.state,
                        error_class = ?r.row.reason.as_ref().map(|x| x.class),
                        out_until = ?r.row.out_until,
                        "model health changed"
                    );
                }
                self.view.invalidate();
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, id = %id, "model health not recorded"),
        }
    }
}

#[async_trait::async_trait]
impl HealthGate for DbGate {
    async fn admit(&self, m: GateModel) -> Admission {
        let s = self.view.get().await;
        let now = self.view.now_of(&s);
        let c = s.connector(m.connector_id);
        let mo = s.model(m.model_id);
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
        // § 34.5: the connector row first, then the model row; a failed second claim releases
        // the first as neutral.
        let mut claim = TrialClaim::default();
        if !c.is_healthy() {
            match repo::claim_trial(&self.pool, Kind::Connector, m.connector_id).await {
                Ok(Some(t)) => claim.connector = Some(t),
                Ok(None) => {
                    self.view.invalidate();
                    return out();
                }
                Err(e) => {
                    tracing::warn!(error = %e, "trial not claimed");
                    return out();
                }
            }
        }
        if !mo.is_healthy() {
            match repo::claim_trial(&self.pool, Kind::Model, m.model_id).await {
                Ok(Some(t)) => claim.model = Some(t),
                other => {
                    if let Err(e) = other {
                        tracing::warn!(error = %e, "trial not claimed");
                    }
                    if let Some(t) = claim.connector {
                        self.record(
                            Kind::Connector,
                            m.connector_id,
                            Signal::Neutral,
                            None,
                            Some(t),
                        )
                        .await;
                    }
                    self.view.invalidate();
                    return out();
                }
            }
        }
        self.view.invalidate();
        tracing::info!(
            target: "llm",
            model_id = %m.model_id,
            connector_id = %m.connector_id,
            "trial call claimed"
        );
        Admission::Trial(claim)
    }

    async fn available(&self, m: GateModel) -> bool {
        let s = self.view.get().await;
        s.connector(m.connector_id).is_healthy() && s.model(m.model_id).is_healthy()
    }

    async fn report(
        &self,
        m: GateModel,
        signal: Signal,
        failure: Option<&CallFailure>,
        trial: TrialClaim,
    ) {
        let reason = failure.map(reason_of);
        // The connector row: its trial's result, or a connector-level refusal.
        match trial.connector {
            Some(t) => {
                self.record(
                    Kind::Connector,
                    m.connector_id,
                    signal,
                    reason.as_ref(),
                    Some(t),
                )
                .await
            }
            None if signal == Signal::HardConnector => {
                self.record(
                    Kind::Connector,
                    m.connector_id,
                    signal,
                    reason.as_ref(),
                    None,
                )
                .await
            }
            None => {}
        }
        // The model row: its trial's result, a counted failure, or an answer resetting a count
        // the view shows (so successful calls do not each cost a write).
        match trial.model {
            Some(t) => {
                self.record(Kind::Model, m.model_id, signal, reason.as_ref(), Some(t))
                    .await
            }
            None => match signal {
                Signal::Soft | Signal::HardModel => {
                    self.record(Kind::Model, m.model_id, signal, reason.as_ref(), None)
                        .await
                }
                Signal::Answered => {
                    let s = self.view.get().await;
                    if s.models
                        .get(&m.model_id)
                        .is_some_and(|r| r.soft_failures > 0)
                    {
                        self.record(Kind::Model, m.model_id, signal, None, None)
                            .await;
                    }
                }
                Signal::HardConnector | Signal::Neutral => {}
            },
        }
    }

    async fn out_info(&self, m: GateModel) -> Option<OutInfo> {
        let s = self.view.get().await;
        OutInfo::of(&s.model(m.model_id), &s.connector(m.connector_id))
    }

    async fn scan_event(&self, scan_id: Uuid, ev: ModelEvent) {
        let e = new_event(&ev);
        if let Err(err) = scans::insert_model_event(&self.pool, scan_id, &e).await {
            tracing::warn!(error = %err, scan_id = %scan_id, "scan model event not recorded");
        }
    }
}

/// The stored form of a client's event.
pub fn new_event(ev: &ModelEvent) -> NewModelEvent {
    NewModelEvent {
        agent_group: ev.group,
        kind: ev.kind,
        from_model_id: ev.from.as_ref().map(|m| m.id),
        from_model_name: ev.from.as_ref().map(|m| m.name.clone()),
        from_role: ev.from.as_ref().and_then(|m| m.role),
        to_model_id: ev.to.as_ref().map(|m| m.id),
        to_model_name: ev.to.as_ref().map(|m| m.name.clone()),
        to_role: ev.to.as_ref().and_then(|m| m.role),
        error_class: ev.error_class,
        http_status: ev.http_status,
        cause: ev.cause,
        out_until: ev.out_until,
        episode: ev.episode,
    }
}
