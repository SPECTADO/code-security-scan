//! Instance-wide model and connector health: the pure state machine (`docs/design/stage2.md`
//! § 34.3-§ 34.5, ADR 0049 D26).
//!
//! Health is kept per model (`llm_model_health`) and per connector (`llm_connector_health`); a
//! missing row is `healthy`. Every LLM attempt reports one [`Signal`] (§ 34.4); [`apply`] turns
//! the row before the signal into the row after it, or `None` when nothing changes, and says
//! whether the state changed ([`Transition`]). The repository (`repo::llm_health`) locks the row,
//! calls [`apply`] and writes the result with the audit entry and the event in one transaction,
//! so the rules live here once and are tested without a database.
//!
//! Rules (D26):
//! - a hard refusal takes the model (`model_not_found`) or its connector (`insufficient_credit`,
//!   `auth`) out at once; three soft failures in a row take a model out (connectors have no soft
//!   state). A single `rate_limited` answer is neutral, but a call that gives up on a model
//!   because of rate limits reports one soft failure with the reason `rate_limited` (ADR 0055;
//!   `llm::health::signal_of_attempt`), so a rate limit that never lifts takes the model out;
//! - out episode `n` lasts [`out_duration`]`(n)`: 10, 20, 40, 60, 60, ... minutes; hard and soft
//!   share the sequence; a successful trial or an admin's put back resets it;
//! - while a row is not `healthy`, only the trial call's result, an admin, or a new hard
//!   refusal (which upgrades `out_soft` to `out_hard`) changes it;
//! - a trial is decided by its one attempt: answered -> `healthy`; a counted failure -> out again
//!   for the next duration; a neutral result -> back to the out state, claimable again at once.
//!   A connector trial is decided only by whether the answer is a connector-level refusal.

use api_types::llm::{HealthBackVia, HealthState, LlmErrorClass};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Soft failures in a row that take a model out.
pub const SOFT_THRESHOLD: i16 = 3;
/// Length of the first out episode.
pub const OUT_BASE: Duration = Duration::minutes(10);
/// Longest out episode.
pub const OUT_CAP: Duration = Duration::minutes(60);
/// Added to the connector's request timeout to give a trial call's lease (§ 34.5).
pub const TRIAL_LEASE_EXTRA_SECS: i64 = 60;
/// Largest stored `out_count` (the column's CHECK).
pub const MAX_OUT_COUNT: i16 = 1000;

/// Length of out episode `n` (1 = the first): `min(10 x 2^(n-1), 60)` minutes.
pub fn out_duration(n: i16) -> Duration {
    let n = u32::try_from(n.max(1)).unwrap_or(1);
    let factor = 1i64.checked_shl((n - 1).min(16)).unwrap_or(i64::MAX);
    let base = OUT_BASE.whole_minutes();
    Duration::minutes(base.saturating_mul(factor).min(OUT_CAP.whole_minutes()))
}

/// What one attempt says about a model and its connector (§ 34.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// `insufficient_credit` or `auth`: the connector's key or credit.
    HardConnector,
    /// `model_not_found`.
    HardModel,
    /// `server_error`, `timeout`, `connection`, `malformed_response`; also `rate_limited` when
    /// the call gives up on the model because of it (ADR 0055).
    Soft,
    /// The provider answered deliberately: a success, a schema-invalid answer, a model refusal,
    /// `content_policy`, `context_overflow`, `bad_request`.
    Answered,
    /// Says nothing about the provider: `rate_limited` while the call still retries,
    /// `blocked_by_network_policy`, `other`,
    /// a cancellation, a budget denial, a local refusal.
    Neutral,
}

impl Signal {
    /// The signal of a classified failed attempt (§ 34.4 table).
    pub fn of_class(class: LlmErrorClass) -> Self {
        use LlmErrorClass as C;
        match class {
            C::InsufficientCredit | C::Auth => Self::HardConnector,
            C::ModelNotFound => Self::HardModel,
            C::ServerError | C::Timeout | C::Connection | C::MalformedResponse => Self::Soft,
            C::ContentPolicy | C::ContextOverflow | C::BadRequest => Self::Answered,
            C::RateLimited | C::BlockedByNetworkPolicy | C::Other => Self::Neutral,
        }
    }
}

/// Which table a row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Model,
    Connector,
}

/// Why a row went out: the sanitised failure of the attempt that took it out (§ 33.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub class: LlmErrorClass,
    pub http_status: Option<i16>,
    /// Sanitised provider text, at most 300 characters plus an ellipsis; admin only.
    pub message: Option<String>,
}

/// One health row (both tables; a connector row never has `soft_failures` or `out_soft`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthRow {
    pub state: HealthState,
    pub soft_failures: i16,
    pub out_count: i16,
    pub reason: Option<Reason>,
    pub out_since: Option<OffsetDateTime>,
    pub out_until: Option<OffsetDateTime>,
    pub trial_token: Option<Uuid>,
    pub trial_lease_until: Option<OffsetDateTime>,
    pub back_via: Option<HealthBackVia>,
    pub back_at: Option<OffsetDateTime>,
    pub back_by: Option<Uuid>,
}

impl Default for HealthRow {
    /// A missing row: healthy, never out.
    fn default() -> Self {
        Self {
            state: HealthState::Healthy,
            soft_failures: 0,
            out_count: 0,
            reason: None,
            out_since: None,
            out_until: None,
            trial_token: None,
            trial_lease_until: None,
            back_via: None,
            back_at: None,
            back_by: None,
        }
    }
}

impl HealthRow {
    /// Whether a call may use the row's subject without a trial.
    pub fn is_healthy(&self) -> bool {
        self.state == HealthState::Healthy
    }

    /// The out state the row is in, or returns to after a trial (`reason_class` decides for a
    /// row in `trial`, § 34.22 item 39).
    pub fn out_state(&self) -> HealthState {
        match self.state {
            HealthState::Trial => match &self.reason {
                Some(r) if r.class.is_hard_refusal() => HealthState::OutHard,
                _ => HealthState::OutSoft,
            },
            s => s,
        }
    }

    /// Whether the row was taken out by a hard refusal (also while its trial runs).
    pub fn is_hard(&self) -> bool {
        self.state != HealthState::Healthy && self.out_state() == HealthState::OutHard
    }

    /// Whether a call at `now` may claim the trial: out with `out_until` passed, or a trial
    /// whose lease expired.
    pub fn trial_due(&self, now: OffsetDateTime) -> bool {
        match self.state {
            HealthState::OutSoft | HealthState::OutHard => self.out_until.is_some_and(|u| u <= now),
            HealthState::Trial => self.trial_lease_until.is_some_and(|l| l < now),
            HealthState::Healthy => false,
        }
    }
}

/// A state change [`apply`] made (the repository writes an audit entry and an event for `Out`
/// and `Back`, an event only for `Released`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Taken out (from `healthy`, upgraded from `out_soft`, or a failed trial).
    Out,
    /// Back in rotation through a successful trial.
    Back,
    /// A trial ended without a result; the row is out again and claimable at once.
    Released,
}

/// The row after `signal` from one attempt, or `None` when nothing changes (§ 34.4, § 34.5).
///
/// `trial` is the token the attempt claimed for this row, if any: a token that is not the row's
/// current one (the lease expired and another call took over) changes nothing. `failure` is the
/// attempt's classified failure; it is required for a counted failure (`Soft`, `Hard*`) and
/// becomes the row's reason.
pub fn apply(
    kind: Kind,
    row: &HealthRow,
    signal: Signal,
    failure: Option<&Reason>,
    trial: Option<Uuid>,
    now: OffsetDateTime,
) -> Option<(HealthRow, Transition)> {
    apply_any(kind, row, signal, failure, trial, now).and_then(|(r, t)| t.map(|t| (r, t)))
}

/// Like [`apply`], but also returns a change without a state change (the soft count) as
/// `(row, None)`.
pub fn apply_any(
    kind: Kind,
    row: &HealthRow,
    signal: Signal,
    failure: Option<&Reason>,
    trial: Option<Uuid>,
    now: OffsetDateTime,
) -> Option<(HealthRow, Option<Transition>)> {
    let is_trial = trial.is_some() && trial == row.trial_token && row.state == HealthState::Trial;
    if trial.is_some() && !is_trial {
        // The lease expired and another call took over (or the row was put back): the late
        // result of the first token changes nothing.
        return None;
    }
    // What the signal means for this row: a connector only counts connector-level refusals.
    let counted_hard = matches!(
        (kind, signal),
        (Kind::Model, Signal::HardModel) | (Kind::Connector, Signal::HardConnector)
    );
    let soft = kind == Kind::Model && signal == Signal::Soft;
    if is_trial {
        return Some(match (kind, signal) {
            _ if counted_hard || soft => (
                out_again(
                    row,
                    if counted_hard {
                        HealthState::OutHard
                    } else {
                        HealthState::OutSoft
                    },
                    failure,
                    now,
                ),
                Some(Transition::Out),
            ),
            // A model's trial says nothing when the connector refused: released.
            (Kind::Model, Signal::HardConnector) | (_, Signal::Neutral) => {
                (released(row, now), Some(Transition::Released))
            }
            // Answered; for a connector also any model-level answer or failure (the connector
            // answered, its key and credit work).
            _ => (
                back(HealthBackVia::Trial, None, now),
                Some(Transition::Back),
            ),
        });
    }
    match row.state {
        HealthState::Healthy => {
            if counted_hard {
                Some((
                    out_again(row, HealthState::OutHard, failure, now),
                    Some(Transition::Out),
                ))
            } else if soft {
                let n = (row.soft_failures + 1).min(SOFT_THRESHOLD);
                if n >= SOFT_THRESHOLD {
                    let mut r = out_again(row, HealthState::OutSoft, failure, now);
                    r.soft_failures = SOFT_THRESHOLD;
                    Some((r, Some(Transition::Out)))
                } else {
                    let mut r = row.clone();
                    r.soft_failures = n;
                    Some((r, None))
                }
            } else if kind == Kind::Model && signal == Signal::Answered && row.soft_failures > 0 {
                let mut r = row.clone();
                r.soft_failures = 0;
                Some((r, None))
            } else {
                None
            }
        }
        // Not the trial: only a hard refusal upgrading a soft out changes the row.
        HealthState::OutSoft | HealthState::Trial
            if counted_hard && row.out_state() == HealthState::OutSoft =>
        {
            Some((
                out_again(row, HealthState::OutHard, failure, now),
                Some(Transition::Out),
            ))
        }
        _ => None,
    }
}

/// The row taken out (again) into `state` for the next episode.
fn out_again(
    row: &HealthRow,
    state: HealthState,
    failure: Option<&Reason>,
    now: OffsetDateTime,
) -> HealthRow {
    let n = (row.out_count + 1).min(MAX_OUT_COUNT);
    let reason = failure.cloned().or_else(|| row.reason.clone());
    HealthRow {
        state,
        soft_failures: if state == HealthState::OutSoft {
            SOFT_THRESHOLD
        } else {
            row.soft_failures
        },
        out_count: n,
        reason,
        out_since: Some(now),
        out_until: Some(now + out_duration(n)),
        trial_token: None,
        trial_lease_until: None,
        back_via: row.back_via,
        back_at: row.back_at,
        back_by: row.back_by,
    }
}

/// A trial without a result: back to the out state, claimable at once.
fn released(row: &HealthRow, now: OffsetDateTime) -> HealthRow {
    HealthRow {
        state: row.out_state(),
        out_until: Some(now),
        trial_token: None,
        trial_lease_until: None,
        ..row.clone()
    }
}

/// Back in rotation (successful trial or put back): counters reset.
pub fn back(via: HealthBackVia, by: Option<Uuid>, now: OffsetDateTime) -> HealthRow {
    HealthRow {
        state: HealthState::Healthy,
        soft_failures: 0,
        out_count: 0,
        reason: None,
        out_since: None,
        out_until: None,
        trial_token: None,
        trial_lease_until: None,
        back_via: Some(via),
        back_at: Some(now),
        back_by: by.filter(|_| via == HealthBackVia::Admin),
    }
}

/// The worse of two states (`out_hard` > `out_soft` > `trial` > `healthy`, § 34.3).
pub fn worse(a: HealthState, b: HealthState) -> HealthState {
    let rank = |s: HealthState| match s {
        HealthState::Healthy => 0,
        HealthState::Trial => 1,
        HealthState::OutSoft => 2,
        HealthState::OutHard => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn reason(class: LlmErrorClass) -> Reason {
        Reason {
            class,
            http_status: Some(500),
            message: Some("down".into()),
        }
    }

    fn soft() -> Reason {
        reason(LlmErrorClass::ServerError)
    }

    fn step(kind: Kind, row: &HealthRow, s: Signal, f: Option<&Reason>) -> HealthRow {
        apply_any(kind, row, s, f, None, t0())
            .map(|(r, _)| r)
            .unwrap_or_else(|| row.clone())
    }

    fn in_trial(row: &HealthRow) -> (HealthRow, Uuid) {
        let token = Uuid::from_u128(7);
        (
            HealthRow {
                state: HealthState::Trial,
                trial_token: Some(token),
                trial_lease_until: Some(t0() + Duration::minutes(2)),
                ..row.clone()
            },
            token,
        )
    }

    #[test]
    fn durations_double_up_to_one_hour() {
        let minutes: Vec<i64> = (1..=6).map(|n| out_duration(n).whole_minutes()).collect();
        assert_eq!(minutes, vec![10, 20, 40, 60, 60, 60]);
        assert_eq!(out_duration(0).whole_minutes(), 10);
        assert_eq!(out_duration(MAX_OUT_COUNT).whole_minutes(), 60);
    }

    #[test]
    fn every_class_has_the_signal_of_the_table() {
        use LlmErrorClass as C;
        for c in C::ALL {
            let expected = match c {
                C::InsufficientCredit | C::Auth => Signal::HardConnector,
                C::ModelNotFound => Signal::HardModel,
                C::ServerError | C::Timeout | C::Connection | C::MalformedResponse => Signal::Soft,
                C::ContentPolicy | C::ContextOverflow | C::BadRequest => Signal::Answered,
                C::RateLimited | C::BlockedByNetworkPolicy | C::Other => Signal::Neutral,
            };
            assert_eq!(Signal::of_class(*c), expected, "{c}");
        }
    }

    #[test]
    fn three_soft_failures_in_a_row_take_a_model_out_and_an_answer_resets() {
        let h = HealthRow::default();
        let r1 = step(Kind::Model, &h, Signal::Soft, Some(&soft()));
        let r2 = step(Kind::Model, &r1, Signal::Soft, Some(&soft()));
        assert_eq!((r2.state, r2.soft_failures), (HealthState::Healthy, 2));
        // An answer in between resets the count.
        let reset = step(Kind::Model, &r2, Signal::Answered, None);
        assert_eq!(reset.soft_failures, 0);
        let again = step(Kind::Model, &reset, Signal::Soft, Some(&soft()));
        assert_eq!(again.state, HealthState::Healthy);
        // Third in a row: out for 10 minutes with the third failure as the reason.
        let (out, t) = apply(Kind::Model, &r2, Signal::Soft, Some(&soft()), None, t0()).unwrap();
        assert_eq!(t, Transition::Out);
        assert_eq!(out.state, HealthState::OutSoft);
        assert_eq!(out.soft_failures, 3);
        assert_eq!(out.out_count, 1);
        assert_eq!(out.out_since, Some(t0()));
        assert_eq!(out.out_until, Some(t0() + Duration::minutes(10)));
        assert_eq!(out.reason, Some(soft()));
        // A neutral signal neither counts nor resets.
        assert_eq!(step(Kind::Model, &r2, Signal::Neutral, None), r2);
        // An answer on a row without failures writes nothing.
        assert!(apply_any(Kind::Model, &h, Signal::Answered, None, None, t0()).is_none());
    }

    #[test]
    fn a_hard_refusal_takes_out_at_once() {
        let h = HealthRow::default();
        let nf = reason(LlmErrorClass::ModelNotFound);
        let (m, t) = apply(Kind::Model, &h, Signal::HardModel, Some(&nf), None, t0()).unwrap();
        assert_eq!((m.state, t), (HealthState::OutHard, Transition::Out));
        assert_eq!(m.out_until, Some(t0() + Duration::minutes(10)));
        let credit = reason(LlmErrorClass::InsufficientCredit);
        let (c, _) = apply(
            Kind::Connector,
            &h,
            Signal::HardConnector,
            Some(&credit),
            None,
            t0(),
        )
        .unwrap();
        assert_eq!(c.state, HealthState::OutHard);
        assert_eq!(c.reason, Some(credit.clone()));
        // A connector-level refusal does not touch the model row, and the reverse.
        assert!(
            apply_any(
                Kind::Model,
                &h,
                Signal::HardConnector,
                Some(&credit),
                None,
                t0()
            )
            .is_none()
        );
        assert!(
            apply_any(
                Kind::Connector,
                &h,
                Signal::HardModel,
                Some(&nf),
                None,
                t0()
            )
            .is_none()
        );
        // Connectors have no soft state.
        assert!(apply_any(Kind::Connector, &h, Signal::Soft, Some(&soft()), None, t0()).is_none());
    }

    #[test]
    fn signals_while_out_do_nothing_except_a_hard_upgrade() {
        let h = HealthRow::default();
        let mut r = h.clone();
        for _ in 0..3 {
            r = step(Kind::Model, &r, Signal::Soft, Some(&soft()));
        }
        assert_eq!(r.state, HealthState::OutSoft);
        for s in [
            Signal::Soft,
            Signal::Answered,
            Signal::Neutral,
            Signal::HardConnector,
        ] {
            assert!(
                apply_any(Kind::Model, &r, s, Some(&soft()), None, t0()).is_none(),
                "{s:?}"
            );
        }
        // A hard refusal upgrades soft to hard, as a new episode.
        let nf = reason(LlmErrorClass::ModelNotFound);
        let later = t0() + Duration::minutes(1);
        let (up, t) = apply(Kind::Model, &r, Signal::HardModel, Some(&nf), None, later).unwrap();
        assert_eq!((up.state, t), (HealthState::OutHard, Transition::Out));
        assert_eq!(up.out_count, 2);
        assert_eq!(up.out_until, Some(later + Duration::minutes(20)));
        assert_eq!(up.reason, Some(nf.clone()));
        // Once hard, nothing but the trial or an admin changes it.
        assert!(apply_any(Kind::Model, &up, Signal::HardModel, Some(&nf), None, t0()).is_none());
    }

    #[test]
    fn a_trial_decides_with_one_attempt() {
        let h = HealthRow::default();
        let nf = reason(LlmErrorClass::ModelNotFound);
        let (out, _) = apply(Kind::Model, &h, Signal::HardModel, Some(&nf), None, t0()).unwrap();
        let (trial, token) = in_trial(&out);
        assert_eq!(trial.out_state(), HealthState::OutHard);
        // Answered -> healthy, counters reset, back via trial.
        let (b, t) = apply(
            Kind::Model,
            &trial,
            Signal::Answered,
            None,
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!(t, Transition::Back);
        assert_eq!(b.state, HealthState::Healthy);
        assert_eq!((b.out_count, b.soft_failures), (0, 0));
        assert_eq!(b.back_via, Some(HealthBackVia::Trial));
        assert_eq!(b.back_by, None);
        assert!(b.reason.is_none() && b.out_until.is_none() && b.trial_token.is_none());
        // A counted failure -> out again for the doubled time.
        let (again, t) = apply(
            Kind::Model,
            &trial,
            Signal::Soft,
            Some(&soft()),
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!((again.state, t), (HealthState::OutSoft, Transition::Out));
        assert_eq!(again.out_count, 2);
        assert_eq!(again.out_until, Some(t0() + Duration::minutes(20)));
        // A neutral result -> back to the previous out state, claimable at once.
        let (rel, t) = apply(
            Kind::Model,
            &trial,
            Signal::Neutral,
            None,
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!((rel.state, t), (HealthState::OutHard, Transition::Released));
        assert_eq!(rel.out_until, Some(t0()));
        assert_eq!(rel.out_count, out.out_count);
        assert!(rel.trial_token.is_none() && rel.trial_lease_until.is_none());
        assert!(rel.trial_due(t0()));
        // A connector refusal says nothing about the model: released.
        let credit = reason(LlmErrorClass::InsufficientCredit);
        let (rel2, t) = apply(
            Kind::Model,
            &trial,
            Signal::HardConnector,
            Some(&credit),
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!(
            (rel2.state, t),
            (HealthState::OutHard, Transition::Released)
        );
        // A stale token changes nothing.
        assert!(
            apply_any(
                Kind::Model,
                &trial,
                Signal::Answered,
                None,
                Some(Uuid::nil()),
                t0()
            )
            .is_none()
        );
        assert!(apply_any(Kind::Model, &h, Signal::Answered, None, Some(token), t0()).is_none());
    }

    #[test]
    fn a_connector_trial_is_decided_by_connector_refusals_only() {
        let h = HealthRow::default();
        let credit = reason(LlmErrorClass::InsufficientCredit);
        let (out, _) = apply(
            Kind::Connector,
            &h,
            Signal::HardConnector,
            Some(&credit),
            None,
            t0(),
        )
        .unwrap();
        let (trial, token) = in_trial(&out);
        for s in [Signal::Answered, Signal::Soft, Signal::HardModel] {
            let (b, t) =
                apply(Kind::Connector, &trial, s, Some(&soft()), Some(token), t0()).unwrap();
            assert_eq!(
                (b.state, t),
                (HealthState::Healthy, Transition::Back),
                "{s:?}"
            );
        }
        let (again, t) = apply(
            Kind::Connector,
            &trial,
            Signal::HardConnector,
            Some(&credit),
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!((again.state, t), (HealthState::OutHard, Transition::Out));
        assert_eq!(again.out_count, 2);
        let (rel, t) = apply(
            Kind::Connector,
            &trial,
            Signal::Neutral,
            None,
            Some(token),
            t0(),
        )
        .unwrap();
        assert_eq!((rel.state, t), (HealthState::OutHard, Transition::Released));
    }

    #[test]
    fn a_soft_trial_upgraded_by_a_hard_refusal_of_another_call() {
        let mut r = HealthRow::default();
        for _ in 0..3 {
            r = step(Kind::Model, &r, Signal::Soft, Some(&soft()));
        }
        let (trial, token) = in_trial(&r);
        let nf = reason(LlmErrorClass::ModelNotFound);
        let (up, _) = apply(
            Kind::Model,
            &trial,
            Signal::HardModel,
            Some(&nf),
            None,
            t0(),
        )
        .unwrap();
        assert_eq!(up.state, HealthState::OutHard);
        assert!(up.trial_token.is_none());
        // The trial's own late answer then changes nothing.
        assert!(apply_any(Kind::Model, &up, Signal::Answered, None, Some(token), t0()).is_none());
    }

    #[test]
    fn trial_due_and_effective_state() {
        let mut r = HealthRow::default();
        assert!(!r.trial_due(t0()));
        r = step(
            Kind::Model,
            &r,
            Signal::HardModel,
            Some(&reason(LlmErrorClass::ModelNotFound)),
        );
        assert!(!r.trial_due(t0()));
        assert!(r.trial_due(t0() + Duration::minutes(10)));
        let (trial, _) = in_trial(&r);
        assert!(!trial.trial_due(t0()));
        assert!(trial.trial_due(t0() + Duration::minutes(3)));
        assert!(trial.is_hard());
        assert_eq!(
            worse(HealthState::OutSoft, HealthState::OutHard),
            HealthState::OutHard
        );
        assert_eq!(
            worse(HealthState::Trial, HealthState::Healthy),
            HealthState::Trial
        );
        assert_eq!(
            worse(HealthState::OutSoft, HealthState::Trial),
            HealthState::OutSoft
        );
    }

    #[test]
    fn put_back_resets_everything() {
        let r = step(
            Kind::Model,
            &HealthRow::default(),
            Signal::HardModel,
            Some(&reason(LlmErrorClass::ModelNotFound)),
        );
        let admin = Uuid::from_u128(9);
        let b = back(HealthBackVia::Admin, Some(admin), t0());
        assert_ne!(b, r);
        assert_eq!(b.state, HealthState::Healthy);
        assert_eq!((b.out_count, b.soft_failures), (0, 0));
        assert_eq!(
            (b.back_via, b.back_by),
            (Some(HealthBackVia::Admin), Some(admin))
        );
    }
}
