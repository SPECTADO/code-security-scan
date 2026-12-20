//! Per-scan circuit breaker over connectors (ADR 0040): after `threshold` consecutive connection
//! failures (timeout, connection refused, request not sent) on one connector, the scan stops
//! calling it. Calls to an open connector fail at once with [`LlmError::CircuitOpen`] (no
//! request, no reservation, no `llm_calls` row) and the fallback chain moves on to the next
//! model. Any answer from the connector (success or an HTTP error) resets the count. A breaker
//! stays open for the rest of the scan; the worker records open connectors in the scan's
//! `config_snapshot.llm_unreachable`, opens them on every replica, and ends the scan `partial`
//! with the reason `llm_unreachable`.

use std::collections::HashMap;
use std::sync::Mutex;

use uuid::Uuid;

use crate::LlmError;

/// Consecutive connection failures that open a connector's circuit.
pub const DEFAULT_THRESHOLD: u32 = 5;

/// Whether `e` means the connector could not be reached at all (no HTTP answer).
pub fn is_connection_failure(e: &LlmError) -> bool {
    matches!(e, LlmError::Transient(m)
        if m == "timeout" || m == "connection failed" || m == "request failed")
}

/// Whether a task failed because its connectors are unreachable: an open circuit, or every
/// model of the chain skipped for one.
pub fn is_unreachable(e: &LlmError) -> bool {
    match e {
        LlmError::CircuitOpen => true,
        LlmError::Exhausted(reasons) => {
            !reasons.is_empty()
                && reasons
                    .iter()
                    .all(|(_, r)| r == &LlmError::CircuitOpen.to_string())
        }
        _ => false,
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct State {
    failures: u32,
    open: bool,
}

/// One scan's breaker, shared by every client of the scan on this replica.
#[derive(Debug)]
pub struct CircuitBreaker {
    threshold: u32,
    state: Mutex<HashMap<Uuid, State>>,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_THRESHOLD)
    }
}

impl CircuitBreaker {
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            state: Mutex::new(HashMap::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut HashMap<Uuid, State>) -> R) -> R {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    pub fn is_open(&self, connector: Uuid) -> bool {
        self.with(|m| m.get(&connector).is_some_and(|s| s.open))
    }

    /// Opens a connector's circuit (one another replica opened for this scan).
    pub fn open(&self, connector: Uuid) {
        self.with(|m| m.entry(connector).or_default().open = true);
    }

    /// Counts a failed call; `true` when this failure opened the circuit.
    pub fn record_failure(&self, connector: Uuid) -> bool {
        let threshold = self.threshold;
        self.with(|m| {
            let s = m.entry(connector).or_default();
            if s.open {
                return false;
            }
            s.failures += 1;
            if s.failures >= threshold {
                s.open = true;
                return true;
            }
            false
        })
    }

    /// Counts an answered call (the connector is reachable).
    pub fn record_answer(&self, connector: Uuid) {
        self.with(|m| {
            if let Some(s) = m.get_mut(&connector)
                && !s.open
            {
                s.failures = 0;
            }
        });
    }

    /// The connectors whose circuit is open, sorted.
    pub fn open_connectors(&self) -> Vec<Uuid> {
        let mut v: Vec<Uuid> = self.with(|m| {
            m.iter()
                .filter(|(_, s)| s.open)
                .map(|(id, _)| *id)
                .collect()
        });
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_after_consecutive_failures_and_an_answer_resets() {
        let b = CircuitBreaker::new(3);
        let c = Uuid::from_u128(1);
        assert!(!b.record_failure(c));
        assert!(!b.record_failure(c));
        b.record_answer(c);
        assert!(!b.record_failure(c));
        assert!(!b.record_failure(c));
        assert!(b.record_failure(c));
        assert!(b.is_open(c));
        // Stays open; an answer (another task's in-flight call) does not close it.
        b.record_answer(c);
        assert!(b.is_open(c));
        assert!(!b.record_failure(c));
        assert_eq!(b.open_connectors(), vec![c]);
        assert!(!b.is_open(Uuid::from_u128(2)));
        b.open(Uuid::from_u128(2));
        assert_eq!(b.open_connectors().len(), 2);
    }

    #[test]
    fn classification() {
        assert!(is_connection_failure(&LlmError::Transient(
            "timeout".into()
        )));
        assert!(is_connection_failure(&LlmError::Transient(
            "connection failed".into()
        )));
        assert!(!is_connection_failure(&LlmError::Transient(
            "HTTP 503".into()
        )));
        assert!(!is_connection_failure(&LlmError::RateLimited {
            retry_after_ms: None,
            message: "x".into()
        }));
        assert!(is_unreachable(&LlmError::CircuitOpen));
        assert!(is_unreachable(&LlmError::Exhausted(vec![(
            "m".into(),
            LlmError::CircuitOpen.to_string()
        )])));
        assert!(!is_unreachable(&LlmError::Exhausted(vec![
            ("m".into(), LlmError::CircuitOpen.to_string()),
            ("n".into(), "transient: HTTP 503".into())
        ])));
        assert!(!is_unreachable(&LlmError::Exhausted(vec![])));
    }
}
