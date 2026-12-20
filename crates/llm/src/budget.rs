//! An in-process [`Budget`] with the semantics of the `scans` reservation statement of § 4.7
//! (used by connector tests outside a scan, the CLI and the layer's own tests; scans use the
//! worker's implementation over `scans`).
//!
//! A reservation succeeds when `spent + reserved + micros <= ceiling` (and the token ceiling
//! holds); a refusal is **final** only when no other reservation is open, so the caller waits
//! for settlements instead of declaring the budget exhausted early.

use std::sync::Mutex;

use uuid::Uuid;

use crate::{Budget, BudgetDenied, Cost, LlmError, Reservation, Usage};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BudgetState {
    pub spent_micros: i64,
    pub reserved_micros: i64,
    pub tokens_used: i64,
    pub reserved_tokens: i64,
    pub open_reservations: u32,
    pub cost_incomplete: bool,
}

#[derive(Debug)]
pub struct InMemoryBudget {
    scan_id: Uuid,
    ceiling_micros: i64,
    token_ceiling: Option<i64>,
    state: Mutex<BudgetState>,
}

impl InMemoryBudget {
    pub fn new(ceiling_micros: i64, token_ceiling: Option<i64>) -> Self {
        Self {
            scan_id: Uuid::nil(),
            ceiling_micros,
            token_ceiling,
            state: Mutex::new(BudgetState::default()),
        }
    }

    pub fn state(&self) -> BudgetState {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl Budget for InMemoryBudget {
    async fn reserve(&self, micros: i64, tokens: i64) -> Result<Reservation, BudgetDenied> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cost_ok = s
            .spent_micros
            .saturating_add(s.reserved_micros)
            .saturating_add(micros)
            <= self.ceiling_micros;
        let tokens_ok = self.token_ceiling.is_none_or(|c| {
            s.tokens_used
                .saturating_add(s.reserved_tokens)
                .saturating_add(tokens)
                <= c
        });
        if !(cost_ok && tokens_ok) {
            return Err(BudgetDenied {
                final_denial: s.open_reservations == 0,
            });
        }
        s.reserved_micros += micros;
        s.reserved_tokens += tokens;
        s.open_reservations += 1;
        Ok(Reservation {
            scan_id: self.scan_id,
            task_id: None,
            micros,
            tokens,
        })
    }

    async fn settle(
        &self,
        r: Reservation,
        usage: Option<&Usage>,
        cost: Cost,
    ) -> Result<(), LlmError> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.reserved_micros -= r.micros;
        s.reserved_tokens -= r.tokens;
        s.open_reservations = s.open_reservations.saturating_sub(1);
        s.spent_micros += cost.micros;
        match usage {
            Some(u) => {
                let t =
                    u.input_tokens + u.output_tokens + u.cache_read_tokens + u.cache_write_tokens;
                s.tokens_used += i64::try_from(t).unwrap_or(i64::MAX);
            }
            None => {
                s.tokens_used += r.tokens;
                s.cost_incomplete = true;
            }
        }
        Ok(())
    }
}
