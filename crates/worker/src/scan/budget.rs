//! The SQL budget of § 4.7 and the call recorder of § 23 (`llm::Budget`, `llm::CallRecorder`).
//!
//! Every LLM call reserves its worst case on the scan row (one atomic statement that also
//! refuses a cancelled or finished scan) and on its task row; settlement moves the actual cost
//! to spent. A denial is final only when no other reservation of the scan is open (the client
//! then waits for settlements instead of declaring the budget exhausted, § 4.7).

use app_core::domain::AgentGroup;
use app_core::repo::scans::{self, NewLlmCall};
use llm::{Budget, BudgetDenied, CallRecorder, Cost, LlmError, Reservation, Usage};
use serde_json::Value;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Budget of one scan, optionally bound to a task (`scan_tasks.reserved_micros`).
pub struct SqlBudget {
    pool: PgPool,
    scan_id: Uuid,
    task_id: Option<Uuid>,
}

impl SqlBudget {
    pub fn new(pool: PgPool, scan_id: Uuid, task_id: Option<Uuid>) -> Self {
        Self {
            pool,
            scan_id,
            task_id,
        }
    }
}

#[async_trait::async_trait]
impl Budget for SqlBudget {
    async fn reserve(&self, micros: i64, tokens: i64) -> Result<Reservation, BudgetDenied> {
        let denied_final = BudgetDenied { final_denial: true };
        let mut conn = self.pool.acquire().await.map_err(|e| {
            tracing::warn!(error = %e, "budget: no database connection");
            BudgetDenied {
                final_denial: false,
            }
        })?;
        // The refusal and the look at the open reservations are two statements. Between them the
        // other calls may settle (an actual cost below the worst case frees room), which would
        // make a refusal that is not final look final and end the task `skipped_budget` while a
        // lower-priority task, started a moment later, fits. So a refusal that finds no other
        // reservation open asks once more before it is final.
        for round in 0..2 {
            match scans::reserve(&mut conn, self.scan_id, self.task_id, micros, tokens).await {
                Ok(Some(_)) => {
                    return Ok(Reservation {
                        scan_id: self.scan_id,
                        task_id: self.task_id,
                        micros,
                        tokens,
                    });
                }
                Ok(None) => {
                    // Final unless other reservations of the scan are open (beyond this task's own).
                    let row: Option<(i64, String, Option<OffsetDateTime>)> = sqlx::query_as(
                        "SELECT cost_reserved_micros, status, cancel_requested_at FROM scans WHERE id = $1",
                    )
                    .bind(self.scan_id)
                    .fetch_optional(&mut *conn)
                    .await
                    .unwrap_or(None);
                    let own: i64 = match self.task_id {
                        Some(t) => sqlx::query_scalar(
                            "SELECT reserved_micros FROM scan_tasks WHERE id = $1",
                        )
                        .bind(t)
                        .fetch_optional(&mut *conn)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or(0),
                        None => 0,
                    };
                    match row {
                        Some((reserved, status, cancel))
                            if status == "running" && cancel.is_none() && reserved - own > 0 =>
                        {
                            return Err(BudgetDenied {
                                final_denial: false,
                            });
                        }
                        Some((_, status, cancel))
                            if round == 0 && status == "running" && cancel.is_none() => {}
                        _ => return Err(denied_final),
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "budget reservation failed");
                    return Err(BudgetDenied {
                        final_denial: false,
                    });
                }
            }
        }
        Err(denied_final)
    }

    async fn settle(
        &self,
        r: Reservation,
        usage: Option<&Usage>,
        cost: Cost,
    ) -> Result<(), LlmError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| LlmError::Transient(format!("budget settle: {e}")))?;
        let (tin, tout) = usage.map_or((0, 0), |u| {
            (
                i64::try_from(u.input_tokens + u.cache_read_tokens + u.cache_write_tokens)
                    .unwrap_or(i64::MAX),
                i64::try_from(u.output_tokens).unwrap_or(i64::MAX),
            )
        });
        scans::settle(
            &mut conn,
            r.scan_id,
            r.task_id,
            r.micros,
            cost.micros,
            tin,
            tout,
            usage.is_none() && cost.micros > 0,
        )
        .await
        .map_err(|e| LlmError::Transient(format!("budget settle: {e}")))
    }
}

/// Records calls in `llm_calls` and, while the debug log is on, payloads in `llm_call_payloads`.
pub struct SqlRecorder {
    pool: PgPool,
    debug_log_days: i16,
}

impl SqlRecorder {
    pub fn new(pool: PgPool, debug_log_days: i16) -> Self {
        Self {
            pool,
            debug_log_days,
        }
    }
}

#[async_trait::async_trait]
impl CallRecorder for SqlRecorder {
    async fn record(
        &self,
        call: NewLlmCall,
        payload: Option<(Value, Option<Value>)>,
    ) -> Result<i64, LlmError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| LlmError::Transient(format!("call record: {e}")))?;
        let id = scans::record_call(&mut conn, &call)
            .await
            .map_err(|e| LlmError::Transient(format!("call record: {e}")))?;
        if self.debug_log_days > 0
            && let Some((req, resp)) = payload
        {
            let expires =
                OffsetDateTime::now_utc() + time::Duration::days(i64::from(self.debug_log_days));
            if let Err(e) = scans::record_payload(&mut conn, id, &req, resp.as_ref(), expires).await
            {
                tracing::warn!(error = %e, "debug payload not stored");
            }
        }
        Ok(id)
    }
}

/// The group a task's LLM calls are recorded under (for logs).
pub fn group_name(g: AgentGroup) -> &'static str {
    g.as_str()
}
