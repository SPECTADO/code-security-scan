//! The worker's [`llm::limits::CallLimiter`] over `app_core::repo::llm_schedule`
//! (`docs/design/stage2.md` § 37, ADR 0059).
//!
//! Fails open: when the database cannot be read or written, the call is made and a warning is
//! logged. The adapters' own semaphore still bounds the calls of one client then.

use std::time::Duration;

use app_core::repo::llm_schedule::{self as repo, NewCall, SwitchRule};
use llm::limits::{CallInfo, CallLimiter, CallPermit};
use sqlx::PgPool;
use tokio::task::AbortHandle;
use uuid::Uuid;

/// Longest pause between two tries of a waiting call.
const MAX_POLL: Duration = Duration::from_secs(1);

pub struct DbLimiter {
    pool: PgPool,
    rule: SwitchRule,
}

impl DbLimiter {
    pub fn new(pool: PgPool, rule: SwitchRule) -> Self {
        Self { pool, rule }
    }
}

/// Ends the call when dropped, also when the call was cancelled while it waited.
struct Lease {
    pool: PgPool,
    id: Uuid,
    renew: Option<AbortHandle>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(h) = &self.renew {
            h.abort();
        }
        let (pool, id) = (self.pool.clone(), self.id);
        // Outside a runtime (shutdown) the lease ends by its expiry.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if let Err(e) = repo::release_call(&pool, id).await {
                    tracing::warn!(error = %e, "LLM call lease not released; it expires by itself");
                }
            });
        }
    }
}

#[async_trait::async_trait]
impl CallLimiter for DbLimiter {
    async fn acquire(&self, call: CallInfo) -> CallPermit {
        let mut lease = Lease {
            pool: self.pool.clone(),
            id: Uuid::new_v4(),
            renew: None,
        };
        let new = NewCall {
            id: lease.id,
            connector_id: call.connector_id,
            model_id: call.model_id,
            scan_id: call.scan_id,
            task_id: call.task_id,
            run_id: call.run_id,
            purpose: call.purpose,
            agent_group: call.agent_group,
        };
        let mut pause = Duration::from_millis(100);
        loop {
            match repo::acquire_call(&self.pool, &new, self.rule).await {
                Ok(true) => break,
                Ok(false) => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(MAX_POLL);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "LLM limits not read; the call proceeds");
                    return Box::new(lease);
                }
            }
        }
        let (pool, id) = (self.pool.clone(), lease.id);
        lease.renew = Some(
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(repo::ACTIVE_TTL / 4).await;
                    if let Err(e) = repo::renew_call(&pool, id).await {
                        tracing::warn!(error = %e, "LLM call lease not renewed");
                    }
                }
            })
            .abort_handle(),
        );
        Box::new(lease)
    }
}
