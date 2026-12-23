//! Limits shared by everything that calls a provider (`docs/design/stage2.md` § 37, ADR 0059):
//! what [`crate::LlmClient`] asks before every call. The worker implements it over the database
//! (`worker::llm_limits`), so the limits hold across scans, evaluations and worker replicas.

use uuid::Uuid;

/// The call that wants to start.
#[derive(Debug, Clone, Copy)]
pub struct CallInfo {
    pub connector_id: Uuid,
    pub model_id: Uuid,
    pub scan_id: Option<Uuid>,
    pub task_id: Option<Uuid>,
    pub run_id: Option<Uuid>,
    pub purpose: &'static str,
    pub agent_group: &'static str,
}

/// Held while the call runs; dropping it ends the call for the limits.
pub type CallPermit = Box<dyn std::any::Any + Send + Sync>;

/// Waits until a call may start. Dropping the future gives the place in the queue up. An
/// implementation that cannot reach its store lets the call through.
#[async_trait::async_trait]
pub trait CallLimiter: Send + Sync {
    async fn acquire(&self, call: CallInfo) -> CallPermit;
}
