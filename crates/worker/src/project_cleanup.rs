//! `project.cleanup_sandboxes` (`docs/design/stage2.md` § 35.2, ADR 0051): after a project was
//! deleted for good, destroys the sandboxes of its recent scans through the broker and removes
//! this replica's source copies. Copies on other replicas go with the periodic sweep of copies
//! whose scan is no longer active, and the broker removes anything older than 24 hours.
//!
//! The scan rows (and with them the `sandbox` phase detail that `scan.cleanup` reads) are gone
//! when the job runs, so the sandbox is named by the scan id: the broker gives a scan's sandbox
//! the scan id as its id (`crates/broker/src/server.rs`, `create`). A sandbox that is already
//! gone answers `NotFound`, which counts as done.

use std::collections::HashMap;
use std::sync::Arc;

use api_types::audit::actions;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::jobs::{CleanupSandboxesJob, PROJECT_CLEANUP_SANDBOXES};
use app_core::jobs::Job;
use broker::client::BrokerError;
use serde_json::json;

use crate::handlers::{JobContext, JobHandler};
use crate::scan::ScanEnv;

/// Registers the handler of § 35.2 (`project.cleanup_sandboxes`).
pub fn register(m: &mut HashMap<&'static str, Arc<dyn JobHandler>>, env: &Arc<ScanEnv>) {
    m.insert(
        PROJECT_CLEANUP_SANDBOXES,
        Arc::new(CleanupSandboxes { env: env.clone() }),
    );
}

struct CleanupSandboxes {
    env: Arc<ScanEnv>,
}

#[async_trait::async_trait]
impl JobHandler for CleanupSandboxes {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: CleanupSandboxesJob = serde_json::from_value(job.payload.clone())?;
        run(&self.env, &p).await.map(Some)
    }
}

/// Destroys every sandbox of `p.scan_ids` and removes this replica's copies. Fails (and is
/// retried) when the broker refused or was unreachable for at least one scan; the others are
/// done and are not touched again beyond an idempotent `NotFound`.
pub async fn run(env: &ScanEnv, p: &CleanupSandboxesJob) -> anyhow::Result<serde_json::Value> {
    let mut destroyed = Vec::new();
    let mut failed = 0usize;
    let mut last_error = None;
    for &scan_id in &p.scan_ids {
        let sandbox = scan_id.to_string();
        let _ = env.sandbox.kill(&sandbox).await;
        match env.sandbox.destroy(&sandbox).await {
            Ok(()) => {
                let mut conn = env.pool.acquire().await?;
                audit::record(
                    &mut *conn,
                    &RequestContext::default(),
                    &AuditEvent::new(Actor::system(), actions::SANDBOX_DESTROY)
                        .target("scan", scan_id)
                        .summary(json!({
                            "project_id": p.project_id,
                            "sandbox_id": sandbox,
                            "reason": "project_deleted",
                        })),
                )
                .await?;
                destroyed.push(scan_id);
            }
            Err(BrokerError::NotFound) => {}
            Err(e) => {
                failed += 1;
                last_error = Some(e.to_string());
            }
        }
        let _ = tokio::fs::remove_dir_all(crate::scan::source::scratch_dir(env, scan_id)).await;
        env.runtime.forget(scan_id);
        env.agents.release(scan_id);
    }
    if let Some(e) = last_error {
        anyhow::bail!("destroying {failed} sandbox(es) failed, last: {e}");
    }
    Ok(json!({
        "project_id": p.project_id,
        "scans": p.scan_ids.len(),
        "sandboxes_destroyed": destroyed.len(),
    }))
}
