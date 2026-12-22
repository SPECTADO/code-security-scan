//! `scan.cleanup` (§ 6.1, § 7.7): always destroys the sandbox (after finalise, failure or
//! cancel), deletes this replica's scratch copy and releases any reservation still open.

use std::sync::Arc;

use api_types::audit::actions;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::repo::scans::{self, ScanRow};
use broker::client::BrokerError;
use serde_json::json;

use super::ScanEnv;
use super::state::Outcome;

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let mut destroyed = None;
    if let Some(id) = super::sandbox::sandbox_id(env, scan.id).await? {
        let _ = env.sandbox.kill(&id).await;
        match env.sandbox.destroy(&id).await {
            Ok(()) | Err(BrokerError::NotFound) => {}
            // Retried by the job; the broker's sweeper removes it after 24 h at the latest.
            Err(e) => anyhow::bail!("destroying the sandbox failed: {e}"),
        }
        let mut conn = env.pool.acquire().await?;
        audit::record(
            &mut *conn,
            &RequestContext::default(),
            &AuditEvent::new(Actor::system(), actions::SANDBOX_DESTROY)
                .target("scan", scan.id)
                .summary(json!({"project_id": scan.project_id, "sandbox_id": id})),
        )
        .await?;
        destroyed = Some(id);
    }
    let _ = tokio::fs::remove_dir_all(super::source::scratch_dir(env, scan.id)).await;
    let mut conn = env.pool.acquire().await?;
    let released = scans::release_stale_reservations(&mut conn, scan.id).await?;
    Ok(Outcome::done(json!({
        "sandbox_destroyed": destroyed,
        "released_micros": released,
    })))
}
