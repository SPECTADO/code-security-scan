//! `scan.sandbox` and the broker step runner (§ 7.2).
//!
//! The sandbox id is kept in the `sandbox` phase detail (any replica can find it; cleanup always
//! destroys it). Steps are polled until they exit; a cancel kills the scan's containers (§ 6.4).
//! Output of a step that carried registry tokens is masked before anything derived from it is
//! stored (§ 5.4 item 12; the broker masks too).

use std::sync::Arc;

use anyhow::Context as _;
use api_types::audit::actions;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::ScanPhase;
use app_core::repo::scans::{self, ScanRow};
use broker::client::{Profile, Step, StepStatus};
use serde_json::json;
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;

use super::ScanEnv;
use super::state::Outcome;

/// Most stdout bytes kept from one step (the broker caps too).
pub const MAX_STEP_OUTPUT: u64 = 256 * 1024 * 1024;

/// A finished step.
#[derive(Debug, Clone)]
pub struct StepResult {
    pub status: StepStatus,
    pub stdout: Vec<u8>,
    /// The broker's proof nonce of a test run (never stored, never in a prompt).
    pub proof_nonce: Option<String>,
}

impl StepResult {
    pub fn ok(&self) -> bool {
        self.status.exit_code == Some(0) && !self.status.timed_out && !self.status.oom_killed
    }
}

/// The scan's sandbox id, if `scan.sandbox` created one.
pub async fn sandbox_id(env: &ScanEnv, scan_id: uuid::Uuid) -> anyhow::Result<Option<String>> {
    let mut conn = env.pool.acquire().await?;
    Ok(scans::phase(&mut conn, scan_id, ScanPhase::Sandbox)
        .await?
        .and_then(|p| {
            p.detail
                .get("sandbox_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        }))
}

/// The body of `scan.sandbox`: create (idempotent at the broker), upload the normalised tar.
pub async fn run_sandbox_phase(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let root = super::source::root(env, scan).await?;
    let id = env
        .sandbox
        .create(scan.id, Profile::Default)
        .await
        .context("creating the sandbox")?;
    {
        let mut conn = env.pool.acquire().await?;
        scans::merge_phase_detail(
            &mut conn,
            scan.id,
            ScanPhase::Sandbox,
            &json!({"sandbox_id": id}),
        )
        .await?;
        audit::record(
            &mut *conn,
            &RequestContext::default(),
            &AuditEvent::new(Actor::system(), actions::SANDBOX_CREATE)
                .target("scan", scan.id)
                .summary(json!({"project_id": scan.project_id, "sandbox_id": id})),
        )
        .await?;
    }
    let scratch = super::source::scratch_dir(env, scan.id);
    tokio::fs::create_dir_all(&scratch).await?;
    let tar_path = scratch.join("source.tar");
    let root2 = root.clone();
    let tp = tar_path.clone();
    let entries = tokio::task::spawn_blocking(move || super::tarball::write_tar(&root2, &tp))
        .await
        .context("tar task")??;
    let file = tokio::fs::File::open(&tar_path).await?;
    let res = env.sandbox.upload_source(&id, Box::pin(file)).await;
    let _ = tokio::fs::remove_file(&tar_path).await;
    res.context("uploading the source")?;
    Ok(Outcome::done(json!({"sandbox_id": id, "entries": entries})))
}

/// Runs one step to completion. Cancellation kills the sandbox's containers and returns an
/// error. `timeout` bounds the wait (the broker enforces the per-step limits itself).
pub async fn run_step(
    env: &ScanEnv,
    sandbox: &str,
    step: &Step,
    cancel: &CancellationToken,
) -> anyhow::Result<StepResult> {
    let started = env
        .sandbox
        .start_step(sandbox, step)
        .await
        .context("starting a sandbox step")?;
    let mut out = env
        .sandbox
        .step_output(sandbox, &started.step_id)
        .await
        .context("reading step output")?;
    let reader = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = (&mut out).take(MAX_STEP_OUTPUT).read_to_end(&mut buf).await;
        buf
    });
    let deadline = tokio::time::Instant::now() + env.timing.step_timeout;
    let status = loop {
        let s = env
            .sandbox
            .step_status(sandbox, &started.step_id)
            .await
            .context("step status")?;
        if s.state != "running" {
            break s;
        }
        tokio::select! {
            () = cancel.cancelled() => {
                let _ = env.sandbox.kill(sandbox).await;
                reader.abort();
                anyhow::bail!("cancelled");
            }
            () = tokio::time::sleep(env.timing.step_poll) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = env.sandbox.kill(sandbox).await;
            reader.abort();
            anyhow::bail!("sandbox step did not finish in time");
        }
    };
    let stdout = reader.await.unwrap_or_default();
    Ok(StepResult {
        status,
        stdout,
        proof_nonce: started.proof_nonce,
    })
}
