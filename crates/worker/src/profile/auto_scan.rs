//! `project.auto_scan` (`docs/design/stage2.md` § 31.10): the automatic tools-only scan when a
//! project becomes ready.
//!
//! One transaction under the project's scan-start lock and a global lock of automatic-scan
//! decisions: an existing ledger row `(project_id, readiness_seq)` ends the job (exactly once per
//! readiness, across retries and replicas); otherwise the project is re-checked (still ready,
//! setting still on, no active scan of the project, no scan of the project ever), the global "no storm" limit is applied (the
//! job fails without a ledger row and is retried with backoff), and the scan is created with
//! `kind = tools_only`, `trigger = auto`, `requested_by = NULL`. The decision row and the audit
//! entry are written in the same transaction.

use anyhow::Context as _;
use api_types::audit::actions;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::domain::jobs::{AUTO_SCAN_GLOBAL_ACTIVE, AutoScanJob as Payload};
use app_core::domain::{ScanKind, ScanTrigger};
use app_core::jobs::Job;
use app_core::repo::profiles::{self, AutoScanOutcome};
use app_core::repo::scans::{self, NewScan};
use app_core::repo::{projects, settings};
use serde_json::{Value, json};
use sqlx::{Connection, PgPool};
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};

pub struct AutoScanJob {
    pub pool: PgPool,
}

#[async_trait::async_trait]
impl JobHandler for AutoScanJob {
    async fn run(&self, _ctx: &JobContext, job: &Job) -> anyhow::Result<Option<Value>> {
        let p: Payload =
            serde_json::from_value(job.payload.clone()).context("invalid job payload")?;
        Ok(Some(
            auto_scan(&self.pool, p.project_id, p.readiness_seq).await?,
        ))
    }
}

/// The job body. `Err` only for the "no storm" limit (retried) and infrastructure errors.
pub async fn auto_scan(
    pool: &PgPool,
    project_id: Uuid,
    readiness_seq: i32,
) -> anyhow::Result<Value> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    scans::lock_scan_starts(&mut tx, project_id).await?;
    profiles::lock_auto_scans(&mut tx).await?;
    if profiles::auto_scan_decided(&mut tx, project_id, readiness_seq).await? {
        return Ok(json!({"skipped": "already_decided"}));
    }
    let project = projects::lock_active(&mut tx, project_id).await?;
    let enabled: bool = sqlx::query_scalar(
        "SELECT coalesce((SELECT auto_first_scan FROM scan_settings LIMIT 1), true)",
    )
    .fetch_one(&mut *tx)
    .await?;
    let (active, scanned): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM scans WHERE project_id = $1 AND status IN ('queued', 'running')), \
                EXISTS (SELECT 1 FROM scans WHERE project_id = $1)",
    )
    .bind(project_id)
    .fetch_one(&mut *tx)
    .await?;
    let skip = match &project {
        None => Some(AutoScanOutcome::SkippedNotReady),
        Some(p) if !p.scan_ready() => Some(AutoScanOutcome::SkippedNotReady),
        Some(p) if !enabled || p.source_kind == "bench_local" => {
            Some(AutoScanOutcome::SkippedDisabled)
        }
        Some(_) if active => Some(AutoScanOutcome::SkippedActive),
        // A first scan only: a project that was ever scanned (readiness flapping, a credential
        // removed and re-assigned) gets no further automatic scan.
        Some(_) if scanned => Some(AutoScanOutcome::SkippedScanned),
        Some(_) => None,
    };
    if let Some(outcome) = skip {
        return decide_skip(tx, project_id, readiness_seq, outcome).await;
    }
    if profiles::active_auto_scans(&mut tx).await? >= AUTO_SCAN_GLOBAL_ACTIVE {
        tx.rollback().await?;
        anyhow::bail!("{AUTO_SCAN_GLOBAL_ACTIVE} automatic scans are active; retrying later");
    }
    let eff = settings::effective(&mut tx, project_id).await?;
    let new = NewScan::full(project_id, ScanTrigger::Auto, None, None, None, &eff)
        .with_kind(ScanKind::ToolsOnly);
    let scan = match scans::create(&mut tx, &new).await {
        Ok(s) => s,
        // Lost a race against a scan started meanwhile: that scan builds the profile.
        Err(e) if e.code() == api_types::ErrorCode::Conflict => {
            return decide_skip(
                tx,
                project_id,
                readiness_seq,
                AutoScanOutcome::SkippedActive,
            )
            .await;
        }
        Err(e) => return Err(e.into()),
    };
    if !profiles::record_auto_scan(
        &mut tx,
        project_id,
        readiness_seq,
        AutoScanOutcome::Started,
        Some(scan.id),
    )
    .await?
    {
        tx.rollback().await?;
        return Ok(json!({"skipped": "already_decided"}));
    }
    audit::record(
        &mut *tx,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::SCAN_AUTO_START)
            .target("scan", scan.id)
            .summary(json!({"project_id": project_id, "scan_id": scan.id})),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({"outcome": "started", "scan_id": scan.id}))
}

async fn decide_skip(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    project_id: Uuid,
    readiness_seq: i32,
    outcome: AutoScanOutcome,
) -> anyhow::Result<Value> {
    if !profiles::record_auto_scan(&mut tx, project_id, readiness_seq, outcome, None).await? {
        tx.rollback().await?;
        return Ok(json!({"skipped": "already_decided"}));
    }
    let reason = outcome.as_str().trim_start_matches("skipped_");
    audit::record(
        &mut *tx,
        &RequestContext::default(),
        &AuditEvent::new(Actor::system(), actions::SCAN_AUTO_SKIPPED)
            .target("project", project_id)
            .summary(json!({"project_id": project_id, "reason": reason})),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({"outcome": outcome.as_str()}))
}
