//! Scheduler tick (§ 17) and the daily maintenance enqueues.
//!
//! Every tick claims the due schedules of active projects (`FOR UPDATE SKIP LOCKED`, so several
//! worker replicas never start the same run twice) and starts a scan for each. A run is
//! **skipped** (audit `scan.schedule_skipped`) when another scan of the project is active, the
//! project cannot be scanned (ADR 0039: no credential and the repository not verified public;
//! ADR 0052: the access check with the credential fails, reason `repository_not_accessible`),
//! or the schedule's scan type needs models that are not configured (ADR 0043: reason
//! `no_connector` or `no_usable_models`, as `scans.start` refuses; a tools-only schedule needs
//! none).
//! Either way `next_run_at` advances to the next occurrence in the schedule's time zone.
//!
//! The loop also runs [`profile_tick`]: deferred profile model layers whose daily window passed
//! (§ 31.8).

use std::time::Duration;

use api_types::audit::actions;
use api_types::ws::stage2_events as ev;
use app_core::RequestContext;
use app_core::audit::{self, Actor, AuditEvent};
use app_core::availability;
use app_core::domain::ScanTrigger;
use app_core::domain::jobs::{
    GITHUB_REPO_ACCESS_DAILY, MAINTENANCE_OSV_DB, MAINTENANCE_PRUNE, MAINTENANCE_TRIVY_DB,
    QUEUE_DEFAULT,
};
use app_core::jobs::{self, NewJob};
use app_core::repo::scans::{self, NewScan};
use app_core::repo::schedules::{self, CronSchedule};
use app_core::repo::{projects, settings};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

/// What one tick did (for logs and tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickReport {
    pub started: Vec<uuid::Uuid>,
    pub skipped: usize,
}

/// Most schedules handled per tick.
const BATCH: i64 = 20;

/// One scheduler tick at `now`.
pub async fn tick(pool: &PgPool, now: OffsetDateTime) -> anyhow::Result<TickReport> {
    let mut report = TickReport::default();
    let mut conn = pool.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let due = schedules::claim_due(&mut tx, now, BATCH).await?;
    for s in due {
        let next = CronSchedule::parse(&s.cron, &s.time_zone)
            .ok()
            .and_then(|c| c.next_run(now));
        let project = projects::find_active(pool, s.project_id).await?;
        let mut skip_reason: Option<&str> = None;
        let mut scan_id = None;
        match project {
            None => skip_reason = Some("project_archived"),
            // ADR 0052 (§ 35.1): a failing access check has its own reason, and an old failing
            // result is checked again for the next run.
            Some(p) if p.access_blocks() => {
                app_core::repo_access::recheck_if_stale(&mut tx, &p).await?;
                skip_reason = Some("repository_not_accessible");
            }
            Some(p) if !p.scan_ready() => skip_reason = Some("repository_not_ready"),
            Some(p) => {
                let eff = settings::effective(&mut tx, p.id).await?;
                // A scan type whose models are not configured cannot run (ADR 0043): skipped
                // with the same typed reason `scans.start` refuses with. Tools-only never is.
                let blocked = availability::model_block(pool, p.id, s.kind, eff.isolated_tests)
                    .await?
                    .map(|b| b.reason());
                let new = NewScan::full(
                    p.id,
                    ScanTrigger::Schedule,
                    None,
                    Some(s.id),
                    s.branch.clone(),
                    &eff,
                )
                .with_kind(s.kind);
                match blocked {
                    Some(reason) => skip_reason = Some(reason),
                    None => match scans::create(&mut tx, &new).await {
                        Ok(row) => scan_id = Some(row.id),
                        Err(e) if e.code() == api_types::ErrorCode::Conflict => {
                            skip_reason = Some("scan_active");
                        }
                        Err(e) => return Err(e.into()),
                    },
                }
            }
        }
        if let Some(reason) = skip_reason {
            report.skipped += 1;
            audit::record(
                &mut *tx,
                &RequestContext::default(),
                &AuditEvent::new(Actor::system(), actions::SCAN_SCHEDULE_SKIPPED)
                    .target("scan_schedule", s.id)
                    .summary(json!({
                        "project_id": s.project_id,
                        "reason": reason,
                        "kind": s.kind.as_str(),
                    })),
            )
            .await?;
        }
        if let Some(id) = scan_id {
            report.started.push(id);
        }
        schedules::record_run(&mut tx, s.id, now, scan_id, next).await?;
        publish_schedule(&mut tx, s.project_id, s.id).await;
    }
    tx.commit().await?;
    Ok(report)
}

async fn publish_schedule(tx: &mut sqlx::PgConnection, project_id: uuid::Uuid, id: uuid::Uuid) {
    if let Err(e) = app_core::events::publish(
        tx,
        ev::PROJECT_SCHEDULE_UPDATED,
        Some(project_id),
        json!({"schedule_id": id}),
    )
    .await
    {
        tracing::warn!(error = %e, "schedule event not published");
    }
}

/// How long after its failure a daily job is enqueued again.
pub const RETRY_FAILED_DAILY: time::Duration = time::Duration::minutes(30);

/// Enqueues the daily maintenance jobs and the daily repository access round (§ 35.1) (one per
/// UTC day; the dedupe key keeps replicas from
/// enqueuing twice while one is active, the day in the key from enqueuing again after it ran). A job
/// that failed is tried again after [`RETRY_FAILED_DAILY`]: without a database trivy ends with an
/// error in every scan, and the next day is too late.
pub async fn enqueue_daily(pool: &PgPool, now: OffsetDateTime) -> anyhow::Result<()> {
    let day = now.date();
    for kind in [
        MAINTENANCE_TRIVY_DB,
        MAINTENANCE_OSV_DB,
        MAINTENANCE_PRUNE,
        GITHUB_REPO_ACCESS_DAILY,
    ] {
        let key = format!("{kind}:{day}");
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM jobs WHERE dedupe_key = $1 \
                    AND (status <> 'failed' OR finished_at > $2))",
        )
        .bind(&key)
        .bind(now - RETRY_FAILED_DAILY)
        .fetch_one(pool)
        .await?;
        if exists {
            continue;
        }
        let mut job = NewJob::new(kind, json!({}));
        job.queue = QUEUE_DEFAULT.into();
        job.dedupe_key = Some(key);
        jobs::enqueue(pool, &job).await?;
    }
    Ok(())
}

/// Profile versions whose model layer waited for the daily window (`deferred_daily_limit`,
/// § 31.8) and are still the latest: decides on them again now that the window has passed.
/// Returns how many were decided. Model resolution reads the database only (no key needed).
pub async fn profile_tick(pool: &PgPool, now: OffsetDateTime) -> anyhow::Result<usize> {
    let models = crate::scan::models::DbModelProvider {
        keyring: None,
        stack: llm::StackAddresses::new(Vec::new()),
        lookup: None,
    };
    let due = app_core::repo::profiles::deferred_due(pool, now, BATCH).await?;
    let mut n = 0;
    for (_, profile_id) in due {
        let Some(row) = app_core::repo::profiles::by_id(pool, profile_id).await? else {
            continue;
        };
        crate::profile::build::decide(
            pool,
            &models,
            &row,
            app_core::domain::ProfileRunTrigger::Auto,
            None,
            now,
        )
        .await?;
        n += 1;
    }
    Ok(n)
}

/// The scheduler loop of one worker replica.
pub async fn run(pool: PgPool, every: Duration) {
    let mut t = tokio::time::interval(every);
    loop {
        t.tick().await;
        let now = OffsetDateTime::now_utc();
        match tick(&pool, now).await {
            Ok(r) if !r.started.is_empty() || r.skipped > 0 => {
                tracing::info!(
                    started = r.started.len(),
                    skipped = r.skipped,
                    "scheduler tick"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "scheduler tick failed"),
        }
        match profile_tick(&pool, now).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(decided = n, "profile model layers due"),
            Err(e) => tracing::error!(error = %e, "profile tick failed"),
        }
        if let Err(e) = enqueue_daily(&pool, now).await {
            tracing::error!(error = %e, "daily maintenance enqueue failed");
        }
    }
}
