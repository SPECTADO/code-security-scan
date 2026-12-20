//! Stage-2 job kinds, queues and payloads (`docs/design/stage2.md` § 6.1, § 6.2, § 4.6, § 19,
//! § 3.5). The API (WP8) and `scanctl` (WP12) enqueue these jobs, the worker (WP5) dispatches
//! them, and WP2 writes the bodies of the `llm.*` jobs, so the names and payloads are one
//! shared definition. Every payload is a JSON object; unknown fields are refused, so a payload
//! written by a newer producer fails loudly instead of being half understood.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::ScanPhase;
use crate::jobs::NewJob;

/// Queue of the scan phase jobs (`WORKER_QUEUES` must include it).
pub const QUEUE_SCAN: &str = "scan";
/// Queue of `scan.task` jobs (higher concurrency, `WORKER_AGENT_CONCURRENCY`).
pub const QUEUE_AGENT: &str = "agent";
/// Maintenance and administrative jobs (stage-1 queue).
pub const QUEUE_DEFAULT: &str = "default";

/// One fan-out unit of LLM work (`scan_tasks` row), payload [`TaskJob`].
pub const SCAN_TASK: &str = "scan.task";
/// Connector test (`llm_connectors.test`), payload [`ConnectorJob`].
pub const LLM_CONNECTOR_TEST: &str = "llm.connector_test";
/// OpenRouter price import (`llm_models.import_prices`), payload [`ConnectorJob`].
pub const LLM_IMPORT_PRICES: &str = "llm.import_prices";
/// Snapshot retention and debug-payload purge (§ 3.5, § 23), payload `{}`.
pub const MAINTENANCE_PRUNE: &str = "maintenance.prune";
/// Daily trivy vulnerability DB update through the broker (§ 19), payload `{}`.
pub const MAINTENANCE_TRIVY_DB: &str = "maintenance.trivy_db";
/// Daily osv-scanner offline database update through the broker (ADR 0040), payload `{}`.
pub const MAINTENANCE_OSV_DB: &str = "maintenance.osv_db";
/// Anonymous visibility check of a project's GitHub repository (ADR 0039, § 7.6a), payload
/// [`ProjectJob`]. Enqueued by the API when a project is created or its `repo_url` or credential
/// changes (and by the migration for existing projects); run by the worker, which has GitHub
/// egress. GitHub unreachable fails the attempt so the queue retries with backoff.
pub const GITHUB_REPO_VISIBILITY: &str = "github.repo_visibility";
/// Attempts of a [`GITHUB_REPO_VISIBILITY`] job (backoff 30 s doubling: about 15 minutes in all).
pub const REPO_VISIBILITY_MAX_ATTEMPTS: i32 = 6;

/// Job kind of a scan phase: `scan.<phase>` (`scan.source` ... `scan.cleanup`); `None` for the
/// pseudo phases `queued` and `done`, which have no job.
pub fn phase_job_kind(phase: ScanPhase) -> Option<String> {
    match phase {
        ScanPhase::Queued | ScanPhase::Done => None,
        p => Some(format!("scan.{}", p.as_str())),
    }
}

/// The phase a `scan.<phase>` job kind runs, if it is one.
pub fn phase_of_job_kind(kind: &str) -> Option<ScanPhase> {
    let phase = ScanPhase::parse(kind.strip_prefix("scan.")?)?;
    phase_job_kind(phase).map(|_| phase)
}

/// Payload of every scan phase job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseJob {
    pub scan_id: Uuid,
}

/// Payload of `scan.task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskJob {
    pub scan_id: Uuid,
    pub task_id: Uuid,
}

/// Payload of `github.repo_visibility`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectJob {
    pub project_id: Uuid,
}

/// Payload of `llm.connector_test` and `llm.import_prices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorJob {
    pub connector_id: Uuid,
}

/// The job of `phase` for `scan_id`: queue `scan`, `dedupe_key = scan:<id>:<phase>` (§ 6.1).
/// `None` for `queued` and `done`.
pub fn phase_job(scan_id: Uuid, phase: ScanPhase) -> Option<NewJob> {
    let kind = phase_job_kind(phase)?;
    let mut job = NewJob::new(kind, payload(&PhaseJob { scan_id }));
    job.queue = QUEUE_SCAN.into();
    job.dedupe_key = Some(format!("scan:{scan_id}:{}", phase.as_str()));
    Some(job)
}

/// The `scan.task` job of one task: queue `agent`, `dedupe_key = task:<task_id>`.
pub fn task_job(scan_id: Uuid, task_id: Uuid) -> NewJob {
    let mut job = NewJob::new(SCAN_TASK, payload(&TaskJob { scan_id, task_id }));
    job.queue = QUEUE_AGENT.into();
    job.dedupe_key = Some(format!("task:{task_id}"));
    job
}

/// `llm.connector_test` or `llm.import_prices` for a connector (queue `default`, one active
/// job per connector and kind).
pub fn connector_job(kind: &'static str, connector_id: Uuid) -> NewJob {
    debug_assert!(kind == LLM_CONNECTOR_TEST || kind == LLM_IMPORT_PRICES);
    let mut job = NewJob::new(kind, payload(&ConnectorJob { connector_id }));
    job.dedupe_key = Some(format!("{kind}:{connector_id}"));
    job
}

/// The `github.repo_visibility` job of a project (queue `default`, one active job per project:
/// `dedupe_key = github.repo_visibility:<project_id>`). The handler always checks the project's
/// *current* `repo_url`, so a skipped duplicate loses nothing.
pub fn repo_visibility_job(project_id: Uuid) -> NewJob {
    let mut job = NewJob::new(GITHUB_REPO_VISIBILITY, payload(&ProjectJob { project_id }));
    job.max_attempts = REPO_VISIBILITY_MAX_ATTEMPTS;
    job.dedupe_key = Some(format!("{GITHUB_REPO_VISIBILITY}:{project_id}"));
    job
}

fn payload<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).expect("job payloads serialise")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_real_phase_has_a_job_kind_that_round_trips() {
        for phase in ScanPhase::ALL {
            match phase_job_kind(*phase) {
                None => assert!(matches!(phase, ScanPhase::Queued | ScanPhase::Done)),
                Some(kind) => {
                    assert_eq!(kind, format!("scan.{}", phase.as_str()));
                    assert_eq!(phase_of_job_kind(&kind), Some(*phase));
                }
            }
        }
        assert_eq!(phase_of_job_kind("scan.task"), None);
        assert_eq!(phase_of_job_kind("scan.done"), None);
        assert_eq!(phase_of_job_kind("llm.connector_test"), None);
    }

    #[test]
    fn phase_jobs_use_the_scan_queue_and_the_design_dedupe_key() {
        let id = Uuid::nil();
        let job = phase_job(id, ScanPhase::Hunt).unwrap();
        assert_eq!(job.kind, "scan.hunt");
        assert_eq!(job.queue, QUEUE_SCAN);
        assert_eq!(
            job.dedupe_key.as_deref(),
            Some(format!("scan:{id}:hunt").as_str())
        );
        assert_eq!(
            serde_json::from_value::<PhaseJob>(job.payload).unwrap(),
            PhaseJob { scan_id: id }
        );
        assert!(phase_job(id, ScanPhase::Queued).is_none());
        let t = task_job(id, id);
        assert_eq!(
            (t.kind.as_str(), t.queue.as_str()),
            (SCAN_TASK, QUEUE_AGENT)
        );
        let c = connector_job(LLM_CONNECTOR_TEST, id);
        assert_eq!(c.queue, QUEUE_DEFAULT);
        let v = repo_visibility_job(id);
        assert_eq!(
            (v.kind.as_str(), v.queue.as_str(), v.max_attempts),
            (GITHUB_REPO_VISIBILITY, QUEUE_DEFAULT, 6)
        );
        assert_eq!(
            v.dedupe_key.as_deref(),
            Some(format!("github.repo_visibility:{id}").as_str())
        );
        assert_eq!(
            serde_json::from_value::<ProjectJob>(v.payload).unwrap(),
            ProjectJob { project_id: id }
        );
    }

    #[test]
    fn payloads_refuse_unknown_fields() {
        let v = serde_json::json!({"scan_id": Uuid::nil(), "extra": 1});
        assert!(serde_json::from_value::<PhaseJob>(v).is_err());
    }
}
