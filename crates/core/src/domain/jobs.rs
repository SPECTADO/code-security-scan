//! Stage-2 job kinds, queues and payloads (`docs/design/stage2.md` § 6.1, § 6.2, § 4.6, § 19,
//! § 3.5). The API (WP8) and `scanctl` (WP12) enqueue these jobs, the worker (WP5) dispatches
//! them, and WP2 writes the bodies of the `llm.*` jobs, so the names and payloads are one
//! shared definition. Every payload is a JSON object; unknown fields are refused, so a payload
//! written by a newer producer fails loudly instead of being half understood.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::{ProfileRunTrigger, ScanPhase};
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

// --- LLM setup wizard (docs/design/stage2.md § 30.12) ---------------------------------------

/// Provider model listing of a connector (`llm_connectors.list_models`), payload
/// [`ConnectorJob`]; queue `default`, one active job per connector.
pub const LLM_LIST_MODELS: &str = "llm.list_models";
/// Aptitude probe run (an evaluation run, § 34.12), payload [`RunJob`] naming `llm_probe_runs.id`;
/// queue `agent` (minutes of model calls must not block maintenance jobs).
pub const LLM_PROBE: &str = "llm.probe";
/// Proposal ranking and optional referee (`llm_assignment.propose`, § 34.13), payload
/// [`RunJob`] naming `llm_setup_proposals.id`; queue `agent`.
pub const LLM_PROPOSE: &str = "llm.propose";

// --- Model evaluation (docs/design/stage2.md § 34.12) ----------------------------------------

/// The evaluation queue: runs one probe run at a time for the oldest `queued` model while any
/// is queued, payload `{}`; queue `agent`, dedupe [`LLM_EVALUATE`], at most
/// [`LLM_EVALUATE_MAX_ATTEMPTS`] attempts. Enqueued when a model is queued (`llm_models.import`,
/// `.create`, `.update` with a first price, `.evaluate`, `.evaluate_missing`) and when a
/// connector comes back into rotation.
pub const LLM_EVALUATE: &str = "llm.evaluate";
/// Attempts of one `llm.evaluate` job.
pub const LLM_EVALUATE_MAX_ATTEMPTS: i32 = 3;

// --- Project profile and automatic first scan (§ 31.12) -------------------------------------

/// Model-free profile build from a snapshot, payload [`ProfileBuildJob`]; queue `default`,
/// one active job per project (`profile.build:<project_id>`). Enqueued by scan finalise (every
/// scan kind with a usable snapshot) and by `projects.profile.refresh`.
pub const PROFILE_BUILD: &str = "profile.build";
/// Model layer of a profile, payload [`RunJob`] naming `project_profile_runs.id`; queue `agent`.
pub const PROFILE_DESCRIBE: &str = "profile.describe";
/// The automatic tools-only scan when a project becomes ready, payload [`AutoScanJob`]; queue
/// `default`, `dedupe_key = project.auto_scan:<project_id>:<readiness_seq>`.
pub const PROJECT_AUTO_SCAN: &str = "project.auto_scan";
/// Attempts of a [`PROJECT_AUTO_SCAN`] job: it fails (and retries with backoff) while the
/// global limit of active automatic scans is reached (§ 31.10).
pub const AUTO_SCAN_MAX_ATTEMPTS: i32 = 20;
/// Most automatic scans queued or running at once, over all projects (no storm, § 31.10).
pub const AUTO_SCAN_GLOBAL_ACTIVE: i64 = 2;

// --- Repository access check and archived projects (§ 35.1, § 35.2) --------------------------

/// Access check of a project's repository with its assigned GitHub token (ADR 0052, § 35.1),
/// payload [`ProjectJob`]; queue `default`, `dedupe_key = github.repo_access:<project_id>`.
/// Enqueued when a project gets a repository or credential, by [`GITHUB_CREDENTIAL_CHECK`] for
/// every project of the credential, by `scans.start` when the stored failure is older than
/// [`REPO_ACCESS_RECHECK_SECS`], and by `projects.repo_access.check`. GitHub unreachable fails
/// the attempt so the queue retries with backoff; every other answer is stored and ends the job.
pub const GITHUB_REPO_ACCESS: &str = "github.repo_access";
/// Attempts of a [`GITHUB_REPO_ACCESS`] job (backoff 30 s doubling: about 7 minutes in all).
pub const REPO_ACCESS_MAX_ATTEMPTS: i32 = 4;
/// A stored failing access state older than this is checked again when `scans.start` refuses
/// on it (§ 35.1).
pub const REPO_ACCESS_RECHECK_SECS: i64 = 600;
/// Token-level check of a GitHub credential (`GET /user`, § 35.1), payload [`CredentialJob`];
/// queue `default`, `dedupe_key = github.credential_check:<credential_id>`. Enqueued when a
/// credential is created or its token replaced, and daily; it then enqueues
/// [`GITHUB_REPO_ACCESS`] for every active GitHub project that uses the credential.
pub const GITHUB_CREDENTIAL_CHECK: &str = "github.credential_check";
/// The daily round (§ 35.1), payload `{}`, `dedupe_key = github.repo_access_daily:<UTC day>`
/// (enqueued by the scheduler with the maintenance jobs): one [`GITHUB_CREDENTIAL_CHECK`] per
/// credential.
pub const GITHUB_REPO_ACCESS_DAILY: &str = "github.repo_access_daily";
/// Removal of sandbox leftovers of a permanently deleted project (§ 35.2), payload
/// [`CleanupSandboxesJob`]; queue `default`, `dedupe_key = project.cleanup_sandboxes:<project_id>`.
pub const PROJECT_CLEANUP_SANDBOXES: &str = "project.cleanup_sandboxes";
/// Most scan ids one [`PROJECT_CLEANUP_SANDBOXES`] job carries (the scans that ended in the last
/// 48 hours; older sandboxes are gone through `scan.cleanup` or the broker's 24-hour sweep).
pub const CLEANUP_SANDBOXES_MAX_SCANS: usize = 200;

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

/// Payload of `github.credential_check` (§ 35.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialJob {
    pub credential_id: Uuid,
}

/// Payload of `project.cleanup_sandboxes` (§ 35.2): the deleted project (for the audit entry)
/// and at most [`CLEANUP_SANDBOXES_MAX_SCANS`] scan ids, whose sandboxes and source copies are
/// removed. The project row no longer exists when the job runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupSandboxesJob {
    pub project_id: Uuid,
    pub scan_ids: Vec<Uuid>,
}

/// Payload of `llm.connector_test` and `llm.import_prices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorJob {
    pub connector_id: Uuid,
}

/// Payload of `llm.probe`, `llm.propose` and `profile.describe`: the run row the job drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunJob {
    pub run_id: Uuid,
}

/// Payload of `profile.build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBuildJob {
    pub project_id: Uuid,
    /// The scan whose snapshot to profile; `None` = the project's latest usable snapshot.
    pub scan_id: Option<Uuid>,
    pub trigger: ProfileRunTrigger,
    /// Manual refresh only.
    pub requested_by: Option<Uuid>,
    /// Start the model layer afterwards when the rules allow it (§ 31.8).
    pub model_layer: bool,
}

/// Payload of `project.auto_scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoScanJob {
    pub project_id: Uuid,
    /// `projects.readiness_seq` at the time the project became ready.
    pub readiness_seq: i32,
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

/// `llm.list_models` for a connector (queue `default`, one active job per connector).
pub fn list_models_job(connector_id: Uuid) -> NewJob {
    let mut job = NewJob::new(LLM_LIST_MODELS, payload(&ConnectorJob { connector_id }));
    job.dedupe_key = Some(format!("{LLM_LIST_MODELS}:{connector_id}"));
    job
}

/// The `llm.evaluate` queue job (queue `agent`, payload `{}`, one active job instance-wide:
/// `dedupe_key = llm.evaluate`; § 34.12).
pub fn evaluate_job() -> NewJob {
    let mut job = NewJob::new(LLM_EVALUATE, serde_json::json!({}));
    job.queue = QUEUE_AGENT.into();
    job.max_attempts = LLM_EVALUATE_MAX_ATTEMPTS;
    job.dedupe_key = Some(LLM_EVALUATE.to_owned());
    job
}

/// `llm.probe`, `llm.propose` or `profile.describe` for one run (queue `agent`, one job per
/// run). Retries resume: finished work is kept in the run's rows.
pub fn run_job(kind: &'static str, run_id: Uuid) -> NewJob {
    debug_assert!(kind == LLM_PROBE || kind == LLM_PROPOSE || kind == PROFILE_DESCRIBE);
    let mut job = NewJob::new(kind, payload(&RunJob { run_id }));
    job.queue = QUEUE_AGENT.into();
    job.dedupe_key = Some(format!("{kind}:{run_id}"));
    job
}

/// `profile.build` (queue `default`, `dedupe_key = profile.build:<project_id>`): a build queued
/// meanwhile reads the latest snapshot, so a skipped duplicate loses nothing.
pub fn profile_build_job(p: ProfileBuildJob) -> NewJob {
    let mut job = NewJob::new(PROFILE_BUILD, payload(&p));
    job.dedupe_key = Some(format!("{PROFILE_BUILD}:{}", p.project_id));
    job
}

/// `project.auto_scan` (queue `default`, one job per readiness transition).
pub fn auto_scan_job(project_id: Uuid, readiness_seq: i32) -> NewJob {
    let mut job = NewJob::new(
        PROJECT_AUTO_SCAN,
        payload(&AutoScanJob {
            project_id,
            readiness_seq,
        }),
    );
    job.max_attempts = AUTO_SCAN_MAX_ATTEMPTS;
    job.dedupe_key = Some(format!("{PROJECT_AUTO_SCAN}:{project_id}:{readiness_seq}"));
    job
}

/// The `github.repo_access` job of a project (§ 35.1). The handler always checks the project's
/// *current* repository and credential, so a skipped duplicate loses nothing.
pub fn repo_access_job(project_id: Uuid) -> NewJob {
    let mut job = NewJob::new(GITHUB_REPO_ACCESS, payload(&ProjectJob { project_id }));
    job.max_attempts = REPO_ACCESS_MAX_ATTEMPTS;
    job.dedupe_key = Some(format!("{GITHUB_REPO_ACCESS}:{project_id}"));
    job
}

/// The `github.credential_check` job of a credential (§ 35.1).
pub fn credential_check_job(credential_id: Uuid) -> NewJob {
    let mut job = NewJob::new(
        GITHUB_CREDENTIAL_CHECK,
        payload(&CredentialJob { credential_id }),
    );
    job.max_attempts = REPO_ACCESS_MAX_ATTEMPTS;
    job.dedupe_key = Some(format!("{GITHUB_CREDENTIAL_CHECK}:{credential_id}"));
    job
}

/// The `project.cleanup_sandboxes` job of a deleted project (§ 35.2); `scan_ids` is cut to
/// [`CLEANUP_SANDBOXES_MAX_SCANS`].
pub fn cleanup_sandboxes_job(project_id: Uuid, mut scan_ids: Vec<Uuid>) -> NewJob {
    scan_ids.truncate(CLEANUP_SANDBOXES_MAX_SCANS);
    let mut job = NewJob::new(
        PROJECT_CLEANUP_SANDBOXES,
        payload(&CleanupSandboxesJob {
            project_id,
            scan_ids,
        }),
    );
    job.dedupe_key = Some(format!("{PROJECT_CLEANUP_SANDBOXES}:{project_id}"));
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
    fn access_check_and_cleanup_jobs_use_the_design_queues_and_keys() {
        let id = Uuid::nil();
        let a = repo_access_job(id);
        assert_eq!(
            (a.kind.as_str(), a.queue.as_str(), a.max_attempts),
            (GITHUB_REPO_ACCESS, QUEUE_DEFAULT, REPO_ACCESS_MAX_ATTEMPTS)
        );
        assert_eq!(
            a.dedupe_key.as_deref(),
            Some(format!("github.repo_access:{id}").as_str())
        );
        let c = credential_check_job(id);
        assert_eq!(
            (c.kind.as_str(), c.queue.as_str()),
            (GITHUB_CREDENTIAL_CHECK, QUEUE_DEFAULT)
        );
        assert_eq!(
            serde_json::from_value::<CredentialJob>(c.payload).unwrap(),
            CredentialJob { credential_id: id }
        );
        let many = vec![Uuid::new_v4(); CLEANUP_SANDBOXES_MAX_SCANS + 5];
        let s = cleanup_sandboxes_job(id, many);
        assert_eq!(
            s.dedupe_key.as_deref(),
            Some(format!("project.cleanup_sandboxes:{id}").as_str())
        );
        let p: CleanupSandboxesJob = serde_json::from_value(s.payload).unwrap();
        assert_eq!(p.scan_ids.len(), CLEANUP_SANDBOXES_MAX_SCANS);
    }

    #[test]
    fn setup_and_profile_jobs_use_the_design_queues_and_keys() {
        let id = Uuid::nil();
        let l = list_models_job(id);
        assert_eq!(
            (l.kind.as_str(), l.queue.as_str()),
            (LLM_LIST_MODELS, QUEUE_DEFAULT)
        );
        assert_eq!(
            l.dedupe_key.as_deref(),
            Some(format!("llm.list_models:{id}").as_str())
        );
        for kind in [LLM_PROBE, LLM_PROPOSE, PROFILE_DESCRIBE] {
            let j = run_job(kind, id);
            assert_eq!((j.kind.as_str(), j.queue.as_str()), (kind, QUEUE_AGENT));
            assert_eq!(
                serde_json::from_value::<RunJob>(j.payload).unwrap(),
                RunJob { run_id: id }
            );
        }
        let b = profile_build_job(ProfileBuildJob {
            project_id: id,
            scan_id: None,
            trigger: ProfileRunTrigger::Auto,
            requested_by: None,
            model_layer: true,
        });
        assert_eq!(
            (b.kind.as_str(), b.queue.as_str()),
            (PROFILE_BUILD, QUEUE_DEFAULT)
        );
        assert_eq!(
            b.dedupe_key.as_deref(),
            Some(format!("profile.build:{id}").as_str())
        );
        let a = auto_scan_job(id, 3);
        assert_eq!(
            (a.kind.as_str(), a.queue.as_str(), a.max_attempts),
            (PROJECT_AUTO_SCAN, QUEUE_DEFAULT, AUTO_SCAN_MAX_ATTEMPTS)
        );
        assert_eq!(
            a.dedupe_key.as_deref(),
            Some(format!("project.auto_scan:{id}:3").as_str())
        );
        assert_eq!(
            serde_json::from_value::<AutoScanJob>(a.payload).unwrap(),
            AutoScanJob {
                project_id: id,
                readiness_seq: 3
            }
        );
    }

    #[test]
    fn payloads_refuse_unknown_fields() {
        let v = serde_json::json!({"scan_id": Uuid::nil(), "extra": 1});
        assert!(serde_json::from_value::<PhaseJob>(v).is_err());
    }
}
