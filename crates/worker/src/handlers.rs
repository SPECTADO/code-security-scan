//! Job handlers, keyed by `jobs.kind`.

use std::collections::HashMap;
use std::sync::Arc;

use app_core::jobs::Job;
use sqlx::PgPool;

/// What a handler can use.
pub struct JobContext {
    /// Database access for handlers.
    pub pool: PgPool,
    pub worker_id: String,
}

#[async_trait::async_trait]
pub trait JobHandler: Send + Sync {
    /// Returns an optional JSON result stored in `jobs.result`. Errors trigger a retry with
    /// backoff until `max_attempts`.
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>>;
}

/// `system.ping`: echoes its payload and reports whether the worker reaches the database. Used
/// to verify the queue end to end.
struct Ping;

#[async_trait::async_trait]
impl JobHandler for Ping {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let database = app_core::db::ping(&ctx.pool).await;
        Ok(Some(serde_json::json!({
            "echo": job.payload,
            "worker": ctx.worker_id,
            "database": database,
        })))
    }
}

pub fn registry() -> HashMap<&'static str, Arc<dyn JobHandler>> {
    let mut m: HashMap<&'static str, Arc<dyn JobHandler>> = HashMap::new();
    m.insert("system.ping", Arc::new(Ping));
    // ADR 0039: anonymous check whether a project's GitHub repository is public.
    m.insert(
        app_core::domain::jobs::GITHUB_REPO_VISIBILITY,
        Arc::new(crate::repo_visibility::RepoVisibilityJob::github()),
    );
    m
}

/// Every `scan.<phase>` job kind (§ 6.1).
pub const PHASE_KINDS: &[&str] = &[
    "scan.source",
    "scan.sandbox",
    "scan.prepare",
    "scan.index",
    "scan.analysers",
    "scan.mapping",
    "scan.plan",
    "scan.hunt",
    "scan.isotest",
    "scan.report",
    "scan.finalise",
    "scan.cleanup",
];

/// The full stage 2 registry: [`registry`] plus the scan phases, `scan.task`, the `llm.*` job
/// bodies and the maintenance jobs.
pub fn stage2_registry(
    env: Arc<crate::scan::ScanEnv>,
    stack: llm::StackAddresses,
) -> HashMap<&'static str, Arc<dyn JobHandler>> {
    use app_core::domain::jobs as k;
    let mut m = registry();
    let phase: Arc<dyn JobHandler> = Arc::new(crate::scan::PhaseHandler { env: env.clone() });
    for kind in PHASE_KINDS {
        m.insert(kind, phase.clone());
    }
    m.insert(
        k::SCAN_TASK,
        Arc::new(crate::scan::TaskHandler { env: env.clone() }),
    );
    m.insert(
        k::LLM_CONNECTOR_TEST,
        Arc::new(crate::maintenance::ConnectorTest {
            keyring: env.keyring.clone(),
            stack: stack.clone(),
        }),
    );
    m.insert(
        k::LLM_IMPORT_PRICES,
        Arc::new(crate::maintenance::ImportPrices {
            keyring: env.keyring.clone(),
            stack: stack.clone(),
        }),
    );
    m.insert(
        k::MAINTENANCE_TRIVY_DB,
        Arc::new(crate::maintenance::DbUpdate {
            sandbox: env.sandbox.clone(),
            step: broker::client::Step::TrivyDbUpdate,
            what: "trivy",
        }),
    );
    m.insert(
        k::MAINTENANCE_OSV_DB,
        Arc::new(crate::maintenance::DbUpdate {
            sandbox: env.sandbox.clone(),
            step: broker::client::Step::OsvDbUpdate,
            what: "osv-scanner",
        }),
    );
    m.insert(k::MAINTENANCE_PRUNE, Arc::new(crate::maintenance::Prune));
    // docs/design/stage2.md § 30.12 and § 31.12
    crate::llm_setup::register(&mut m, &env, &stack);
    crate::profile::register(&mut m, &env, &stack);
    // docs/design/stage2.md § 35.1 and § 35.2
    crate::repo_access::register(&mut m, &env);
    crate::project_cleanup::register(&mut m, &env);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_echoes_payload_and_reports_database() {
        // A lazy pool to an unreachable address: no connection is made until the ping, which
        // then fails fast and is reported as `database: false`.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let ctx = JobContext {
            pool,
            worker_id: "w-test".into(),
        };
        let job = Job {
            id: uuid::Uuid::nil(),
            queue: "default".into(),
            kind: "system.ping".into(),
            payload: serde_json::json!({"hello": "world"}),
            attempts: 1,
            max_attempts: 3,
            created_at: time::OffsetDateTime::now_utc(),
        };
        let out = registry()["system.ping"]
            .run(&ctx, &job)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out["echo"]["hello"], "world");
        assert_eq!(out["worker"], "w-test");
        assert_eq!(out["database"], false);
    }
}

#[cfg(test)]
mod phase_kind_tests {
    use super::*;

    #[test]
    fn phase_kinds_match_the_domain() {
        let want: Vec<String> = app_core::domain::ScanPhase::ALL
            .iter()
            .filter_map(|p| app_core::domain::jobs::phase_job_kind(*p))
            .collect();
        assert_eq!(
            PHASE_KINDS,
            want.iter().map(String::as_str).collect::<Vec<_>>()
        );
    }
}
