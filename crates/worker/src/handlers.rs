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
