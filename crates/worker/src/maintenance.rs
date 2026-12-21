//! Job bodies on the `default` queue (§ 4.8, § 19, § 23): `llm.connector_test`,
//! `llm.import_prices`, `maintenance.trivy_db` and `maintenance.osv_db` (daily broker steps that
//! refresh the read-only trivy and osv-scanner database volumes), `maintenance.prune` (expired debug payloads, old index snapshots, profile versions beyond
//! the newest 20), and the
//! refresh of the stack's own addresses that the LLM layer's SSRF check refuses (§ 4.8).

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context as _;
use app_core::crypto::Keyring;
use app_core::domain::jobs::ConnectorJob;
use app_core::domain::{ConnectorTestStatus, PriceSource};
use app_core::jobs::Job;
use app_core::repo::{llm_connectors, llm_models, scans};
use app_core::secrets::{self, SecretPurpose};
use broker::client::{Profile, SandboxClient, Step};
use llm::StackAddresses;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::handlers::{JobContext, JobHandler};

/// The compose services of the stack (`docker-compose.yml`): their addresses are refused as LLM
/// endpoints even with `allow_private_network` (§ 4.8).
pub const STACK_SERVICES: &[&str] = &[
    "proxy",
    "frontend",
    "api",
    "worker",
    "scan-broker",
    "css-egress",
    "docker-socket-proxy",
    "postgres",
];

/// Resolves [`STACK_SERVICES`] (names that do not resolve are skipped).
pub async fn resolve_stack() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for s in STACK_SERVICES {
        if let Ok(addrs) = tokio::net::lookup_host((*s, 0)).await {
            out.extend(addrs.map(|a| a.ip()));
        }
    }
    out.sort();
    out.dedup();
    out
}

async fn connector_key(
    pool: &PgPool,
    keyring: Option<&Keyring>,
    secret: Option<Uuid>,
) -> anyhow::Result<Option<String>> {
    let Some(id) = secret else { return Ok(None) };
    let keyring = keyring.context("an LLM key needs the master key")?;
    let mut conn = pool.acquire().await?;
    let plain = secrets::read(&mut conn, keyring, SecretPurpose::LlmApiKey, id).await?;
    Ok(Some(
        String::from_utf8(plain).context("LLM key is not UTF-8")?,
    ))
}

/// `llm.connector_test`.
pub struct ConnectorTest {
    pub keyring: Option<Arc<Keyring>>,
    pub stack: StackAddresses,
}

#[async_trait::async_trait]
impl JobHandler for ConnectorTest {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: ConnectorJob = serde_json::from_value(job.payload.clone())?;
        let Some(c) = llm_connectors::get(&ctx.pool, p.connector_id).await? else {
            return Ok(Some(json!({"skipped": "connector_gone"})));
        };
        let key = connector_key(&ctx.pool, self.keyring.as_deref(), c.key_secret_id).await?;
        let outcome = match llm::test_connector(&c, key.as_deref(), &self.stack.snapshot()).await {
            Ok(o) => o,
            Err(e) => llm::ConnectorTestOutcome {
                status: ConnectorTestStatus::Failed,
                details: json!({"error": e.to_string().chars().take(200).collect::<String>()}),
            },
        };
        let mut conn = ctx.pool.acquire().await?;
        llm_connectors::record_test(&mut conn, c.id, outcome.status, &outcome.details).await?;
        if let Err(e) = app_core::events::publish(
            &mut conn,
            api_types::ws::stage2_events::LLM_CONNECTOR_TESTED,
            None,
            json!({"connector_id": c.id}),
        )
        .await
        {
            tracing::warn!(error = %e, "event not published");
        }
        Ok(Some(json!({"status": outcome.status.as_str()})))
    }
}

/// `llm.import_prices` (OpenRouter price list for the connector's models).
pub struct ImportPrices {
    pub keyring: Option<Arc<Keyring>>,
    pub stack: StackAddresses,
}

#[async_trait::async_trait]
impl JobHandler for ImportPrices {
    async fn run(&self, ctx: &JobContext, job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let p: ConnectorJob = serde_json::from_value(job.payload.clone())?;
        let Some(c) = llm_connectors::get(&ctx.pool, p.connector_id).await? else {
            return Ok(Some(json!({"skipped": "connector_gone"})));
        };
        let key = connector_key(&ctx.pool, self.keyring.as_deref(), c.key_secret_id).await?;
        let prices = llm::import_openrouter_prices(&c, key.as_deref(), &self.stack.snapshot())
            .await
            .map_err(|e| anyhow::anyhow!("price import failed: {e}"))?;
        let models = llm_models::list_for_connector(&ctx.pool, c.id).await?;
        let mut updated = 0;
        let mut conn = ctx.pool.acquire().await?;
        for m in models {
            if let Some((_, pr)) = prices.iter().find(|(name, _)| *name == m.model_name) {
                llm_models::set_prices(&mut conn, m.id, *pr, PriceSource::Openrouter).await?;
                updated += 1;
            }
        }
        Ok(Some(json!({"updated": updated})))
    }
}

/// `maintenance.trivy_db` and `maintenance.osv_db`: a short-lived sandbox runs the
/// `trivy_db_update` or `osv_db_update` step (egress to the database hosts only, § 7.5, ADR
/// 0040) and is destroyed afterwards.
pub struct DbUpdate {
    pub sandbox: Arc<dyn SandboxClient>,
    /// [`Step::TrivyDbUpdate`] or [`Step::OsvDbUpdate`].
    pub step: Step,
    pub what: &'static str,
}

#[async_trait::async_trait]
impl JobHandler for DbUpdate {
    async fn run(
        &self,
        _ctx: &JobContext,
        _job: &Job,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        let id = self
            .sandbox
            .create(Uuid::new_v4(), Profile::Default)
            .await
            .context("creating the maintenance sandbox")?;
        let res = async {
            let started = self.sandbox.start_step(&id, &self.step).await?;
            loop {
                let s = self.sandbox.step_status(&id, &started.step_id).await?;
                if s.state != "running" {
                    return Ok::<_, broker::client::BrokerError>(s);
                }
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
        .await;
        let _ = self.sandbox.destroy(&id).await;
        let s = res.with_context(|| format!("{} DB update", self.what))?;
        anyhow::ensure!(
            s.exit_code == Some(0) && !s.timed_out,
            "{} DB update failed (exit code {:?})",
            self.what,
            s.exit_code
        );
        Ok(Some(json!({"duration_ms": s.duration_ms})))
    }
}

/// `maintenance.prune`: expired LLM debug payloads (§ 23) and old project profile versions
/// (§ 33.9).
pub struct Prune;

#[async_trait::async_trait]
impl JobHandler for Prune {
    async fn run(&self, ctx: &JobContext, _job: &Job) -> anyhow::Result<Option<serde_json::Value>> {
        let mut conn = ctx.pool.acquire().await?;
        let payloads = scans::purge_payloads(&mut conn, time::OffsetDateTime::now_utc()).await?;
        // § 33.9: profile versions beyond the newest 20, with their exceptions.
        let profiles = app_core::repo::profiles::prune(
            &mut conn,
            app_core::repo::profiles::PRUNE_KEEP_VERSIONS,
            app_core::repo::profiles::PRUNE_MAX_ROWS,
        )
        .await?;
        Ok(Some(
            json!({"payloads_purged": payloads, "profile_versions_pruned": profiles}),
        ))
    }
}
