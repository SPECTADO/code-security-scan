//! Per-scan state of one worker replica: the scan's LLM client, its cancellation token (set by a
//! watcher that polls `scans.cancel_requested_at`, § 6.4), the masking set (§ 5.4 item 12) and
//! the replica's copy of the source (§ 6.3). Built on first use for a scan, dropped by
//! [`Registry::forget`] when the scan ends here. The registry also holds the replica's model
//! health view (§ 34.5), shared by every scan.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use app_core::repo::scans::{self, ScanRow};
use llm::LlmClient;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::ScanEnv;
use super::mask::Masker;

/// The per-scan state.
pub struct ScanRuntime {
    pub scan_id: Uuid,
    pub cancel: CancellationToken,
    llm: OnceCell<(Arc<LlmClient>, agents::AgentSettings)>,
    masker: tokio::sync::Mutex<Option<Arc<Masker>>>,
    /// Held while the source copy is materialised; holds its root afterwards.
    pub(crate) source: tokio::sync::Mutex<Option<PathBuf>>,
    watching: std::sync::atomic::AtomicBool,
}

impl ScanRuntime {
    /// The scan's LLM client (groups resolved from `config_snapshot.models`, the SQL budget and
    /// recorder of [`super::budget`], the scan's cancellation token, the instance-wide model
    /// health with the configured places of the chain, § 34.7) and the agents' per-group limits
    /// derived from the same groups.
    pub async fn llm(
        &self,
        env: &ScanEnv,
        scan: &ScanRow,
    ) -> anyhow::Result<(Arc<LlmClient>, agents::AgentSettings)> {
        // A tools-only scan calls no model on any path (ADR 0042): refuse to build its client,
        // so a phase that reached for a model by mistake fails instead of calling one.
        refuse_tools_only(scan.kind)?;
        self.llm
            .get_or_try_init(|| async {
                let snapshot = super::models::ModelSnapshot::of(&scan.config_snapshot);
                let groups = env.models.groups(&env.pool, &snapshot).await?;
                let settings = agents::AgentSettings::from_groups(&groups);
                let cfg = scan.config();
                let budget = Arc::new(super::budget::SqlBudget::new(
                    env.pool.clone(),
                    scan.id,
                    None,
                ));
                let recorder = Arc::new(super::budget::SqlRecorder::new(
                    env.pool.clone(),
                    cfg.llm_debug_log_days,
                ));
                let mut client = LlmClient::new(groups, budget, recorder, self.cancel.clone())
                    .with_scan(scan.id)
                    .with_payload_log(cfg.llm_debug_log_days > 0)
                    .with_roles(snapshot.roles())
                    .with_limiter(Arc::new(crate::llm_limits::DbLimiter::new(
                        env.pool.clone(),
                        env.timing.model_switch,
                    )))
                    .with_health(Arc::new(crate::llm_health::DbGate::new(
                        env.runtime.health(env),
                        env.pool.clone(),
                    )));
                if let Some(p) = env.timing.retry_policy.clone() {
                    client = client.with_retry_policy(p);
                }
                anyhow::Ok((Arc::new(client), settings))
            })
            .await
            .cloned()
    }

    /// The scan's masking set. Cached once the analysers phase has ended (gitleaks spans are
    /// final then); before that it is rebuilt on every call.
    pub async fn masker(&self, env: &ScanEnv, scan: &ScanRow) -> anyhow::Result<Arc<Masker>> {
        let mut guard = self.masker.lock().await;
        if let Some(m) = guard.as_ref() {
            return Ok(m.clone());
        }
        let (masker, final_) = Masker::load(env, scan).await?;
        let masker = Arc::new(masker);
        if final_ {
            *guard = Some(masker.clone());
        }
        Ok(masker)
    }

    /// Adds secrets to the cached set (registry tokens of an install step).
    pub async fn add_secrets(&self, secrets: &[String]) {
        let mut guard = self.masker.lock().await;
        if let Some(m) = guard.as_ref() {
            let mut m2 = (**m).clone();
            for s in secrets {
                m2.add(s);
            }
            *guard = Some(Arc::new(m2));
        }
    }
}

/// `Err` for a scan kind that must never call a model (`tools_only`, ADR 0042).
fn refuse_tools_only(kind: app_core::domain::ScanKind) -> anyhow::Result<()> {
    if kind == app_core::domain::ScanKind::ToolsOnly {
        anyhow::bail!("a tools-only scan calls no model");
    }
    Ok(())
}

/// All runtimes of this replica.
#[derive(Default)]
pub struct Registry {
    inner: Mutex<HashMap<Uuid, Arc<ScanRuntime>>>,
    health: std::sync::OnceLock<Arc<crate::llm_health::HealthView>>,
}

impl Registry {
    /// The replica's model health view (§ 34.5), created on first use.
    pub fn health(&self, env: &ScanEnv) -> Arc<crate::llm_health::HealthView> {
        self.health
            .get_or_init(|| {
                Arc::new(crate::llm_health::HealthView::new(
                    env.pool.clone(),
                    env.timing.health_refresh,
                ))
            })
            .clone()
    }

    /// The runtime of `scan_id`, created on first use, with its cancellation watcher running.
    pub fn get(&self, env: &Arc<ScanEnv>, scan_id: Uuid) -> Arc<ScanRuntime> {
        let rt = self.get_plain(scan_id);
        if !rt.watching.swap(true, std::sync::atomic::Ordering::SeqCst) {
            spawn_cancel_watcher(env.clone(), Arc::downgrade(&rt));
        }
        rt
    }

    /// The runtime of `scan_id`, created on first use (without starting a watcher).
    pub fn get_plain(&self, scan_id: Uuid) -> Arc<ScanRuntime> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(scan_id)
            .or_insert_with(|| {
                Arc::new(ScanRuntime {
                    scan_id,
                    cancel: CancellationToken::new(),
                    llm: OnceCell::new(),
                    masker: tokio::sync::Mutex::new(None),
                    source: tokio::sync::Mutex::new(None),
                    watching: std::sync::atomic::AtomicBool::new(false),
                })
            })
            .clone()
    }

    /// Drops the runtime of a scan (after cleanup, or when the scan is no longer active).
    pub fn forget(&self, scan_id: Uuid) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rt) = map.remove(&scan_id) {
            rt.cancel.cancel();
        }
    }

    /// Scan ids with a runtime on this replica.
    pub fn scans(&self) -> Vec<Uuid> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.keys().copied().collect()
    }
}

/// Cancels the runtime's token when the scan's cancellation is requested or the scan ended;
/// stops when the runtime is dropped.
fn spawn_cancel_watcher(env: Arc<ScanEnv>, rt: Weak<ScanRuntime>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(env.timing.cancel_poll).await;
            let Some(rt) = rt.upgrade() else { return };
            if rt.cancel.is_cancelled() {
                return;
            }
            match scans::get(&env.pool, rt.scan_id).await {
                Ok(Some(s)) if s.cancel_requested_at.is_some() || s.is_finished() => {
                    rt.cancel.cancel();
                    return;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    rt.cancel.cancel();
                    return;
                }
                Err(e) => tracing::warn!(error = %e, "cancellation check failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::domain::ScanKind;

    #[test]
    fn a_tools_only_scan_never_gets_an_llm_client() {
        assert!(refuse_tools_only(ScanKind::ToolsOnly).is_err());
        for k in [ScanKind::Full, ScanKind::Quick, ScanKind::Reverify] {
            assert!(refuse_tools_only(k).is_ok(), "{k}");
        }
    }
}
