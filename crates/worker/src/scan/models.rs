//! Model resolution (§ 4.9, § 4.6): which models each agent group of a scan uses.
//!
//! At scan start (`scan.source`) the effective group configuration is resolved once and recorded
//! in `scans.config_snapshot.models` (D6: the scan keeps using the same models even if an admin
//! changes the configuration meanwhile). Every job of the scan builds its [`llm::ResolvedGroup`]s
//! from that record: one [`llm::ConnectorHandle`] per connector (SSRF-checked transport, key,
//! concurrency limit) and one shared [`llm::StackAddresses`].

use std::collections::HashMap;

use anyhow::Context as _;
use app_core::crypto::Keyring;
use app_core::domain::AgentGroup;
use app_core::domain::ScanKind;
use app_core::repo::{agent_configs, llm_connectors, llm_models};
use app_core::secrets::{self, SecretPurpose};
use llm::{ApiKey, ConnectorConfig, ConnectorHandle, ResolvedGroup, StackAddresses};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// One model as recorded for a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRef {
    pub id: Uuid,
    pub connector_id: Uuid,
    pub model_name: String,
    /// The configured place of a chain entry (primary, backup 1, backup 2; § 34.7); `None` for
    /// ensemble members and scans recorded before § 34 (then the place in the list is used).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<api_types::llm::ModelRole>,
}

/// One group as recorded for a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub group: AgentGroup,
    pub fallback: Vec<ModelRef>,
    pub ensemble: Vec<ModelRef>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
}

/// `config_snapshot.models`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSnapshot {
    pub groups: Vec<GroupSnapshot>,
}

impl ModelSnapshot {
    pub fn of(config_snapshot: &serde_json::Value) -> Self {
        config_snapshot
            .get("models")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default()
    }

    /// The configured place of every chain entry, by group and model (for
    /// [`llm::LlmClient::with_roles`]); entries without one use their place in the list.
    pub fn roles(&self) -> HashMap<(AgentGroup, Uuid), api_types::llm::ModelRole> {
        self.groups
            .iter()
            .flat_map(|g| {
                g.fallback.iter().enumerate().filter_map(move |(i, m)| {
                    m.role
                        .or_else(|| api_types::llm::ModelRole::at(i))
                        .map(|r| ((g.group, m.id), r))
                })
            })
            .collect()
    }

    /// The chain of a group as `(model, connector)` (§ 34.8 exhaustion check).
    pub fn chain(&self, group: AgentGroup) -> Vec<(Uuid, Uuid)> {
        self.groups
            .iter()
            .filter(|g| g.group == group)
            .flat_map(|g| g.fallback.iter().map(|m| (m.id, m.connector_id)))
            .collect()
    }

    /// The connectors `groups` call first: the primary of each chain and the ensembles. Backups
    /// are left out: they serve only when a primary fails, and the call limits cover them.
    pub fn first_connectors(&self, groups: &[AgentGroup]) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self
            .groups
            .iter()
            .filter(|g| groups.contains(&g.group))
            .flat_map(|g| g.fallback.first().into_iter().chain(&g.ensemble))
            .map(|m| m.connector_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    pub fn has(&self, group: AgentGroup) -> bool {
        self.groups
            .iter()
            .any(|g| g.group == group && !g.fallback.is_empty())
    }
}

/// The agent groups a scan of `kind` calls (§ 6.8, § 6.9, § 36.1).
pub fn groups_of(kind: ScanKind) -> &'static [AgentGroup] {
    match kind {
        ScanKind::Full => AgentGroup::ALL,
        ScanKind::Reverify => &[AgentGroup::Critic],
        ScanKind::Quick => &[AgentGroup::Critic, AgentGroup::Reporter],
        ScanKind::Targeted => &[
            AgentGroup::Critic,
            AgentGroup::Reporter,
            AgentGroup::Hunters,
        ],
        ScanKind::ToolsOnly => &[],
    }
}

/// Resolves and builds the models of a scan.
#[async_trait::async_trait]
pub trait ModelProvider: Send + Sync {
    /// The effective configuration of the project's groups (usable models only: enabled, on an
    /// enabled connector, priced while a cost ceiling applies).
    async fn snapshot(&self, pool: &PgPool, project_id: Uuid) -> anyhow::Result<ModelSnapshot>;
    /// The groups of a scan from its snapshot.
    async fn groups(
        &self,
        pool: &PgPool,
        snapshot: &ModelSnapshot,
    ) -> anyhow::Result<Vec<ResolvedGroup>>;
}

/// The production provider over the database.
pub struct DbModelProvider {
    pub keyring: Option<std::sync::Arc<Keyring>>,
    pub stack: StackAddresses,
    /// Name resolution of the connectors' hosts; `None` = the system resolver (tests point a
    /// provider's host name at a local fake server).
    pub lookup: Option<std::sync::Arc<dyn llm::Lookup>>,
}

#[async_trait::async_trait]
impl ModelProvider for DbModelProvider {
    async fn snapshot(&self, pool: &PgPool, project_id: Uuid) -> anyhow::Result<ModelSnapshot> {
        let configs = agent_configs::resolve(pool, project_id).await?;
        let ids: Vec<Uuid> = configs
            .iter()
            .flat_map(|c| {
                c.chain()
                    .into_iter()
                    .chain(c.ensemble_models.iter().copied())
            })
            .collect();
        let models: HashMap<Uuid, llm_models::LlmModelRow> = llm_models::get_many(pool, &ids)
            .await?
            .into_iter()
            .map(|m| (m.id, m))
            .collect();
        let mut connectors: HashMap<Uuid, bool> = HashMap::new();
        for m in models.values() {
            if let std::collections::hash_map::Entry::Vacant(e) = connectors.entry(m.connector_id) {
                let enabled = llm_connectors::get(pool, m.connector_id)
                    .await?
                    .is_some_and(|c| c.enabled);
                e.insert(enabled);
            }
        }
        let usable = |id: &Uuid, role: Option<api_types::llm::ModelRole>| -> Option<ModelRef> {
            let m = models.get(id)?;
            // § 4.6: an unpriced model cannot be used while a cost ceiling applies (every scan
            // has one); an admin sets prices to 0 explicitly for free models.
            let priced = m.prices.input.is_some() && m.prices.output.is_some();
            (m.enabled && priced && connectors.get(&m.connector_id).copied().unwrap_or(false)).then(
                || ModelRef {
                    id: m.id,
                    connector_id: m.connector_id,
                    model_name: m.model_name.clone(),
                    role,
                },
            )
        };
        Ok(ModelSnapshot {
            groups: configs
                .iter()
                .map(|c| GroupSnapshot {
                    group: c.agent_group,
                    // § 34.7: each chain entry carries its configured place, kept when an
                    // unusable entry before it is left out.
                    fallback: c
                        .chain()
                        .iter()
                        .enumerate()
                        .filter_map(|(i, id)| usable(id, api_types::llm::ModelRole::at(i)))
                        .collect(),
                    ensemble: c
                        .ensemble_models
                        .iter()
                        .filter_map(|id| usable(id, None))
                        .collect(),
                    max_iterations: c.max_iterations,
                    max_output_tokens: c.max_output_tokens,
                })
                .collect(),
        })
    }

    async fn groups(
        &self,
        pool: &PgPool,
        snapshot: &ModelSnapshot,
    ) -> anyhow::Result<Vec<ResolvedGroup>> {
        let ids: Vec<Uuid> = snapshot
            .groups
            .iter()
            .flat_map(|g| g.fallback.iter().chain(g.ensemble.iter()))
            .map(|m| m.id)
            .collect();
        let rows: HashMap<Uuid, llm_models::LlmModelRow> = llm_models::get_many(pool, &ids)
            .await?
            .into_iter()
            .map(|m| (m.id, m))
            .collect();
        let mut handles: HashMap<Uuid, Option<ConnectorHandle>> = HashMap::new();
        for m in rows.values() {
            if handles.contains_key(&m.connector_id) {
                continue;
            }
            let handle = match llm_connectors::get(pool, m.connector_id).await? {
                Some(c) if c.enabled => {
                    let key = match c.key_secret_id {
                        Some(sid) => {
                            let keyring = self
                                .keyring
                                .as_deref()
                                .context("an LLM key needs the master key")?;
                            let mut conn = pool.acquire().await?;
                            let plain =
                                secrets::read(&mut conn, keyring, SecretPurpose::LlmApiKey, sid)
                                    .await?;
                            Some(ApiKey::new(
                                String::from_utf8(plain).context("LLM key is not UTF-8")?,
                            ))
                        }
                        None => None,
                    };
                    let lookup = self
                        .lookup
                        .clone()
                        .unwrap_or_else(|| std::sync::Arc::new(llm::SystemLookup));
                    match ConnectorHandle::with_lookup(
                        ConnectorConfig::from_row(&c),
                        key,
                        self.stack.clone(),
                        lookup,
                    ) {
                        Ok(h) => Some(h),
                        Err(e) => {
                            tracing::warn!(connector_id = %c.id, error = %e, "connector unusable");
                            None
                        }
                    }
                }
                _ => None,
            };
            handles.insert(m.connector_id, handle);
        }
        let resolve = |r: &ModelRef| -> Option<llm::ResolvedModel> {
            let row = rows.get(&r.id)?;
            let h = handles.get(&row.connector_id)?.as_ref()?;
            h.resolve(row)
                .map_err(|e| tracing::warn!(model_id = %r.id, error = %e, "model unusable"))
                .ok()
        };
        Ok(snapshot
            .groups
            .iter()
            .map(|g| ResolvedGroup {
                group: g.group,
                models: g.fallback.iter().filter_map(resolve).collect(),
                ensemble: g.ensemble.iter().filter_map(resolve).collect(),
                max_iterations: u32::try_from(g.max_iterations.max(1)).unwrap_or(20),
                max_output_tokens: g.max_output_tokens.and_then(|t| u32::try_from(t).ok()),
            })
            .collect())
    }
}
