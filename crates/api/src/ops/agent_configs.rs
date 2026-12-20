//! Agent group configuration, global and per project (docs/design/stage2.md § 3.2, § 4.9).
//!
//! Only admins edit either (a project override is project-admin, which is a global admin). Every
//! referenced model must exist, be enabled and have the capabilities its group needs (tools for
//! `mapping`, `hunters`, `critic`, `test_writer`); System One models serve only the `decision`
//! group with the `systemone` engine. Guard order: session -> role -> project access ->
//! validation -> write.

use std::collections::HashMap;

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::llm::{
    AgentConfigsQuery, AgentConfigsResponse, AgentGroup, AgentGroupConfig, DecisionEngine,
    DeleteAgentOverrideParams, LlmConnectorKind, ModelRef, PutAgentConfigParams,
    ResolvedAgentGroup,
};
use api_types::ws::stage2_events as ev;
use app_core::audit::{self, AuditEvent};
use app_core::repo::agent_configs::{self, AgentGroupConfigInput, AgentGroupConfigRow};
use app_core::repo::{llm_connectors, llm_models};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Groups whose agents run tool loops (§ 3.2).
fn needs_tools(g: AgentGroup) -> bool {
    matches!(
        g,
        AgentGroup::Mapping | AgentGroup::Hunters | AgentGroup::Critic | AgentGroup::TestWriter
    )
}

/// A model with what the checks need about it and its connector.
#[derive(Debug, Clone)]
struct ModelInfo {
    model: llm_models::LlmModelRow,
    connector_name: String,
    connector_kind: LlmConnectorKind,
    connector_enabled: bool,
}

impl ModelInfo {
    fn usable(&self) -> bool {
        self.model.enabled
            && self.connector_enabled
            && self.model.prices.input.is_some()
            && self.model.prices.output.is_some()
    }

    fn model_ref(&self) -> ModelRef {
        ModelRef {
            id: self.model.id,
            connector_id: self.model.connector_id,
            connector_name: self.connector_name.clone(),
            model_name: self.model.model_name.clone(),
            display_name: self.model.display_name.clone(),
            usable: self.usable(),
        }
    }
}

async fn models_by_id(pool: &PgPool, ids: &[Uuid]) -> AppResult<HashMap<Uuid, ModelInfo>> {
    let models = llm_models::get_many(pool, ids).await?;
    let connectors: HashMap<Uuid, llm_connectors::LlmConnectorRow> = llm_connectors::list(pool)
        .await?
        .into_iter()
        .map(|c| (c.id, c))
        .collect();
    Ok(models
        .into_iter()
        .filter_map(|m| {
            let c = connectors.get(&m.connector_id)?;
            Some((
                m.id,
                ModelInfo {
                    connector_name: c.name.clone(),
                    connector_kind: c.kind,
                    connector_enabled: c.enabled,
                    model: m,
                },
            ))
        })
        .collect())
}

fn dto(
    r: &AgentGroupConfigRow,
    models: &HashMap<Uuid, ModelInfo>,
    users: &HashMap<Uuid, api_types::UserRef>,
) -> AgentGroupConfig {
    let refs = |ids: &[Uuid]| {
        ids.iter()
            .filter_map(|id| models.get(id).map(ModelInfo::model_ref))
            .collect()
    };
    AgentGroupConfig {
        id: r.id,
        project_id: r.project_id,
        agent_group: r.agent_group,
        fallback_models: refs(&r.fallback_models),
        ensemble_models: refs(&r.ensemble_models),
        max_iterations: r.max_iterations,
        max_output_tokens: r.max_output_tokens,
        decision_engine: r.decision_engine,
        updated_by: user_ref(users, r.updated_by),
        updated_at: r.updated_at,
    }
}

fn all_model_ids<'a>(rows: impl IntoIterator<Item = &'a AgentGroupConfigRow>) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = rows
        .into_iter()
        .flat_map(|r| r.fallback_models.iter().chain(&r.ensemble_models).copied())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// What a scan of the project (or, without a project, a scan using only the global rows) would
/// use for each group, with problems. The decision group is optional.
fn resolve_view(
    global: &[AgentGroupConfigRow],
    overrides: &[AgentGroupConfigRow],
    models: &HashMap<Uuid, ModelInfo>,
    users: &HashMap<Uuid, api_types::UserRef>,
) -> Vec<ResolvedAgentGroup> {
    AgentGroup::ALL
        .iter()
        .map(|g| {
            let (source, row) = match overrides.iter().find(|r| r.agent_group == *g) {
                Some(r) => ("project", Some(r)),
                None => match global.iter().find(|r| r.agent_group == *g) {
                    Some(r) => ("global", Some(r)),
                    None => ("none", None),
                },
            };
            let mut problems = Vec::new();
            match row {
                None if *g != AgentGroup::Decision => problems.push("not_configured".to_owned()),
                None => {}
                Some(r) => {
                    let usable = r
                        .fallback_models
                        .iter()
                        .any(|id| models.get(id).is_some_and(ModelInfo::usable));
                    if !usable {
                        problems.push("no_usable_model".to_owned());
                    }
                    if r.fallback_models
                        .iter()
                        .chain(&r.ensemble_models)
                        .any(|id| !models.contains_key(id))
                    {
                        problems.push("missing_model".to_owned());
                    }
                }
            }
            ResolvedAgentGroup {
                agent_group: *g,
                source: source.to_owned(),
                config: row.map(|r| dto(r, models, users)),
                problems,
            }
        })
        .collect()
}

/// The first of `required` (in [`AgentGroup::ALL`] order) that has no usable model for a scan
/// of `project_id` (§ 4.9), if any. Only the groups the scan type runs are checked, so a group
/// the scan does not need never hides a missing one it does.
pub(crate) async fn blocking_group(
    pool: &PgPool,
    project_id: Uuid,
    required: &[AgentGroup],
) -> AppResult<Option<AgentGroup>> {
    let rows = agent_configs::resolve(pool, project_id).await?;
    let models = models_by_id(pool, &all_model_ids(&rows)).await?;
    for g in AgentGroup::ALL {
        if !required.contains(g) {
            continue;
        }
        let ok = rows.iter().find(|r| r.agent_group == *g).is_some_and(|r| {
            r.fallback_models
                .iter()
                .any(|id| models.get(id).is_some_and(ModelInfo::usable))
        });
        if !ok {
            return Ok(Some(*g));
        }
    }
    Ok(None)
}

/// `agent_configs.get` — admin. `{project_id?}`: with a project, its overrides and the resolved
/// result for it (`not_found` for an unknown or archived project).
pub async fn get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: AgentConfigsQuery,
) -> AppResult<AgentConfigsResponse> {
    who.require_admin()?;
    let pool = &state.pool;
    let global = agent_configs::list_global(pool).await?;
    let overrides = match p.project_id {
        Some(project_id) => {
            rbac::require_project(state, who, project_id, Need::Admin).await?;
            agent_configs::list_for_project(pool, project_id).await?
        }
        None => Vec::new(),
    };
    let models = models_by_id(pool, &all_model_ids(global.iter().chain(&overrides))).await?;
    let users = user_refs(pool, global.iter().chain(&overrides).map(|r| r.updated_by)).await?;
    Ok(AgentConfigsResponse {
        resolved: resolve_view(&global, &overrides, &models, &users),
        global: global.iter().map(|r| dto(r, &models, &users)).collect(),
        project_overrides: overrides.iter().map(|r| dto(r, &models, &users)).collect(),
    })
}

/// Checks a configuration against the group's rules and the referenced models.
fn validate(p: &PutAgentConfigParams, models: &HashMap<Uuid, ModelInfo>) -> AppResult<()> {
    let g = p.agent_group;
    let mut v = crate::validate::Validator::new();
    let unique = |ids: &[Uuid]| {
        let mut s = ids.to_vec();
        s.sort_unstable();
        s.dedup();
        s.len() == ids.len()
    };
    v.check(
        !p.fallback_models.is_empty() && p.fallback_models.len() <= 16,
        "fallback_models",
        "length",
    )
    .check(unique(&p.fallback_models), "fallback_models", "duplicate")
    .check(p.ensemble_models.len() <= 8, "ensemble_models", "length")
    .check(unique(&p.ensemble_models), "ensemble_models", "duplicate")
    .check(
        p.ensemble_models.is_empty() || matches!(g, AgentGroup::Hunters | AgentGroup::Critic),
        "ensemble_models",
        "not_allowed_for_group",
    )
    .check(
        p.max_iterations.is_none_or(|n| (1..=60).contains(&n)),
        "max_iterations",
        "out_of_range",
    )
    .check(
        p.max_output_tokens.is_none_or(|n| n > 0),
        "max_output_tokens",
        "out_of_range",
    )
    .check(
        (g == AgentGroup::Decision) == p.decision_engine.is_some(),
        "decision_engine",
        if g == AgentGroup::Decision {
            "required"
        } else {
            "only_for_decision"
        },
    );
    v.finish()?;
    for (field, ids) in [
        ("fallback_models", &p.fallback_models),
        ("ensemble_models", &p.ensemble_models),
    ] {
        for id in ids {
            let Some(m) = models.get(id) else {
                return Err(AppError::invalid_field(field, "unknown_model"));
            };
            if !m.model.enabled || !m.connector_enabled {
                return Err(AppError::invalid_field(field, "model_disabled"));
            }
            if needs_tools(g) && !m.model.supports_tools {
                return Err(AppError::invalid_field(field, "needs_tools"));
            }
            let systemone = m.connector_kind == LlmConnectorKind::Systemone;
            let engine_systemone = p.decision_engine == Some(DecisionEngine::Systemone);
            if systemone != engine_systemone {
                return Err(AppError::invalid_field(field, "wrong_model_kind"));
            }
            if p.decision_engine == Some(DecisionEngine::StructuredLlm)
                && !m.model.supports_json_schema
            {
                return Err(AppError::invalid_field(field, "needs_json_schema"));
            }
        }
    }
    Ok(())
}

fn audit_fields(r: &AgentGroupConfigRow) -> Value {
    json!({
        "fallback_models": r.fallback_models,
        "ensemble_models": r.ensemble_models,
        "max_iterations": r.max_iterations,
        "max_output_tokens": r.max_output_tokens,
        "decision_engine": r.decision_engine,
    })
}

/// `agent_configs.put` — admin (project override: project-admin).
pub async fn put(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: PutAgentConfigParams,
) -> AppResult<AgentGroupConfig> {
    match p.project_id {
        Some(project_id) => {
            who.require_full()?;
            rbac::require_project(state, who, project_id, Need::Admin).await?;
        }
        None => who.require_admin()?,
    }
    let pool = &state.pool;
    let mut ids = p.fallback_models.clone();
    ids.extend(&p.ensemble_models);
    let models = models_by_id(pool, &ids).await?;
    validate(&p, &models)?;
    let input = AgentGroupConfigInput {
        project_id: p.project_id,
        agent_group: p.agent_group,
        fallback_models: p.fallback_models.clone(),
        ensemble_models: p.ensemble_models.clone(),
        max_iterations: p.max_iterations.unwrap_or(20),
        max_output_tokens: p.max_output_tokens,
        decision_engine: p.decision_engine,
        updated_by: who.user.id,
    };
    let mut tx = pool.begin().await?;
    let (before, after) = agent_configs::upsert(&mut tx, &input).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::AGENT_CONFIG_UPDATE)
            .target("agent_group_config", after.id)
            .summary(json!({
                "agent_group": after.agent_group,
                "project_id": after.project_id,
                "before": before.as_ref().map(audit_fields),
                "after": audit_fields(&after),
            })),
    )
    .await?;
    let data = match after.project_id {
        Some(pid) => json!({ "scope_project_id": pid }),
        None => json!({}),
    };
    let pending = state
        .notify(&mut tx, ev::AGENT_CONFIG_UPDATED, None, data)
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let users = user_refs(pool, [after.updated_by]).await?;
    Ok(dto(&after, &models, &users))
}

/// `agent_configs.delete_override` — project-admin; back to the global configuration.
pub async fn delete_override(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: DeleteAgentOverrideParams,
) -> AppResult<OkResponse> {
    who.require_full()?;
    let project_id = p.project_id;
    rbac::require_project(state, who, project_id, Need::Admin).await?;
    let mut tx = state.pool.begin().await?;
    if !agent_configs::delete_override(&mut tx, project_id, p.agent_group).await? {
        return Err(AppError::not_found());
    }
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::AGENT_CONFIG_DELETE)
            .target("project", project_id)
            .summary(json!({ "agent_group": p.agent_group, "project_id": project_id })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::AGENT_CONFIG_UPDATED,
            None,
            json!({ "scope_project_id": project_id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    Ok(OkResponse::OK)
}
