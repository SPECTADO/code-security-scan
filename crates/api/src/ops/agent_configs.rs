//! Agent group configuration, global and per project (docs/design/stage2.md § 3.2, § 4.9).
//!
//! Only admins edit either (a project override is project-admin, which is a global admin). Every
//! referenced model must exist, be enabled and have the capabilities its group needs (tools for
//! `mapping`, `hunters`, `critic`, `test_writer`); decision models (§ 34.14: by connector,
//! catalogue, provider listing or the admin's mark, whatever the connector kind) serve only the
//! `decision` group with the `systemone` engine (the provider's decision endpoint). The `decision` group is not set here: it has its own
//! section (`llm_decision_model.set`, § 34.14). Guard order: session -> role -> project access
//! -> validation -> write.

use std::collections::HashMap;

use api_types::OkResponse;
use api_types::audit::actions;
use api_types::llm::{
    AgentConfigsQuery, AgentConfigsResponse, AgentGroup, AgentGroupConfig, DecisionEngine,
    DeleteAgentOverrideParams, LlmConnectorKind, ModelRef, PutAgentConfigParams,
    ResolvedAgentGroup,
};
use api_types::llm_setup::RemovalResolvedVia;
use api_types::ws::stage2_events as ev;
use app_core::audit::{self, AuditEvent};
use app_core::repo::agent_configs::{self, AgentGroupConfigInput, AgentGroupConfigRow};
use app_core::repo::{llm_connectors, llm_models, llm_removals};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use crate::extract::Authenticated;
use crate::rbac::{self, Need};
use crate::state::AppState;

/// Groups whose agents run tool loops (§ 3.2).
pub(crate) fn needs_tools(g: AgentGroup) -> bool {
    matches!(
        g,
        AgentGroup::Mapping | AgentGroup::Hunters | AgentGroup::Critic | AgentGroup::TestWriter
    )
}

/// A model with what the checks need about it and its connector.
#[derive(Debug, Clone)]
pub(crate) struct ModelInfo {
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

pub(crate) async fn models_by_id(
    pool: &PgPool,
    ids: &[Uuid],
) -> AppResult<HashMap<Uuid, ModelInfo>> {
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
    // The chain columns have foreign keys, so the primary is always found; the fallback only
    // covers a model deleted between the two reads.
    let primary = models
        .get(&r.primary_model_id)
        .map(ModelInfo::model_ref)
        .unwrap_or_else(|| ModelRef {
            id: r.primary_model_id,
            connector_id: Uuid::nil(),
            connector_name: String::new(),
            model_name: String::new(),
            display_name: String::new(),
            usable: false,
        });
    AgentGroupConfig {
        id: r.id,
        project_id: r.project_id,
        agent_group: r.agent_group,
        primary,
        backups: refs(&r.backup_model_ids),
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
        .flat_map(|r| {
            r.chain()
                .into_iter()
                .chain(r.ensemble_models.iter().copied())
        })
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
                    let chain = r.chain();
                    let usable = chain
                        .iter()
                        .any(|id| models.get(id).is_some_and(ModelInfo::usable));
                    if !usable {
                        problems.push("no_usable_model".to_owned());
                    }
                    if chain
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

/// Checks a configuration of `agent_configs.put` (and `llm_assignment.apply`, § 34.13): the
/// `decision` group is refused (`agent_group`, `decision_model_section`, § 34.10), then the
/// group's rules and the referenced models.
pub(crate) fn validate(
    p: &PutAgentConfigParams,
    models: &HashMap<Uuid, ModelInfo>,
) -> AppResult<()> {
    if p.agent_group == AgentGroup::Decision {
        return Err(AppError::invalid_field(
            "agent_group",
            "decision_model_section",
        ));
    }
    validate_rules(p, models)
}

/// The group's rules and the referenced models (also the decision row of
/// `llm_decision_model.set`).
pub(crate) fn validate_rules(
    p: &PutAgentConfigParams,
    models: &HashMap<Uuid, ModelInfo>,
) -> AppResult<()> {
    let g = p.agent_group;
    let mut v = crate::validate::Validator::new();
    let unique = |ids: &[Uuid]| {
        let mut s = ids.to_vec();
        s.sort_unstable();
        s.dedup();
        s.len() == ids.len()
    };
    let mut chain = vec![p.primary_model_id];
    chain.extend(&p.backup_model_ids);
    // A decision row takes no backups (the database refuses them too).
    v.check(p.backup_model_ids.len() <= 2, "backup_model_ids", "length")
        .check(unique(&chain), "backup_model_ids", "duplicate")
        .check(
            p.backup_model_ids.is_empty() || g != AgentGroup::Decision,
            "backup_model_ids",
            "not_allowed_for_group",
        )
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
    let primary = vec![p.primary_model_id];
    for (field, ids) in [
        ("primary_model_id", &primary),
        ("backup_model_ids", &p.backup_model_ids),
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
            // § 34.14 (corrected 2026-12-21): a decision model (any connector kind) serves the
            // decision section only, on its provider's decision endpoint (engine `systemone`);
            // a chat model never serves it that way.
            let decision = app_core::llm_setup::plan::is_decision_model(m.connector_kind, &m.model);
            let engine_systemone = p.decision_engine == Some(DecisionEngine::Systemone);
            if decision != engine_systemone {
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

/// § 34.29.5: a global write refuses a model out for good (its own row or its connector's row
/// `out_hard`, or a trial after a hard refusal) with `validation_failed`, reason
/// `out_of_rotation`. Call inside the write's transaction after
/// [`llm_removals::lock_assignment`], so a removal cannot slip between the check and the write.
/// It also checks again that no model or its connector was disabled while the write waited for
/// the lock (`model_disabled`, as the validation before it): a disable takes the same lock, and
/// its removal ran before this write could place the model.
pub(crate) async fn refuse_out_of_rotation(
    conn: &mut sqlx::PgConnection,
    p: &PutAgentConfigParams,
) -> AppResult<()> {
    let mut ids = vec![p.primary_model_id];
    ids.extend(&p.backup_model_ids);
    ids.extend(&p.ensemble_models);
    let field_of = |out: &std::collections::HashSet<uuid::Uuid>| {
        if p.agent_group == AgentGroup::Decision {
            "model_id"
        } else if out.contains(&p.primary_model_id) {
            "primary_model_id"
        } else if p.backup_model_ids.iter().any(|id| out.contains(id)) {
            "backup_model_ids"
        } else {
            "ensemble_models"
        }
    };
    let disabled = llm_removals::disabled_among(conn, &ids).await?;
    if !disabled.is_empty() {
        return Err(AppError::invalid_field(
            field_of(&disabled),
            "model_disabled",
        ));
    }
    let out = llm_removals::hard_out_among(conn, &ids).await?;
    if out.is_empty() {
        return Ok(());
    }
    Err(AppError::invalid_field(field_of(&out), "out_of_rotation"))
}

pub(crate) fn audit_fields(r: &AgentGroupConfigRow) -> Value {
    json!({
        "primary_model_id": r.primary_model_id,
        "backup_model_ids": r.backup_model_ids,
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
    let mut ids = vec![p.primary_model_id];
    ids.extend(&p.backup_model_ids);
    ids.extend(&p.ensemble_models);
    let models = models_by_id(pool, &ids).await?;
    validate(&p, &models)?;
    write(state, who, ctx, &p, &models).await
}

/// Writes a validated configuration with its audit row and event. A global row takes the
/// assignment lock, refuses models out for good and resolves the group's open removals
/// (`hand_edit`, or `decision_model_set` for the decision row, § 34.29.2).
pub(crate) async fn write(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: &PutAgentConfigParams,
    models: &HashMap<Uuid, ModelInfo>,
) -> AppResult<AgentGroupConfig> {
    let pool = &state.pool;
    let input = AgentGroupConfigInput {
        project_id: p.project_id,
        agent_group: p.agent_group,
        primary_model_id: p.primary_model_id,
        backup_model_ids: p.backup_model_ids.clone(),
        ensemble_models: p.ensemble_models.clone(),
        max_iterations: p.max_iterations.unwrap_or(20),
        max_output_tokens: p.max_output_tokens,
        decision_engine: p.decision_engine,
        updated_by: who.user.id,
    };
    let mut tx = pool.begin().await?;
    let global = p.project_id.is_none();
    if global {
        llm_removals::lock_assignment(&mut tx).await?;
        refuse_out_of_rotation(&mut tx, p).await?;
    }
    let (before, after) = agent_configs::upsert(&mut tx, &input).await?;
    let resolved = if global {
        let via = if p.agent_group == AgentGroup::Decision {
            RemovalResolvedVia::DecisionModelSet
        } else {
            RemovalResolvedVia::HandEdit
        };
        llm_removals::resolve(&mut tx, &[p.agent_group], who.user.id, via).await?
    } else {
        0
    };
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
    let mut pending = vec![
        state
            .notify(&mut tx, ev::AGENT_CONFIG_UPDATED, None, data)
            .await?,
    ];
    if resolved > 0 {
        pending.push(
            state
                .notify(&mut tx, ev::LLM_ASSIGNMENT_UPDATED, None, json!({}))
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    let users = user_refs(pool, [after.updated_by]).await?;
    Ok(dto(&after, models, &users))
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
