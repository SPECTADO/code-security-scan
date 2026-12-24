//! LLM settings operations (`docs/design/stage2.md` § 30.13, § 34.16; ADR 0044, ADR 0049):
//! provider model lists, import, evaluation runs, evaluation settings, the assignment proposal
//! and the decision model. Admin only.
//!
//! None of these methods saves or changes a key or base URL — that stays with
//! `llm_connectors.create` and `llm_connectors.update`, which require step-up — so none needs
//! step-up itself. Nothing here changes `agent_group_configs` except [`assignment_apply`], which
//! writes exactly the groups the admin confirmed, and [`decision_model_set`]. Provider text (model names, display names) is returned
//! as capped plain text and never placed in a prompt; proposals store ids and codes only.

use std::collections::{HashMap, HashSet};

use api_types::audit::actions;
use api_types::llm::{
    AgentConfigsResponse, AgentGroup, DecisionEngine, EvaluationDepth, EvaluationStatus,
    JobAccepted, LlmConnectorKind, ModelEvaluation, ModelRef, PutAgentConfigParams,
};
use api_types::llm_setup::{
    ApplyAssignmentParams, AssignmentGetParams, AssignmentGetResult, AssignmentProposal,
    DecisionModelSummary, DecisionModelWarning, DiscardAssignmentParams, EvaluateMissingResult,
    EvaluateModelsParams, EvaluateModelsResult, EvaluateRefusal, EvaluateRefusalReason,
    EvaluationCancelParams, EvaluationCounts, GroupProposal, ImportModelsParams,
    ImportModelsResult, ImportSkipReason, ImportSkipped, LlmSettings, ModelAptitude,
    ModelListStatus, ModelPrices, ProbeCheck, ProbeModelSummary, ProbeResult, ProbeRun,
    ProposalCandidate, ProposalOrigin, ProposalStatus, ProposeAssignmentParams, ProviderModel,
    ProviderModelList, ProviderModelsQuery, RankMethod, SeatReason, SetDecisionModelParams,
    UpdateLlmSettingsParams,
};
use api_types::ws::stage2_events as ev;
use api_types::{IdParams, NoParams};
use app_core::audit::{self, AuditEvent};
use app_core::domain::jobs::{LLM_PROPOSE, list_models_job, run_job};
use app_core::jobs::NewJob;
use app_core::llm_setup::catalogue::catalogue;
use app_core::llm_setup::import::{self, ImportInput, clean_text, name_ok};
use app_core::llm_setup::proposal::{StoredGroup, StoredProposal, StoredSeat};
use app_core::llm_setup::{
    DECISION_PROBE_VERSION, DEEP_CEILING_DEFAULT, EVALUATE_MAX_REQUEST, EVALUATION_CEILING_MAX,
    EVALUATION_CEILING_MIN, EVALUATION_MAX_QUEUED, PROBE_VERSION, RANK_RULE_VERSION,
    REFEREE_CEILING, plan, rank, roles, suggest, suitability,
};
use app_core::repo::agent_configs;
use app_core::repo::llm_connectors::{self, LlmConnectorRow};
use app_core::repo::llm_models::{self, LlmModelRow};
use app_core::repo::llm_setup::{self as repo, ProbeResultRow, ProbeRunRow};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::common::{user_ref, user_refs};
use super::llm::ModelContext;
use crate::extract::Authenticated;
use crate::state::AppState;
use crate::validate::Validator;

/// Methods of this module that still answer `not_implemented` (see `ws::methods::is_pending`):
/// none since § 34.20.
pub const PENDING: &[&str] = &[];

/// Most models per import request (§ 30.4).
pub const MAX_IMPORT: usize = 100;
/// Most names listed in the import audit summary.
const MAX_AUDIT_NAMES: usize = 100;
/// Provider list page size: default and maximum (§ 30.13).
const DEFAULT_LIMIT: i32 = 200;
const MAX_LIMIT: i32 = 500;
/// Longest provider-list search string.
const MAX_SEARCH: usize = 200;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Enqueues a job, or returns the active job with the same dedupe key.
async fn enqueue(conn: &mut PgConnection, job: &NewJob) -> AppResult<Uuid> {
    if let Some(id) = app_core::jobs::enqueue(&mut *conn, job).await? {
        return Ok(id);
    }
    sqlx::query_scalar(
        "SELECT id FROM jobs WHERE dedupe_key = $1 AND status IN ('queued', 'running') \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(job.dedupe_key.as_deref())
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| AppError::conflict("the job could not be enqueued; try again"))
}

/// Every model with its connector.
struct Models {
    models: HashMap<Uuid, LlmModelRow>,
    connectors: HashMap<Uuid, LlmConnectorRow>,
}

impl Models {
    async fn load(pool: &PgPool, ids: &[Uuid]) -> AppResult<Self> {
        let connectors = llm_connectors::list(pool)
            .await?
            .into_iter()
            .map(|c| (c.id, c))
            .collect();
        let models = llm_models::get_many(pool, ids)
            .await?
            .into_iter()
            .map(|m| (m.id, m))
            .collect();
        Ok(Self { models, connectors })
    }

    fn connector(&self, m: &LlmModelRow) -> Option<&LlmConnectorRow> {
        self.connectors.get(&m.connector_id)
    }

    fn usable(&self, m: &LlmModelRow) -> bool {
        m.enabled
            && self.connector(m).is_some_and(|c| c.enabled)
            && m.prices.input.is_some()
            && m.prices.output.is_some()
    }

    fn model_ref(&self, id: Uuid) -> Option<ModelRef> {
        let m = self.models.get(&id)?;
        Some(ModelRef {
            id: m.id,
            connector_id: m.connector_id,
            connector_name: self
                .connector(m)
                .map(|c| c.name.clone())
                .unwrap_or_default(),
            model_name: m.model_name.clone(),
            display_name: m.display_name.clone(),
            usable: self.usable(m),
        })
    }
}

fn unique(ids: &[Uuid]) -> bool {
    let set: HashSet<&Uuid> = ids.iter().collect();
    set.len() == ids.len()
}

fn unique_groups(gs: &[AgentGroup]) -> bool {
    let set: HashSet<&AgentGroup> = gs.iter().collect();
    set.len() == gs.len()
}

// ---------------------------------------------------------------------------------------------
// Provider model lists and import
// ---------------------------------------------------------------------------------------------

/// `llm_connectors.list_models` — admin. Enqueues `llm.list_models` (§ 30.3).
pub async fn list_models(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<JobAccepted> {
    who.require_admin()?;
    let c = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if c.kind == LlmConnectorKind::Systemone {
        return Err(AppError::invalid_field("kind", "not_supported"));
    }
    let mut tx = state.pool.begin().await?;
    let job_id = enqueue(&mut tx, &list_models_job(c.id)).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_LIST_MODELS)
            .target("llm_connector", c.id)
            .summary(json!({ "connector_id": c.id, "job_id": job_id })),
    )
    .await?;
    tx.commit().await?;
    Ok(JobAccepted { job_id })
}

fn provider_dto(
    m: &repo::ProviderModel,
    cat_match: Option<api_types::llm_setup::CatalogueMatch>,
    imported: Option<Uuid>,
    suggested_for: Vec<AgentGroup>,
    effective: Option<(
        llm_models::Prices,
        api_types::llm::PriceSource,
        Option<time::Date>,
    )>,
) -> ProviderModel {
    let p = m.prices;
    let any_price = p.input.is_some()
        || p.output.is_some()
        || p.cache_read.is_some()
        || p.cache_write.is_some();
    ProviderModel {
        model_name: m.model_name.clone(),
        // Stored already cleaned; cleaned again so the answer never carries control characters.
        display_name: m
            .display_name
            .as_deref()
            .map(|d| clean_text(d, 200))
            .filter(|d| !d.is_empty()),
        context_tokens: m.context_tokens,
        max_output_tokens: m.max_output_tokens,
        supports_tools: m.supports_tools,
        supports_json_schema: m.supports_json_schema,
        prices: any_price.then_some(ModelPrices {
            input: p.input,
            output: p.output,
            cache_read: p.cache_read,
            cache_write: p.cache_write,
        }),
        // § 33.10: what an import sets without the self-hosted confirmation (same rule).
        effective_prices: effective.as_ref().map(|(p, _, _)| ModelPrices {
            input: p.input,
            output: p.output,
            cache_read: p.cache_read,
            cache_write: p.cache_write,
        }),
        price_source: effective.as_ref().map(|(_, s, _)| *s),
        price_as_of: effective.and_then(|(_, _, d)| d).map(|d| d.to_string()),
        catalogue: cat_match,
        imported_model_id: imported,
        suggested_for,
    }
}

/// `llm_connectors.provider_models` — admin. The stored provider model list (§ 30.3).
pub async fn provider_models(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: ProviderModelsQuery,
) -> AppResult<ProviderModelList> {
    who.require_admin()?;
    let pool = &state.pool;
    let offset = p.offset.unwrap_or(0);
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT);
    let mut v = Validator::new();
    v.check(offset >= 0, "offset", "out_of_range")
        .check((1..=MAX_LIMIT).contains(&limit), "limit", "out_of_range")
        .check(
            p.search
                .as_deref()
                .is_none_or(|s| s.chars().count() <= MAX_SEARCH),
            "search",
            "length",
        );
    v.finish()?;
    let c = llm_connectors::get(pool, p.connector_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let status = repo::list_status(pool, c.id).await?;
    let rows = repo::provider_models(pool, c.id).await?;
    let models: Vec<repo::ProviderModel> = rows.iter().map(|r| r.model.clone()).collect();
    let cat = catalogue();
    let suggestions = suggest::suggest(c.kind, &models, cat);
    let imported: HashMap<String, Uuid> = llm_models::list_for_connector(pool, c.id)
        .await?
        .into_iter()
        .map(|m| (m.model_name, m.id))
        .collect();
    let needle = p.search.as_deref().map(|s| s.trim().to_lowercase());
    let matching: Vec<ProviderModel> = models
        .iter()
        .zip(suggestions)
        .filter(|(m, s)| {
            needle
                .as_deref()
                .is_none_or(|n| m.model_name.to_lowercase().contains(n))
                && (!p.suggested_only || !s.is_empty())
        })
        .map(|(m, s)| {
            let cm = cat.match_model(&m.model_name).map(|e| cat.match_view(e));
            let effective = import::effective_prices(m, cat);
            provider_dto(m, cm, imported.get(&m.model_name).copied(), s, effective)
        })
        .collect();
    let total = i32::try_from(matching.len()).unwrap_or(i32::MAX);
    let page = matching
        .into_iter()
        .skip(usize::try_from(offset).unwrap_or(0))
        .take(usize::try_from(limit).unwrap_or(0))
        .collect();
    Ok(ProviderModelList {
        connector_id: c.id,
        status: status.as_ref().map_or(ModelListStatus::Never, |s| s.status),
        error: status.as_ref().and_then(|s| s.error),
        fetched_at: rows
            .first()
            .map(|r| r.fetched_at)
            .or_else(|| status.as_ref().and_then(|s| s.listed_at)),
        total,
        truncated: rows.len() >= repo::MAX_PROVIDER_MODELS,
        models: page,
    })
}

/// `llm_models.import` — admin. Imports listed models with prices and parameters (§ 30.4).
pub async fn import(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ImportModelsParams,
) -> AppResult<ImportModelsResult> {
    who.require_admin()?;
    let pool = &state.pool;
    let mut v = Validator::new();
    v.check(
        !p.models.is_empty() && p.models.len() <= MAX_IMPORT,
        "models",
        "length",
    );
    v.finish()?;
    let c = llm_connectors::get(pool, p.connector_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    // § 34.11: absent means `true` for an Ollama connector (ADR 0049).
    let self_hosted_zero_price = p
        .self_hosted_zero_price
        .unwrap_or(c.kind == LlmConnectorKind::Ollama);
    if self_hosted_zero_price && c.kind != LlmConnectorKind::Ollama {
        return Err(AppError::invalid_field(
            "self_hosted_zero_price",
            "not_allowed",
        ));
    }
    let listed: HashMap<String, repo::ProviderModel> = repo::provider_models(pool, c.id)
        .await?
        .into_iter()
        .map(|r| (r.model.model_name.clone(), r.model))
        .collect();
    let mut taken: HashSet<String> = llm_models::list_for_connector(pool, c.id)
        .await?
        .into_iter()
        .map(|m| m.model_name)
        .collect();
    let cat = catalogue();
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    let mut pendings = Vec::new();
    let mut tx = pool.begin().await?;
    let settings = repo::settings(&mut tx).await?;
    let mut evaluation_queued = 0;
    for item in &p.models {
        let skip = |reason| ImportSkipped {
            // An invalid name is echoed capped and without control characters.
            model_name: clean_text(&item.model_name, 200),
            reason,
        };
        if !name_ok(&item.model_name) {
            skipped.push(skip(ImportSkipReason::Invalid));
            continue;
        }
        let Some(pm) = listed.get(&item.model_name) else {
            skipped.push(skip(ImportSkipReason::NotListed));
            continue;
        };
        if !taken.insert(item.model_name.clone()) {
            skipped.push(skip(ImportSkipReason::AlreadyImported));
            continue;
        }
        let r = import::resolve(
            ImportInput {
                connector_id: c.id,
                kind: c.kind,
                provider: pm,
                enabled: item.enabled.unwrap_or(true),
                self_hosted_zero_price,
            },
            cat,
        );
        let row = llm_models::insert_imported(&mut tx, &r.model, &r.facts).await?;
        if crate::ops::llm::auto_evaluate_new(&mut tx, &settings, &row).await? {
            evaluation_queued += 1;
        }
        pendings.push(
            state
                .notify(
                    &mut tx,
                    ev::LLM_MODEL_UPDATED,
                    None,
                    json!({ "connector_id": c.id, "model_id": row.id }),
                )
                .await?,
        );
        imported.push(row);
    }
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_IMPORT)
            .target("llm_connector", c.id)
            .summary(json!({
                "connector_id": c.id,
                "imported": imported.iter().take(MAX_AUDIT_NAMES).map(|m| m.model_name.as_str()).collect::<Vec<_>>(),
                "skipped": skipped.len(),
            })),
    )
    .await?;
    tx.commit().await?;
    state.emit(pendings);
    if evaluation_queued > 0 {
        crate::ops::llm::kick(pool).await;
    }
    let ids: Vec<Uuid> = imported.iter().map(|m| m.id).collect();
    let rows = llm_models::get_many(pool, &ids).await?;
    Ok(ImportModelsResult {
        imported: crate::ops::llm::model_views(pool, &rows).await?,
        skipped,
        evaluation_queued,
    })
}

// ---------------------------------------------------------------------------------------------
// Probe
// ---------------------------------------------------------------------------------------------

fn result_dto(r: &ProbeResultRow) -> ProbeResult {
    ProbeResult {
        model_id: r.model_id,
        agent_group: r.agent_group,
        task_id: r.task_id.clone(),
        outcome: r.outcome,
        score: r.score,
        error_class: r.error_class,
        latency_ms: r.latency_ms,
        cost_micros: r.cost_micros,
        checks: r
            .checks
            .iter()
            .map(|(k, v)| ProbeCheck {
                check: k.clone(),
                passed: *v,
            })
            .collect(),
    }
}

/// Aptitude per (model, group) of `results` (each pair's rows from one run).
fn aptitudes(results: &[ProbeResultRow]) -> Vec<ModelAptitude> {
    let mut keys: Vec<(Uuid, AgentGroup)> = results
        .iter()
        .map(|r| (r.model_id, r.agent_group))
        .collect();
    keys.sort_by_key(|k| (k.0, k.1.as_str()));
    keys.dedup();
    keys.into_iter()
        .filter_map(|(m, g)| {
            let rows: Vec<&ProbeResultRow> = results
                .iter()
                .filter(|r| r.model_id == m && r.agent_group == g)
                .collect();
            let a = rank::aptitude(&rows)?;
            let last = rows.iter().max_by_key(|r| r.created_at)?;
            Some(ModelAptitude {
                model_id: m,
                agent_group: g,
                score: a.score,
                tasks: a.tasks,
                passed: a.passed,
                median_latency_ms: a.median_latency_ms,
                cost_micros: a.cost_micros,
                run_id: last.run_id,
                measured_at: last.created_at,
            })
        })
        .collect()
}

/// One summary per model of the run, in `model_ids` order (§ 33.5): planned rows from the
/// model's current configuration, state from the result rows, and the class, status and
/// sanitised message of the first hard refusal (else the latest failed call) of the run. This
/// method is admin-only, so the message is included.
async fn model_summaries(
    pool: &PgPool,
    r: &ProbeRunRow,
    results: &[ProbeResultRow],
) -> AppResult<Vec<ProbeModelSummary>> {
    let m = Models::load(pool, &r.model_ids).await?;
    let failures = repo::probe_call_failures(pool, r.id).await?;
    Ok(r.model_ids
        .iter()
        .map(|id| {
            let rows: Vec<&ProbeResultRow> = results.iter().filter(|x| x.model_id == *id).collect();
            let planned = m
                .models
                .get(id)
                .and_then(|row| {
                    m.connector(row).map(|c| {
                        let cand = plan::candidate(row, c.kind, c.enabled);
                        match r.depth {
                            EvaluationDepth::Quick => plan::planned_rows(&cand, &r.groups),
                            EvaluationDepth::Deep => suitability::planned_rows(&cand, &r.groups),
                        }
                    })
                })
                .unwrap_or(0)
                // A model changed since the run started may plan fewer rows than it has.
                .max(rows.len() as i32);
            let mut s = plan::model_summary(*id, planned, &rows, r.status);
            if let Some(f) = failures.iter().find(|f| f.model_id == *id) {
                let row_is_hard = s.error_class.is_some_and(|c| c.is_hard_refusal());
                if f.error_class.is_hard_refusal() || !row_is_hard {
                    s.error_class = Some(f.error_class);
                    s.http_status = f.http_status;
                    s.error_message = f.error_message.clone();
                }
            }
            s
        })
        .collect())
}

async fn run_dto(pool: &PgPool, r: ProbeRunRow) -> AppResult<ProbeRun> {
    let results = repo::probe_results(pool, r.id).await?;
    let models = model_summaries(pool, &r, &results).await?;
    let users = user_refs(pool, [r.requested_by]).await?;
    Ok(ProbeRun {
        id: r.id,
        status: r.status,
        origin: r.origin,
        depth: r.depth,
        model_ids: r.model_ids,
        groups: r.groups,
        probe_version: r.probe_version,
        decision_version: r.decision_version,
        cost_ceiling_micros: r.cost_ceiling_micros,
        cost_spent_micros: r.cost_spent_micros,
        cost_reserved_micros: r.cost_reserved_micros,
        tokens_in: r.tokens_in,
        tokens_out: r.tokens_out,
        cost_incomplete: r.cost_incomplete,
        partial_reasons: r.partial_reasons,
        error: r.error,
        cancel_requested: r.cancel_requested_at.is_some(),
        requested_by: user_ref(&users, r.requested_by),
        created_at: r.created_at,
        started_at: r.started_at,
        finished_at: r.finished_at,
        aptitude: aptitudes(&results),
        results: results.iter().map(result_dto).collect(),
        models,
    })
}

/// Finished and planned rows of `model` in an evaluation run (§ 37).
pub(crate) async fn run_progress(
    pool: &PgPool,
    run: Uuid,
    model: Uuid,
) -> AppResult<(Option<i32>, Option<i32>)> {
    let Some(r) = repo::get_probe_run(pool, run).await? else {
        return Ok((None, None));
    };
    let results = repo::probe_results(pool, r.id).await?;
    Ok(model_summaries(pool, &r, &results)
        .await?
        .iter()
        .find(|m| m.model_id == model)
        .map_or((None, None), |m| {
            (
                Some(m.ran_tasks + m.not_run_tasks + m.skipped_tasks),
                Some(m.planned_tasks),
            )
        }))
}

/// `llm_probe.get` — admin.
pub async fn probe_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<ProbeRun> {
    who.require_admin()?;
    let run = repo::get_probe_run(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    run_dto(&state.pool, run).await
}

// ---------------------------------------------------------------------------------------------
// Evaluation settings (§ 34.12, § 34.16)
// ---------------------------------------------------------------------------------------------

fn ceiling_ok(c: i64) -> bool {
    (EVALUATION_CEILING_MIN..=EVALUATION_CEILING_MAX).contains(&c)
}

/// Models per evaluation status, and `missing` (enabled, priced, status `none`).
fn counts(models: &[LlmModelRow], m: &Models, cx: &ModelContext) -> EvaluationCounts {
    let mut c = EvaluationCounts::default();
    for row in models {
        match cx.view(row).evaluation.status {
            EvaluationStatus::NotStarted => c.none += 1,
            EvaluationStatus::WaitingForPrice => c.waiting_for_price += 1,
            EvaluationStatus::Queued => c.queued += 1,
            EvaluationStatus::Running => c.running += 1,
            EvaluationStatus::Evaluated => c.evaluated += 1,
            EvaluationStatus::NotEvaluated => c.not_evaluated += 1,
            EvaluationStatus::Outdated => c.outdated += 1,
        }
        if row.evaluation.status == EvaluationStatus::NotStarted && m.usable(row) {
            c.missing += 1;
        }
    }
    c
}

/// The decision model section (§ 34.14): the global `decision` row with its health and
/// evaluation; `warning` when the row's model is not a decision model by the rule.
async fn decision_summary(pool: &PgPool) -> AppResult<DecisionModelSummary> {
    let mut conn = pool.acquire().await?;
    let row = agent_configs::get_global(&mut conn, AgentGroup::Decision).await?;
    drop(conn);
    let empty = DecisionModelSummary {
        model: None,
        decision_source: None,
        health: None,
        evaluation: None,
        warning: None,
    };
    let Some(row) = row else {
        return Ok(empty);
    };
    let m = Models::load(pool, &[row.primary_model_id]).await?;
    let Some(model) = m.models.get(&row.primary_model_id) else {
        return Ok(empty);
    };
    let cx = ModelContext::load(pool, std::slice::from_ref(model)).await?;
    let view = cx.view(model);
    Ok(DecisionModelSummary {
        model: m.model_ref(model.id),
        decision_source: view.decision_source,
        health: Some(view.health),
        evaluation: Some(view.evaluation),
        warning: view
            .decision_source
            .is_none()
            .then_some(DecisionModelWarning::NotADecisionModel),
    })
}

async fn settings_view(pool: &PgPool) -> AppResult<LlmSettings> {
    let mut conn = pool.acquire().await?;
    let s = repo::settings(&mut conn).await?;
    drop(conn);
    let all = llm_models::list_all(pool).await?;
    let ids: Vec<Uuid> = all.iter().map(|r| r.id).collect();
    let m = Models::load(pool, &ids).await?;
    let cx = ModelContext::load(pool, &all).await?;
    let users = user_refs(pool, [s.updated_by]).await?;
    let mut configured: Vec<AgentGroup> = agent_configs::list_global(pool)
        .await?
        .into_iter()
        .map(|r| r.agent_group)
        .collect();
    configured.sort_by_key(|g| AgentGroup::ALL.iter().position(|x| x == g));
    Ok(LlmSettings {
        auto_evaluate: s.auto_evaluate,
        evaluation_ceiling_micros: s.evaluation_ceiling_micros,
        deep_evaluation_ceiling_micros: DEEP_CEILING_DEFAULT,
        deep_evaluation_cases: suitability::DEEP_CASES.len() as i32,
        ceiling_min_micros: EVALUATION_CEILING_MIN,
        ceiling_max_micros: EVALUATION_CEILING_MAX,
        roles: roles::roles().to_vec(),
        catalogue_version: catalogue().version.clone(),
        probe_version: PROBE_VERSION,
        decision_probe_version: DECISION_PROBE_VERSION,
        rank_rule_version: RANK_RULE_VERSION,
        counts: counts(&all, &m, &cx),
        evaluation_spent_30d_micros: repo::evaluation_spent_30d(pool).await?,
        better_proposal_id: repo::better_proposal_id(pool).await?,
        decision_model: decision_summary(pool).await?,
        configured_groups: configured,
        updated_by: user_ref(&users, s.updated_by),
        updated_at: s.updated_at,
    })
}

/// `llm_settings.get` — admin (§ 34.16).
pub async fn settings_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<LlmSettings> {
    who.require_admin()?;
    settings_view(&state.pool).await
}

/// `llm_settings.update` — admin (§ 34.12). Turning the automation on queues nothing; turning
/// it off cancels nothing.
pub async fn settings_update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateLlmSettingsParams,
) -> AppResult<LlmSettings> {
    who.require_admin()?;
    let mut v = Validator::new();
    v.check(
        p.evaluation_ceiling_micros.is_none_or(ceiling_ok),
        "evaluation_ceiling_micros",
        "out_of_range",
    );
    v.finish()?;
    let mut tx = state.pool.begin().await?;
    let (before, after) = repo::update_settings(
        &mut tx,
        p.auto_evaluate,
        p.evaluation_ceiling_micros,
        who.user.id,
    )
    .await?;
    let fields = |s: &repo::LlmSettingsRow| {
        json!({
            "auto_evaluate": s.auto_evaluate,
            "evaluation_ceiling_micros": s.evaluation_ceiling_micros,
        })
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_SETTINGS_UPDATE)
            .target("llm_settings", 1)
            .summary(json!({ "before": fields(&before), "after": fields(&after) })),
    )
    .await?;
    let pending = state
        .notify(&mut tx, ev::LLM_SETTINGS_UPDATED, None, json!({}))
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    settings_view(&state.pool).await
}

// ---------------------------------------------------------------------------------------------
// Evaluation requests (§ 34.12)
// ---------------------------------------------------------------------------------------------

/// Refuses a request that would put more than [`EVALUATION_MAX_QUEUED`] models in the queue.
async fn check_queue_room(conn: &mut PgConnection, adding: usize) -> AppResult<()> {
    let queued = llm_models::queued_count(conn).await?;
    if queued + adding as i64 > EVALUATION_MAX_QUEUED {
        return Err(AppError::invalid_field("model_ids", "too_many"));
    }
    Ok(())
}

/// Queues `ids` with `ceiling`, audits and notifies; kicks the job after commit.
async fn queue_and_kick(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    ids: &[Uuid],
    ceiling: i64,
    depth: EvaluationDepth,
    action: &'static str,
) -> AppResult<Vec<Uuid>> {
    let mut tx = state.pool.begin().await?;
    check_queue_room(&mut tx, ids.len()).await?;
    let queued = llm_models::queue_evaluation(&mut tx, ids, ceiling, depth).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), action)
            .target("llm_models", queued.len())
            .summary(json!({
                "model_ids": queued.iter().take(MAX_AUDIT_NAMES).collect::<Vec<_>>(),
                "queued": queued.len(),
                "ceiling_micros": ceiling,
                "depth": depth.as_str(),
            })),
    )
    .await?;
    let connectors: HashMap<Uuid, Uuid> = llm_models::get_many(&state.pool, &queued)
        .await?
        .into_iter()
        .map(|m| (m.id, m.connector_id))
        .collect();
    let mut pending = Vec::new();
    for id in &queued {
        pending.push(
            state
                .notify(
                    &mut tx,
                    ev::LLM_MODEL_UPDATED,
                    None,
                    json!({ "connector_id": connectors.get(id), "model_id": id }),
                )
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    if !queued.is_empty() {
        crate::ops::llm::kick(&state.pool).await;
    }
    Ok(queued)
}

/// `llm_models.evaluate` — admin (§ 34.12).
pub async fn models_evaluate(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: EvaluateModelsParams,
) -> AppResult<EvaluateModelsResult> {
    who.require_admin()?;
    let mut v = Validator::new();
    v.check(
        (1..=EVALUATE_MAX_REQUEST).contains(&p.model_ids.len()),
        "model_ids",
        "length",
    )
    .check(unique(&p.model_ids), "model_ids", "duplicate")
    .check(
        p.ceiling_micros.is_none_or(ceiling_ok),
        "ceiling_micros",
        "out_of_range",
    );
    v.finish()?;
    let m = Models::load(&state.pool, &p.model_ids).await?;
    if p.model_ids.iter().any(|id| !m.models.contains_key(id)) {
        return Err(AppError::invalid_field("model_ids", "unknown_model"));
    }
    let depth = p.depth.unwrap_or(EvaluationDepth::Quick);
    let mut refused = Vec::new();
    let mut wanted = Vec::new();
    for id in &p.model_ids {
        let row = &m.models[id];
        let reason = if !row.enabled || !m.connector(row).is_some_and(|c| c.enabled) {
            Some(EvaluateRefusalReason::Disabled)
        } else if !row.priced() {
            Some(EvaluateRefusalReason::Unpriced)
        } else if depth == EvaluationDepth::Deep
            && m.connector(row)
                .is_some_and(|c| plan::is_decision_model(c.kind, row))
        {
            Some(EvaluateRefusalReason::DecisionModel)
        } else {
            match row.evaluation.status {
                EvaluationStatus::Queued => Some(EvaluateRefusalReason::AlreadyQueued),
                EvaluationStatus::Running => Some(EvaluateRefusalReason::Running),
                _ => None,
            }
        };
        match reason {
            Some(reason) => refused.push(EvaluateRefusal {
                model_id: *id,
                reason,
            }),
            None => wanted.push(*id),
        }
    }
    let ceiling = match p.ceiling_micros {
        Some(c) => c,
        None if depth == EvaluationDepth::Deep => DEEP_CEILING_DEFAULT,
        None => {
            let mut conn = state.pool.acquire().await?;
            repo::settings(&mut conn).await?.evaluation_ceiling_micros
        }
    };
    let queued = if wanted.is_empty() {
        Vec::new()
    } else {
        queue_and_kick(
            state,
            who,
            ctx,
            &wanted,
            ceiling,
            depth,
            actions::LLM_MODEL_EVALUATE,
        )
        .await?
    };
    // A model whose status changed between the check and the write.
    for id in wanted.iter().filter(|id| !queued.contains(id)) {
        refused.push(EvaluateRefusal {
            model_id: *id,
            reason: EvaluateRefusalReason::AlreadyQueued,
        });
    }
    Ok(EvaluateModelsResult { queued, refused })
}

/// `llm_models.evaluate_missing` — admin (§ 34.12): every enabled, priced model with status
/// `none`, with the settings' ceiling.
pub async fn models_evaluate_missing(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<EvaluateMissingResult> {
    who.require_admin()?;
    let all = llm_models::list_all(&state.pool).await?;
    let ids: Vec<Uuid> = all.iter().map(|r| r.id).collect();
    let m = Models::load(&state.pool, &ids).await?;
    let wanted: Vec<Uuid> = all
        .iter()
        .filter(|r| r.evaluation.status == EvaluationStatus::NotStarted && m.usable(r))
        .map(|r| r.id)
        .collect();
    let mut conn = state.pool.acquire().await?;
    let ceiling = repo::settings(&mut conn).await?.evaluation_ceiling_micros;
    drop(conn);
    let queued = if wanted.is_empty() {
        Vec::new()
    } else {
        queue_and_kick(
            state,
            who,
            ctx,
            &wanted,
            ceiling,
            EvaluationDepth::Quick,
            actions::LLM_MODEL_EVALUATE_MISSING,
        )
        .await?
    };
    let n = queued.len() as i64;
    Ok(EvaluateMissingResult {
        queued: i32::try_from(n).unwrap_or(i32::MAX),
        ceiling_total_micros: n * ceiling,
    })
}

/// `llm_models.evaluation_cancel` — admin (§ 34.12): a queued model leaves the queue; a running
/// one asks its run to stop (it then ends `not_evaluated` / `cancelled` unless a group was
/// already measured); any other status is a `conflict`.
pub async fn models_evaluation_cancel(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: EvaluationCancelParams,
) -> AppResult<ModelEvaluation> {
    who.require_admin()?;
    let row = llm_models::get(&state.pool, p.model_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut tx = state.pool.begin().await?;
    let what = match (row.evaluation.status, row.evaluation.run_id) {
        (EvaluationStatus::Queued, _) => {
            if !llm_models::cancel_queued(&mut tx, row.id).await? {
                return Err(AppError::conflict("the evaluation is not queued any more"));
            }
            "queued"
        }
        (EvaluationStatus::Running, Some(run_id)) => {
            repo::request_probe_cancel(&mut tx, run_id, who.user.id).await?;
            "running"
        }
        _ => return Err(AppError::conflict("the model is not queued or running")),
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_EVALUATION_CANCEL)
            .target("llm_model", row.id)
            .summary(json!({ "status": what, "run_id": row.evaluation.run_id })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::LLM_MODEL_UPDATED,
            None,
            json!({ "connector_id": row.connector_id, "model_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    let row = llm_models::get(&state.pool, p.model_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let cx = ModelContext::load(&state.pool, std::slice::from_ref(&row)).await?;
    Ok(cx.view(&row).evaluation)
}

// ---------------------------------------------------------------------------------------------
// Assignment proposal (§ 34.13)
// ---------------------------------------------------------------------------------------------

/// The configured decision model when it can answer now (a decision model, enabled, its
/// connector enabled, priced, in rotation), for the referee.
async fn available_decision_model(pool: &PgPool) -> AppResult<Option<Uuid>> {
    let mut conn = pool.acquire().await?;
    let Some(row) = agent_configs::get_global(&mut conn, AgentGroup::Decision).await? else {
        return Ok(None);
    };
    let health = llm_models::health_flags(&mut conn).await?;
    drop(conn);
    let m = Models::load(pool, &[row.primary_model_id]).await?;
    let Some(model) = m.models.get(&row.primary_model_id) else {
        return Ok(None);
    };
    let Some(c) = m.connector(model) else {
        return Ok(None);
    };
    let ok = m.usable(model)
        && plan::decision_source(c.kind, model).is_some()
        && !health.out_hard(model)
        && !health.out_soft(model);
    Ok(ok.then_some(model.id))
}

fn seat_dto(
    s: &StoredSeat,
    g: &StoredGroup,
    m: &Models,
) -> Option<api_types::llm_setup::ProposedSeat> {
    let c = g.candidate(s.model_id);
    Some(api_types::llm_setup::ProposedSeat {
        role: s.role,
        model: m.model_ref(s.model_id)?,
        headline: s.headline,
        reasons: c.map(|c| c.reasons.clone()).unwrap_or_default(),
        score: c.map_or(0, |c| c.rule_score),
    })
}

fn group_dto(g: &StoredGroup, m: &Models) -> GroupProposal {
    let seats: Vec<api_types::llm_setup::ProposedSeat> =
        g.seats.iter().filter_map(|s| seat_dto(s, g, m)).collect();
    let (primary, backups): (Vec<_>, Vec<_>) = seats
        .into_iter()
        .partition(|s| s.role == api_types::llm::ModelRole::Primary);
    GroupProposal {
        agent_group: g.agent_group,
        primary: primary.into_iter().next(),
        backups,
        candidates: g
            .candidates
            .iter()
            .filter_map(|c| {
                Some(ProposalCandidate {
                    model: m.model_ref(c.model_id)?,
                    rank: c.rank,
                    rule_score: c.rule_score,
                    referee_permille: c.referee_permille,
                    excluded: c.excluded,
                    reasons: c.reasons.clone(),
                    facts: c.facts.clone(),
                })
            })
            .collect(),
        warnings: g.warnings.clone(),
        better: g.better,
    }
}

async fn proposal_dto(pool: &PgPool, r: repo::ProposalRow) -> AppResult<AssignmentProposal> {
    let legacy = r.content.as_ref().is_some_and(StoredProposal::is_legacy);
    let stored = r.content.as_ref().and_then(StoredProposal::parse);
    let mut ids = stored
        .as_ref()
        .map(StoredProposal::model_ids)
        .unwrap_or_default();
    ids.extend(r.referee_model_id);
    let m = Models::load(pool, &ids).await?;
    let users = user_refs(pool, [r.requested_by, r.applied_by]).await?;
    Ok(AssignmentProposal {
        id: r.id,
        status: r.status,
        origin: r.origin,
        method: r.method,
        method_applied: r.method_applied,
        referee_model: r.referee_model_id.and_then(|id| m.model_ref(id)),
        rank_rule_version: r.rank_rule_version,
        catalogue_version: r.catalogue_version,
        cost_ceiling_micros: r.cost_ceiling_micros,
        cost_spent_micros: r.cost_spent_micros,
        error: r.error,
        legacy,
        groups: if legacy {
            Vec::new()
        } else {
            stored
                .as_ref()
                .map(|s| s.groups.iter().map(|g| group_dto(g, &m)).collect())
                .unwrap_or_default()
        },
        better_groups: r.better_groups,
        requested_by: user_ref(&users, r.requested_by),
        created_at: r.created_at,
        finished_at: r.finished_at,
        applied_by: user_ref(&users, r.applied_by),
        applied_at: r.applied_at,
    })
}

/// `llm_assignment.propose` — admin (§ 34.13; was `llm_setup.propose`). Ranks by `rank.v2` in
/// the worker (`llm.propose`); with `use_referee` the configured decision model is asked too.
pub async fn assignment_propose(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ProposeAssignmentParams,
) -> AppResult<AssignmentProposal> {
    who.require_admin()?;
    let mut v = Validator::new();
    v.check(
        !p.groups.contains(&AgentGroup::Decision),
        "groups",
        "decision_model_section",
    )
    .check(unique_groups(&p.groups), "groups", "duplicate");
    v.finish()?;
    let referee = if p.use_referee {
        Some(
            available_decision_model(&state.pool)
                .await?
                .ok_or_else(|| AppError::invalid_field("use_referee", "no_decision_model"))?,
        )
    } else {
        None
    };
    let groups: Vec<AgentGroup> = if p.groups.is_empty() {
        AgentGroup::ALL
            .iter()
            .copied()
            .filter(|g| *g != AgentGroup::Decision)
            .collect()
    } else {
        p.groups.clone()
    };
    let mut tx = state.pool.begin().await?;
    let row = repo::insert_proposal(
        &mut tx,
        &repo::NewProposal {
            origin: ProposalOrigin::Admin,
            method: if referee.is_some() {
                RankMethod::Referee
            } else {
                RankMethod::Rule
            },
            referee_model_id: referee,
            probe_run_id: None,
            groups,
            rank_rule_version: RANK_RULE_VERSION,
            catalogue_version: catalogue().version.clone(),
            cost_ceiling_micros: if referee.is_some() {
                REFEREE_CEILING
            } else {
                0
            },
            requested_by: Some(who.user.id),
        },
    )
    .await?;
    enqueue(&mut tx, &run_job(LLM_PROPOSE, row.id)).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_ASSIGNMENT_PROPOSE)
            .target("llm_setup_proposal", row.id)
            .summary(json!({
                "method": row.method.as_str(),
                "referee_model_id": row.referee_model_id,
                "groups": row.groups.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
            })),
    )
    .await?;
    let pending = state
        .notify(
            &mut tx,
            ev::LLM_ASSIGNMENT_UPDATED,
            None,
            json!({ "proposal_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    proposal_dto(&state.pool, row).await
}

/// `llm_assignment.get` — admin (§ 34.13; was `llm_setup.proposal`). `proposal = null` when no
/// proposal exists and none was named.
pub async fn assignment_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: AssignmentGetParams,
) -> AppResult<AssignmentGetResult> {
    who.require_admin()?;
    let row = match p.proposal_id {
        Some(id) => Some(
            repo::get_proposal(&state.pool, id)
                .await?
                .ok_or_else(AppError::not_found)?,
        ),
        None => repo::newest_proposal(&state.pool).await?,
    };
    Ok(AssignmentGetResult {
        proposal: match row {
            Some(r) => Some(proposal_dto(&state.pool, r).await?),
            None => None,
        },
    })
}

/// `llm_assignment.discard` — admin (§ 34.13). A `ready` proposal becomes `cancelled`: the page
/// no longer offers it and the worker does not write the same automatic proposal again until
/// its inputs (models, scores, the current assignment) change. Discarding again returns the
/// cancelled proposal; any other status is `conflict`. Writes no configuration.
pub async fn assignment_discard(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: DiscardAssignmentParams,
) -> AppResult<AssignmentProposal> {
    who.require_admin()?;
    let mut tx = state.pool.begin().await?;
    if repo::mark_discarded(&mut tx, p.proposal_id).await? {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::LLM_ASSIGNMENT_DISCARD)
                .target("llm_setup_proposal", p.proposal_id)
                .summary(json!({})),
        )
        .await?;
        let pending = state
            .notify(
                &mut tx,
                ev::LLM_ASSIGNMENT_UPDATED,
                None,
                json!({ "proposal_id": p.proposal_id }),
            )
            .await?;
        tx.commit().await?;
        state.emit(vec![pending]);
    } else {
        drop(tx);
    }
    let row = repo::get_proposal(&state.pool, p.proposal_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if row.status != ProposalStatus::Cancelled {
        return Err(AppError::conflict("the proposal is not ready"));
    }
    proposal_dto(&state.pool, row).await
}

/// `llm_assignment.apply` — admin (§ 34.13; was `llm_setup.apply`). Writes the global rows of
/// exactly the listed groups after the `agent_configs.put` validation, in one transaction; the
/// proposal must be `ready`. Project overrides are never touched. A place the admin changed is
/// recorded `hand_picked` in the audit row.
pub async fn assignment_apply(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ApplyAssignmentParams,
) -> AppResult<AgentConfigsResponse> {
    who.require_admin()?;
    let pool = &state.pool;
    let groups: Vec<AgentGroup> = p.groups.iter().map(|g| g.agent_group).collect();
    let mut v = Validator::new();
    v.check(
        !p.groups.is_empty() && p.groups.len() <= AgentGroup::ALL.len(),
        "groups",
        "length",
    )
    .check(unique_groups(&groups), "groups", "duplicate")
    .check(
        !groups.contains(&AgentGroup::Decision),
        "groups",
        "decision_model_section",
    );
    v.finish()?;
    let prop = repo::get_proposal(pool, p.proposal_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let stored = prop.content.as_ref().and_then(StoredProposal::parse);
    let (ProposalStatus::Ready, Some(stored)) = (prop.status, stored) else {
        return Err(AppError::conflict("the proposal is not ready"));
    };
    let current: HashMap<AgentGroup, agent_configs::AgentGroupConfigRow> =
        agent_configs::list_global(pool)
            .await?
            .into_iter()
            .map(|r| (r.agent_group, r))
            .collect();
    let mut ids = Vec::new();
    let mut params = Vec::new();
    for g in &p.groups {
        let cur = current.get(&g.agent_group);
        let put = PutAgentConfigParams {
            project_id: None,
            agent_group: g.agent_group,
            primary_model_id: g.primary_model_id,
            backup_model_ids: g.backup_model_ids.clone(),
            ensemble_models: cur.map(|r| r.ensemble_models.clone()).unwrap_or_default(),
            max_iterations: cur.map(|r| r.max_iterations),
            decision_engine: None,
        };
        ids.push(put.primary_model_id);
        ids.extend(&put.backup_model_ids);
        ids.extend(&put.ensemble_models);
        params.push(put);
    }
    let models = super::agent_configs::models_by_id(pool, &ids).await?;
    for put in &params {
        super::agent_configs::validate(put, &models)?;
    }
    let mut tx = pool.begin().await?;
    // § 34.29.5: the assignment lock, then the health of every model it places.
    app_core::repo::llm_removals::lock_assignment(&mut tx).await?;
    for put in &params {
        super::agent_configs::refuse_out_of_rotation(&mut tx, put).await?;
    }
    if !repo::mark_applied(&mut tx, prop.id, who.user.id).await? {
        return Err(AppError::conflict("the proposal is not ready"));
    }
    let mut applied = Vec::new();
    for put in &params {
        let input = agent_configs::AgentGroupConfigInput {
            project_id: None,
            agent_group: put.agent_group,
            primary_model_id: put.primary_model_id,
            backup_model_ids: put.backup_model_ids.clone(),
            ensemble_models: put.ensemble_models.clone(),
            max_iterations: put.max_iterations.unwrap_or(20),
            decision_engine: None,
            updated_by: who.user.id,
        };
        let (before, after) = agent_configs::upsert(&mut tx, &input).await?;
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::AGENT_CONFIG_UPDATE)
                .target("agent_group_config", after.id)
                .summary(json!({
                    "agent_group": after.agent_group,
                    "project_id": null,
                    "before": before.as_ref().map(super::agent_configs::audit_fields),
                    "after": super::agent_configs::audit_fields(&after),
                })),
        )
        .await?;
        let proposed: Vec<Uuid> = stored
            .groups
            .iter()
            .find(|sg| sg.agent_group == put.agent_group)
            .map(StoredGroup::chosen)
            .unwrap_or_default();
        let mut chain = vec![put.primary_model_id];
        chain.extend(&put.backup_model_ids);
        let seats: Vec<serde_json::Value> = chain
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let hand_picked = proposed.get(i) != Some(id);
                json!({
                    "role": api_types::llm::ModelRole::at(i).map(|r| r.as_str()),
                    "model_id": id,
                    "headline": if hand_picked {
                        Some(SeatReason::HandPicked.as_str())
                    } else {
                        stored
                            .groups
                            .iter()
                            .find(|sg| sg.agent_group == put.agent_group)
                            .and_then(|sg| sg.seats.get(i))
                            .map(|s| s.headline.as_str())
                    },
                })
            })
            .collect();
        applied.push(json!({ "agent_group": put.agent_group, "seats": seats }));
    }
    // § 34.29.2: applying a proposal resolves the open removals of the groups it writes.
    app_core::repo::llm_removals::resolve(
        &mut tx,
        &groups,
        who.user.id,
        api_types::llm_setup::RemovalResolvedVia::ProposalApplied,
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_ASSIGNMENT_APPLY)
            .target("llm_setup_proposal", prop.id)
            .summary(json!({ "groups": applied })),
    )
    .await?;
    let pending = vec![
        state
            .notify(&mut tx, ev::AGENT_CONFIG_UPDATED, None, json!({}))
            .await?,
        state
            .notify(
                &mut tx,
                ev::LLM_ASSIGNMENT_UPDATED,
                None,
                json!({ "proposal_id": prop.id }),
            )
            .await?,
    ];
    tx.commit().await?;
    state.emit(pending);
    super::agent_configs::get(
        state,
        who,
        ctx,
        api_types::llm::AgentConfigsQuery { project_id: None },
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Decision model (§ 34.14)
// ---------------------------------------------------------------------------------------------

/// `llm_decision_model.set` — admin (§ 34.14): a decision model becomes the global `decision`
/// row (primary only, engine from the connector kind); `null` deletes the row (the fixed rule
/// decides).
pub async fn decision_model_set(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: SetDecisionModelParams,
) -> AppResult<DecisionModelSummary> {
    who.require_admin()?;
    let pool = &state.pool;
    match p.model_id {
        None => {
            let mut tx = pool.begin().await?;
            app_core::repo::llm_removals::lock_assignment(&mut tx).await?;
            let removed = agent_configs::delete_global(&mut tx, AgentGroup::Decision).await?;
            // § 34.29.2: confirming "none" resolves an open removal of the decision model.
            let resolved = app_core::repo::llm_removals::resolve(
                &mut tx,
                &[AgentGroup::Decision],
                who.user.id,
                api_types::llm_setup::RemovalResolvedVia::DecisionModelSet,
            )
            .await?;
            audit::record(
                &mut *tx,
                ctx,
                &AuditEvent::new(who.actor(), actions::LLM_DECISION_MODEL_SET)
                    .target("agent_group", AgentGroup::Decision.as_str())
                    .summary(json!({
                        "before": removed.as_ref().map(|r| r.primary_model_id),
                        "after": null,
                    })),
            )
            .await?;
            let mut pending = vec![
                state
                    .notify(&mut tx, ev::AGENT_CONFIG_UPDATED, None, json!({}))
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
        }
        Some(id) => {
            let m = Models::load(pool, &[id]).await?;
            let model = m
                .models
                .get(&id)
                .ok_or_else(|| AppError::invalid_field("model_id", "unknown_model"))?;
            let kind = m
                .connector(model)
                .map(|c| c.kind)
                .ok_or_else(|| AppError::invalid_field("model_id", "unknown_model"))?;
            if plan::decision_source(kind, model).is_none() {
                return Err(AppError::invalid_field("model_id", "not_a_decision_model"));
            }
            let mut conn = pool.acquire().await?;
            let before = agent_configs::get_global(&mut conn, AgentGroup::Decision).await?;
            drop(conn);
            let put = PutAgentConfigParams {
                project_id: None,
                agent_group: AgentGroup::Decision,
                primary_model_id: id,
                backup_model_ids: Vec::new(),
                ensemble_models: Vec::new(),
                max_iterations: before.as_ref().map(|r| r.max_iterations),
                // § 34.14: every decision model is asked on its provider's decision endpoint.
                decision_engine: Some(DecisionEngine::Systemone),
            };
            let models = super::agent_configs::models_by_id(pool, &[id]).await?;
            super::agent_configs::validate_rules(&put, &models)?;
            super::agent_configs::write(state, who, ctx, &put, &models).await?;
            audit::record(
                pool,
                ctx,
                &AuditEvent::new(who.actor(), actions::LLM_DECISION_MODEL_SET)
                    .target("agent_group", AgentGroup::Decision.as_str())
                    .summary(json!({
                        "before": before.as_ref().map(|r| r.primary_model_id),
                        "after": id,
                    })),
            )
            .await?;
        }
    }
    decision_summary(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `apply` checks tool support from the role table; `agent_configs.put` from its own list.
    /// They must agree, or the wizard could write a configuration `agent_configs.put` refuses.
    #[test]
    fn the_role_table_and_agent_configs_agree_on_tool_use() {
        for g in AgentGroup::ALL.iter().copied() {
            assert_eq!(
                app_core::llm_setup::roles::role(g).needs.tools,
                super::super::agent_configs::needs_tools(g),
                "{g:?}"
            );
        }
    }
}
