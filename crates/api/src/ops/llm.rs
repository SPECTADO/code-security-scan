//! LLM connectors and models (docs/design/stage2.md § 3.2, § 4, § 21.1). Admin only.
//!
//! Keys are write-only: they are sealed into `secrets` (purpose `llm_api_key`) and only
//! `key_hint` is ever returned, logged or audited. A connector's `base_url` is validated with
//! the SSRF policy of § 4.8 (`app_core::net_policy`); changing `base_url` or `kind` needs a
//! recent step-up and clears the stored key unless a new one is sent in the same call, so a
//! hijacked session without step-up can never redirect a stored key. Guard order: session ->
//! role -> step-up -> validation -> write.

use api_types::audit::actions;
use std::collections::HashMap;

use api_types::llm::{
    ConnectorIdParams, CreateLlmConnectorRequest, CreateLlmModelRequest, EvaluationDepth,
    EvaluationStatus, GroupEvaluation, JobAccepted, LlmConnector, LlmConnectorKind, LlmModel,
    LlmModelListQuery, ModelHealth, UpdateLlmConnectorParams, UpdateLlmConnectorRequest,
    UpdateLlmModelParams, UpdateLlmModelRequest,
};
use api_types::llm_setup::RemovalReason;
use api_types::ws::stage2_events as ev;
use api_types::{IdParams, NoParams, OkResponse};
use app_core::audit::{self, AuditEvent};
use app_core::domain::AgentGroup;
use app_core::domain::jobs::{
    LLM_CONNECTOR_TEST, LLM_IMPORT_PRICES, connector_job, list_models_job,
};
use app_core::llm_setup::suitability::{self, DeepRun};
use app_core::llm_setup::{catalogue::catalogue, evaluation, import, plan};
use app_core::net_policy;
use app_core::repo::agent_configs;
use app_core::repo::llm_connectors::{self, LlmConnectorPatch, LlmConnectorRow, NewLlmConnector};
use app_core::repo::llm_models::{
    self, HealthFlags, LlmModelPatch, LlmModelRow, NewLlmModel, Prices,
};
use app_core::repo::llm_removals;
use app_core::repo::llm_setup::{self as setup_repo, LlmSettingsRow};
use app_core::secrets::{self, SecretPurpose};
use app_core::{AppError, AppResult, RequestContext};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::common::{changed, user_ref, user_refs};
use crate::extract::Authenticated;
use crate::state::AppState;
use crate::validate::{self, Validator};

/// The two System One paths (§ 18, § 29.1 items 16 and 20).
const SYSTEMONE_PATHS: [&str; 2] = ["/v1/systemone", "/api/v1/systemone"];
/// Longest accepted API key.
const MAX_KEY_LEN: usize = 4096;

fn key_hint(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

/// A key is printable ASCII without spaces (every provider's keys are), 8..=4096 bytes, so a
/// hint of four characters never reveals a short key.
fn valid_key(k: &str) -> bool {
    (8..=MAX_KEY_LEN).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic())
}

fn anthropic_version(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

fn connector_dto(
    r: &LlmConnectorRow,
    users: &std::collections::HashMap<Uuid, api_types::UserRef>,
    last_failure: Option<api_types::llm::LlmCallFailure>,
    health: &app_core::repo::llm_health::Snapshot,
) -> LlmConnector {
    LlmConnector {
        id: r.id,
        name: r.name.clone(),
        kind: r.kind,
        base_url: r.base_url.clone(),
        key_hint: r.key_hint.clone(),
        allow_private_network: r.allow_private_network,
        systemone_path: r.systemone_path.clone(),
        anthropic_version: r.anthropic_version.clone(),
        timeout_secs: r.timeout_secs,
        max_concurrency: r.max_concurrency,
        max_models: r.max_models,
        last_test_status: r.last_test_status,
        last_test_details: r.last_test_details.clone(),
        last_tested_at: r.last_tested_at,
        enabled: r.enabled,
        model_count: r.model_count,
        last_failure,
        failure_cleared_at: r.failure_cleared_at,
        // § 34.3: from `llm_connector_health` (admin view, with the provider's sanitised text).
        health: app_core::repo::llm_health::connector_health(health.connectors.get(&r.id), |id| {
            user_ref(users, Some(id))
        }),
        created_by: user_ref(users, r.created_by),
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

pub(crate) async fn connector_view(
    state: &AppState,
    r: &LlmConnectorRow,
) -> AppResult<LlmConnector> {
    let health = app_core::repo::llm_health::snapshot(&state.pool).await?;
    let back_by = health.connectors.get(&r.id).and_then(|h| h.back_by);
    let users = user_refs(&state.pool, [r.created_by, back_by]).await?;
    let mut failures = llm_connectors::last_failures(&state.pool, &[r.id]).await?;
    Ok(connector_dto(r, &users, failures.remove(&r.id), &health))
}

/// Audit view of a connector: never the key, only whether one is stored and its hint.
fn connector_fields(r: &LlmConnectorRow) -> Map<String, Value> {
    match json!({
        "name": r.name,
        "kind": r.kind,
        "base_url": r.base_url,
        "key_hint": r.key_hint,
        "allow_private_network": r.allow_private_network,
        "systemone_path": r.systemone_path,
        "anthropic_version": r.anthropic_version,
        "timeout_secs": r.timeout_secs,
        "max_concurrency": r.max_concurrency,
        "max_models": r.max_models,
        "enabled": r.enabled,
    }) {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `llm_connectors.list` — admin.
pub async fn connectors_list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    _p: NoParams,
) -> AppResult<Vec<LlmConnector>> {
    who.require_admin()?;
    let rows = llm_connectors::list(&state.pool).await?;
    let health = app_core::repo::llm_health::snapshot(&state.pool).await?;
    let back_by = app_core::repo::llm_health::back_by_ids(health.connectors.values());
    let users = user_refs(
        &state.pool,
        rows.iter()
            .map(|r| r.created_by)
            .chain(back_by.into_iter().map(Some)),
    )
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut failures = llm_connectors::last_failures(&state.pool, &ids).await?;
    Ok(rows
        .iter()
        .map(|r| connector_dto(r, &users, failures.remove(&r.id), &health))
        .collect())
}

/// `llm_connectors.get` — admin.
pub async fn connectors_get(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: IdParams,
) -> AppResult<LlmConnector> {
    who.require_admin()?;
    let row = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    connector_view(state, &row).await
}

/// Validates the kind-specific fields against the effective kind.
fn check_kind_fields(
    v: &mut Validator,
    kind: LlmConnectorKind,
    systemone_path: Option<&str>,
    anthropic: Option<&str>,
) {
    match kind {
        LlmConnectorKind::Systemone => {
            v.check(
                systemone_path.is_some_and(|p| SYSTEMONE_PATHS.contains(&p)),
                "systemone_path",
                "invalid_format",
            );
        }
        _ => {
            v.check(
                systemone_path.is_none(),
                "systemone_path",
                "only_for_systemone",
            );
        }
    }
    match kind {
        LlmConnectorKind::Anthropic => {
            v.check(
                anthropic.is_some_and(anthropic_version),
                "anthropic_version",
                "invalid_format",
            );
        }
        _ => {
            v.check(
                anthropic.is_none(),
                "anthropic_version",
                "only_for_anthropic",
            );
        }
    }
}

fn base_url_or_field_error(url: &str, allow_private: bool) -> AppResult<String> {
    net_policy::validate_base_url(url, allow_private)
        .map_err(|e| AppError::invalid_field("base_url", &e.to_string()))
}

async fn seal_key(
    conn: &mut PgConnection,
    state: &AppState,
    key: &str,
) -> AppResult<(Uuid, String)> {
    let id = secrets::create(
        conn,
        &state.keyring,
        SecretPurpose::LlmApiKey,
        key.as_bytes(),
    )
    .await?;
    Ok((id, key_hint(key)))
}

/// `llm_connectors.create` — admin+reauth. The key is optional (Ollama needs none).
pub async fn connectors_create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: CreateLlmConnectorRequest,
) -> AppResult<LlmConnector> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let mut v = Validator::new();
    v.check(validate::label(&p.name, 128), "name", "invalid_format")
        .check(
            p.key.as_deref().is_none_or(valid_key),
            "key",
            "invalid_format",
        )
        .check(
            p.timeout_secs.is_none_or(|t| (10..=3600).contains(&t)),
            "timeout_secs",
            "out_of_range",
        )
        .check(
            p.max_concurrency.is_none_or(|c| (1..=64).contains(&c)),
            "max_concurrency",
            "out_of_range",
        )
        .check(
            p.max_models.flatten().is_none_or(|c| (1..=64).contains(&c)),
            "max_models",
            "out_of_range",
        );
    check_kind_fields(
        &mut v,
        p.kind,
        p.systemone_path.as_deref(),
        p.anthropic_version.as_deref(),
    );
    v.finish()?;
    let base_url = base_url_or_field_error(&p.base_url, p.allow_private_network)?;
    let mut tx = state.pool.begin().await?;
    let key = match p.key.as_deref() {
        Some(k) => Some(seal_key(&mut tx, state, k).await?),
        None => None,
    };
    let row = llm_connectors::insert(
        &mut tx,
        &NewLlmConnector {
            name: p.name.trim().to_owned(),
            kind: p.kind,
            base_url,
            key_secret_id: key.as_ref().map(|k| k.0),
            key_hint: key.map(|k| k.1),
            allow_private_network: p.allow_private_network,
            systemone_path: p.systemone_path,
            anthropic_version: p.anthropic_version,
            timeout_secs: p.timeout_secs.unwrap_or(600),
            max_concurrency: p.max_concurrency.unwrap_or(4),
            // § 37: one machine serves a local Ollama; the other providers scale by themselves.
            max_models: p
                .max_models
                .unwrap_or((p.kind == LlmConnectorKind::Ollama).then_some(1)),
            enabled: p.enabled,
            created_by: who.user.id,
        },
    )
    .await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_CREATE)
            .target("llm_connector", row.id)
            .summary(json!({ "before": null, "after": connector_fields(&row) })),
    )
    .await?;
    // § 34.11: a new provider lists its models by itself (System One has no list).
    if row.kind != LlmConnectorKind::Systemone {
        app_core::jobs::enqueue(&mut *tx, &list_models_job(row.id)).await?;
    }
    let pending = state
        .notify(
            &mut tx,
            ev::LLM_CONNECTOR_CREATED,
            None,
            json!({ "connector_id": row.id }),
        )
        .await?;
    tx.commit().await?;
    state.emit([pending]);
    connector_view(state, &row).await
}

/// Whether an update needs a recent step-up: a key is sent (set or removed), the endpoint is
/// redirected (`base_url` or `kind` sent), private networks are turned on (§ 4.8, § 21.1), or
/// the connector is disabled (`enabled: false` empties its places like a delete, § 34.29.4).
/// It fires whenever such a field is sent, even with the stored value (WP1 gate).
pub(crate) fn update_needs_step_up(p: &UpdateLlmConnectorRequest) -> bool {
    p.key.is_some()
        || p.base_url.is_some()
        || p.kind.is_some()
        || p.allow_private_network == Some(true)
        || p.enabled == Some(false)
}

/// Writes the events of a removal from the global assignment (§ 34.29.9) with the API's
/// in-process delivery.
pub(crate) async fn removal_events(
    state: &AppState,
    conn: &mut PgConnection,
    removed: &llm_removals::Removed,
) -> AppResult<Vec<crate::state::PendingEvent>> {
    let mut pending = Vec::new();
    for (name, data) in removed.events() {
        pending.push(state.notify(conn, name, None, data).await?);
    }
    Ok(pending)
}

/// `llm_connectors.update` — admin, +reauth if key is sent, allow_private_network is turned on,
/// base_url/kind change, or `enabled: false` is sent. Changing `base_url` or `kind` clears the
/// stored key unless a new key is sent. Disabling an enabled connector takes its models out of
/// the global assignment (reason `provider_disabled`, § 34.29.4) in the same transaction.
pub async fn connectors_update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateLlmConnectorParams,
) -> AppResult<LlmConnector> {
    who.require_admin()?;
    if update_needs_step_up(&p.patch) {
        who.require_recent_auth(state).await?;
    }
    let req = p.patch;
    let current = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let kind = req.kind.unwrap_or(current.kind);
    let allow_private = req
        .allow_private_network
        .unwrap_or(current.allow_private_network);
    // Kind-specific fields follow the effective kind: a field of another kind is cleared.
    let systemone_path = match &req.systemone_path {
        Some(v) => v.clone(),
        None if kind == LlmConnectorKind::Systemone => current.systemone_path.clone(),
        None => None,
    };
    let anthropic = match &req.anthropic_version {
        Some(v) => v.clone(),
        None if kind == LlmConnectorKind::Anthropic => current.anthropic_version.clone(),
        None => None,
    };
    let mut v = Validator::new();
    v.check(
        req.name.as_deref().is_none_or(|n| validate::label(n, 128)),
        "name",
        "invalid_format",
    )
    .check(
        req.key
            .as_ref()
            .and_then(|k| k.as_deref())
            .is_none_or(valid_key),
        "key",
        "invalid_format",
    )
    .check(
        req.timeout_secs.is_none_or(|t| (10..=3600).contains(&t)),
        "timeout_secs",
        "out_of_range",
    )
    .check(
        req.max_concurrency.is_none_or(|c| (1..=64).contains(&c)),
        "max_concurrency",
        "out_of_range",
    )
    .check(
        req.max_models
            .flatten()
            .is_none_or(|c| (1..=64).contains(&c)),
        "max_models",
        "out_of_range",
    );
    check_kind_fields(
        &mut v,
        kind,
        systemone_path.as_deref(),
        anthropic.as_deref(),
    );
    v.finish()?;
    // The stored URL is re-checked too, so turning private networks off is refused while the
    // URL still needs them.
    let base_url = base_url_or_field_error(
        req.base_url.as_deref().unwrap_or(&current.base_url),
        allow_private,
    )?;
    let redirected = base_url != current.base_url || kind != current.kind;

    let mut tx = state.pool.begin().await?;
    if req.enabled == Some(false) {
        // § 34.29.3: the assignment lock before the connector row.
        llm_removals::lock_assignment(&mut tx).await?;
    }
    let key = match &req.key {
        Some(Some(k)) => Some(Some(seal_key(&mut tx, state, k).await?)),
        Some(None) => Some(None),
        // § 4.8: a stored key never follows a changed endpoint.
        None if redirected && current.key_secret_id.is_some() => Some(None),
        None => None,
    };
    let patch = LlmConnectorPatch {
        name: req.name.map(|n| n.trim().to_owned()),
        kind: req.kind,
        base_url: (base_url != current.base_url).then_some(base_url),
        key,
        allow_private_network: req.allow_private_network,
        systemone_path: (systemone_path != current.systemone_path).then_some(systemone_path),
        anthropic_version: (anthropic != current.anthropic_version).then_some(anthropic),
        timeout_secs: req.timeout_secs,
        max_concurrency: req.max_concurrency,
        max_models: req.max_models,
        enabled: req.enabled,
    };
    let change = llm_connectors::update(&mut tx, p.id, &patch).await?;
    // § 34.11: a new key, address or kind lists the models again.
    let relist = change.after.kind != LlmConnectorKind::Systemone
        && (matches!(req.key, Some(Some(_))) || redirected);
    if relist {
        app_core::jobs::enqueue(&mut *tx, &list_models_job(p.id)).await?;
    }
    let (before, mut after) = changed(
        &connector_fields(&change.before),
        &connector_fields(&change.after),
    );
    let key_replaced = matches!(req.key, Some(Some(_)));
    if key_replaced {
        after.insert("key_replaced".into(), true.into());
    }
    let mut pending = Vec::new();
    let removed = if change.before.enabled && !change.after.enabled {
        let models = llm_removals::models_of_connector(&mut tx, p.id).await?;
        let removed = llm_removals::remove_models(
            &mut tx,
            ctx,
            &models,
            RemovalReason::ProviderDisabled,
            &who.actor(),
            Some(p.id),
        )
        .await?;
        pending.extend(removal_events(state, &mut tx, &removed).await?);
        Some(removed)
    } else {
        None
    };
    if !after.is_empty() {
        let mut summary = json!({ "before": before, "after": after });
        if let Some(r) = &removed {
            summary["removed_places"] = r.places.len().into();
        }
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_UPDATE)
                .target("llm_connector", p.id)
                .summary(summary),
        )
        .await?;
        pending.push(
            state
                .notify(
                    &mut tx,
                    ev::LLM_CONNECTOR_UPDATED,
                    None,
                    json!({ "connector_id": p.id }),
                )
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    connector_view(state, &change.after).await
}

/// `llm_connectors.delete` — admin+reauth. `conflict` (`used_by_project_override`) while a
/// project override uses one of its models; otherwise its models leave the global assignment
/// (reason `provider_deleted`, § 34.29.4) and the connector is deleted, in one transaction; the
/// trigger deletes the key.
pub async fn connectors_delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    who.require_recent_auth(state).await?;
    let mut tx = state.pool.begin().await?;
    let row = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let Some(removed) = llm_connectors::delete(&mut tx, ctx, p.id, &who.actor()).await? else {
        return Err(AppError::not_found());
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_DELETE)
            .target("llm_connector", p.id)
            .summary(json!({
                "before": connector_fields(&row),
                "after": null,
                "removed_places": removed.places.len(),
            })),
    )
    .await?;
    let mut pending = removal_events(state, &mut tx, &removed).await?;
    pending.push(
        state
            .notify(
                &mut tx,
                ev::LLM_CONNECTOR_DELETED,
                None,
                json!({ "connector_id": p.id }),
            )
            .await?,
    );
    tx.commit().await?;
    state.emit(pending);
    Ok(OkResponse::OK)
}

/// Enqueues a connector job; a job already queued or running for the same connector and kind
/// is returned instead of a second one.
async fn enqueue_connector_job(
    conn: &mut PgConnection,
    kind: &'static str,
    connector_id: Uuid,
) -> AppResult<Uuid> {
    let job = connector_job(kind, connector_id);
    if let Some(id) = app_core::jobs::enqueue(&mut *conn, &job).await? {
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

/// `llm_connectors.test` — admin. Enqueues `llm.connector_test`; the worker stores the result
/// and publishes `llm_connector.tested`.
pub async fn connectors_test(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<JobAccepted> {
    who.require_admin()?;
    let row = llm_connectors::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut tx = state.pool.begin().await?;
    let job_id = enqueue_connector_job(&mut tx, LLM_CONNECTOR_TEST, row.id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_CONNECTOR_TEST)
            .target("llm_connector", row.id)
            .summary(json!({ "job_id": job_id, "name": row.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(JobAccepted { job_id })
}

pub(crate) fn model_dto(m: &LlmModelRow) -> LlmModel {
    LlmModel {
        id: m.id,
        connector_id: m.connector_id,
        model_name: m.model_name.clone(),
        display_name: m.display_name.clone(),
        context_tokens: m.context_tokens,
        supports_tools: m.supports_tools,
        supports_json_schema: m.supports_json_schema,
        supports_sampling_params: m.supports_sampling_params,
        supports_seed: m.supports_seed,
        price_input: m.prices.input,
        price_output: m.prices.output,
        price_cache_read: m.prices.cache_read,
        price_cache_write: m.prices.cache_write,
        price_source: m.price_source,
        price_updated_at: m.price_updated_at,
        price_as_of: m.price_as_of.map(|d| d.to_string()),
        param_sources: m.param_sources,
        catalogue_entry: m.catalogue.as_ref().map(|c| c.entry.clone()),
        catalogue_version: m.catalogue.as_ref().map(|c| c.version.clone()),
        family: m.family.clone(),
        tier: m.tier.map(|t| t.0),
        tier_source: m.tier.map(|t| t.1),
        enabled: m.enabled,
        weights_digest: m.weights_digest.clone(),
        // § 34.14: the source needs the connector kind; `model_view` fills it.
        marked_decision: m.marked_decision,
        decision_source: None,
        // § 34.3: placeholder; `ModelContext::view` fills the effective health.
        health: ModelHealth::healthy(),
        evaluation: evaluation::view(&m.evaluation, Vec::new(), false, false),
        created_at: m.created_at,
        updated_at: m.updated_at,
    }
}

/// What a model's view needs beyond its row (§ 34.12, § 34.14): connector kinds, the measured
/// aptitudes and the health facts.
pub(crate) struct ModelContext {
    kinds: HashMap<Uuid, LlmConnectorKind>,
    aptitudes: HashMap<Uuid, Vec<GroupEvaluation>>,
    /// Finished thorough runs, newest first (§ 38).
    deep: HashMap<Uuid, Vec<(DeepRun, Vec<setup_repo::ProbeResultRow>)>>,
    health: HealthFlags,
    /// Instance-wide model health (§ 34.3) and the users who put rows back.
    rows: app_core::repo::llm_health::Snapshot,
    users: HashMap<Uuid, api_types::UserRef>,
    /// Limited providers a scan has or waits for, with its project's name (§ 37).
    taken: HashMap<Uuid, String>,
}

impl ModelContext {
    pub(crate) async fn load(pool: &PgPool, rows: &[LlmModelRow]) -> AppResult<Self> {
        let kinds = llm_connectors::list(pool)
            .await?
            .into_iter()
            .map(|c| (c.id, c.kind))
            .collect();
        let ids: Vec<Uuid> = rows.iter().map(|m| m.id).collect();
        let aptitudes = if ids.is_empty() {
            HashMap::new()
        } else {
            llm_models::aptitudes_by_model(&setup_repo::latest_results(pool, &ids, None).await?)
        };
        let deep = setup_repo::deep_runs(pool, &ids).await?;
        let mut conn = pool.acquire().await?;
        let health = llm_models::health_flags(&mut conn).await?;
        drop(conn);
        let rows_ = app_core::repo::llm_health::snapshot(pool).await?;
        let back_by = app_core::repo::llm_health::back_by_ids(
            rows_.models.values().chain(rows_.connectors.values()),
        );
        let users = user_refs(pool, back_by.into_iter().map(Some)).await?;
        Ok(Self {
            kinds,
            aptitudes,
            deep,
            health,
            rows: rows_,
            users,
            taken: app_core::repo::llm_schedule::providers_taken_by_scans(pool)
                .await?
                .into_iter()
                .collect(),
        })
    }

    pub(crate) fn decision_source(
        &self,
        m: &LlmModelRow,
    ) -> Option<api_types::llm::DecisionSource> {
        self.kinds
            .get(&m.connector_id)
            .and_then(|k| plan::decision_source(*k, m))
    }

    pub(crate) fn view(&self, m: &LlmModelRow) -> LlmModel {
        let mut d = model_dto(m);
        // § 34.3: the effective state (the worse of the model's and its connector's rows).
        d.health = app_core::repo::llm_health::model_health(
            self.rows.models.get(&m.id),
            self.rows.connectors.get(&m.connector_id),
            |id| user_ref(&self.users, Some(id)),
        );
        d.decision_source = self.decision_source(m);
        d.evaluation = evaluation::view(
            &m.evaluation,
            self.aptitudes.get(&m.id).cloned().unwrap_or_default(),
            d.decision_source.is_some(),
            self.health.connector_out_hard.contains(&m.connector_id),
        );
        if let (Some(kind), Some(runs)) = (self.kinds.get(&m.connector_id), self.deep.get(&m.id)) {
            let cand = plan::candidate(m, *kind, true);
            d.evaluation.suitability = suitability::from_runs(runs, &cand);
        }
        // A running evaluation stops for the scan before its next case (§ 38).
        if matches!(
            d.evaluation.status,
            api_types::llm::EvaluationStatus::Queued | api_types::llm::EvaluationStatus::Running
        ) {
            d.evaluation.waiting_for_scan = self.taken.get(&m.connector_id).cloned();
        }
        d
    }
}

/// The views of `rows` with evaluation and decision source.
pub(crate) async fn model_views(pool: &PgPool, rows: &[LlmModelRow]) -> AppResult<Vec<LlmModel>> {
    let cx = ModelContext::load(pool, rows).await?;
    Ok(rows.iter().map(|m| cx.view(m)).collect())
}

/// § 34.11: a model just added (create, import) is queued for evaluation when the automation is
/// on and it is enabled: priced -> `queued` with the settings' ceiling, unpriced ->
/// `waiting_for_price`. Returns whether it was queued (the caller kicks the job after commit).
pub(crate) async fn auto_evaluate_new(
    conn: &mut PgConnection,
    settings: &LlmSettingsRow,
    m: &LlmModelRow,
) -> AppResult<bool> {
    if !settings.auto_evaluate || !m.enabled {
        return Ok(false);
    }
    if m.priced() {
        let q = llm_models::queue_evaluation(
            conn,
            &[m.id],
            settings.evaluation_ceiling_micros,
            EvaluationDepth::Quick,
        )
        .await?;
        Ok(!q.is_empty())
    } else {
        llm_models::set_waiting_for_price(conn, m.id).await?;
        Ok(false)
    }
}

/// Starts the evaluation job after a commit that queued models; a failure is logged (the models
/// stay queued and the next request or job picks them up).
pub(crate) async fn kick(pool: &PgPool) {
    if let Err(e) = llm_models::kick_evaluation(pool).await {
        tracing::warn!(error = %e, "evaluation job not enqueued");
    }
}

fn model_fields(m: &LlmModelRow) -> Map<String, Value> {
    match json!({
        "connector_id": m.connector_id,
        "model_name": m.model_name,
        "display_name": m.display_name,
        "context_tokens": m.context_tokens,
        "supports_tools": m.supports_tools,
        "supports_json_schema": m.supports_json_schema,
        "supports_sampling_params": m.supports_sampling_params,
        "supports_seed": m.supports_seed,
        "price_input": m.prices.input,
        "price_output": m.prices.output,
        "price_cache_read": m.prices.cache_read,
        "price_cache_write": m.prices.cache_write,
        "enabled": m.enabled,
        "weights_digest": m.weights_digest,
        "marked_decision": m.marked_decision,
    }) {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `llm_models.list` — admin; `not_found` for an unknown connector, `[]` for a disabled one
/// (§ 34.29.1: its models leave the list until the provider is enabled again).
pub async fn models_list(
    state: &AppState,
    who: &Authenticated,
    _ctx: &RequestContext,
    p: LlmModelListQuery,
) -> AppResult<Vec<LlmModel>> {
    who.require_admin()?;
    let connector = llm_connectors::get(&state.pool, p.connector_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if !connector.enabled {
        return Ok(Vec::new());
    }
    let rows = llm_models::list_for_connector(&state.pool, p.connector_id).await?;
    model_views(&state.pool, &rows).await
}

fn price_ok(p: Option<i64>) -> bool {
    p.is_none_or(|p| (0..=1_000_000_000_000).contains(&p))
}

fn model_text_ok(s: &str) -> bool {
    validate::label(s, 200)
}

fn digest_ok(s: &str) -> bool {
    (1..=200).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

/// `llm_models.create` — admin.
pub async fn models_create(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: CreateLlmModelRequest,
) -> AppResult<LlmModel> {
    who.require_admin()?;
    let mut v = Validator::new();
    v.check(model_text_ok(&p.model_name), "model_name", "invalid_format")
        .check(
            p.display_name.as_deref().is_none_or(model_text_ok),
            "display_name",
            "invalid_format",
        )
        .check(p.context_tokens > 0, "context_tokens", "out_of_range")
        .check(price_ok(p.price_input), "price_input", "out_of_range")
        .check(price_ok(p.price_output), "price_output", "out_of_range")
        .check(
            price_ok(p.price_cache_read),
            "price_cache_read",
            "out_of_range",
        )
        .check(
            price_ok(p.price_cache_write),
            "price_cache_write",
            "out_of_range",
        )
        .check(
            p.weights_digest.as_deref().is_none_or(digest_ok),
            "weights_digest",
            "invalid_format",
        );
    v.finish()?;
    let connector = llm_connectors::get(&state.pool, p.connector_id)
        .await?
        .ok_or_else(|| AppError::invalid_field("connector_id", "not_found"))?;
    let name = p.model_name.trim().to_owned();
    let listed = setup_repo::provider_models(&state.pool, connector.id)
        .await?
        .into_iter()
        .find(|r| r.model.model_name == name)
        .map(|r| r.model);
    let max_output_tokens = import::output_ceiling(&name, listed.as_ref(), catalogue());
    // § 34.11: without prices, the provider's list, the catalogue or (Ollama) zero.
    let resolved = if p.price_input.is_none() && p.price_output.is_none() {
        import::create_prices(connector.kind, &name, listed.as_ref(), catalogue())
    } else {
        None
    };
    let mut tx = state.pool.begin().await?;
    let mut row = llm_models::insert(
        &mut tx,
        &NewLlmModel {
            connector_id: p.connector_id,
            display_name: p
                .display_name
                .map(|d| d.trim().to_owned())
                .unwrap_or_else(|| name.clone()),
            model_name: name,
            context_tokens: p.context_tokens,
            max_output_tokens,
            supports_tools: p.supports_tools,
            supports_json_schema: p.supports_json_schema,
            supports_sampling_params: p.supports_sampling_params,
            supports_seed: p.supports_seed,
            prices: Prices {
                input: p.price_input,
                output: p.price_output,
                cache_read: p.price_cache_read,
                cache_write: p.price_cache_write,
            },
            enabled: p.enabled,
            weights_digest: p.weights_digest,
        },
    )
    .await?;
    if let Some((prices, source, _)) = resolved {
        llm_models::set_prices(&mut tx, row.id, prices, source).await?;
        row = llm_models::get_conn(&mut tx, row.id, false)
            .await?
            .ok_or_else(AppError::not_found)?;
    }
    let settings = setup_repo::settings(&mut tx).await?;
    let queued = auto_evaluate_new(&mut tx, &settings, &row).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_CREATE)
            .target("llm_model", row.id)
            .summary(json!({ "before": null, "after": model_fields(&row) })),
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
    if queued {
        kick(&state.pool).await;
    }
    let row = llm_models::get(&state.pool, row.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(model_views(&state.pool, std::slice::from_ref(&row))
        .await?
        .remove(0))
}

fn validate_model_patch(p: &UpdateLlmModelRequest) -> AppResult<()> {
    let mut v = Validator::new();
    v.check(
        p.display_name.as_deref().is_none_or(model_text_ok),
        "display_name",
        "invalid_format",
    )
    .check(
        p.context_tokens.is_none_or(|t| t > 0),
        "context_tokens",
        "out_of_range",
    )
    .check(
        price_ok(p.price_input.flatten()),
        "price_input",
        "out_of_range",
    )
    .check(
        price_ok(p.price_output.flatten()),
        "price_output",
        "out_of_range",
    )
    .check(
        price_ok(p.price_cache_read.flatten()),
        "price_cache_read",
        "out_of_range",
    )
    .check(
        price_ok(p.price_cache_write.flatten()),
        "price_cache_write",
        "out_of_range",
    )
    .check(
        p.weights_digest
            .as_ref()
            .and_then(|d| d.as_deref())
            .is_none_or(digest_ok),
        "weights_digest",
        "invalid_format",
    );
    v.finish()
}

/// `llm_models.update` — admin.
pub async fn models_update(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: UpdateLlmModelParams,
) -> AppResult<LlmModel> {
    who.require_admin()?;
    let req = p.patch;
    validate_model_patch(&req)?;
    let current = llm_models::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let connector = llm_connectors::get(&state.pool, current.connector_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    // § 34.14 (corrected 2026-12-21): a marked model is a decision model, called on its
    // provider's decision endpoint; an `anthropic` connector has none. The configured decision
    // model keeps its mark while it has no other source (below).
    if req.marked_decision == Some(true) && connector.kind == LlmConnectorKind::Anthropic {
        return Err(AppError::invalid_field(
            "marked_decision",
            "no_decision_endpoint",
        ));
    }
    let patch = LlmModelPatch {
        display_name: req.display_name.map(|d| d.trim().to_owned()),
        context_tokens: req.context_tokens,
        supports_tools: req.supports_tools,
        supports_json_schema: req.supports_json_schema,
        supports_sampling_params: req.supports_sampling_params,
        supports_seed: req.supports_seed,
        price_input: req.price_input,
        price_output: req.price_output,
        price_cache_read: req.price_cache_read,
        price_cache_write: req.price_cache_write,
        enabled: req.enabled,
        weights_digest: req.weights_digest,
        marked_decision: req.marked_decision,
    };
    let mut tx = state.pool.begin().await?;
    let change = llm_models::update(&mut tx, p.id, &patch).await?;
    if current.marked_decision
        && !change.after.marked_decision
        && plan::decision_source(connector.kind, &change.after).is_none()
        && agent_configs::get_global(&mut tx, AgentGroup::Decision)
            .await?
            .is_some_and(|r| r.primary_model_id == p.id)
    {
        // § 34.14: the reason travels as a field error, like `connector_out` of put back, so
        // the page can say it in words.
        return Err(AppError::Client {
            code: api_types::ErrorCode::Conflict,
            message: "the model is the configured decision model".into(),
            fields: vec![api_types::FieldError {
                field: "marked_decision".into(),
                reason: "in_use_as_decision_model".into(),
            }],
            retry_after_seconds: None,
        });
    }
    // § 34.11: the first full price of a model waiting for it queues its evaluation.
    let mut queued = false;
    // § 34.14: a model that became (or stopped being) a decision model is evaluated again with
    // the task set of its new kind, under the usual rules (price, ceiling, automation).
    let decision_changed = plan::is_decision_model(connector.kind, &change.before)
        != plan::is_decision_model(connector.kind, &change.after);
    if decision_changed {
        let settings = setup_repo::settings(&mut tx).await?;
        queued = !llm_models::reset_evaluation(
            &mut tx,
            &[p.id],
            settings.auto_evaluate,
            settings.evaluation_ceiling_micros,
        )
        .await?
        .is_empty();
    } else if change.before.evaluation.status == EvaluationStatus::WaitingForPrice
        && change.after.priced()
    {
        let settings = setup_repo::settings(&mut tx).await?;
        if settings.auto_evaluate && change.after.enabled {
            queued = !llm_models::queue_evaluation(
                &mut tx,
                &[p.id],
                settings.evaluation_ceiling_micros,
                EvaluationDepth::Quick,
            )
            .await?
            .is_empty();
        } else {
            llm_models::clear_waiting_for_price(&mut tx, p.id).await?;
        }
    }
    let (before, after) = changed(&model_fields(&change.before), &model_fields(&change.after));
    let mut pending = Vec::new();
    if !after.is_empty() {
        audit::record(
            &mut *tx,
            ctx,
            &AuditEvent::new(who.actor(), actions::LLM_MODEL_UPDATE)
                .target("llm_model", p.id)
                .summary(json!({ "before": before, "after": after })),
        )
        .await?;
        pending.push(
            state
                .notify(
                    &mut tx,
                    ev::LLM_MODEL_UPDATED,
                    None,
                    json!({ "connector_id": change.after.connector_id, "model_id": p.id }),
                )
                .await?,
        );
    }
    tx.commit().await?;
    state.emit(pending);
    if queued {
        kick(&state.pool).await;
    }
    let row = llm_models::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    Ok(model_views(&state.pool, std::slice::from_ref(&row))
        .await?
        .remove(0))
}

/// `llm_models.delete` — admin; `conflict` (`used_by_project_override`) while a project override
/// uses it; otherwise it leaves the global assignment (reason `model_deleted`, § 34.29.4) and is
/// deleted, in one transaction.
pub async fn models_delete(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: IdParams,
) -> AppResult<OkResponse> {
    who.require_admin()?;
    let row = llm_models::get(&state.pool, p.id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut tx = state.pool.begin().await?;
    let Some(removed) = llm_models::delete(&mut tx, ctx, p.id, &who.actor()).await? else {
        return Err(AppError::not_found());
    };
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_DELETE)
            .target("llm_model", p.id)
            .summary(json!({
                "before": model_fields(&row),
                "after": null,
                "removed_places": removed.places.len(),
            })),
    )
    .await?;
    let mut pending = removal_events(state, &mut tx, &removed).await?;
    pending.push(
        state
            .notify(
                &mut tx,
                ev::LLM_MODEL_UPDATED,
                None,
                json!({ "connector_id": row.connector_id, "model_id": p.id }),
            )
            .await?,
    );
    tx.commit().await?;
    state.emit(pending);
    Ok(OkResponse::OK)
}

/// Whether the connector talks to OpenRouter (the only price source, § 4.6).
fn is_openrouter(r: &LlmConnectorRow) -> bool {
    url::Url::parse(&r.base_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .is_some_and(|h| h == "openrouter.ai")
}

/// `llm_models.import_prices` — admin. OpenRouter connectors only; enqueues
/// `llm.import_prices`.
pub async fn models_import_prices(
    state: &AppState,
    who: &Authenticated,
    ctx: &RequestContext,
    p: ConnectorIdParams,
) -> AppResult<JobAccepted> {
    who.require_admin()?;
    let row = llm_connectors::get(&state.pool, p.connector_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    if !is_openrouter(&row) {
        return Err(AppError::invalid_field("connector_id", "not_openrouter"));
    }
    let mut tx = state.pool.begin().await?;
    let job_id = enqueue_connector_job(&mut tx, LLM_IMPORT_PRICES, row.id).await?;
    audit::record(
        &mut *tx,
        ctx,
        &AuditEvent::new(who.actor(), actions::LLM_MODEL_IMPORT_PRICES)
            .target("llm_connector", row.id)
            .summary(json!({ "job_id": job_id, "name": row.name })),
    )
    .await?;
    tx.commit().await?;
    Ok(JobAccepted { job_id })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_up_fires_whenever_a_guarded_field_is_sent() {
        let none = UpdateLlmConnectorRequest::default();
        assert!(!update_needs_step_up(&none));
        for p in [
            UpdateLlmConnectorRequest {
                key: Some(None),
                ..Default::default()
            },
            UpdateLlmConnectorRequest {
                key: Some(Some("sk-123456789".into())),
                ..Default::default()
            },
            UpdateLlmConnectorRequest {
                base_url: Some("https://same.example".into()),
                ..Default::default()
            },
            UpdateLlmConnectorRequest {
                kind: Some(LlmConnectorKind::Ollama),
                ..Default::default()
            },
            UpdateLlmConnectorRequest {
                allow_private_network: Some(true),
                ..Default::default()
            },
            // § 34.29.4: disabling empties the provider's places like a delete.
            UpdateLlmConnectorRequest {
                enabled: Some(false),
                ..Default::default()
            },
        ] {
            assert!(update_needs_step_up(&p), "{p:?}");
        }
        let off = UpdateLlmConnectorRequest {
            allow_private_network: Some(false),
            enabled: Some(true),
            name: Some("x".into()),
            ..Default::default()
        };
        assert!(!update_needs_step_up(&off));
    }

    #[test]
    fn keys_and_versions() {
        assert!(valid_key("sk-or-v1-abcdef0123"));
        assert!(!valid_key("short"));
        assert!(!valid_key("has space inside"));
        assert_eq!(key_hint("sk-abcdWXYZ"), "WXYZ");
        assert!(anthropic_version("2023-06-01"));
        assert!(!anthropic_version("2023-6-01"));
    }
}
