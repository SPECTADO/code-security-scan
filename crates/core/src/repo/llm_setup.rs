//! Repository of the LLM settings (`docs/design/stage2.md` § 30, § 34): provider model lists,
//! evaluation (probe) runs and results, assignment proposals and the `llm_settings` singleton
//! (the wizard state went with § 34.15). Tables, grants and constraints are in migrations
//! `20261220000012_llm_setup_and_project_profile.sql` and
//! `20261221000016_model_failover_and_llm_settings.sql`.
//!
//! - `llm_provider_models` is replaced per connector in one transaction by `llm.list_models`
//!   (delete + insert, at most [`MAX_PROVIDER_MODELS`] rows); `llm_connectors.models_list_*` are
//!   set in the same transaction. Everything in a row is what the provider said: untrusted
//!   data, rendered as text only, never placed in a prompt.
//! - Probe results are written with `INSERT ... ON CONFLICT (run_id, model_id, agent_group,
//!   task_id) DO NOTHING`, so a retried job never runs or charges a task twice.
//! - Proposal `content` is `llm_setup_proposal.v2` (`llm_setup::proposal`): enum codes, numbers
//!   and model ids only (§ 34.13); content of the retired v1 is read as legacy.
//! - Spend goes through [`super::llm_spend`].

use std::collections::HashMap;

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{
    AgentGroup, EvaluationDepth, LlmErrorClass, ModelListError, ModelListStatus, ProbeOrigin,
    ProbeOutcome, ProbeRunStatus, ProposalOrigin, ProposalStatus, RankMethod,
};
use crate::error::{self, AppError};
use crate::llm_setup::suitability::DeepRun;
use crate::repo::llm_models::Prices;

/// Most provider models stored per connector (§ 30.3).
pub const MAX_PROVIDER_MODELS: usize = 2000;

fn bad(what: &str, v: &str) -> AppError {
    AppError::Internal(format!("unknown {what} {v:?} in database"))
}

// ---------------------------------------------------------------------------------------------
// Provider model lists (§ 30.3)
// ---------------------------------------------------------------------------------------------

/// One model as a provider's list reported it (sanitised by the listing adapter).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProviderModel {
    pub model_name: String,
    pub display_name: Option<String>,
    pub context_tokens: Option<i32>,
    pub max_output_tokens: Option<i32>,
    pub supports_tools: Option<bool>,
    pub supports_json_schema: Option<bool>,
    pub supports_sampling_params: Option<bool>,
    pub supports_seed: Option<bool>,
    pub prices: Prices,
    pub weights_digest: Option<String>,
    /// Further facts by fixed key (Ollama family, parameter size, quantisation; Gemini
    /// generation methods), at most 4 KB.
    pub extra: Value,
}

/// The key of [`ProviderModel::extra`] that marks a decision model in the provider's listing
/// (OpenRouter's `decisions` output modality, § 34.14); read back by `llm_models` queries
/// (`LlmModelRow::provider_decision`).
pub const DECISION_EXTRA_KEY: &str = "decision";

/// Whether a provider listing entry's `extra` flags a decision model.
pub fn provider_decision(extra: &Value) -> bool {
    extra.get(DECISION_EXTRA_KEY).and_then(Value::as_bool) == Some(true)
}

/// A stored provider model.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderModelRow {
    pub connector_id: Uuid,
    pub model: ProviderModel,
    pub fetched_at: OffsetDateTime,
}

/// The last listing of a connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListStatus {
    pub status: ModelListStatus,
    pub error: Option<ModelListError>,
    pub listed_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct RawProviderModel {
    connector_id: Uuid,
    model_name: String,
    display_name: Option<String>,
    context_tokens: Option<i32>,
    max_output_tokens: Option<i32>,
    supports_tools: Option<bool>,
    supports_json_schema: Option<bool>,
    supports_sampling_params: Option<bool>,
    supports_seed: Option<bool>,
    price_input: Option<i64>,
    price_output: Option<i64>,
    price_cache_read: Option<i64>,
    price_cache_write: Option<i64>,
    weights_digest: Option<String>,
    extra: Value,
    fetched_at: OffsetDateTime,
}

impl From<RawProviderModel> for ProviderModelRow {
    fn from(r: RawProviderModel) -> Self {
        Self {
            connector_id: r.connector_id,
            fetched_at: r.fetched_at,
            model: ProviderModel {
                model_name: r.model_name,
                display_name: r.display_name,
                context_tokens: r.context_tokens,
                max_output_tokens: r.max_output_tokens,
                supports_tools: r.supports_tools,
                supports_json_schema: r.supports_json_schema,
                supports_sampling_params: r.supports_sampling_params,
                supports_seed: r.supports_seed,
                prices: Prices {
                    input: r.price_input,
                    output: r.price_output,
                    cache_read: r.price_cache_read,
                    cache_write: r.price_cache_write,
                },
                weights_digest: r.weights_digest,
                extra: r.extra,
            },
        }
    }
}

/// Worker: replaces the stored list of `connector_id` with `models` (at most
/// [`MAX_PROVIDER_MODELS`]) and marks the listing `ok`, in one transaction. `not_found` when the
/// connector was deleted meanwhile.
pub async fn replace_provider_models(
    conn: &mut PgConnection,
    connector_id: Uuid,
    models: &[ProviderModel],
) -> AppResult<()> {
    let mut tx = conn.begin().await?;
    let n = sqlx::query(
        "UPDATE llm_connectors
            SET models_list_status = 'ok', models_list_error = NULL, models_listed_at = now()
          WHERE id = $1",
    )
    .bind(connector_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::not_found());
    }
    sqlx::query("DELETE FROM llm_provider_models WHERE connector_id = $1")
        .bind(connector_id)
        .execute(&mut *tx)
        .await?;
    for m in models.iter().take(MAX_PROVIDER_MODELS) {
        sqlx::query(
            "INSERT INTO llm_provider_models
                (connector_id, model_name, display_name, context_tokens, max_output_tokens,
                 supports_tools, supports_json_schema, supports_sampling_params, supports_seed,
                 price_input, price_output, price_cache_read, price_cache_write, weights_digest,
                 extra, fetched_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, now())
             ON CONFLICT (connector_id, model_name) DO NOTHING",
        )
        .bind(connector_id)
        .bind(&m.model_name)
        .bind(&m.display_name)
        .bind(m.context_tokens)
        .bind(m.max_output_tokens)
        .bind(m.supports_tools)
        .bind(m.supports_json_schema)
        .bind(m.supports_sampling_params)
        .bind(m.supports_seed)
        .bind(m.prices.input)
        .bind(m.prices.output)
        .bind(m.prices.cache_read)
        .bind(m.prices.cache_write)
        .bind(&m.weights_digest)
        .bind(&m.extra)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Worker: a failed listing keeps the previous list and records the error class (never the
/// provider's message).
pub async fn record_list_failure(
    conn: &mut PgConnection,
    connector_id: Uuid,
    error: ModelListError,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_connectors
            SET models_list_status = 'failed', models_list_error = $2, models_listed_at = now()
          WHERE id = $1",
    )
    .bind(connector_id)
    .bind(error.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

/// The listing status of a connector; `None` for an unknown connector.
pub async fn list_status(pool: &PgPool, connector_id: Uuid) -> AppResult<Option<ListStatus>> {
    let row: Option<(String, Option<String>, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT models_list_status, models_list_error, models_listed_at
           FROM llm_connectors WHERE id = $1",
    )
    .bind(connector_id)
    .fetch_optional(pool)
    .await?;
    row.map(|(s, e, at)| {
        Ok(ListStatus {
            status: ModelListStatus::parse(&s).ok_or_else(|| bad("list status", &s))?,
            error: e
                .map(|e| ModelListError::parse(&e).ok_or_else(|| bad("list error", &e)))
                .transpose()?,
            listed_at: at,
        })
    })
    .transpose()
}

/// The stored list of a connector, by model name.
pub async fn provider_models(
    pool: &PgPool,
    connector_id: Uuid,
) -> AppResult<Vec<ProviderModelRow>> {
    let rows: Vec<RawProviderModel> = sqlx::query_as(
        "SELECT connector_id, model_name, display_name, context_tokens, max_output_tokens,
                supports_tools, supports_json_schema, supports_sampling_params, supports_seed,
                price_input, price_output, price_cache_read, price_cache_write, weights_digest,
                extra, fetched_at
           FROM llm_provider_models WHERE connector_id = $1 ORDER BY model_name",
    )
    .bind(connector_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

// ---------------------------------------------------------------------------------------------
// Probe runs and results (§ 30.7)
// ---------------------------------------------------------------------------------------------

/// A new evaluation (probe) run (`queued`), inserted by the worker's `llm.evaluate` (§ 34.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProbeRun {
    pub model_ids: Vec<Uuid>,
    pub groups: Vec<AgentGroup>,
    pub depth: EvaluationDepth,
    /// Version of the task set of `depth`.
    pub probe_version: i16,
    /// The decision task-set version when `groups` holds `decision` (§ 34.14).
    pub decision_version: Option<i16>,
    pub origin: ProbeOrigin,
    pub cost_ceiling_micros: i64,
    pub requested_by: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRunRow {
    pub id: Uuid,
    pub status: ProbeRunStatus,
    pub origin: ProbeOrigin,
    pub decision_version: Option<i16>,
    pub model_ids: Vec<Uuid>,
    pub groups: Vec<AgentGroup>,
    pub depth: EvaluationDepth,
    pub probe_version: i16,
    pub cost_ceiling_micros: i64,
    pub cost_spent_micros: i64,
    pub cost_reserved_micros: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_incomplete: bool,
    pub partial_reasons: Vec<String>,
    pub error: Option<String>,
    pub cancel_requested_at: Option<OffsetDateTime>,
    pub requested_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

const RUN_COLUMNS: &str =
    "id, status, origin, decision_version, model_ids, groups, depth, probe_version,
    cost_ceiling_micros,
    cost_spent_micros, cost_reserved_micros, tokens_in, tokens_out, cost_incomplete,
    partial_reasons, error, cancel_requested_at, requested_by, created_at, started_at,
    finished_at";

#[derive(FromRow)]
struct RawRun {
    id: Uuid,
    status: String,
    origin: String,
    decision_version: Option<i16>,
    model_ids: Vec<Uuid>,
    groups: Vec<String>,
    depth: String,
    probe_version: i16,
    cost_ceiling_micros: i64,
    cost_spent_micros: i64,
    cost_reserved_micros: i64,
    tokens_in: i64,
    tokens_out: i64,
    cost_incomplete: bool,
    partial_reasons: Vec<String>,
    error: Option<String>,
    cancel_requested_at: Option<OffsetDateTime>,
    requested_by: Option<Uuid>,
    created_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
}

fn groups_of(v: &[String]) -> AppResult<Vec<AgentGroup>> {
    v.iter()
        .map(|g| AgentGroup::parse(g).ok_or_else(|| bad("agent group", g)))
        .collect()
}

impl TryFrom<RawRun> for ProbeRunRow {
    type Error = AppError;
    fn try_from(r: RawRun) -> AppResult<Self> {
        Ok(Self {
            id: r.id,
            status: ProbeRunStatus::parse(&r.status)
                .ok_or_else(|| bad("probe status", &r.status))?,
            origin: ProbeOrigin::parse(&r.origin).ok_or_else(|| bad("probe origin", &r.origin))?,
            decision_version: r.decision_version,
            model_ids: r.model_ids,
            groups: groups_of(&r.groups)?,
            depth: EvaluationDepth::parse(&r.depth).ok_or_else(|| bad("depth", &r.depth))?,
            probe_version: r.probe_version,
            cost_ceiling_micros: r.cost_ceiling_micros,
            cost_spent_micros: r.cost_spent_micros,
            cost_reserved_micros: r.cost_reserved_micros,
            tokens_in: r.tokens_in,
            tokens_out: r.tokens_out,
            cost_incomplete: r.cost_incomplete,
            partial_reasons: r.partial_reasons,
            error: r.error,
            cancel_requested_at: r.cancel_requested_at,
            requested_by: r.requested_by,
            created_at: r.created_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
        })
    }
}

fn group_strings(groups: &[AgentGroup]) -> Vec<String> {
    groups.iter().map(|g| g.as_str().to_owned()).collect()
}

/// Worker: inserts a queued run; `conflict` while another run is queued or running (the index
/// `llm_probe_runs_one_active_uq`: one evaluation at a time instance-wide, § 34.12).
pub async fn insert_probe_run(
    conn: &mut PgConnection,
    new: &NewProbeRun,
) -> AppResult<ProbeRunRow> {
    let sql = format!(
        "INSERT INTO llm_probe_runs (model_ids, groups, probe_version, cost_ceiling_micros,
                                     requested_by, origin, decision_version, depth)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {RUN_COLUMNS}"
    );
    let row: RawRun = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&new.model_ids)
        .bind(group_strings(&new.groups))
        .bind(new.probe_version)
        .bind(new.cost_ceiling_micros)
        .bind(new.requested_by)
        .bind(new.origin.as_str())
        .bind(new.decision_version)
        .bind(new.depth.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            if error::is_unique_violation(&e, None) {
                AppError::conflict("another probe run is queued or running")
            } else {
                AppError::Database(e)
            }
        })?;
    row.try_into()
}

pub async fn get_probe_run(pool: &PgPool, id: Uuid) -> AppResult<Option<ProbeRunRow>> {
    let sql = format!("SELECT {RUN_COLUMNS} FROM llm_probe_runs WHERE id = $1");
    let row: Option<RawRun> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// API: asks a queued or running run to stop; `None` when the run is unknown. A finished run is
/// returned unchanged.
pub async fn request_probe_cancel(
    conn: &mut PgConnection,
    id: Uuid,
    by: Uuid,
) -> AppResult<Option<ProbeRunRow>> {
    sqlx::query(
        "UPDATE llm_probe_runs SET cancel_requested_at = now(), cancel_requested_by = $2
          WHERE id = $1 AND status IN ('queued', 'running') AND cancel_requested_at IS NULL",
    )
    .bind(id)
    .bind(by)
    .execute(&mut *conn)
    .await?;
    let sql = format!("SELECT {RUN_COLUMNS} FROM llm_probe_runs WHERE id = $1");
    let row: Option<RawRun> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Worker: `queued` -> `running` (a retried attempt finds it `running`). Returns the run when it
/// should be worked on, `None` when it is finished or gone.
pub async fn start_probe_run(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ProbeRunRow>> {
    let sql = format!(
        "UPDATE llm_probe_runs
            SET status = 'running', started_at = coalesce(started_at, now())
          WHERE id = $1 AND status IN ('queued', 'running')
         RETURNING {RUN_COLUMNS}"
    );
    let row: Option<RawRun> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Worker: whether a cancel was requested.
pub async fn probe_cancel_requested(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT cancel_requested_at IS NOT NULL FROM llm_probe_runs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    .unwrap_or(true))
}

/// Worker: the final status of a running run.
pub async fn finish_probe_run(
    conn: &mut PgConnection,
    id: Uuid,
    status: ProbeRunStatus,
    partial_reasons: &[&str],
    error: Option<&str>,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_probe_runs
            SET status = $2, partial_reasons = $3, error = $4, finished_at = now(),
                cost_reserved_micros = 0
          WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(partial_reasons)
    .bind(error.map(|e| e.chars().take(500).collect::<String>()))
    .execute(conn)
    .await?;
    Ok(())
}

/// One probe task result (§ 30.7): booleans and numbers only, never model text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResultRow {
    pub run_id: Uuid,
    pub model_id: Uuid,
    pub agent_group: AgentGroup,
    pub task_id: String,
    pub outcome: ProbeOutcome,
    pub score: i16,
    /// `not_run` only (and always there, DB constraint `llm_probe_results_not_run_class`): why
    /// the call produced no model answer (§ 33.5).
    pub error_class: Option<LlmErrorClass>,
    pub latency_ms: Option<i32>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cost_micros: i64,
    /// `(check name, passed)` in a fixed order.
    pub checks: Vec<(String, bool)>,
    pub created_at: OffsetDateTime,
}

#[derive(FromRow)]
struct RawResult {
    run_id: Uuid,
    model_id: Uuid,
    agent_group: String,
    task_id: String,
    outcome: String,
    score: i16,
    error_class: Option<String>,
    latency_ms: Option<i32>,
    input_tokens: Option<i64>,
    output_tokens: Option<i64>,
    cost_micros: i64,
    checks: Value,
    created_at: OffsetDateTime,
}

impl TryFrom<RawResult> for ProbeResultRow {
    type Error = AppError;
    fn try_from(r: RawResult) -> AppResult<Self> {
        let mut checks: Vec<(String, bool)> = r
            .checks
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), v.as_bool().unwrap_or(false)))
                    .collect()
            })
            .unwrap_or_default();
        checks.sort();
        Ok(Self {
            run_id: r.run_id,
            model_id: r.model_id,
            agent_group: AgentGroup::parse(&r.agent_group)
                .ok_or_else(|| bad("agent group", &r.agent_group))?,
            task_id: r.task_id,
            outcome: ProbeOutcome::parse(&r.outcome)
                .ok_or_else(|| bad("probe outcome", &r.outcome))?,
            score: r.score,
            error_class: r
                .error_class
                .as_deref()
                .map(|c| LlmErrorClass::parse(c).ok_or_else(|| bad("error class", c)))
                .transpose()?,
            latency_ms: r.latency_ms,
            input_tokens: r.input_tokens,
            output_tokens: r.output_tokens,
            cost_micros: r.cost_micros,
            checks,
            created_at: r.created_at,
        })
    }
}

const RESULT_COLUMNS: &str = "r.run_id, r.model_id, r.agent_group, r.task_id, r.outcome, r.score,
    r.error_class, r.latency_ms, r.input_tokens, r.output_tokens, r.cost_micros, r.checks, r.created_at";

/// Worker: stores one result unless the task already has one (retry). Returns whether it was
/// inserted.
pub async fn insert_probe_result(conn: &mut PgConnection, r: &ProbeResultRow) -> AppResult<bool> {
    let checks: serde_json::Map<String, Value> = r
        .checks
        .iter()
        .map(|(k, v)| (k.clone(), Value::Bool(*v)))
        .collect();
    let n = sqlx::query(
        "INSERT INTO llm_probe_results
            (run_id, model_id, agent_group, task_id, outcome, score, latency_ms, input_tokens,
             output_tokens, cost_micros, checks, error_class)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (run_id, model_id, agent_group, task_id) DO NOTHING",
    )
    .bind(r.run_id)
    .bind(r.model_id)
    .bind(r.agent_group.as_str())
    .bind(&r.task_id)
    .bind(r.outcome.as_str())
    .bind(if r.outcome == ProbeOutcome::NotRun {
        0
    } else {
        r.score.clamp(0, 100)
    })
    .bind(r.latency_ms)
    .bind(r.input_tokens)
    .bind(r.output_tokens)
    .bind(r.cost_micros.max(0))
    .bind(Value::Object(checks))
    .bind(r.error_class.map(LlmErrorClass::as_str))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Every result of a run.
pub async fn probe_results(pool: &PgPool, run_id: Uuid) -> AppResult<Vec<ProbeResultRow>> {
    let sql = format!(
        "SELECT {RESULT_COLUMNS} FROM llm_probe_results r WHERE r.run_id = $1
          ORDER BY r.model_id, r.agent_group, r.task_id"
    );
    let rows: Vec<RawResult> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(run_id)
        .fetch_all(pool)
        .await?;
    rows.into_iter().map(TryInto::try_into).collect()
}

/// One classified failed call of a probe run (§ 33.5): what `ProbeModelSummary` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCallFailure {
    pub model_id: Uuid,
    pub error_class: LlmErrorClass,
    pub http_status: Option<i16>,
    pub error_message: Option<String>,
}

/// Per model of a probe run: the first classified failed call that was a hard refusal, else the
/// latest classified failed call (`llm_calls` of purpose `probe` with this `run_id`).
pub async fn probe_call_failures(pool: &PgPool, run_id: Uuid) -> AppResult<Vec<ProbeCallFailure>> {
    let rows: Vec<(Uuid, String, Option<i16>, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT ON (model_id) model_id, error_class, http_status, error_message
           FROM llm_calls
          WHERE purpose = 'probe' AND run_id = $1 AND error_class IS NOT NULL
            AND model_id IS NOT NULL
          ORDER BY model_id,
                   (error_class IN ('insufficient_credit', 'auth', 'model_not_found')) DESC,
                   CASE WHEN error_class IN ('insufficient_credit', 'auth', 'model_not_found')
                        THEN id ELSE -id END",
    )
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(model_id, class, http_status, error_message)| {
            Ok(ProbeCallFailure {
                model_id,
                error_class: LlmErrorClass::parse(&class)
                    .ok_or_else(|| bad("error class", &class))?,
                http_status,
                error_message,
            })
        })
        .collect()
}

/// The results of the latest run that probed each (model, group) pair, for `model_ids` (empty =
/// every model); with `run_id` only that run's results.
pub async fn latest_results(
    pool: &PgPool,
    model_ids: &[Uuid],
    run_id: Option<Uuid>,
) -> AppResult<Vec<ProbeResultRow>> {
    if let Some(run) = run_id {
        let mut rows = probe_results(pool, run).await?;
        if !model_ids.is_empty() {
            rows.retain(|r| model_ids.contains(&r.model_id));
        }
        return Ok(rows);
    }
    let sql = format!(
        "WITH latest AS (
            SELECT DISTINCT ON (r.model_id, r.agent_group) r.model_id, r.agent_group, r.run_id
              FROM llm_probe_results r JOIN llm_probe_runs p ON p.id = r.run_id
             WHERE (cardinality($1::uuid[]) = 0 OR r.model_id = ANY ($1))
               AND p.depth = 'quick'
             ORDER BY r.model_id, r.agent_group, p.created_at DESC, p.id
         )
         SELECT {RESULT_COLUMNS} FROM llm_probe_results r
           JOIN latest l ON l.model_id = r.model_id AND l.agent_group = r.agent_group
                        AND l.run_id = r.run_id
          ORDER BY r.model_id, r.agent_group, r.task_id"
    );
    let rows: Vec<RawResult> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(model_ids)
        .fetch_all(pool)
        .await?;
    rows.into_iter().map(TryInto::try_into).collect()
}

/// Thorough runs kept in view per model: enough to find an older score behind failed repeats.
const DEEP_RUNS_PER_MODEL: i64 = 5;

/// The finished thorough runs of `model_ids` with their results, newest first (§ 38).
pub async fn deep_runs(
    pool: &PgPool,
    model_ids: &[Uuid],
) -> AppResult<HashMap<Uuid, Vec<(DeepRun, Vec<ProbeResultRow>)>>> {
    let runs: Vec<(Uuid, Uuid, i16, OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT model_id, id, probe_version, finished_at, cancelled FROM (
             SELECT m.model_id, p.id, p.probe_version, p.finished_at,
                    p.status = 'cancelled' AS cancelled,
                    row_number() OVER (PARTITION BY m.model_id
                                       ORDER BY p.finished_at DESC, p.id) AS n
               FROM llm_probe_runs p CROSS JOIN LATERAL unnest(p.model_ids) AS m (model_id)
              WHERE p.depth = 'deep' AND p.finished_at IS NOT NULL
                AND m.model_id = ANY ($1)) t
          WHERE n <= $2
          ORDER BY model_id, n",
    )
    .bind(model_ids)
    .bind(DEEP_RUNS_PER_MODEL)
    .fetch_all(pool)
    .await?;
    if runs.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<Uuid> = runs.iter().map(|r| r.1).collect();
    let sql = format!("SELECT {RESULT_COLUMNS} FROM llm_probe_results r WHERE r.run_id = ANY ($1)");
    let raw: Vec<RawResult> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&ids)
        .fetch_all(pool)
        .await?;
    let mut rows: HashMap<(Uuid, Uuid), Vec<ProbeResultRow>> = HashMap::new();
    for r in raw {
        let r: ProbeResultRow = r.try_into()?;
        rows.entry((r.model_id, r.run_id)).or_default().push(r);
    }
    let mut out: HashMap<Uuid, Vec<(DeepRun, Vec<ProbeResultRow>)>> = HashMap::new();
    for (model, run_id, version, finished_at, cancelled) in runs {
        out.entry(model).or_default().push((
            DeepRun {
                run_id,
                version,
                finished_at,
                cancelled,
            },
            rows.remove(&(model, run_id)).unwrap_or_default(),
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Proposals (§ 30.10, § 34.13)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProposal {
    pub origin: ProposalOrigin,
    pub method: RankMethod,
    pub referee_model_id: Option<Uuid>,
    pub probe_run_id: Option<Uuid>,
    pub groups: Vec<AgentGroup>,
    pub rank_rule_version: i16,
    pub catalogue_version: String,
    pub cost_ceiling_micros: i64,
    pub requested_by: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProposalRow {
    pub id: Uuid,
    pub status: ProposalStatus,
    pub origin: ProposalOrigin,
    pub better_groups: Vec<AgentGroup>,
    pub method: RankMethod,
    pub method_applied: Option<RankMethod>,
    pub referee_model_id: Option<Uuid>,
    pub probe_run_id: Option<Uuid>,
    pub groups: Vec<AgentGroup>,
    pub rank_rule_version: i16,
    pub catalogue_version: String,
    pub content: Option<Value>,
    pub cost_ceiling_micros: i64,
    pub cost_spent_micros: i64,
    pub error: Option<String>,
    pub requested_by: Option<Uuid>,
    pub applied_by: Option<Uuid>,
    pub applied_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

const PROPOSAL_COLUMNS: &str = "id, status, origin, better_groups, method, method_applied,
    referee_model_id,
    probe_run_id, groups, rank_rule_version, catalogue_version, content, cost_ceiling_micros,
    cost_spent_micros, error, requested_by, applied_by, applied_at, created_at, finished_at";

#[derive(FromRow)]
struct RawProposal {
    id: Uuid,
    status: String,
    origin: String,
    better_groups: Vec<String>,
    method: String,
    method_applied: Option<String>,
    referee_model_id: Option<Uuid>,
    probe_run_id: Option<Uuid>,
    groups: Vec<String>,
    rank_rule_version: i16,
    catalogue_version: String,
    content: Option<Value>,
    cost_ceiling_micros: i64,
    cost_spent_micros: i64,
    error: Option<String>,
    requested_by: Option<Uuid>,
    applied_by: Option<Uuid>,
    applied_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
}

impl TryFrom<RawProposal> for ProposalRow {
    type Error = AppError;
    fn try_from(r: RawProposal) -> AppResult<Self> {
        let method = |s: &str| RankMethod::parse(s).ok_or_else(|| bad("rank method", s));
        Ok(Self {
            id: r.id,
            status: ProposalStatus::parse(&r.status)
                .ok_or_else(|| bad("proposal status", &r.status))?,
            origin: ProposalOrigin::parse(&r.origin)
                .ok_or_else(|| bad("proposal origin", &r.origin))?,
            better_groups: groups_of(&r.better_groups)?,
            method: method(&r.method)?,
            method_applied: r.method_applied.as_deref().map(method).transpose()?,
            referee_model_id: r.referee_model_id,
            probe_run_id: r.probe_run_id,
            groups: groups_of(&r.groups)?,
            rank_rule_version: r.rank_rule_version,
            catalogue_version: r.catalogue_version,
            content: r.content,
            cost_ceiling_micros: r.cost_ceiling_micros,
            cost_spent_micros: r.cost_spent_micros,
            error: r.error,
            requested_by: r.requested_by,
            applied_by: r.applied_by,
            applied_at: r.applied_at,
            created_at: r.created_at,
            finished_at: r.finished_at,
        })
    }
}

/// API: inserts a queued proposal; `conflict` while another is queued or running.
pub async fn insert_proposal(conn: &mut PgConnection, new: &NewProposal) -> AppResult<ProposalRow> {
    let sql = format!(
        "INSERT INTO llm_setup_proposals (method, referee_model_id, probe_run_id, groups,
             rank_rule_version, catalogue_version, cost_ceiling_micros, requested_by, origin)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {PROPOSAL_COLUMNS}"
    );
    let row: RawProposal = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(new.method.as_str())
        .bind(new.referee_model_id)
        .bind(new.probe_run_id)
        .bind(group_strings(&new.groups))
        .bind(new.rank_rule_version)
        .bind(&new.catalogue_version)
        .bind(new.cost_ceiling_micros)
        .bind(new.requested_by)
        .bind(new.origin.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            if error::is_unique_violation(&e, None) {
                AppError::conflict("another proposal is queued or running")
            } else if error::is_foreign_key_violation(&e) {
                AppError::invalid_field("probe_run_id", "not_found")
            } else {
                AppError::Database(e)
            }
        })?;
    row.try_into()
}

pub async fn get_proposal(pool: &PgPool, id: Uuid) -> AppResult<Option<ProposalRow>> {
    let sql = format!("SELECT {PROPOSAL_COLUMNS} FROM llm_setup_proposals WHERE id = $1");
    let row: Option<RawProposal> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Worker: `queued` -> `running`; `None` when the proposal is finished or gone.
pub async fn start_proposal(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ProposalRow>> {
    let sql = format!(
        "UPDATE llm_setup_proposals SET status = 'running'
          WHERE id = $1 AND status IN ('queued', 'running') RETURNING {PROPOSAL_COLUMNS}"
    );
    let row: Option<RawProposal> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Worker: stores the content, sets `ready` and marks older `ready` proposals `superseded`, in
/// one transaction.
pub async fn finish_proposal_ready(
    conn: &mut PgConnection,
    id: Uuid,
    content: &Value,
    method_applied: RankMethod,
) -> AppResult<()> {
    let mut tx = conn.begin().await?;
    sqlx::query(
        "UPDATE llm_setup_proposals
            SET status = 'ready', content = $2, method_applied = $3, finished_at = now(),
                cost_reserved_micros = 0
          WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(content)
    .bind(method_applied.as_str())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE llm_setup_proposals SET status = 'superseded'
          WHERE status = 'ready' AND id <> $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Worker: a proposal that could not be built (short error class).
pub async fn finish_proposal_failed(
    conn: &mut PgConnection,
    id: Uuid,
    error: &str,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_setup_proposals
            SET status = 'failed', error = $2, finished_at = now(), cost_reserved_micros = 0
          WHERE id = $1 AND status IN ('queued', 'running')",
    )
    .bind(id)
    .bind(error.chars().take(500).collect::<String>())
    .execute(conn)
    .await?;
    Ok(())
}

/// API: `ready` -> `applied`; `false` when the proposal is not `ready` (any more).
pub async fn mark_applied(conn: &mut PgConnection, id: Uuid, by: Uuid) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_setup_proposals SET status = 'applied', applied_by = $2, applied_at = now()
          WHERE id = $1 AND status = 'ready'",
    )
    .bind(id)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// API: `ready` -> `cancelled` (the admin discarded the proposal for good, § 34.13); `false`
/// when the proposal is not `ready` (any more).
pub async fn mark_discarded(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_setup_proposals SET status = 'cancelled'
          WHERE id = $1 AND status = 'ready'",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Whether an automatic proposal with exactly this content was discarded and nothing was applied
/// since: the worker does not write the same proposal again until its inputs change.
pub async fn auto_proposal_discarded(conn: &mut PgConnection, content: &Value) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM llm_setup_proposals
          WHERE status = 'cancelled' AND origin = 'auto' AND content = $1
            AND created_at > coalesce((SELECT max(applied_at) FROM llm_setup_proposals),
                                      '-infinity'::timestamptz))",
    )
    .bind(content)
    .fetch_one(conn)
    .await?)
}

/// The newest proposal (`llm_assignment.get` without an id).
pub async fn newest_proposal(pool: &PgPool) -> AppResult<Option<ProposalRow>> {
    let sql = format!(
        "SELECT {PROPOSAL_COLUMNS} FROM llm_setup_proposals ORDER BY created_at DESC, id LIMIT 1"
    );
    let row: Option<RawProposal> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_optional(pool)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Whether an admin's proposal is queued or running (an auto proposal waits for it, § 34.13).
pub async fn proposal_active(conn: &mut PgConnection) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM llm_setup_proposals WHERE status IN ('queued', 'running'))",
    )
    .fetch_one(conn)
    .await?)
}

/// Worker: a rule-only proposal computed after the evaluation queue drained (§ 34.13), inserted
/// `ready` with its content and `better_groups`; older `ready` proposals become `superseded`.
pub async fn insert_auto_proposal(
    conn: &mut PgConnection,
    groups: &[AgentGroup],
    content: &Value,
    better_groups: &[AgentGroup],
    rank_rule_version: i16,
    catalogue_version: &str,
) -> AppResult<ProposalRow> {
    let mut tx = conn.begin().await?;
    let sql = format!(
        "INSERT INTO llm_setup_proposals (status, origin, method, method_applied, groups,
             rank_rule_version, catalogue_version, content, better_groups, finished_at)
         VALUES ('ready', 'auto', 'rule', 'rule', $1, $2, $3, $4, $5, now())
         RETURNING {PROPOSAL_COLUMNS}"
    );
    let row: RawProposal = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(group_strings(groups))
        .bind(rank_rule_version)
        .bind(catalogue_version)
        .bind(content)
        .bind(group_strings(better_groups))
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE llm_setup_proposals SET status = 'superseded'
          WHERE status = 'ready' AND id <> $1",
    )
    .bind(row.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    row.try_into()
}

/// When a proposal was last applied (`better_proposal_id` must be newer, § 34.13).
pub async fn last_applied_at(pool: &PgPool) -> AppResult<Option<OffsetDateTime>> {
    Ok(
        sqlx::query_scalar("SELECT max(applied_at) FROM llm_setup_proposals")
            .fetch_one(pool)
            .await?,
    )
}

/// The newest `ready` proposal with groups flagged `better`, created after the last apply.
pub async fn better_proposal_id(pool: &PgPool) -> AppResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM llm_setup_proposals p
          WHERE status = 'ready' AND cardinality(better_groups) > 0
            AND created_at > coalesce((SELECT max(applied_at) FROM llm_setup_proposals),
                                      '-infinity'::timestamptz)
          ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?)
}

// ---------------------------------------------------------------------------------------------
// Evaluation settings (`llm_settings`, § 34.12)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmSettingsRow {
    pub auto_evaluate: bool,
    pub evaluation_ceiling_micros: i64,
    pub updated_by: Option<Uuid>,
    pub updated_at: OffsetDateTime,
}

/// The singleton (the migration inserts it).
pub async fn settings(conn: &mut PgConnection) -> AppResult<LlmSettingsRow> {
    let (auto_evaluate, evaluation_ceiling_micros, updated_by, updated_at): (
        bool,
        i64,
        Option<Uuid>,
        OffsetDateTime,
    ) = sqlx::query_as(
        "SELECT auto_evaluate, evaluation_ceiling_micros, updated_by, updated_at
           FROM llm_settings WHERE id = 1",
    )
    .fetch_one(conn)
    .await?;
    Ok(LlmSettingsRow {
        auto_evaluate,
        evaluation_ceiling_micros,
        updated_by,
        updated_at,
    })
}

/// API: PATCH of the singleton; returns before and after (row locked).
pub async fn update_settings(
    conn: &mut PgConnection,
    auto_evaluate: Option<bool>,
    ceiling: Option<i64>,
    by: Uuid,
) -> AppResult<(LlmSettingsRow, LlmSettingsRow)> {
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT 1 FROM llm_settings WHERE id = 1 FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let before = settings(&mut tx).await?;
    sqlx::query(
        "UPDATE llm_settings
            SET auto_evaluate = coalesce($1, auto_evaluate),
                evaluation_ceiling_micros = coalesce($2, evaluation_ceiling_micros),
                updated_by = $3
          WHERE id = 1",
    )
    .bind(auto_evaluate)
    .bind(ceiling)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    let after = settings(&mut tx).await?;
    tx.commit().await?;
    Ok((before, after))
}

/// Spent by evaluation runs created in the last 30 days, micro-USD.
pub async fn evaluation_spent_30d(pool: &PgPool) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(sum(cost_spent_micros), 0)::bigint FROM llm_probe_runs
          WHERE created_at > now() - interval '30 days'",
    )
    .fetch_one(pool)
    .await?)
}

/// The active (queued or running) probe run, if any.
pub async fn active_probe_run(conn: &mut PgConnection) -> AppResult<Option<ProbeRunRow>> {
    let sql = format!(
        "SELECT {RUN_COLUMNS} FROM llm_probe_runs WHERE status IN ('queued', 'running') LIMIT 1"
    );
    let row: Option<RawRun> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_optional(conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}
