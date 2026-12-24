//! `llm_models` (WP2; `docs/design/stage2.md` § 3.2, § 4.6, § 34.12). Prices are micro-USD per
//! million tokens; `NULL` = unknown (unusable while a cost ceiling applies). Each model carries
//! its evaluation state (§ 34.12: the queue of `llm.evaluate` lives on this table) and the
//! admin's decision-model mark (§ 34.14).

use std::collections::{HashMap, HashSet};

use sqlx::{Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{
    EvaluationDepth, EvaluationReason, EvaluationStatus, LlmErrorClass, Micros, ModelTier,
    ParamSource, ParamSources, PriceSource, TierSource,
};
use crate::error::{self, AppError};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Prices {
    pub input: Option<Micros>,
    pub output: Option<Micros>,
    pub cache_read: Option<Micros>,
    pub cache_write: Option<Micros>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LlmModelRow {
    pub id: Uuid,
    pub connector_id: Uuid,
    pub model_name: String,
    pub display_name: String,
    pub context_tokens: i32,
    pub max_output_tokens: Option<i32>,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    pub supports_sampling_params: bool,
    pub supports_seed: bool,
    pub prices: Prices,
    pub price_source: PriceSource,
    pub price_updated_at: Option<OffsetDateTime>,
    /// Catalogue prices only (§ 30.4).
    pub price_as_of: Option<time::Date>,
    pub param_sources: ParamSources,
    pub catalogue: Option<CatalogueRef>,
    pub family: Option<String>,
    pub tier: Option<(ModelTier, TierSource)>,
    pub enabled: bool,
    pub weights_digest: Option<String>,
    /// The admin marked the model as a decision model (§ 34.14).
    pub marked_decision: bool,
    /// The connector's stored provider listing flags this model as a decision model (OpenRouter's
    /// `decisions` output modality, `llm_provider_models.extra.decision`), read at query time so
    /// a later listing is seen without an import (§ 34.14).
    pub provider_decision: bool,
    pub evaluation: EvaluationRow,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// The stored evaluation columns of a model (§ 34.12). `status` is never `outdated` (computed on
/// read, `llm_setup::evaluation::view`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationRow {
    pub status: EvaluationStatus,
    pub reason: Option<EvaluationReason>,
    pub error_class: Option<LlmErrorClass>,
    pub requested_at: Option<OffsetDateTime>,
    pub ceiling_micros: Option<i64>,
    pub run_id: Option<Uuid>,
    pub version: Option<i16>,
    pub decision_version: Option<i16>,
    /// What the queued or running evaluation is for (§ 38); `quick` otherwise.
    pub depth: EvaluationDepth,
    pub evaluated_at: Option<OffsetDateTime>,
}

impl Default for EvaluationRow {
    fn default() -> Self {
        Self {
            status: EvaluationStatus::NotStarted,
            reason: None,
            error_class: None,
            requested_at: None,
            ceiling_micros: None,
            run_id: None,
            version: None,
            decision_version: None,
            depth: EvaluationDepth::Quick,
            evaluated_at: None,
        }
    }
}

impl LlmModelRow {
    /// Input and output prices known (0 counts as priced).
    pub fn priced(&self) -> bool {
        self.prices.input.is_some() && self.prices.output.is_some()
    }
}

/// The catalogue entry a model was matched to and the catalogue version (§ 30.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogueRef {
    pub entry: String,
    pub version: String,
}

/// What `llm_models.import` adds to a [`NewLlmModel`] (§ 30.4): where each value came from and
/// the catalogue facts. Written by [`insert_imported`].
#[derive(Debug, Clone, PartialEq)]
pub struct ImportFacts {
    pub price_source: PriceSource,
    pub price_as_of: Option<time::Date>,
    pub param_sources: ParamSources,
    pub catalogue: Option<CatalogueRef>,
    pub family: Option<String>,
    pub tier: Option<(ModelTier, TierSource)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewLlmModel {
    pub connector_id: Uuid,
    pub model_name: String,
    pub display_name: String,
    pub context_tokens: i32,
    pub max_output_tokens: Option<i32>,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    pub supports_sampling_params: bool,
    pub supports_seed: bool,
    pub prices: Prices,
    pub enabled: bool,
    pub weights_digest: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LlmModelPatch {
    pub display_name: Option<String>,
    pub context_tokens: Option<i32>,
    pub supports_tools: Option<bool>,
    pub supports_json_schema: Option<bool>,
    pub supports_sampling_params: Option<bool>,
    pub supports_seed: Option<bool>,
    pub price_input: Option<Option<Micros>>,
    pub price_output: Option<Option<Micros>>,
    pub price_cache_read: Option<Option<Micros>>,
    pub price_cache_write: Option<Option<Micros>>,
    pub enabled: Option<bool>,
    pub weights_digest: Option<Option<String>>,
    pub marked_decision: Option<bool>,
}

const COLUMNS: &str = "id, connector_id, model_name, display_name, context_tokens,
    max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params,
    supports_seed, price_input, price_output, price_cache_read, price_cache_write, price_source,
    price_updated_at, price_as_of, param_sources, catalogue_entry, catalogue_version, family, tier,
    tier_source, enabled, weights_digest, marked_decision, evaluation_status, evaluation_reason,
    evaluation_error_class, evaluation_requested_at, evaluation_ceiling_micros, evaluation_run_id,
    evaluation_version, evaluation_decision_version, evaluation_depth, evaluated_at, created_at, updated_at,
    EXISTS (SELECT 1 FROM llm_provider_models p
             WHERE p.connector_id = llm_models.connector_id
               AND p.model_name = llm_models.model_name
               AND p.extra @> '{\"decision\": true}'::jsonb) AS provider_decision";

#[derive(FromRow)]
struct RawRow {
    id: Uuid,
    connector_id: Uuid,
    model_name: String,
    display_name: String,
    context_tokens: i32,
    max_output_tokens: Option<i32>,
    supports_tools: bool,
    supports_json_schema: bool,
    supports_sampling_params: bool,
    supports_seed: bool,
    price_input: Option<i64>,
    price_output: Option<i64>,
    price_cache_read: Option<i64>,
    price_cache_write: Option<i64>,
    price_source: String,
    price_updated_at: Option<OffsetDateTime>,
    price_as_of: Option<time::Date>,
    param_sources: serde_json::Value,
    catalogue_entry: Option<String>,
    catalogue_version: Option<String>,
    family: Option<String>,
    tier: Option<String>,
    tier_source: Option<String>,
    enabled: bool,
    weights_digest: Option<String>,
    marked_decision: bool,
    evaluation_status: String,
    evaluation_reason: Option<String>,
    evaluation_error_class: Option<String>,
    evaluation_requested_at: Option<OffsetDateTime>,
    evaluation_ceiling_micros: Option<i64>,
    evaluation_run_id: Option<Uuid>,
    evaluation_version: Option<i16>,
    evaluation_decision_version: Option<i16>,
    evaluation_depth: String,
    evaluated_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    provider_decision: bool,
}

fn unknown(what: &str, v: &str) -> AppError {
    AppError::Internal(format!("unknown {what} {v:?} in database"))
}

impl TryFrom<RawRow> for LlmModelRow {
    type Error = AppError;

    fn try_from(r: RawRow) -> AppResult<Self> {
        let price_source = PriceSource::parse(&r.price_source).ok_or_else(|| {
            AppError::Internal(format!(
                "unknown price source {:?} in database",
                r.price_source
            ))
        })?;
        let tier = match (r.tier.as_deref(), r.tier_source.as_deref()) {
            (Some(t), Some(s)) => Some((
                ModelTier::parse(t)
                    .ok_or_else(|| AppError::Internal(format!("unknown tier {t:?} in database")))?,
                TierSource::parse(s).ok_or_else(|| {
                    AppError::Internal(format!("unknown tier source {s:?} in database"))
                })?,
            )),
            _ => None,
        };
        // Absent keys read as `manual` (rows created before § 30 have `{}`).
        let param_sources: ParamSources = serde_json::from_value(r.param_sources)
            .map_err(|e| AppError::Internal(format!("malformed param_sources in database: {e}")))?;
        let catalogue = match (r.catalogue_entry, r.catalogue_version) {
            (Some(entry), Some(version)) => Some(CatalogueRef { entry, version }),
            _ => None,
        };
        let evaluation = EvaluationRow {
            status: EvaluationStatus::parse(&r.evaluation_status)
                .filter(|s| EvaluationStatus::STORED.contains(s))
                .ok_or_else(|| unknown("evaluation status", &r.evaluation_status))?,
            reason: r
                .evaluation_reason
                .as_deref()
                .map(|v| EvaluationReason::parse(v).ok_or_else(|| unknown("evaluation reason", v)))
                .transpose()?,
            error_class: r
                .evaluation_error_class
                .as_deref()
                .map(|v| LlmErrorClass::parse(v).ok_or_else(|| unknown("error class", v)))
                .transpose()?,
            requested_at: r.evaluation_requested_at,
            ceiling_micros: r.evaluation_ceiling_micros,
            run_id: r.evaluation_run_id,
            version: r.evaluation_version,
            decision_version: r.evaluation_decision_version,
            depth: EvaluationDepth::parse(&r.evaluation_depth)
                .ok_or_else(|| unknown("evaluation depth", &r.evaluation_depth))?,
            evaluated_at: r.evaluated_at,
        };
        Ok(Self {
            id: r.id,
            connector_id: r.connector_id,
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
            price_source,
            price_updated_at: r.price_updated_at,
            price_as_of: r.price_as_of,
            param_sources,
            catalogue,
            family: r.family,
            tier,
            enabled: r.enabled,
            weights_digest: r.weights_digest,
            marked_decision: r.marked_decision,
            provider_decision: r.provider_decision,
            evaluation,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

fn map_write_error(err: sqlx::Error) -> AppError {
    if error::is_unique_violation(&err, None) {
        AppError::invalid_field("model_name", "taken")
    } else if error::is_foreign_key_violation(&err) {
        AppError::not_found()
    } else {
        AppError::Database(err)
    }
}

fn convert(rows: Vec<RawRow>) -> AppResult<Vec<LlmModelRow>> {
    rows.into_iter().map(TryInto::try_into).collect()
}

pub async fn get_conn(
    conn: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> AppResult<Option<LlmModelRow>> {
    let lock = if lock { " FOR UPDATE" } else { "" };
    let sql = format!("SELECT {COLUMNS} FROM llm_models WHERE id = $1{lock}");
    let row: Option<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// Models of a connector ordered by display name.
pub async fn list_for_connector(pool: &PgPool, connector_id: Uuid) -> AppResult<Vec<LlmModelRow>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM llm_models WHERE connector_id = $1
         ORDER BY lower(display_name), model_name, id"
    );
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(connector_id)
        .fetch_all(pool)
        .await?;
    convert(rows)
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<LlmModelRow>> {
    let mut conn = pool.acquire().await?;
    get_conn(&mut conn, id, false).await
}

/// Several models at once (group resolution), in the order of `ids`; unknown ids are skipped.
/// A repeated id yields the model once per occurrence.
pub async fn get_many(pool: &PgPool, ids: &[Uuid]) -> AppResult<Vec<LlmModelRow>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!("SELECT {COLUMNS} FROM llm_models WHERE id = ANY($1)");
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(ids)
        .fetch_all(pool)
        .await?;
    let rows = convert(rows)?;
    Ok(ids
        .iter()
        .filter_map(|id| rows.iter().find(|r| r.id == *id).cloned())
        .collect())
}

pub async fn insert(conn: &mut PgConnection, new: &NewLlmModel) -> AppResult<LlmModelRow> {
    let sql = format!(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens,
             max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params,
             supports_seed, price_input, price_output, price_cache_read, price_cache_write,
             price_source, price_updated_at, enabled, weights_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'manual',
                 CASE WHEN $10::bigint IS NULL AND $11::bigint IS NULL
                           AND $12::bigint IS NULL AND $13::bigint IS NULL
                      THEN NULL ELSE now() END,
                 $14, $15)
         RETURNING {COLUMNS}"
    );
    let row: RawRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(new.connector_id)
        .bind(&new.model_name)
        .bind(&new.display_name)
        .bind(new.context_tokens)
        .bind(new.max_output_tokens)
        .bind(new.supports_tools)
        .bind(new.supports_json_schema)
        .bind(new.supports_sampling_params)
        .bind(new.supports_seed)
        .bind(new.prices.input)
        .bind(new.prices.output)
        .bind(new.prices.cache_read)
        .bind(new.prices.cache_write)
        .bind(new.enabled)
        .bind(&new.weights_digest)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_write_error)?;
    row.try_into()
}

/// Returns the row before and after; `not_found` when absent. Changing any price by hand sets
/// `price_source = 'manual'` and stamps `price_updated_at`.
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    patch: &LlmModelPatch,
) -> AppResult<super::Changed<LlmModelRow>> {
    let mut tx = conn.begin().await?;
    let before = get_conn(&mut tx, id, true)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE llm_models SET ");
    let mut any = false;
    let mut price = false;
    {
        let mut set = qb.separated(", ");
        macro_rules! col {
            ($field:expr, $name:literal) => {
                if let Some(v) = &$field {
                    set.push(concat!($name, " = "))
                        .push_bind_unseparated(v.clone());
                    any = true;
                }
            };
        }
        col!(patch.display_name, "display_name");
        col!(patch.context_tokens, "context_tokens");
        col!(patch.supports_tools, "supports_tools");
        col!(patch.supports_json_schema, "supports_json_schema");
        col!(patch.supports_sampling_params, "supports_sampling_params");
        col!(patch.supports_seed, "supports_seed");
        col!(patch.enabled, "enabled");
        col!(patch.weights_digest, "weights_digest");
        col!(patch.marked_decision, "marked_decision");
        for (v, name) in [
            (patch.price_input, "price_input = "),
            (patch.price_output, "price_output = "),
            (patch.price_cache_read, "price_cache_read = "),
            (patch.price_cache_write, "price_cache_write = "),
        ] {
            if let Some(v) = v {
                set.push(name).push_bind_unseparated(v);
                any = true;
                price = true;
            }
        }
        if price {
            set.push("price_source = 'manual'");
            set.push("price_updated_at = now()");
            set.push("price_as_of = NULL");
        }
        // § 30.4: a value the admin sets by hand is `manual` from then on.
        let mut manual = serde_json::Map::new();
        for (sent, key) in [
            (patch.context_tokens.is_some(), "context_tokens"),
            (patch.supports_tools.is_some(), "supports_tools"),
            (patch.supports_json_schema.is_some(), "supports_json_schema"),
            (
                patch.supports_sampling_params.is_some(),
                "supports_sampling_params",
            ),
            (patch.supports_seed.is_some(), "supports_seed"),
            (price, "prices"),
        ] {
            if sent {
                manual.insert(key.into(), serde_json::Value::from("manual"));
            }
        }
        if !manual.is_empty() {
            set.push("param_sources = param_sources || ")
                .push_bind_unseparated(serde_json::Value::Object(manual));
        }
    }
    if !any {
        tx.commit().await?;
        return Ok(super::Changed {
            after: before.clone(),
            before,
        });
    }
    qb.push(" WHERE id = ").push_bind(id);
    qb.build()
        .execute(&mut *tx)
        .await
        .map_err(map_write_error)?;
    let after = get_conn(&mut tx, id, false)
        .await?
        .ok_or_else(|| AppError::Internal("updated model vanished".into()))?;
    tx.commit().await?;
    Ok(super::Changed { before, after })
}

/// Deletes a model (§ 34.29.4): refused with
/// [`crate::repo::llm_connectors::used_by_project_override`] while a project override uses it;
/// otherwise it leaves the global places ([`crate::repo::llm_removals::remove_models`], reason
/// `model_deleted`) and is deleted, in one transaction. The assignment lock comes first, then the
/// model row. `None` when absent.
pub async fn delete(
    conn: &mut PgConnection,
    ctx: &crate::RequestContext,
    id: Uuid,
    actor: &crate::audit::Actor,
) -> AppResult<Option<crate::repo::llm_removals::Removed>> {
    use crate::repo::llm_removals;
    let mut tx = conn.begin().await?;
    llm_removals::lock_assignment(&mut tx).await?;
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM llm_models WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        return Ok(None);
    }
    if crate::repo::agent_configs::override_uses(&mut tx, &[id]).await? {
        return Err(crate::repo::llm_connectors::used_by_project_override());
    }
    let removed = llm_removals::remove_models(
        &mut tx,
        ctx,
        &[id],
        api_types::llm_setup::RemovalReason::ModelDeleted,
        actor,
        None,
    )
    .await?;
    let n = sqlx::query("DELETE FROM llm_models WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok((n == 1).then_some(removed))
}

/// The parameter source recorded for prices of a given price source (§ 30.4).
pub fn price_param_source(source: PriceSource) -> ParamSource {
    match source {
        PriceSource::Manual | PriceSource::SelfHosted => ParamSource::Manual,
        PriceSource::Openrouter => ParamSource::Provider,
        PriceSource::Catalogue => ParamSource::Catalogue,
    }
}

/// Worker: price import (column grant `price_*`, `price_source`, `price_updated_at`).
/// `not_found` when the model was deleted meanwhile.
pub async fn set_prices(
    conn: &mut PgConnection,
    id: Uuid,
    prices: Prices,
    source: PriceSource,
) -> AppResult<()> {
    let n = sqlx::query(
        "UPDATE llm_models
            SET price_input = $2, price_output = $3, price_cache_read = $4,
                price_cache_write = $5, price_source = $6, price_updated_at = now(),
                price_as_of = NULL,
                param_sources = param_sources || jsonb_build_object('prices', $7::text)
          WHERE id = $1",
    )
    .bind(id)
    .bind(prices.input)
    .bind(prices.output)
    .bind(prices.cache_read)
    .bind(prices.cache_write)
    .bind(source.as_str())
    .bind(price_param_source(source).as_str())
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// `llm_models.import` (§ 30.4): inserts a model with the parameter sources and catalogue facts
/// the import resolved. Same errors as [`insert`] (`taken` for a name the connector already has).
pub async fn insert_imported(
    conn: &mut PgConnection,
    new: &NewLlmModel,
    facts: &ImportFacts,
) -> AppResult<LlmModelRow> {
    let sql = format!(
        "INSERT INTO llm_models (connector_id, model_name, display_name, context_tokens,
             max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params,
             supports_seed, price_input, price_output, price_cache_read, price_cache_write,
             price_source, price_updated_at, enabled, weights_digest, price_as_of, param_sources,
             catalogue_entry, catalogue_version, family, tier, tier_source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                 CASE WHEN $10::bigint IS NULL AND $11::bigint IS NULL
                           AND $12::bigint IS NULL AND $13::bigint IS NULL
                      THEN NULL ELSE now() END,
                 $15, $16, $17, $18, $19, $20, $21, $22, $23)
         RETURNING {COLUMNS}"
    );
    let sources = serde_json::to_value(facts.param_sources)
        .map_err(|e| AppError::Internal(format!("param_sources: {e}")))?;
    let row: RawRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(new.connector_id)
        .bind(&new.model_name)
        .bind(&new.display_name)
        .bind(new.context_tokens)
        .bind(new.max_output_tokens)
        .bind(new.supports_tools)
        .bind(new.supports_json_schema)
        .bind(new.supports_sampling_params)
        .bind(new.supports_seed)
        .bind(new.prices.input)
        .bind(new.prices.output)
        .bind(new.prices.cache_read)
        .bind(new.prices.cache_write)
        .bind(facts.price_source.as_str())
        .bind(new.enabled)
        .bind(&new.weights_digest)
        .bind(facts.price_as_of)
        .bind(sources)
        .bind(facts.catalogue.as_ref().map(|c| c.entry.as_str()))
        .bind(facts.catalogue.as_ref().map(|c| c.version.as_str()))
        .bind(&facts.family)
        .bind(facts.tier.map(|t| t.0.as_str()))
        .bind(facts.tier.map(|t| t.1.as_str()))
        .fetch_one(&mut *conn)
        .await
        .map_err(map_write_error)?;
    row.try_into()
}

// ---------------------------------------------------------------------------------------------
// Evaluation queue (§ 34.12) and the health facts it and the ranking need (§ 34.3)
// ---------------------------------------------------------------------------------------------

/// Every model, ordered by connector and name (the settings page, counts and the ranking).
pub async fn list_all(pool: &PgPool) -> AppResult<Vec<LlmModelRow>> {
    let sql =
        format!("SELECT {COLUMNS} FROM llm_models ORDER BY connector_id, lower(display_name), id");
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    convert(rows)
}

/// What the evaluation queue and `rank.v2` need of instance health (§ 34.3, read straight from
/// the two health tables; a missing row is healthy). A row in `trial` counts as out with the
/// kind of its reason (§ 34.22 item 39): hard for `model_not_found` (model) and for every
/// connector reason, soft otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthFlags {
    pub model_out_hard: HashSet<Uuid>,
    pub model_out_soft: HashSet<Uuid>,
    pub connector_out_hard: HashSet<Uuid>,
}

impl HealthFlags {
    /// The model or its connector is out for a hard refusal.
    pub fn out_hard(&self, m: &LlmModelRow) -> bool {
        self.model_out_hard.contains(&m.id) || self.connector_out_hard.contains(&m.connector_id)
    }

    pub fn out_soft(&self, m: &LlmModelRow) -> bool {
        self.model_out_soft.contains(&m.id)
    }
}

pub async fn health_flags(conn: &mut PgConnection) -> AppResult<HealthFlags> {
    let models: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT model_id, state, reason_class FROM llm_model_health WHERE state <> 'healthy'",
    )
    .fetch_all(&mut *conn)
    .await?;
    let connectors: Vec<Uuid> = sqlx::query_scalar(
        "SELECT connector_id FROM llm_connector_health WHERE state <> 'healthy'",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut f = HealthFlags {
        connector_out_hard: connectors.into_iter().collect(),
        ..HealthFlags::default()
    };
    for (id, state, reason) in models {
        let hard = state == "out_hard"
            || (state == "trial" && reason.as_deref() == Some("model_not_found"));
        if hard {
            f.model_out_hard.insert(id);
        } else {
            f.model_out_soft.insert(id);
        }
    }
    Ok(f)
}

/// API: queues the evaluation of `ids` with `ceiling` (§ 34.12): models in `none`,
/// `waiting_for_price`, `evaluated` or `not_evaluated` become `queued` (reason and class
/// cleared). Returns the ids queued; the caller checked price, enabled and the queue cap.
pub async fn queue_evaluation(
    conn: &mut PgConnection,
    ids: &[Uuid],
    ceiling: i64,
    depth: EvaluationDepth,
) -> AppResult<Vec<Uuid>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_scalar(
        "UPDATE llm_models
            SET evaluation_status = 'queued', evaluation_reason = NULL,
                evaluation_error_class = NULL, evaluation_requested_at = clock_timestamp(),
                evaluation_ceiling_micros = $2, evaluation_depth = $3
          WHERE id = ANY($1)
            AND evaluation_status IN ('none', 'waiting_for_price', 'evaluated', 'not_evaluated')
         RETURNING id",
    )
    .bind(ids)
    .bind(ceiling)
    .bind(depth.as_str())
    .fetch_all(conn)
    .await?)
}

/// Resets the evaluation of `ids` and queues it again under the usual rules (§ 34.11, § 34.12):
/// with the automation on an enabled, priced model becomes `queued` with the settings' ceiling,
/// an unpriced one `waiting_for_price`; otherwise (automation off, model disabled) `none`. The
/// earlier result is dropped (reason, class, versions, `evaluated_at`): it was measured under the
/// other decision status (§ 34.14). Only settled or waiting models change (`none`,
/// `waiting_for_price`, `queued`, `evaluated`, `not_evaluated`); a `running` one is left alone.
/// Returns the ids now `queued` (the caller kicks the job after commit). Column grants: the
/// worker may run this too (only `evaluation_*` and `evaluated_at` are written).
pub async fn reset_evaluation(
    conn: &mut PgConnection,
    ids: &[Uuid],
    auto_evaluate: bool,
    ceiling: i64,
) -> AppResult<Vec<Uuid>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "UPDATE llm_models
            SET evaluation_status = x.status,
                evaluation_reason = NULL, evaluation_error_class = NULL,
                evaluation_requested_at = CASE WHEN x.status = 'queued'
                                               THEN clock_timestamp() END,
                evaluation_ceiling_micros = CASE WHEN x.status = 'queued' THEN $3
                                                 ELSE llm_models.evaluation_ceiling_micros END,
                evaluation_version = NULL, evaluation_decision_version = NULL,
                evaluation_depth = 'quick', evaluated_at = NULL
           FROM (SELECT id,
                        CASE WHEN NOT $2 THEN 'none'
                             WHEN price_input IS NULL OR price_output IS NULL
                                  THEN 'waiting_for_price'
                             WHEN NOT enabled THEN 'none'
                             ELSE 'queued' END AS status
                   FROM llm_models WHERE id = ANY($1)) x
          WHERE llm_models.id = x.id
            AND llm_models.evaluation_status IN
                ('none', 'waiting_for_price', 'queued', 'evaluated', 'not_evaluated')
         RETURNING llm_models.id, llm_models.evaluation_status",
    )
    .bind(ids)
    .bind(auto_evaluate)
    .bind(ceiling)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|(_, s)| s == "queued")
        .map(|(id, _)| id)
        .collect())
}

/// Puts back into the queue every model whose settled evaluation was planned under the other
/// decision status than the rule gives now (§ 34.14, correction of 2026-12-21;
/// [`crate::llm_setup::evaluation::planned_under_other_rule`]): a model that a catalogue update,
/// a new provider listing or the admin's mark made a decision model after it was run through the
/// chat task set, and the other way round. Run by the worker at start-up (the upgrade of models
/// evaluated before the correction) and after each provider listing, and by the API when the
/// admin changes a mark. Kicks `llm.evaluate` when a model was queued. Returns the ids reset.
pub async fn requeue_changed_decision_models(pool: &PgPool) -> AppResult<Vec<Uuid>> {
    use crate::llm_setup::{evaluation, plan};
    let models = list_all(pool).await?;
    let kinds: HashMap<Uuid, crate::domain::LlmConnectorKind> = super::llm_connectors::list(pool)
        .await?
        .into_iter()
        .map(|c| (c.id, c.kind))
        .collect();
    let run_ids: Vec<Uuid> = models.iter().filter_map(|m| m.evaluation.run_id).collect();
    let runs: Vec<(Uuid, Vec<String>)> =
        sqlx::query_as("SELECT id, groups FROM llm_probe_runs WHERE id = ANY($1)")
            .bind(&run_ids)
            .fetch_all(pool)
            .await?;
    let runs: HashMap<Uuid, Vec<crate::domain::AgentGroup>> = runs
        .into_iter()
        .map(|(id, g)| {
            (
                id,
                g.iter()
                    .filter_map(|s| crate::domain::AgentGroup::parse(s))
                    .collect(),
            )
        })
        .collect();
    let changed: Vec<Uuid> = models
        .iter()
        .filter(|m| {
            let Some(kind) = kinds.get(&m.connector_id) else {
                return false;
            };
            let groups = m
                .evaluation
                .run_id
                .and_then(|r| runs.get(&r))
                .map(Vec::as_slice);
            evaluation::planned_under_other_rule(
                &m.evaluation,
                groups,
                plan::is_decision_model(*kind, m),
            )
        })
        .map(|m| m.id)
        .collect();
    if changed.is_empty() {
        return Ok(changed);
    }
    let mut tx = pool.begin().await?;
    let settings = super::llm_setup::settings(&mut tx).await?;
    let queued = reset_evaluation(
        &mut tx,
        &changed,
        settings.auto_evaluate,
        settings.evaluation_ceiling_micros,
    )
    .await?;
    tx.commit().await?;
    if !queued.is_empty() {
        kick_evaluation(pool).await?;
    }
    Ok(changed)
}

/// API: an unpriced model added with the automation on waits for its price (§ 34.11).
pub async fn set_waiting_for_price(conn: &mut PgConnection, id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'waiting_for_price'
          WHERE id = $1 AND evaluation_status = 'none'",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// API: a model that waited for its price, priced while the automation is off, goes back to
/// `none` (§ 34.11).
pub async fn clear_waiting_for_price(conn: &mut PgConnection, id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'none'
          WHERE id = $1 AND evaluation_status = 'waiting_for_price'",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Models queued now (the cap of § 34.12).
pub async fn queued_count(conn: &mut PgConnection) -> AppResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM llm_models WHERE evaluation_status = 'queued'")
            .fetch_one(conn)
            .await?,
    )
}

/// API: a `queued` model leaves the queue (§ 34.12): back to `evaluated` when it has an earlier
/// evaluation, else to `none`. `false` when it was not queued (any more).
pub async fn cancel_queued(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_models
            SET evaluation_status = CASE WHEN evaluated_at IS NOT NULL
                                         AND (evaluation_version IS NOT NULL
                                              OR evaluation_decision_version IS NOT NULL)
                                         THEN 'evaluated' ELSE 'none' END,
                evaluation_requested_at = NULL, evaluation_depth = 'quick'
          WHERE id = $1 AND evaluation_status = 'queued'",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Worker: locks the oldest `queued` model whose connector is in rotation, quick evaluations
/// before thorough ones (§ 34.12 step 1, § 38;
/// `FOR UPDATE SKIP LOCKED`, so two workers never take the same model). Call inside a
/// transaction that then inserts the run and marks the model `running`.
pub async fn lock_next_queued(conn: &mut PgConnection) -> AppResult<Option<LlmModelRow>> {
    // § 37: a scan goes first on a limited provider.
    super::llm_schedule::lock_schedule(&mut *conn).await?;
    let id: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT m.id FROM llm_models m
          WHERE m.evaluation_status = 'queued'
            AND NOT EXISTS (SELECT 1 FROM llm_connector_health h
                             WHERE h.connector_id = m.connector_id AND h.state <> 'healthy')
            AND NOT {}
          ORDER BY (m.evaluation_depth = 'deep'), m.evaluation_requested_at, m.id
          LIMIT 1
          FOR UPDATE OF m SKIP LOCKED",
        super::llm_schedule::EVALUATION_GIVES_WAY
    )))
    .fetch_optional(&mut *conn)
    .await?;
    match id {
        Some(id) => get_conn(conn, id, false).await,
        None => Ok(None),
    }
}

/// Worker: `queued` -> `running` with its run.
pub async fn set_running(conn: &mut PgConnection, id: Uuid, run_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'running', evaluation_run_id = $2
          WHERE id = $1 AND evaluation_status = 'queued'",
    )
    .bind(id)
    .bind(run_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Worker: the run measured at least one group (§ 34.12 step 3). `version` / `decision_version`
/// are the task-set versions of what was measured (at least one is set).
pub async fn finish_evaluated(
    conn: &mut PgConnection,
    id: Uuid,
    run_id: Uuid,
    version: Option<i16>,
    decision_version: Option<i16>,
) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_models
            SET evaluation_status = 'evaluated', evaluation_reason = NULL,
                evaluation_error_class = NULL, evaluation_version = $3,
                evaluation_decision_version = $4, evaluated_at = now()
          WHERE id = $1 AND evaluation_status = 'running' AND evaluation_run_id = $2",
    )
    .bind(id)
    .bind(run_id)
    .bind(version)
    .bind(decision_version)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Worker: the quick evaluation is done and a thorough one was asked for: the model goes back to
/// the queue for it (§ 38). Call after [`finish_evaluated`].
pub async fn requeue_for_deep(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_models SET evaluation_status = 'queued'
          WHERE id = $1 AND evaluation_status = 'evaluated' AND evaluation_depth = 'deep'",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Worker: a thorough run ended, with a score or without (§ 38). The model is `evaluated` again
/// with its quick result untouched; a model no quick task fits gets the version, so that the
/// status holds.
pub async fn finish_deep(
    conn: &mut PgConnection,
    id: Uuid,
    run_id: Uuid,
    quick_version: i16,
) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE llm_models
            SET evaluation_status = 'evaluated', evaluation_depth = 'quick',
                evaluation_version = COALESCE(evaluation_version, $3),
                evaluated_at = COALESCE(evaluated_at, now())
          WHERE id = $1 AND evaluation_status = 'running' AND evaluation_run_id = $2",
    )
    .bind(id)
    .bind(run_id)
    .bind(quick_version)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Worker: `not_evaluated` with its reason (and class for provider refusals and failures).
/// `run_id = None` for a model that was never run (`no_applicable_group`, from `queued`).
pub async fn finish_not_evaluated(
    conn: &mut PgConnection,
    id: Uuid,
    run_id: Option<Uuid>,
    reason: EvaluationReason,
    class: Option<LlmErrorClass>,
) -> AppResult<bool> {
    let class = matches!(
        reason,
        EvaluationReason::ProviderRefused | EvaluationReason::ProviderFailed
    )
    .then(|| class.unwrap_or(LlmErrorClass::Other));
    let n = sqlx::query(
        "UPDATE llm_models
            SET evaluation_status = 'not_evaluated', evaluation_reason = $3,
                evaluation_error_class = $4, evaluation_depth = 'quick'
          WHERE id = $1
            AND ((evaluation_status = 'running' AND evaluation_run_id = $2)
                 OR ($2::uuid IS NULL AND evaluation_status IN ('queued', 'running')))",
    )
    .bind(id)
    .bind(run_id)
    .bind(reason.as_str())
    .bind(class.map(LlmErrorClass::as_str))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// The `running` models of a run (cancel and resume of a stale run).
pub async fn running_for_run(conn: &mut PgConnection, run_id: Uuid) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM llm_models WHERE evaluation_status = 'running' AND evaluation_run_id = $1",
    )
    .bind(run_id)
    .fetch_all(conn)
    .await?)
}

/// § 34.12: a connector returned to `healthy` (trial or put back) resumes the evaluation queue
/// for its models. Kicks the job only when one of its models is still `queued` (the job ended
/// when only models of an out connector were left).
pub async fn kick_evaluation_for_connector(pool: &PgPool, connector_id: Uuid) -> AppResult<()> {
    let waiting: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM llm_models
                         WHERE connector_id = $1 AND evaluation_status = 'queued')",
    )
    .bind(connector_id)
    .fetch_one(pool)
    .await?;
    if waiting {
        kick_evaluation(pool).await?;
    }
    Ok(())
}

/// Makes sure an `llm.evaluate` job will start after the caller's committed change (§ 34.12):
/// enqueues the job; while one is already running (it may have looked at the queue before the
/// change), a follow-up job is queued so the new work is never left waiting. Call after the
/// transaction that queued models commits.
pub async fn kick_evaluation(pool: &PgPool) -> AppResult<()> {
    use crate::domain::jobs::evaluate_job;
    let mut job = evaluate_job();
    let main = job.dedupe_key.clone();
    for key in [main.clone(), main.map(|k| format!("{k}:next"))] {
        job.dedupe_key = key.clone();
        if crate::jobs::enqueue(pool, &job).await?.is_some() {
            return Ok(());
        }
        let queued: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM jobs WHERE dedupe_key = $1 AND status = 'queued')",
        )
        .bind(key.as_deref())
        .fetch_one(pool)
        .await?;
        if queued {
            return Ok(());
        }
    }
    job.dedupe_key = None;
    crate::jobs::enqueue(pool, &job).await?;
    Ok(())
}

/// The latest measured aptitude per (model, group) of `model_ids` (empty = every model), from the
/// latest run that probed each pair (§ 34.12 score). Returned as `model -> [(group, aptitude,
/// median latency)]`, groups in `AgentGroup::ALL` order.
pub fn aptitudes_by_model(
    results: &[super::llm_setup::ProbeResultRow],
) -> HashMap<Uuid, Vec<api_types::llm::GroupEvaluation>> {
    let mut keys: Vec<(Uuid, crate::domain::AgentGroup)> = results
        .iter()
        .map(|r| (r.model_id, r.agent_group))
        .collect();
    keys.sort_by_key(|k| (k.0, k.1));
    keys.dedup();
    let mut out: HashMap<Uuid, Vec<api_types::llm::GroupEvaluation>> = HashMap::new();
    for (m, g) in keys {
        let rows: Vec<&super::llm_setup::ProbeResultRow> = results
            .iter()
            .filter(|r| r.model_id == m && r.agent_group == g)
            .collect();
        if let Some(a) = crate::llm_setup::rank::aptitude(&rows) {
            out.entry(m)
                .or_default()
                .push(api_types::llm::GroupEvaluation {
                    agent_group: g,
                    aptitude: a.score,
                    median_latency_ms: a.median_latency_ms,
                });
        }
    }
    out
}
