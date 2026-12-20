//! `llm_models` (WP2; `docs/design/stage2.md` § 3.2, § 4.6). Prices are micro-USD per million
//! tokens; `NULL` = unknown (unusable while a cost ceiling applies).

use sqlx::{Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{Micros, PriceSource};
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
    pub max_output_tokens: i32,
    pub supports_tools: bool,
    pub supports_json_schema: bool,
    pub supports_sampling_params: bool,
    pub supports_seed: bool,
    pub prices: Prices,
    pub price_source: PriceSource,
    pub price_updated_at: Option<OffsetDateTime>,
    pub enabled: bool,
    pub weights_digest: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewLlmModel {
    pub connector_id: Uuid,
    pub model_name: String,
    pub display_name: String,
    pub context_tokens: i32,
    pub max_output_tokens: i32,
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
    pub max_output_tokens: Option<i32>,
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
}

const COLUMNS: &str = "id, connector_id, model_name, display_name, context_tokens,
    max_output_tokens, supports_tools, supports_json_schema, supports_sampling_params,
    supports_seed, price_input, price_output, price_cache_read, price_cache_write, price_source,
    price_updated_at, enabled, weights_digest, created_at, updated_at";

#[derive(FromRow)]
struct RawRow {
    id: Uuid,
    connector_id: Uuid,
    model_name: String,
    display_name: String,
    context_tokens: i32,
    max_output_tokens: i32,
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
    enabled: bool,
    weights_digest: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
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
            enabled: r.enabled,
            weights_digest: r.weights_digest,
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

async fn get_conn(conn: &mut PgConnection, id: Uuid, lock: bool) -> AppResult<Option<LlmModelRow>> {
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
        col!(patch.max_output_tokens, "max_output_tokens");
        col!(patch.supports_tools, "supports_tools");
        col!(patch.supports_json_schema, "supports_json_schema");
        col!(patch.supports_sampling_params, "supports_sampling_params");
        col!(patch.supports_seed, "supports_seed");
        col!(patch.enabled, "enabled");
        col!(patch.weights_digest, "weights_digest");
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

/// `conflict` when a group configuration references the model; `false` when absent. The row is
/// locked before the check (see `llm_connectors::delete`).
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<bool> {
    let mut tx = conn.begin().await?;
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM llm_models WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        return Ok(false);
    }
    let referenced: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_group_configs
                         WHERE $1 = ANY (fallback_models) OR $1 = ANY (ensemble_models))",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if referenced {
        return Err(AppError::conflict(
            "the model is used by an agent group configuration",
        ));
    }
    let n = sqlx::query("DELETE FROM llm_models WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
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
                price_cache_write = $5, price_source = $6, price_updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(prices.input)
    .bind(prices.output)
    .bind(prices.cache_read)
    .bind(prices.cache_write)
    .bind(source.as_str())
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}
