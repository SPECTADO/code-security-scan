//! `llm_connectors` (WP2; `docs/design/stage2.md` § 3.2, § 4.8). Keys live in `secrets`
//! (purpose `llm_api_key`); a trigger deletes the secret of a deleted or re-pointed connector.

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{ConnectorTestStatus, LlmConnectorKind};
use crate::error::{self, AppError};

#[derive(Debug, Clone, PartialEq)]
pub struct LlmConnectorRow {
    pub id: Uuid,
    pub name: String,
    pub kind: LlmConnectorKind,
    pub base_url: String,
    pub key_secret_id: Option<Uuid>,
    pub key_hint: Option<String>,
    pub allow_private_network: bool,
    pub systemone_path: Option<String>,
    pub anthropic_version: Option<String>,
    pub timeout_secs: i32,
    pub max_concurrency: i32,
    /// Different models that may work at the same time (§ 37); `None` = no limit.
    pub max_models: Option<i32>,
    pub last_test_status: ConnectorTestStatus,
    pub last_test_details: Option<Value>,
    pub last_tested_at: Option<OffsetDateTime>,
    pub enabled: bool,
    /// Models of this connector (for lists).
    pub model_count: i32,
    /// When an admin last reset the connector's error (§ 34.29): older failures are hidden.
    pub failure_cleared_at: Option<OffsetDateTime>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A validated new connector (`base_url` already canonical, § 4.8). The key, if any, is sealed
/// by the caller with `secrets::create` in the same transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct NewLlmConnector {
    pub name: String,
    pub kind: LlmConnectorKind,
    pub base_url: String,
    pub key_secret_id: Option<Uuid>,
    pub key_hint: Option<String>,
    pub allow_private_network: bool,
    pub systemone_path: Option<String>,
    pub anthropic_version: Option<String>,
    pub timeout_secs: i32,
    pub max_concurrency: i32,
    pub max_models: Option<i32>,
    pub enabled: bool,
    pub created_by: Uuid,
}

/// A validated change; `None` leaves a column unchanged, `Some(None)` clears a nullable one.
/// `key_secret_id` / `key_hint` change together (CHECK `llm_connectors_key_hint_with_key`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LlmConnectorPatch {
    pub name: Option<String>,
    pub kind: Option<LlmConnectorKind>,
    pub base_url: Option<String>,
    pub key: Option<Option<(Uuid, String)>>,
    pub allow_private_network: Option<bool>,
    pub systemone_path: Option<Option<String>>,
    pub anthropic_version: Option<Option<String>>,
    pub timeout_secs: Option<i32>,
    pub max_concurrency: Option<i32>,
    pub max_models: Option<Option<i32>>,
    pub enabled: Option<bool>,
}

const SELECT: &str = "SELECT c.id, c.name, c.kind, c.base_url, c.key_secret_id, c.key_hint,
        c.allow_private_network, c.systemone_path, c.anthropic_version, c.timeout_secs,
        c.max_concurrency, c.max_models, c.last_test_status, c.last_test_details, c.last_tested_at, c.enabled,
        (SELECT count(*) FROM llm_models m WHERE m.connector_id = c.id)::int4 AS model_count,
        c.failure_cleared_at, c.created_by, c.created_at, c.updated_at
     FROM llm_connectors c";

#[derive(FromRow)]
struct RawRow {
    id: Uuid,
    name: String,
    kind: String,
    base_url: String,
    key_secret_id: Option<Uuid>,
    key_hint: Option<String>,
    allow_private_network: bool,
    systemone_path: Option<String>,
    anthropic_version: Option<String>,
    timeout_secs: i32,
    max_concurrency: i32,
    max_models: Option<i32>,
    last_test_status: String,
    last_test_details: Option<Value>,
    last_tested_at: Option<OffsetDateTime>,
    enabled: bool,
    model_count: i32,
    failure_cleared_at: Option<OffsetDateTime>,
    created_by: Option<Uuid>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl TryFrom<RawRow> for LlmConnectorRow {
    type Error = AppError;

    fn try_from(r: RawRow) -> AppResult<Self> {
        let kind = LlmConnectorKind::parse(&r.kind).ok_or_else(|| {
            AppError::Internal(format!("unknown connector kind {:?} in database", r.kind))
        })?;
        let last_test_status =
            ConnectorTestStatus::parse(&r.last_test_status).ok_or_else(|| {
                AppError::Internal(format!(
                    "unknown connector test status {:?} in database",
                    r.last_test_status
                ))
            })?;
        Ok(Self {
            id: r.id,
            name: r.name,
            kind,
            base_url: r.base_url,
            key_secret_id: r.key_secret_id,
            key_hint: r.key_hint,
            allow_private_network: r.allow_private_network,
            systemone_path: r.systemone_path,
            anthropic_version: r.anthropic_version,
            timeout_secs: r.timeout_secs,
            max_concurrency: r.max_concurrency,
            max_models: r.max_models,
            last_test_status,
            last_test_details: r.last_test_details,
            last_tested_at: r.last_tested_at,
            enabled: r.enabled,
            model_count: r.model_count,
            failure_cleared_at: r.failure_cleared_at,
            created_by: r.created_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

fn map_write_error(err: sqlx::Error) -> AppError {
    if error::is_unique_violation(&err, Some("llm_connectors_name_uq")) {
        AppError::invalid_field("name", "taken")
    } else if error::is_unique_violation(&err, None)
        && error::constraint_name(&err).is_some_and(|c| c.contains("key_secret_id"))
    {
        AppError::conflict("the key is already used by another connector")
    } else if error::is_foreign_key_violation(&err) {
        AppError::conflict("a referenced row does not exist")
    } else {
        AppError::Database(err)
    }
}

async fn get_conn(
    conn: &mut PgConnection,
    id: Uuid,
    lock: bool,
) -> AppResult<Option<LlmConnectorRow>> {
    let sql = if lock {
        format!("{SELECT} WHERE c.id = $1 FOR UPDATE OF c")
    } else {
        format!("{SELECT} WHERE c.id = $1")
    };
    let row: Option<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// All connectors ordered by name.
pub async fn list(pool: &PgPool) -> AppResult<Vec<LlmConnectorRow>> {
    let sql = format!("{SELECT} ORDER BY lower(c.name), c.id");
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    rows.into_iter().map(TryInto::try_into).collect()
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<LlmConnectorRow>> {
    let mut conn = pool.acquire().await?;
    get_conn(&mut conn, id, false).await
}

/// `conflict` / `invalid_field(name, taken)` for a duplicate name.
pub async fn insert(conn: &mut PgConnection, new: &NewLlmConnector) -> AppResult<LlmConnectorRow> {
    let mut tx = conn.begin().await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO llm_connectors (name, kind, base_url, key_secret_id, key_hint,
             allow_private_network, systemone_path, anthropic_version, timeout_secs,
             max_concurrency, max_models, enabled, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         RETURNING id",
    )
    .bind(&new.name)
    .bind(new.kind.as_str())
    .bind(&new.base_url)
    .bind(new.key_secret_id)
    .bind(&new.key_hint)
    .bind(new.allow_private_network)
    .bind(&new.systemone_path)
    .bind(&new.anthropic_version)
    .bind(new.timeout_secs)
    .bind(new.max_concurrency)
    .bind(new.max_models)
    .bind(new.enabled)
    .bind(new.created_by)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_write_error)?;
    let row = get_conn(&mut tx, id, false)
        .await?
        .ok_or_else(|| AppError::Internal("inserted connector vanished".into()))?;
    tx.commit().await?;
    Ok(row)
}

/// Returns the row before and after the change; `not_found` when absent.
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    patch: &LlmConnectorPatch,
) -> AppResult<super::Changed<LlmConnectorRow>> {
    let mut tx = conn.begin().await?;
    let before = get_conn(&mut tx, id, true)
        .await?
        .ok_or_else(AppError::not_found)?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE llm_connectors SET ");
    let mut any = false;
    {
        let mut set = qb.separated(", ");
        if let Some(v) = &patch.name {
            set.push("name = ").push_bind_unseparated(v.clone());
            any = true;
        }
        if let Some(v) = patch.kind {
            set.push("kind = ").push_bind_unseparated(v.as_str());
            any = true;
        }
        if let Some(v) = &patch.base_url {
            set.push("base_url = ").push_bind_unseparated(v.clone());
            any = true;
        }
        if let Some(key) = &patch.key {
            let (secret, hint) = match key {
                Some((s, h)) => (Some(*s), Some(h.clone())),
                None => (None, None),
            };
            set.push("key_secret_id = ").push_bind_unseparated(secret);
            set.push("key_hint = ").push_bind_unseparated(hint);
            any = true;
        }
        if let Some(v) = patch.allow_private_network {
            set.push("allow_private_network = ")
                .push_bind_unseparated(v);
            any = true;
        }
        if let Some(v) = &patch.systemone_path {
            set.push("systemone_path = ")
                .push_bind_unseparated(v.clone());
            any = true;
        }
        if let Some(v) = &patch.anthropic_version {
            set.push("anthropic_version = ")
                .push_bind_unseparated(v.clone());
            any = true;
        }
        if let Some(v) = patch.timeout_secs {
            set.push("timeout_secs = ").push_bind_unseparated(v);
            any = true;
        }
        if let Some(v) = patch.max_concurrency {
            set.push("max_concurrency = ").push_bind_unseparated(v);
            any = true;
        }
        if let Some(v) = patch.max_models {
            set.push("max_models = ").push_bind_unseparated(v);
            any = true;
        }
        if let Some(v) = patch.enabled {
            set.push("enabled = ").push_bind_unseparated(v);
            any = true;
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
        .ok_or_else(|| AppError::Internal("updated connector vanished".into()))?;
    tx.commit().await?;
    Ok(super::Changed { before, after })
}

/// The refusal while a project override uses a model of a connector, or the model itself
/// (§ 34.29.4): `conflict` with the field error `{field: "id", reason: "used_by_project_override"}`.
pub fn used_by_project_override() -> AppError {
    AppError::Client {
        code: api_types::ErrorCode::Conflict,
        message: "a project override uses this model; change the project's configuration first"
            .into(),
        fields: vec![api_types::FieldError {
            field: "id".into(),
            reason: "used_by_project_override".into(),
        }],
        retry_after_seconds: None,
    }
}

/// Deletes a connector (§ 34.29.4): refused with [`used_by_project_override`] while a project
/// override uses one of its models; otherwise its models leave the global places
/// ([`crate::repo::llm_removals::remove_models`], reason `provider_deleted`) and the connector is
/// deleted, in the caller's transaction. Lock order: the assignment lock, the connector, its
/// models (a concurrent `agent_configs::upsert` locks the models it references, so it either
/// finishes first or sees them gone). `None` when absent.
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
        sqlx::query_scalar("SELECT id FROM llm_connectors WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        return Ok(None);
    }
    let models: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM llm_models WHERE connector_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if crate::repo::agent_configs::override_uses(&mut tx, &models).await? {
        return Err(used_by_project_override());
    }
    let removed = llm_removals::remove_models(
        &mut tx,
        ctx,
        &models,
        api_types::llm_setup::RemovalReason::ProviderDeleted,
        actor,
        Some(id),
    )
    .await?;
    let n = sqlx::query("DELETE FROM llm_connectors WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(map_write_error)?
        .rows_affected();
    tx.commit().await?;
    Ok((n == 1).then_some(removed))
}

/// "Reset error" (§ 34.29): hides the connector's failures and failed tests from before now.
/// `not_found` when the connector is gone.
pub async fn clear_failure(conn: &mut PgConnection, id: Uuid, by: Uuid) -> AppResult<()> {
    let n = sqlx::query(
        "UPDATE llm_connectors SET failure_cleared_at = now(), failure_cleared_by = $2 \
          WHERE id = $1",
    )
    .bind(id)
    .bind(by)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// Worker: stores the result of a connector test (column grant `last_test_*`). `not_found`
/// when the connector was deleted meanwhile.
pub async fn record_test(
    conn: &mut PgConnection,
    id: Uuid,
    status: ConnectorTestStatus,
    details: &Value,
) -> AppResult<()> {
    let n = sqlx::query(
        "UPDATE llm_connectors
            SET last_test_status = $2, last_test_details = $3, last_tested_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(details)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// `(connector, class, status, model name, message, at)` of a connector's last failure.
type FailureDb = (
    Uuid,
    String,
    Option<i16>,
    String,
    Option<String>,
    OffsetDateTime,
);

/// The most recent classified failed call of each connector of `ids`, from any purpose (§ 33.8),
/// unless it is older than the connector's last reset (`failure_cleared_at`, § 34.29):
/// one probe of the partial index `llm_calls_connector_failure_idx` per connector. A later
/// successful call does not clear it. `message` is the stored sanitised provider text.
pub async fn last_failures(
    pool: &PgPool,
    ids: &[Uuid],
) -> AppResult<std::collections::HashMap<Uuid, api_types::llm::LlmCallFailure>> {
    if ids.is_empty() {
        return Ok(Default::default());
    }
    // § 34.29: the newest failure only counts when it is newer than the last reset.
    let rows: Vec<FailureDb> = sqlx::query_as(
        "SELECT c.id, f.error_class, f.http_status, f.model_name, f.error_message, f.created_at \
             FROM llm_connectors c \
             CROSS JOIN LATERAL ( \
               SELECT error_class, http_status, model_name, error_message, created_at \
                 FROM llm_calls \
                WHERE connector_id = c.id AND error_class IS NOT NULL \
                ORDER BY id DESC LIMIT 1) f \
            WHERE c.id = ANY($1::uuid[]) \
              AND (c.failure_cleared_at IS NULL OR f.created_at > c.failure_cleared_at)",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(id, class, http_status, model_name, message, at)| {
            let error_class = crate::domain::LlmErrorClass::parse(&class).ok_or_else(|| {
                AppError::Internal(format!("unknown call error class {class:?} in database"))
            })?;
            Ok((
                id,
                api_types::llm::LlmCallFailure {
                    error_class,
                    http_status,
                    model_name,
                    message,
                    at,
                },
            ))
        })
        .collect()
}
