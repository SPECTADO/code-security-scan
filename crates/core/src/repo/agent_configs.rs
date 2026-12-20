//! `agent_group_configs` (WP2; `docs/design/stage2.md` § 3.2, § 4.9): global rows
//! (`project_id IS NULL`) and per-project overrides, one per group each.

use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{AgentGroup, DecisionEngine};
use crate::error::{self, AppError};

#[derive(Debug, Clone, PartialEq)]
pub struct AgentGroupConfigRow {
    pub id: Uuid,
    pub project_id: Option<Uuid>,
    pub agent_group: AgentGroup,
    /// Ordered model ids (first usable runs, the rest are fallbacks).
    pub fallback_models: Vec<Uuid>,
    pub ensemble_models: Vec<Uuid>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
    pub decision_engine: Option<DecisionEngine>,
    pub updated_by: Option<Uuid>,
    pub updated_at: OffsetDateTime,
}

/// A validated configuration to store (insert or replace for `(project_id, agent_group)`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentGroupConfigInput {
    pub project_id: Option<Uuid>,
    pub agent_group: AgentGroup,
    pub fallback_models: Vec<Uuid>,
    pub ensemble_models: Vec<Uuid>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
    pub decision_engine: Option<DecisionEngine>,
    pub updated_by: Uuid,
}

const COLUMNS: &str = "id, project_id, agent_group, fallback_models, ensemble_models,
    max_iterations, max_output_tokens, decision_engine, updated_by, updated_at";

#[derive(FromRow)]
struct RawRow {
    id: Uuid,
    project_id: Option<Uuid>,
    agent_group: String,
    fallback_models: Vec<Uuid>,
    ensemble_models: Vec<Uuid>,
    max_iterations: i32,
    max_output_tokens: Option<i32>,
    decision_engine: Option<String>,
    updated_by: Option<Uuid>,
    updated_at: OffsetDateTime,
}

impl TryFrom<RawRow> for AgentGroupConfigRow {
    type Error = AppError;

    fn try_from(r: RawRow) -> AppResult<Self> {
        let agent_group = AgentGroup::parse(&r.agent_group).ok_or_else(|| {
            AppError::Internal(format!(
                "unknown agent group {:?} in database",
                r.agent_group
            ))
        })?;
        let decision_engine = r
            .decision_engine
            .map(|e| {
                DecisionEngine::parse(&e).ok_or_else(|| {
                    AppError::Internal(format!("unknown decision engine {e:?} in database"))
                })
            })
            .transpose()?;
        Ok(Self {
            id: r.id,
            project_id: r.project_id,
            agent_group,
            fallback_models: r.fallback_models,
            ensemble_models: r.ensemble_models,
            max_iterations: r.max_iterations,
            max_output_tokens: r.max_output_tokens,
            decision_engine,
            updated_by: r.updated_by,
            updated_at: r.updated_at,
        })
    }
}

fn convert(rows: Vec<RawRow>) -> AppResult<Vec<AgentGroupConfigRow>> {
    rows.into_iter().map(TryInto::try_into).collect()
}

/// Sort key: the order of `AgentGroup::ALL`.
fn sort(rows: &mut [AgentGroupConfigRow]) {
    rows.sort_by_key(|r| r.agent_group);
}

pub async fn list_global(pool: &PgPool) -> AppResult<Vec<AgentGroupConfigRow>> {
    let sql = format!("SELECT {COLUMNS} FROM agent_group_configs WHERE project_id IS NULL");
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    let mut rows = convert(rows)?;
    sort(&mut rows);
    Ok(rows)
}

/// The overrides of one project (not the global rows).
pub async fn list_for_project(
    pool: &PgPool,
    project_id: Uuid,
) -> AppResult<Vec<AgentGroupConfigRow>> {
    let sql = format!("SELECT {COLUMNS} FROM agent_group_configs WHERE project_id = $1");
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    let mut rows = convert(rows)?;
    sort(&mut rows);
    Ok(rows)
}

/// The configuration a scan of `project_id` uses for each group: the project override, else the
/// global row (§ 4.9). Groups without either are absent.
pub async fn resolve(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<AgentGroupConfigRow>> {
    let sql = format!(
        "SELECT DISTINCT ON (agent_group) {COLUMNS} FROM agent_group_configs
          WHERE project_id = $1 OR project_id IS NULL
          ORDER BY agent_group, project_id NULLS LAST"
    );
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    let mut rows = convert(rows)?;
    sort(&mut rows);
    Ok(rows)
}

/// Returns the previous row (if any) and the stored one.
///
/// The referenced models are locked (`FOR SHARE`) in the same transaction and must all exist
/// (`invalid_field(fallback_models|ensemble_models, unknown_model)` otherwise), so a model or
/// connector deleted concurrently cannot leave a dangling id behind (the deletions lock the
/// model rows `FOR UPDATE` before checking for references). Capability and `enabled` checks
/// are the API's.
pub async fn upsert(
    conn: &mut PgConnection,
    input: &AgentGroupConfigInput,
) -> AppResult<(Option<AgentGroupConfigRow>, AgentGroupConfigRow)> {
    let mut tx = conn.begin().await?;
    for (field, ids) in [
        ("fallback_models", &input.fallback_models),
        ("ensemble_models", &input.ensemble_models),
    ] {
        if ids.is_empty() {
            continue;
        }
        let found: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM llm_models WHERE id = ANY($1) ORDER BY id FOR SHARE",
        )
        .bind(ids)
        .fetch_all(&mut *tx)
        .await?;
        if ids.iter().any(|id| !found.contains(id)) {
            return Err(AppError::invalid_field(field, "unknown_model"));
        }
    }
    let sql = format!(
        "SELECT {COLUMNS} FROM agent_group_configs
          WHERE project_id IS NOT DISTINCT FROM $1 AND agent_group = $2 FOR UPDATE"
    );
    let before: Option<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(input.project_id)
        .bind(input.agent_group.as_str())
        .fetch_optional(&mut *tx)
        .await?;
    let before: Option<AgentGroupConfigRow> = before.map(TryInto::try_into).transpose()?;
    let engine = input.decision_engine.map(DecisionEngine::as_str);
    let stored: RawRow = match &before {
        Some(b) => {
            let sql = format!(
                "UPDATE agent_group_configs
                    SET fallback_models = $2, ensemble_models = $3, max_iterations = $4,
                        max_output_tokens = $5, decision_engine = $6, updated_by = $7
                  WHERE id = $1
                  RETURNING {COLUMNS}"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(b.id)
                .bind(&input.fallback_models)
                .bind(&input.ensemble_models)
                .bind(input.max_iterations)
                .bind(input.max_output_tokens)
                .bind(engine)
                .bind(input.updated_by)
                .fetch_one(&mut *tx)
                .await?
        }
        None => {
            let sql = format!(
                "INSERT INTO agent_group_configs (project_id, agent_group, fallback_models,
                     ensemble_models, max_iterations, max_output_tokens, decision_engine,
                     updated_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 RETURNING {COLUMNS}"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(input.project_id)
                .bind(input.agent_group.as_str())
                .bind(&input.fallback_models)
                .bind(&input.ensemble_models)
                .bind(input.max_iterations)
                .bind(input.max_output_tokens)
                .bind(engine)
                .bind(input.updated_by)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    if error::is_unique_violation(&e, None) {
                        AppError::conflict("the configuration was changed concurrently")
                    } else if error::is_foreign_key_violation(&e) {
                        AppError::not_found()
                    } else {
                        AppError::Database(e)
                    }
                })?
        }
    };
    let stored = stored.try_into()?;
    tx.commit().await?;
    Ok((before, stored))
}

/// Removes a project override; `false` when there was none.
pub async fn delete_override(
    conn: &mut PgConnection,
    project_id: Uuid,
    group: AgentGroup,
) -> AppResult<bool> {
    let n =
        sqlx::query("DELETE FROM agent_group_configs WHERE project_id = $1 AND agent_group = $2")
            .bind(project_id)
            .bind(group.as_str())
            .execute(&mut *conn)
            .await?
            .rows_affected();
    Ok(n == 1)
}
