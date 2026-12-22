//! `agent_group_configs` (WP2; `docs/design/stage2.md` § 3.2, § 4.9, § 34.10): global rows
//! (`project_id IS NULL`) and per-project overrides, one per group each. Each row holds a
//! primary model and up to two backups (foreign keys; none for `decision`).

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
    pub primary_model_id: Uuid,
    /// Backup 1 and backup 2, in order (0..=2).
    pub backup_model_ids: Vec<Uuid>,
    pub ensemble_models: Vec<Uuid>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
    pub decision_engine: Option<DecisionEngine>,
    pub updated_by: Option<Uuid>,
    pub updated_at: OffsetDateTime,
}

impl AgentGroupConfigRow {
    /// The ordered chain: primary, backup 1, backup 2 (§ 34.7).
    pub fn chain(&self) -> Vec<Uuid> {
        std::iter::once(self.primary_model_id)
            .chain(self.backup_model_ids.iter().copied())
            .collect()
    }
}

/// A validated configuration to store (insert or replace for `(project_id, agent_group)`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentGroupConfigInput {
    pub project_id: Option<Uuid>,
    pub agent_group: AgentGroup,
    pub primary_model_id: Uuid,
    /// 0..=2, distinct, not the primary (the database refuses anything else).
    pub backup_model_ids: Vec<Uuid>,
    pub ensemble_models: Vec<Uuid>,
    pub max_iterations: i32,
    pub max_output_tokens: Option<i32>,
    pub decision_engine: Option<DecisionEngine>,
    pub updated_by: Uuid,
}

const COLUMNS: &str = "id, project_id, agent_group, primary_model_id, backup1_model_id,
    backup2_model_id, ensemble_models, max_iterations, max_output_tokens, decision_engine,
    updated_by, updated_at";

#[derive(FromRow)]
struct RawRow {
    id: Uuid,
    project_id: Option<Uuid>,
    agent_group: String,
    primary_model_id: Uuid,
    backup1_model_id: Option<Uuid>,
    backup2_model_id: Option<Uuid>,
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
            primary_model_id: r.primary_model_id,
            backup_model_ids: r
                .backup1_model_id
                .into_iter()
                .chain(r.backup2_model_id)
                .collect(),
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
/// (`invalid_field(primary_model_id|backup_model_ids|ensemble_models, unknown_model)`
/// otherwise); the chain columns also have foreign keys, and `ensemble_models` relies on the
/// lock (the deletions lock the model rows `FOR UPDATE` before checking for references).
/// Capability, `enabled`, order and distinctness checks are the API's (the database refuses
/// a duplicate, a backup 2 without backup 1 and backups for `decision` as well).
pub async fn upsert(
    conn: &mut PgConnection,
    input: &AgentGroupConfigInput,
) -> AppResult<(Option<AgentGroupConfigRow>, AgentGroupConfigRow)> {
    let mut tx = conn.begin().await?;
    if input.backup_model_ids.len() > 2 {
        return Err(AppError::invalid_field("backup_model_ids", "length"));
    }
    let primary = vec![input.primary_model_id];
    for (field, ids) in [
        ("primary_model_id", &primary),
        ("backup_model_ids", &input.backup_model_ids),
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
    let backup1 = input.backup_model_ids.first().copied();
    let backup2 = input.backup_model_ids.get(1).copied();
    let stored: RawRow = match &before {
        Some(b) => {
            let sql = format!(
                "UPDATE agent_group_configs
                    SET primary_model_id = $2, backup1_model_id = $3, backup2_model_id = $4,
                        ensemble_models = $5, max_iterations = $6, max_output_tokens = $7,
                        decision_engine = $8, updated_by = $9
                  WHERE id = $1
                  RETURNING {COLUMNS}"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(b.id)
                .bind(input.primary_model_id)
                .bind(backup1)
                .bind(backup2)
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
                "INSERT INTO agent_group_configs (project_id, agent_group, primary_model_id,
                     backup1_model_id, backup2_model_id, ensemble_models, max_iterations,
                     max_output_tokens, decision_engine, updated_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 RETURNING {COLUMNS}"
            );
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(input.project_id)
                .bind(input.agent_group.as_str())
                .bind(input.primary_model_id)
                .bind(backup1)
                .bind(backup2)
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

/// Removes the global row of a group (`llm_decision_model.set` with `null`, § 34.14); returns the
/// removed row, `None` when there was none.
pub async fn delete_global(
    conn: &mut PgConnection,
    group: AgentGroup,
) -> AppResult<Option<AgentGroupConfigRow>> {
    let sql = format!(
        "DELETE FROM agent_group_configs WHERE project_id IS NULL AND agent_group = $1
         RETURNING {COLUMNS}"
    );
    let row: Option<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(group.as_str())
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}

/// The global rows that use any of `models` (chain or ensemble), locked `FOR UPDATE` in
/// `agent_group` order (§ 34.29.3 step 2).
pub(crate) async fn lock_global_using(
    conn: &mut PgConnection,
    models: &[Uuid],
) -> AppResult<Vec<AgentGroupConfigRow>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM agent_group_configs
          WHERE project_id IS NULL
            AND (primary_model_id = ANY ($1) OR backup1_model_id = ANY ($1)
                 OR backup2_model_id = ANY ($1) OR ensemble_models && $1::uuid[])
          ORDER BY agent_group FOR UPDATE"
    );
    let rows: Vec<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(models)
        .fetch_all(&mut *conn)
        .await?;
    convert(rows)
}

/// Takes models out of a global row: `chain` (1..=3, in order) and `ensemble` are what remains
/// (the worker guard allows only this shape of change, § 34.29.2).
pub(crate) async fn shrink_global(
    conn: &mut PgConnection,
    id: Uuid,
    chain: &[Uuid],
    ensemble: &[Uuid],
) -> AppResult<()> {
    let primary = *chain
        .first()
        .ok_or_else(|| AppError::Internal("a global row needs a primary".into()))?;
    sqlx::query(
        "UPDATE agent_group_configs
            SET primary_model_id = $2, backup1_model_id = $3, backup2_model_id = $4,
                ensemble_models = $5
          WHERE id = $1 AND project_id IS NULL",
    )
    .bind(id)
    .bind(primary)
    .bind(chain.get(1).copied())
    .bind(chain.get(2).copied())
    .bind(ensemble)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Deletes a global row by id (its chain became empty, § 34.29.3 step 3).
pub(crate) async fn delete_global_by_id(conn: &mut PgConnection, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM agent_group_configs WHERE id = $1 AND project_id IS NULL")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether a project override uses any of `models` as primary, backup or ensemble member
/// (deleting such a model or its provider is refused, § 34.29.4).
pub async fn override_uses(conn: &mut PgConnection, models: &[Uuid]) -> AppResult<bool> {
    if models.is_empty() {
        return Ok(false);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_group_configs
                         WHERE project_id IS NOT NULL
                           AND (primary_model_id = ANY ($1) OR backup1_model_id = ANY ($1)
                                OR backup2_model_id = ANY ($1) OR ensemble_models && $1::uuid[]))",
    )
    .bind(models)
    .fetch_one(&mut *conn)
    .await?)
}

/// The global row of one group.
pub async fn get_global(
    conn: &mut PgConnection,
    group: AgentGroup,
) -> AppResult<Option<AgentGroupConfigRow>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM agent_group_configs WHERE project_id IS NULL AND agent_group = $1"
    );
    let row: Option<RawRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(group.as_str())
        .fetch_optional(&mut *conn)
        .await?;
    row.map(TryInto::try_into).transpose()
}
