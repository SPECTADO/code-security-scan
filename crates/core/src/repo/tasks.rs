//! `scan_tasks` (WP5; `docs/design/stage2.md` § 3.4, § 6.2, § 6.3).

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{AgentClass, Micros, TaskKind, TaskStatus};
use crate::error::AppError;
use crate::repo::scans::{parse_db, release_task_reservation};

#[derive(Debug, Clone, PartialEq)]
pub struct TaskRow {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub kind: TaskKind,
    pub task_key: String,
    pub agent_class: Option<AgentClass>,
    pub priority: i32,
    pub tier: i16,
    pub status: TaskStatus,
    pub input: Value,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub attempts: i32,
    pub cost_micros: Micros,
    pub model_ids: Vec<Uuid>,
    pub reserved_micros: Micros,
    pub job_id: Option<Uuid>,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewTask {
    pub kind: TaskKind,
    /// Deterministic (e.g. `hunt:injection:ep42`); inserting an existing key does nothing.
    pub task_key: String,
    pub agent_class: Option<AgentClass>,
    pub priority: i32,
    pub tier: i16,
    pub input: Value,
}

const COLS: &str = "id, scan_id, kind, task_key, agent_class, priority, tier, status, input, result, \
     error, attempts, cost_micros, model_ids, reserved_micros, job_id, started_at, finished_at, \
     created_at";

#[derive(FromRow)]
struct TaskDb {
    id: Uuid,
    scan_id: Uuid,
    kind: String,
    task_key: String,
    agent_class: Option<String>,
    priority: i32,
    tier: i16,
    status: String,
    input: Value,
    result: Option<Value>,
    error: Option<String>,
    attempts: i32,
    cost_micros: i64,
    model_ids: Vec<Uuid>,
    reserved_micros: i64,
    job_id: Option<Uuid>,
    started_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

impl TaskDb {
    fn into_row(self) -> AppResult<TaskRow> {
        Ok(TaskRow {
            id: self.id,
            scan_id: self.scan_id,
            kind: parse_db(&self.kind, TaskKind::parse, "task kind")?,
            task_key: self.task_key,
            agent_class: self
                .agent_class
                .as_deref()
                .map(|c| parse_db(c, AgentClass::parse, "agent class"))
                .transpose()?,
            priority: self.priority,
            tier: self.tier,
            status: parse_db(&self.status, TaskStatus::parse, "task status")?,
            input: self.input,
            result: self.result,
            error: self.error,
            attempts: self.attempts,
            cost_micros: self.cost_micros,
            model_ids: self.model_ids,
            reserved_micros: self.reserved_micros,
            job_id: self.job_id,
            started_at: self.started_at,
            finished_at: self.finished_at,
            created_at: self.created_at,
        })
    }
}

fn q(prefix: &str, suffix: &str) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(format!("{prefix} {COLS} {suffix}"))
}

fn rows(list: Vec<TaskDb>) -> AppResult<Vec<TaskRow>> {
    list.into_iter().map(TaskDb::into_row).collect()
}

/// `ON CONFLICT (scan_id, task_key) DO NOTHING`; returns the number inserted.
pub async fn insert_many(
    conn: &mut PgConnection,
    scan_id: Uuid,
    tasks: &[NewTask],
) -> AppResult<u64> {
    if tasks.is_empty() {
        return Ok(0);
    }
    let mut inserted = 0;
    for chunk in tasks.chunks(2000) {
        let kinds: Vec<&str> = chunk.iter().map(|t| t.kind.as_str()).collect();
        let keys: Vec<&str> = chunk.iter().map(|t| t.task_key.as_str()).collect();
        let classes: Vec<Option<&str>> = chunk
            .iter()
            .map(|t| t.agent_class.map(|c| c.as_str()))
            .collect();
        let priorities: Vec<i32> = chunk.iter().map(|t| t.priority).collect();
        let tiers: Vec<i16> = chunk.iter().map(|t| t.tier).collect();
        let inputs: Vec<Value> = chunk.iter().map(|t| t.input.clone()).collect();
        let r = sqlx::query(
            "INSERT INTO scan_tasks (scan_id, kind, task_key, agent_class, priority, tier, input) \
             SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::int[], $6::smallint[], \
               $7::jsonb[]) \
             ON CONFLICT (scan_id, task_key) DO NOTHING",
        )
        .bind(scan_id)
        .bind(&kinds)
        .bind(&keys)
        .bind(&classes)
        .bind(&priorities)
        .bind(&tiers)
        .bind(&inputs)
        .execute(&mut *conn)
        .await?;
        inserted += r.rows_affected();
    }
    Ok(inserted)
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<TaskRow>> {
    sqlx::query_as::<_, TaskDb>(q("SELECT", "FROM scan_tasks WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(TaskDb::into_row)
        .transpose()
}

/// The task of a scan with `task_key` (inline tasks look themselves up after the insert).
pub async fn get_by_key(
    conn: &mut PgConnection,
    scan_id: Uuid,
    task_key: &str,
) -> AppResult<Option<TaskRow>> {
    sqlx::query_as::<_, TaskDb>(q(
        "SELECT",
        "FROM scan_tasks WHERE scan_id = $1 AND task_key = $2",
    ))
    .bind(scan_id)
    .bind(task_key)
    .fetch_optional(conn)
    .await?
    .map(TaskDb::into_row)
    .transpose()
}

/// Every task of a scan (tests, finalise), in dispatch order.
pub async fn list(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<TaskRow>> {
    rows(
        sqlx::query_as::<_, TaskDb>(q(
            "SELECT",
            "FROM scan_tasks WHERE scan_id = $1 ORDER BY (kind = 'critic') DESC, priority DESC, task_key",
        ))
        .bind(scan_id)
        .fetch_all(pool)
        .await?,
    )
}

/// Queued tasks in dispatch order (Critic first, or last with `critic_last`, then priority),
/// locked for the dispatcher.
pub async fn next_queued(
    conn: &mut PgConnection,
    scan_id: Uuid,
    limit: i64,
    critic_last: bool,
) -> AppResult<Vec<TaskRow>> {
    rows(
        sqlx::query_as::<_, TaskDb>(q(
            "SELECT",
            "FROM scan_tasks WHERE scan_id = $1 AND status = 'queued' \
             ORDER BY (kind IN ('critic', 'reexamine', 'control_recheck')) = $3 ASC, priority DESC, \
               task_key LIMIT $2 FOR UPDATE SKIP LOCKED",
        ))
        .bind(scan_id)
        .bind(limit.max(0))
        .bind(critic_last)
        .fetch_all(conn)
        .await?,
    )
}

pub async fn count_running(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM scan_tasks WHERE scan_id = $1 AND status = 'running'",
    )
    .bind(scan_id)
    .fetch_one(conn)
    .await?)
}

/// Counts of the scan's tasks per status.
pub async fn counts(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<(TaskStatus, i64)>> {
    let list: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM scan_tasks WHERE scan_id = $1 GROUP BY status",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(|(s, n)| Ok((parse_db(&s, TaskStatus::parse, "task status")?, n)))
        .collect()
}

/// Marks a task `running` with the `scan.task` job that executes it.
pub async fn mark_dispatched(
    conn: &mut PgConnection,
    task_id: Uuid,
    job_id: Uuid,
) -> AppResult<()> {
    let r = sqlx::query(
        "UPDATE scan_tasks SET status = 'running', job_id = $2 WHERE id = $1 AND status = 'queued'",
    )
    .bind(task_id)
    .bind(job_id)
    .execute(conn)
    .await?;
    if r.rows_affected() == 0 {
        return Err(AppError::conflict("task is not queued"));
    }
    Ok(())
}

/// Marks a task `running` without a job: phases that run their single LLM task inline
/// (Mapping, Planner, first pass, Reporter, test writer).
pub async fn begin_inline(conn: &mut PgConnection, task_id: Uuid) -> AppResult<Option<TaskRow>> {
    sqlx::query(
        "UPDATE scan_tasks SET status = 'running' WHERE id = $1 AND status IN ('queued', 'failed')",
    )
    .bind(task_id)
    .execute(&mut *conn)
    .await?;
    begin(conn, task_id).await
}

/// Start of a `scan.task` job: `None` when the task is no longer running (done, failed,
/// skipped or cancelled; a re-run after completion does nothing); releases a leftover
/// reservation of a crashed attempt and counts the attempt.
pub async fn begin(conn: &mut PgConnection, task_id: Uuid) -> AppResult<Option<TaskRow>> {
    let mut tx = conn.begin().await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM scan_tasks WHERE id = $1 FOR UPDATE")
            .bind(task_id)
            .fetch_optional(&mut *tx)
            .await?;
    if status.as_deref() != Some("running") {
        tx.commit().await?;
        return Ok(None);
    }
    release_task_reservation(&mut tx, task_id).await?;
    let row = sqlx::query_as::<_, TaskDb>(q(
        "UPDATE scan_tasks SET attempts = attempts + 1, started_at = coalesce(started_at, now()) \
         WHERE id = $1 RETURNING",
        "",
    ))
    .bind(task_id)
    .fetch_one(&mut *tx)
    .await?
    .into_row()?;
    tx.commit().await?;
    Ok(Some(row))
}

/// Writes the result and `done` in one statement (§ 6.3). Only a running task completes.
pub async fn complete(
    conn: &mut PgConnection,
    task_id: Uuid,
    result: &Value,
    cost_micros: Micros,
    model_ids: &[Uuid],
) -> AppResult<()> {
    let r = sqlx::query(
        "UPDATE scan_tasks SET status = 'done', result = $2, \
           cost_micros = GREATEST(cost_micros, $3), \
           model_ids = ARRAY(SELECT DISTINCT m FROM unnest(model_ids || $4::uuid[]) AS m), \
           error = NULL, finished_at = now() \
         WHERE id = $1 AND status = 'running'",
    )
    .bind(task_id)
    .bind(result)
    .bind(cost_micros.max(0))
    .bind(model_ids)
    .execute(conn)
    .await?;
    if r.rows_affected() == 0 {
        return Err(AppError::conflict("task is not running"));
    }
    Ok(())
}

/// Marks a running task `failed` with a short error (no secrets) and releases its reservation.
pub async fn fail(conn: &mut PgConnection, task_id: Uuid, error: &str) -> AppResult<()> {
    let mut tx = conn.begin().await?;
    let error: String = error.chars().take(2000).collect();
    sqlx::query(
        "UPDATE scan_tasks SET status = 'failed', error = $2, finished_at = now() \
         WHERE id = $1 AND status IN ('running', 'queued')",
    )
    .bind(task_id)
    .bind(error)
    .execute(&mut *tx)
    .await?;
    release_task_reservation(&mut tx, task_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Ends a running task without a result: `skipped_budget` (a final budget denial inside the
/// task), `skipped_time` or `cancelled`; releases its reservation. Other statuses are refused.
pub async fn end_running(
    conn: &mut PgConnection,
    task_id: Uuid,
    status: TaskStatus,
    note: &str,
) -> AppResult<()> {
    if !matches!(
        status,
        TaskStatus::SkippedBudget | TaskStatus::SkippedTime | TaskStatus::Cancelled
    ) {
        return Err(AppError::Internal(format!("end_running with {status}")));
    }
    let mut tx = conn.begin().await?;
    let note: String = note.chars().take(2000).collect();
    sqlx::query(
        "UPDATE scan_tasks SET status = $2, error = $3, finished_at = now() \
         WHERE id = $1 AND status IN ('running', 'queued')",
    )
    .bind(task_id)
    .bind(status.as_str())
    .bind(note)
    .execute(&mut *tx)
    .await?;
    release_task_reservation(&mut tx, task_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Model ids that answered calls of a task (`llm_calls`), for `scan_tasks.model_ids`.
pub async fn call_models(conn: &mut PgConnection, task_id: Uuid) -> AppResult<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT model_id FROM llm_calls WHERE task_id = $1 AND model_id IS NOT NULL \
           AND outcome = 'ok' ORDER BY model_id",
    )
    .bind(task_id)
    .fetch_all(conn)
    .await?)
}

/// Marks every queued task of the scan `status` (`skipped_budget`, `skipped_time`,
/// `cancelled`); returns the count.
pub async fn skip_queued(
    conn: &mut PgConnection,
    scan_id: Uuid,
    status: TaskStatus,
) -> AppResult<u64> {
    if !matches!(
        status,
        TaskStatus::SkippedBudget | TaskStatus::SkippedTime | TaskStatus::Cancelled
    ) {
        return Err(AppError::bad_request("not a skip status"));
    }
    let r = sqlx::query(
        "UPDATE scan_tasks SET status = $2, finished_at = now() \
         WHERE scan_id = $1 AND status = 'queued'",
    )
    .bind(scan_id)
    .bind(status.as_str())
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Marks the given queued tasks `status` (the task that did not fit and every lower one).
pub async fn skip_tasks(
    conn: &mut PgConnection,
    ids: &[Uuid],
    status: TaskStatus,
) -> AppResult<u64> {
    let r = sqlx::query(
        "UPDATE scan_tasks SET status = $2, finished_at = now() WHERE id = ANY($1) AND status = 'queued'",
    )
    .bind(ids)
    .bind(status.as_str())
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Dispatcher reconciliation (§ 6.2): running tasks whose job failed or vanished (or ended
/// `succeeded` without completing the task) become `failed` and release their reservation.
/// Returns their ids.
pub async fn reconcile(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<Vec<Uuid>> {
    let mut tx = conn.begin().await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT t.id FROM scan_tasks t LEFT JOIN jobs j ON j.id = t.job_id \
         WHERE t.scan_id = $1 AND t.status = 'running' AND t.job_id IS NOT NULL \
           AND (j.id IS NULL OR j.status IN ('failed', 'succeeded')) \
         FOR UPDATE OF t SKIP LOCKED",
    )
    .bind(scan_id)
    .fetch_all(&mut *tx)
    .await?;
    for id in &ids {
        sqlx::query(
            "UPDATE scan_tasks SET status = 'failed', error = coalesce(error, 'task job failed'), \
               finished_at = now() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        release_task_reservation(&mut tx, *id).await?;
    }
    tx.commit().await?;
    Ok(ids)
}

/// Running mean cost of the scan's completed tasks of `kinds` (Critic reserve, § 9.4).
pub async fn mean_cost(
    conn: &mut PgConnection,
    scan_id: Uuid,
    kinds: &[TaskKind],
) -> AppResult<Option<Micros>> {
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT (avg(cost_micros))::bigint FROM scan_tasks \
         WHERE scan_id = $1 AND status = 'done' AND kind = ANY($2)",
    )
    .bind(scan_id)
    .bind(&kinds)
    .fetch_one(conn)
    .await?;
    Ok(v)
}
