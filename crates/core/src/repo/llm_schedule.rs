//! Shared LLM limits and the order of work on limited providers (`docs/design/stage2.md` § 37,
//! ADR 0059, decision D35).
//!
//! - **Calls** ([`acquire_call`], [`release_call`]): every model call of every scan, evaluation
//!   and worker replica is a row of `llm_call_leases`. A call starts when the provider has a free
//!   call place (`max_concurrency`) and its model holds, or can take, one of the `max_models`
//!   places (`llm_model_slots`). [`decide`] is the rule; it is pure.
//! - **Scans** ([`admit_scan`]): scans that need the same limited provider run one after another,
//!   oldest first.
//! - **Evaluations** give way: [`EVALUATION_GIVES_WAY`] is the condition the evaluation queue
//!   uses, under the same lock as [`admit_scan`] ([`lock_schedule`]).
//!
//! Nothing here needs a clean-up after a crash: leases expire, a hold counts only while its scan
//! runs, and a wait only while its job renews it.

use std::time::Duration;

use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::AppResult;

/// How long a running call lives without a renewal.
pub const ACTIVE_TTL: Duration = Duration::from_secs(90);
/// How long a waiting call lives without a new try.
const WAITING_TTL: Duration = Duration::from_secs(30);
/// How long a finished call stays visible in the activity view.
const DONE_TTL: Duration = Duration::from_secs(15);

/// When a model gives its place to another one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SwitchRule {
    /// A model without a call for this long has no more work: another model may take its place.
    pub idle: Duration,
    /// After this long a model gives way to one that has waited as long, even with work left.
    pub max_hold: Duration,
}

impl Default for SwitchRule {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(5),
            max_hold: Duration::from_secs(600),
        }
    }
}

/// The place a model holds on its provider.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Slot {
    pub held: Duration,
    pub idle: Duration,
}

/// The calls of one model on a provider.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelLoad {
    pub model: Uuid,
    pub active: i64,
    /// How long its oldest waiting call has waited.
    pub waiting: Option<Duration>,
    pub slot: Option<Slot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Start; `evict` loses its place first.
    Go {
        evict: Option<Uuid>,
    },
    Wait,
}

/// Whether a waiting call of `model` may start now. `loads` includes the call itself.
pub fn decide(
    model: Uuid,
    max_concurrency: i64,
    max_models: Option<i64>,
    loads: &[ModelLoad],
    rule: SwitchRule,
) -> Decision {
    if loads.iter().map(|l| l.active).sum::<i64>() >= max_concurrency.max(1) {
        return Decision::Wait;
    }
    let Some(max_models) = max_models else {
        return Decision::Go { evict: None };
    };
    let slots: Vec<(&ModelLoad, Slot)> = loads
        .iter()
        .filter_map(|l| l.slot.map(|s| (l, s)))
        .collect();
    let full = i64::try_from(slots.len()).unwrap_or(i64::MAX) >= max_models.max(1);
    // The model without a place that has waited longest is next.
    let next = loads
        .iter()
        .filter(|l| l.slot.is_none())
        .filter_map(|l| l.waiting.map(|w| (l.model, w)))
        .max_by_key(|(_, w)| *w);
    if let Some((_, mine)) = slots.iter().find(|(l, _)| l.model == model) {
        let longest = slots.iter().all(|(_, s)| s.held <= mine.held);
        let starving = next.is_some_and(|(_, w)| w >= rule.max_hold);
        return if full && longest && starving && mine.held >= rule.max_hold {
            Decision::Wait
        } else {
            Decision::Go { evict: None }
        };
    }
    let Some((_, waited)) = next.filter(|(m, _)| *m == model) else {
        return Decision::Wait;
    };
    if !full {
        return Decision::Go { evict: None };
    }
    let free = slots
        .iter()
        .filter(|(l, s)| {
            l.active == 0
                && (s.idle >= rule.idle || (s.held >= rule.max_hold && waited >= rule.max_hold))
        })
        .max_by_key(|(_, s)| s.idle);
    match free {
        Some((l, _)) => Decision::Go {
            evict: Some(l.model),
        },
        None => Decision::Wait,
    }
}

/// One model call that wants to run.
#[derive(Debug, Clone)]
pub struct NewCall {
    pub id: Uuid,
    pub connector_id: Uuid,
    pub model_id: Uuid,
    pub scan_id: Option<Uuid>,
    pub task_id: Option<Uuid>,
    pub run_id: Option<Uuid>,
    pub purpose: &'static str,
    pub agent_group: &'static str,
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

fn age(secs: f64) -> Duration {
    Duration::try_from_secs_f64(secs.max(0.0)).unwrap_or_default()
}

#[derive(FromRow)]
struct LoadDb {
    model_id: Uuid,
    active: i64,
    waiting: Option<f64>,
    held: Option<f64>,
    idle: Option<f64>,
}

/// One try to start `call`; `false` = wait and try again with the same id. A connector that no
/// longer exists lets the call through (it fails on its own).
pub async fn acquire_call(pool: &PgPool, call: &NewCall, rule: SwitchRule) -> AppResult<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('llm_calls:' || $1::text, 0))")
        .bind(call.connector_id)
        .execute(&mut *tx)
        .await?;
    let limits: Option<(i32, Option<i32>)> =
        sqlx::query_as("SELECT max_concurrency, max_models FROM llm_connectors WHERE id = $1")
            .bind(call.connector_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((max_concurrency, max_models)) = limits else {
        return Ok(true);
    };
    sqlx::query("DELETE FROM llm_call_leases WHERE expires_at < clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO llm_call_leases (id, connector_id, model_id, scan_id, task_id, run_id,
             purpose, agent_group, state, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'waiting',
             clock_timestamp() + make_interval(secs => $9))
         ON CONFLICT (id) DO UPDATE SET expires_at = excluded.expires_at",
    )
    .bind(call.id)
    .bind(call.connector_id)
    .bind(call.model_id)
    .bind(call.scan_id)
    .bind(call.task_id)
    .bind(call.run_id)
    .bind(call.purpose)
    .bind(call.agent_group)
    .bind(secs(WAITING_TTL))
    .execute(&mut *tx)
    .await?;
    let loads: Vec<ModelLoad> = sqlx::query_as::<_, LoadDb>(
        "SELECT coalesce(l.model_id, s.model_id) AS model_id, coalesce(l.active, 0) AS active,
                l.waiting,
                extract(epoch FROM clock_timestamp() - s.since)::float8 AS held,
                extract(epoch FROM clock_timestamp() - s.last_used_at)::float8 AS idle
           FROM (SELECT model_id, count(*) FILTER (WHERE state = 'active') AS active,
                        extract(epoch FROM clock_timestamp()
                            - min(created_at) FILTER (WHERE state = 'waiting'))::float8 AS waiting
                   FROM llm_call_leases WHERE connector_id = $1 GROUP BY model_id) l
           FULL JOIN (SELECT * FROM llm_model_slots WHERE connector_id = $1) s
             ON s.model_id = l.model_id",
    )
    .bind(call.connector_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| ModelLoad {
        model: r.model_id,
        active: r.active,
        waiting: r.waiting.map(age),
        slot: r.held.zip(r.idle).map(|(h, i)| Slot {
            held: age(h),
            idle: age(i),
        }),
    })
    .collect();
    let decision = decide(
        call.model_id,
        i64::from(max_concurrency),
        max_models.map(i64::from),
        &loads,
        rule,
    );
    if let Decision::Go { evict } = decision {
        if let Some(m) = evict {
            sqlx::query("DELETE FROM llm_model_slots WHERE connector_id = $1 AND model_id = $2")
                .bind(call.connector_id)
                .bind(m)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "UPDATE llm_call_leases SET state = 'active', started_at = clock_timestamp(),
                 expires_at = clock_timestamp() + make_interval(secs => $2)
              WHERE id = $1",
        )
        .bind(call.id)
        .bind(secs(ACTIVE_TTL))
        .execute(&mut *tx)
        .await?;
        if max_models.is_some() {
            sqlx::query(
                "INSERT INTO llm_model_slots (connector_id, model_id) VALUES ($1, $2)
                 ON CONFLICT (connector_id, model_id) DO UPDATE SET last_used_at = clock_timestamp()",
            )
            .bind(call.connector_id)
            .bind(call.model_id)
            .execute(&mut *tx)
            .await?;
        } else {
            // The limit was taken away: places mean nothing any more.
            sqlx::query("DELETE FROM llm_model_slots WHERE connector_id = $1")
                .bind(call.connector_id)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(decision != Decision::Wait)
}

/// Keeps a running call alive.
pub async fn renew_call(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query(
        "WITH l AS (
             UPDATE llm_call_leases
                SET expires_at = clock_timestamp() + make_interval(secs => $2)
              WHERE id = $1 AND state = 'active' RETURNING connector_id, model_id)
         UPDATE llm_model_slots s SET last_used_at = clock_timestamp()
           FROM l WHERE s.connector_id = l.connector_id AND s.model_id = l.model_id",
    )
    .bind(id)
    .bind(secs(ACTIVE_TTL))
    .execute(pool)
    .await?;
    Ok(())
}

/// Ends a call: a running one stays visible for a moment, a waiting one is removed.
pub async fn release_call(pool: &PgPool, id: Uuid) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM llm_call_leases WHERE id = $1 AND state = 'waiting'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "WITH l AS (
             UPDATE llm_call_leases SET state = 'done',
                    expires_at = clock_timestamp() + make_interval(secs => $2)
              WHERE id = $1 AND state = 'active' RETURNING connector_id, model_id)
         UPDATE llm_model_slots s SET last_used_at = clock_timestamp()
           FROM l WHERE s.connector_id = l.connector_id AND s.model_id = l.model_id",
    )
    .bind(id)
    .bind(secs(DONE_TTL))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Whether a scan should go on with the work of `loaded` before it turns to `other`: both share
/// a provider that cannot hold them together, `loaded` has the place, and has not had it for
/// longer than [`SwitchRule::max_hold`].
pub async fn stay_with(
    conn: &mut PgConnection,
    connector_id: Uuid,
    loaded: Uuid,
    other: Uuid,
    rule: SwitchRule,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM llm_connectors c
               JOIN llm_model_slots s ON s.connector_id = c.id AND s.model_id = $2
              WHERE c.id = $1
                AND s.since > clock_timestamp() - make_interval(secs => $4)
                AND c.max_models <= (SELECT count(*) FROM llm_model_slots x
                                      WHERE x.connector_id = c.id)
                AND NOT EXISTS (SELECT 1 FROM llm_model_slots o
                                 WHERE o.connector_id = c.id AND o.model_id = $3))",
    )
    .bind(connector_id)
    .bind(loaded)
    .bind(other)
    .bind(secs(rule.max_hold))
    .fetch_one(conn)
    .await?)
}

// ---------------------------------------------------------------------------------------------
// Scans one after another, evaluations after scans
// ---------------------------------------------------------------------------------------------

/// Serialises every decision about who may start on a limited provider (until the transaction
/// ends).
pub async fn lock_schedule(conn: &mut PgConnection) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('llm_schedule', 0))")
        .execute(conn)
        .await?;
    Ok(())
}

/// SQL condition over a model `m`: its provider is limited, and a scan runs on it or waits for it.
pub(crate) const EVALUATION_GIVES_WAY: &str = "EXISTS (
    SELECT 1 FROM llm_connectors gc
     WHERE gc.id = m.connector_id AND gc.max_models IS NOT NULL
       AND (EXISTS (SELECT 1 FROM llm_connector_holds gh JOIN scans gs ON gs.id = gh.scan_id
                     WHERE gh.connector_id = gc.id AND gs.status = 'running')
         OR EXISTS (SELECT 1 FROM scan_llm_waits gw JOIN scans gs ON gs.id = gw.scan_id
                     WHERE gc.id = ANY (gw.connector_ids) AND gs.status = 'queued'
                       AND gs.cancel_requested_at IS NULL
                       AND gw.seen_at > clock_timestamp() - interval '2 minutes')))";

/// Lets `scan_id` start on the limited providers among `connector_ids`, or records what it waits
/// for and returns `false`. The scan then owns those providers until it ends.
pub async fn admit_scan(pool: &PgPool, scan_id: Uuid, connector_ids: &[Uuid]) -> AppResult<bool> {
    let mut tx = pool.begin().await?;
    lock_schedule(&mut tx).await?;
    let limited: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM llm_connectors
          WHERE id = ANY ($1) AND max_models IS NOT NULL AND enabled ORDER BY id",
    )
    .bind(connector_ids)
    .fetch_all(&mut *tx)
    .await?;
    if limited.is_empty() {
        end_wait(&mut tx, scan_id).await?;
        tx.commit().await?;
        return Ok(true);
    }
    // A running scan on one of them, else an older scan that waits for one of them.
    let scan: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM (
             SELECT s.id, 0 AS rank, s.created_at
               FROM llm_connector_holds h JOIN scans s ON s.id = h.scan_id
              WHERE h.connector_id = ANY ($1) AND s.id <> $2 AND s.status = 'running'
             UNION ALL
             SELECT s.id, 1, s.created_at
               FROM scan_llm_waits w JOIN scans s ON s.id = w.scan_id
               JOIN scans me ON me.id = $2
              WHERE w.connector_ids && $1 AND s.id <> $2 AND s.status = 'queued'
                AND s.cancel_requested_at IS NULL
                AND w.seen_at > clock_timestamp() - interval '2 minutes'
                AND (s.created_at, s.id) < (me.created_at, me.id)) b
          ORDER BY rank, created_at LIMIT 1",
    )
    .bind(&limited)
    .bind(scan_id)
    .fetch_optional(&mut *tx)
    .await?;
    let evaluation: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM llm_probe_runs r JOIN llm_models m ON m.id = ANY (r.model_ids)
                         WHERE r.status IN ('queued', 'running') AND r.paused_at IS NULL
                           AND m.connector_id = ANY ($1))",
    )
    .bind(&limited)
    .fetch_one(&mut *tx)
    .await?;
    if scan.is_some() || evaluation {
        sqlx::query(
            "INSERT INTO scan_llm_waits (scan_id, connector_ids, blocked_by_scan_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (scan_id) DO UPDATE SET connector_ids = excluded.connector_ids,
                 blocked_by_scan_id = excluded.blocked_by_scan_id, seen_at = clock_timestamp()",
        )
        .bind(scan_id)
        .bind(&limited)
        .bind(scan)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(false);
    }
    // Running from this moment on, in the same transaction, so the next one sees the hold.
    sqlx::query(
        "UPDATE scans SET status = 'running', started_at = coalesce(started_at, now())
          WHERE id = $1 AND status = 'queued'",
    )
    .bind(scan_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO llm_connector_holds (connector_id, scan_id)
         SELECT unnest($1::uuid[]), $2
         ON CONFLICT (connector_id) DO UPDATE SET scan_id = excluded.scan_id, since = now()",
    )
    .bind(&limited)
    .bind(scan_id)
    .execute(&mut *tx)
    .await?;
    end_wait(&mut tx, scan_id).await?;
    tx.commit().await?;
    Ok(true)
}

/// Forgets that a scan waits (it starts, or it was cancelled).
pub async fn end_wait(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM scan_llm_waits WHERE scan_id = $1")
        .bind(scan_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether an evaluation waits, queued or stopped half-way, only because a scan goes first.
pub async fn evaluation_waits_for_scan(pool: &PgPool) -> AppResult<bool> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM llm_models m
                         WHERE m.evaluation_status IN ('queued', 'running')
                           AND {EVALUATION_GIVES_WAY})"
    )))
    .fetch_one(pool)
    .await?)
}

/// Whether the evaluation of `model_id` must stop before its next case and let a scan go first.
pub async fn gives_way(pool: &PgPool, model_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM llm_models m WHERE m.id = $1 AND {EVALUATION_GIVES_WAY})"
    )))
    .bind(model_id)
    .fetch_one(pool)
    .await?)
}

/// The evaluation run stopped for a scan, which may start now ([`admit_scan`]).
pub async fn pause_run(pool: &PgPool, run_id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE llm_probe_runs SET paused_at = now() WHERE id = $1 AND paused_at IS NULL")
        .bind(run_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Whether the unfinished run `run_id` of `model_id` may go on. Decided under the lock of
/// [`admit_scan`], so that a scan and the run never start together. When a scan goes first the run
/// is paused, also one a crashed worker left without the mark; else the two would wait for each
/// other.
pub async fn resume_run(pool: &PgPool, run_id: Uuid, model_id: Uuid) -> AppResult<bool> {
    let mut tx = pool.begin().await?;
    lock_schedule(&mut tx).await?;
    let waits: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM llm_models m WHERE m.id = $1 AND {EVALUATION_GIVES_WAY})"
    )))
    .bind(model_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE llm_probe_runs
            SET paused_at = CASE WHEN $2 THEN coalesce(paused_at, now()) END
          WHERE id = $1",
    )
    .bind(run_id)
    .bind(waits)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(!waits)
}

/// The limited providers a scan runs on or waits for, with the scan's project name: an
/// evaluation on them waits.
pub async fn providers_taken_by_scans(pool: &PgPool) -> AppResult<Vec<(Uuid, String)>> {
    Ok(sqlx::query_as(
        "SELECT DISTINCT ON (connector_id) connector_id, name FROM (
             SELECT h.connector_id, p.name, 0 AS rank, s.created_at
               FROM llm_connector_holds h JOIN scans s ON s.id = h.scan_id
               JOIN llm_connectors c ON c.id = h.connector_id AND c.max_models IS NOT NULL
               JOIN projects p ON p.id = s.project_id WHERE s.status = 'running'
             UNION ALL
             SELECT c.id, p.name, 1, s.created_at
               FROM scan_llm_waits w JOIN scans s ON s.id = w.scan_id
               JOIN llm_connectors c ON c.id = ANY (w.connector_ids) AND c.max_models IS NOT NULL
               JOIN projects p ON p.id = s.project_id
              WHERE s.status = 'queued' AND s.cancel_requested_at IS NULL
                AND w.seen_at > clock_timestamp() - interval '2 minutes') t
          ORDER BY connector_id, rank, created_at",
    )
    .fetch_all(pool)
    .await?)
}

// ---------------------------------------------------------------------------------------------
// The activity view
// ---------------------------------------------------------------------------------------------

/// What one model does for one scan or run.
#[derive(Debug, Clone, FromRow)]
pub struct ActivityRow {
    pub connector_name: String,
    pub max_models: Option<i32>,
    pub model_id: Uuid,
    pub model_name: String,
    pub purpose: String,
    pub agent_group: String,
    pub scan_id: Option<Uuid>,
    pub run_id: Option<Uuid>,
    pub scan_kind: Option<String>,
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
    pub since: OffsetDateTime,
    pub active_calls: i64,
    pub waiting_calls: i64,
    pub done: Option<i64>,
    pub total: Option<i64>,
}

/// The models that work now (or did some seconds ago), most recent work first. Progress: the
/// scan's tasks of the same kind of work.
pub async fn activity(pool: &PgPool) -> AppResult<Vec<ActivityRow>> {
    Ok(sqlx::query_as(
        "SELECT c.name AS connector_name, c.max_models, l.model_id, m.model_name, l.purpose,
                l.agent_group, l.scan_id, l.run_id, s.kind AS scan_kind, p.id AS project_id,
                p.name AS project_name,
                coalesce((SELECT x.since FROM llm_model_slots x
                           WHERE x.connector_id = l.connector_id AND x.model_id = l.model_id),
                         l.since) AS since,
                l.active_calls, l.waiting_calls, t.done, t.total
           FROM (SELECT connector_id, model_id, purpose, agent_group, scan_id, run_id,
                        min(coalesce(started_at, created_at)) AS since,
                        count(*) FILTER (WHERE state = 'active') AS active_calls,
                        count(*) FILTER (WHERE state = 'waiting') AS waiting_calls,
                        count(*) FILTER (WHERE state <> 'waiting') AS worked
                   FROM llm_call_leases WHERE expires_at > now()
                  GROUP BY 1, 2, 3, 4, 5, 6) l
           JOIN llm_connectors c ON c.id = l.connector_id
           JOIN llm_models m ON m.id = l.model_id
           LEFT JOIN scans s ON s.id = l.scan_id
           LEFT JOIN projects p ON p.id = s.project_id
           LEFT JOIN LATERAL (
                SELECT count(*) FILTER (WHERE k.status NOT IN ('queued', 'running')) AS done,
                       count(*) AS total
                  FROM scan_tasks k
                 WHERE k.scan_id = l.scan_id
                   AND l.agent_group IN ('hunters', 'first_pass', 'critic')
                   AND (k.kind IN ('critic', 'reexamine', 'control_recheck'))
                       = (l.agent_group = 'critic')) t ON true
          WHERE l.worked > 0
          ORDER BY l.active_calls DESC, m.model_name, l.agent_group",
    )
    .fetch_all(pool)
    .await?)
}

/// A scan or an evaluation that waits for a limited provider.
#[derive(Debug, Clone, FromRow)]
pub struct QueueRow {
    /// `None` for an evaluation.
    pub scan_id: Option<Uuid>,
    pub scan_kind: Option<String>,
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
    /// `None` for a scan.
    pub model_name: Option<String>,
    pub waits_for_scan: bool,
    pub since: OffsetDateTime,
}

/// Waiting scans, then queued evaluations, at most 20.
pub async fn queue(pool: &PgPool) -> AppResult<Vec<QueueRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT scan_id, scan_kind, project_id, project_name, model_name, waits_for_scan, since
           FROM (SELECT s.id AS scan_id, s.kind AS scan_kind, p.id AS project_id,
                        p.name AS project_name, NULL::text AS model_name,
                        w.blocked_by_scan_id IS NOT NULL AS waits_for_scan,
                        s.created_at AS since, 0 AS rank
                   FROM scan_llm_waits w JOIN scans s ON s.id = w.scan_id
                   JOIN projects p ON p.id = s.project_id
                  WHERE s.status = 'queued'
                 UNION ALL
                 SELECT NULL, NULL, NULL, NULL, m.model_name, {EVALUATION_GIVES_WAY},
                        coalesce(m.evaluation_requested_at, m.updated_at), 1
                   FROM llm_models m WHERE m.evaluation_status = 'queued') q
          ORDER BY rank, since LIMIT 20"
    )))
    .fetch_all(pool)
    .await?)
}

/// What a queued scan waits for.
#[derive(Debug, Clone, FromRow)]
pub struct ScanWaitRow {
    pub since: OffsetDateTime,
    /// `None`: an evaluation of a model.
    pub scan_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
}

pub async fn scan_wait(pool: &PgPool, scan_id: Uuid) -> AppResult<Option<ScanWaitRow>> {
    Ok(sqlx::query_as(
        "SELECT w.since, b.id AS scan_id, p.id AS project_id, p.name AS project_name
           FROM scan_llm_waits w JOIN scans s ON s.id = w.scan_id AND s.status = 'queued'
           LEFT JOIN scans b ON b.id = w.blocked_by_scan_id
           LEFT JOIN projects p ON p.id = b.project_id
          WHERE w.scan_id = $1",
    )
    .bind(scan_id)
    .fetch_optional(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: SwitchRule = SwitchRule {
        idle: Duration::from_secs(5),
        max_hold: Duration::from_secs(600),
    };
    const GO: Decision = Decision::Go { evict: None };

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn load(n: u8, active: i64, waiting: Option<u64>, slot: Option<(u64, u64)>) -> ModelLoad {
        ModelLoad {
            model: id(n),
            active,
            waiting: waiting.map(Duration::from_secs),
            slot: slot.map(|(held, idle)| Slot {
                held: Duration::from_secs(held),
                idle: Duration::from_secs(idle),
            }),
        }
    }

    fn one(n: u8, loads: &[ModelLoad]) -> Decision {
        decide(id(n), 4, Some(1), loads, RULE)
    }

    #[test]
    fn the_call_limit_counts_every_model() {
        let loads = [load(1, 3, None, None), load(2, 1, Some(0), None)];
        assert_eq!(decide(id(2), 4, None, &loads, RULE), Decision::Wait);
        assert_eq!(decide(id(2), 5, None, &loads, RULE), GO);
    }

    #[test]
    fn a_second_model_waits_until_the_first_has_no_more_work() {
        let busy = [load(1, 2, None, Some((60, 0))), load(2, 0, Some(30), None)];
        assert_eq!(one(2, &busy), Decision::Wait);
        assert_eq!(one(1, &busy), GO);
        // A short pause between two calls is not the end of the work.
        let pause = [load(1, 0, None, Some((60, 2))), load(2, 0, Some(30), None)];
        assert_eq!(one(2, &pause), Decision::Wait);
        let idle = [load(1, 0, None, Some((60, 5))), load(2, 0, Some(30), None)];
        assert_eq!(one(2, &idle), Decision::Go { evict: Some(id(1)) });
    }

    #[test]
    fn a_model_gives_way_after_the_longest_hold() {
        let l = [
            load(1, 1, Some(0), Some((700, 0))),
            load(2, 0, Some(600), None),
        ];
        // No new call of the loaded model; the other one starts when the last call ends.
        assert_eq!(one(1, &l), Decision::Wait);
        assert_eq!(one(2, &l), Decision::Wait);
        let l = [
            load(1, 0, Some(1), Some((700, 0))),
            load(2, 0, Some(601), None),
        ];
        assert_eq!(one(2, &l), Decision::Go { evict: Some(id(1)) });
        // Nobody has waited that long: it goes on.
        let l = [
            load(1, 1, Some(0), Some((700, 0))),
            load(2, 0, Some(20), None),
        ];
        assert_eq!(one(1, &l), GO);
    }

    #[test]
    fn places_go_to_the_longest_waiting_model() {
        let l = [load(1, 0, Some(5), None), load(2, 0, Some(9), None)];
        assert_eq!(one(1, &l), Decision::Wait);
        assert_eq!(one(2, &l), GO);
        // Two places: a second model starts next to the first.
        let l = [load(1, 1, None, Some((60, 0))), load(2, 0, Some(1), None)];
        assert_eq!(decide(id(2), 4, Some(2), &l, RULE), GO);
    }
}
