//! Spend ledger of LLM runs outside scans (`docs/design/stage2.md` § 30.12): aptitude probe runs,
//! proposals (judge) and profile model-layer runs. Same discipline as a scan's budget (§ 4.7):
//! every call reserves its worst-case cost first with one atomic conditional `UPDATE`
//! (`spent + reserved + micros <= ceiling`, run still `running`, no cancel requested), then
//! settles the actual cost or releases the reservation. A crash leaves at most the open
//! reservation, which the job's next attempt releases with [`release_all`] before resuming.
//! Worker only (the grants give the API no `UPDATE` of these columns).

use sqlx::PgConnection;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::Micros;

/// The run a reservation is charged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendRun {
    /// `llm_probe_runs.id`.
    Probe(Uuid),
    /// `llm_setup_proposals.id` (judge calls).
    Proposal(Uuid),
    /// `project_profile_runs.id`.
    Profile(Uuid),
}

impl SpendRun {
    fn table(self) -> &'static str {
        match self {
            SpendRun::Probe(_) => "llm_probe_runs",
            SpendRun::Proposal(_) => "llm_setup_proposals",
            SpendRun::Profile(_) => "project_profile_runs",
        }
    }

    fn id(self) -> Uuid {
        match self {
            SpendRun::Probe(id) | SpendRun::Proposal(id) | SpendRun::Profile(id) => id,
        }
    }

    /// Proposals have no cancel request column.
    fn not_cancelled(self) -> &'static str {
        match self {
            SpendRun::Proposal(_) => "",
            _ => " AND cancel_requested_at IS NULL",
        }
    }
}

/// Whether the reservation was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    Granted,
    /// Ceiling reached, run no longer running, or a cancel was requested.
    Denied,
}

/// Reserves `micros` (the call's worst case, never negative) on `run`.
pub async fn reserve(conn: &mut PgConnection, run: SpendRun, micros: Micros) -> AppResult<Reserve> {
    let sql = format!(
        "UPDATE {} SET cost_reserved_micros = cost_reserved_micros + $2
          WHERE id = $1 AND status = 'running'{}
            AND cost_spent_micros + cost_reserved_micros + $2 <= cost_ceiling_micros",
        run.table(),
        run.not_cancelled()
    );
    let n = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(run.id())
        .bind(micros.max(0))
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(if n == 1 {
        Reserve::Granted
    } else {
        Reserve::Denied
    })
}

/// What one finished call cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settle {
    /// The amount [`reserve`] granted for this call.
    pub reserved: Micros,
    pub actual: Micros,
    pub tokens_in: i64,
    pub tokens_out: i64,
    /// The provider reported no usage: the reservation was charged (§ 4.7).
    pub incomplete: bool,
}

/// Replaces the call's reservation by its actual cost.
pub async fn settle(conn: &mut PgConnection, run: SpendRun, s: Settle) -> AppResult<()> {
    let sql = format!(
        "UPDATE {} SET cost_reserved_micros = greatest(cost_reserved_micros - $2, 0),
                       cost_spent_micros = cost_spent_micros + $3,
                       tokens_in = tokens_in + $4, tokens_out = tokens_out + $5,
                       cost_incomplete = cost_incomplete OR $6
          WHERE id = $1",
        run.table()
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(run.id())
        .bind(s.reserved.max(0))
        .bind(s.actual.max(0))
        .bind(s.tokens_in.max(0))
        .bind(s.tokens_out.max(0))
        .bind(s.incomplete)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Returns an unused reservation (the call was not made).
pub async fn release(conn: &mut PgConnection, run: SpendRun, reserved: Micros) -> AppResult<()> {
    let sql = format!(
        "UPDATE {} SET cost_reserved_micros = greatest(cost_reserved_micros - $2, 0) WHERE id = $1",
        run.table()
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(run.id())
        .bind(reserved.max(0))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Drops every open reservation of `run` (start of a job attempt; nothing of this run is in
/// flight then, one job per run).
pub async fn release_all(conn: &mut PgConnection, run: SpendRun) -> AppResult<()> {
    let sql = format!(
        "UPDATE {} SET cost_reserved_micros = 0 WHERE id = $1",
        run.table()
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(run.id())
        .execute(&mut *conn)
        .await?;
    Ok(())
}
