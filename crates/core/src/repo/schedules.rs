//! `scan_schedules` (WP8 for the CRUD, used by WP5's scheduler tick; `docs/design/stage2.md`
//! § 17).

use sqlx::{FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{self, AppError, AppResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub cron: String,
    pub time_zone: String,
    pub branch: Option<String>,
    pub enabled: bool,
    pub next_run_at: Option<OffsetDateTime>,
    pub last_run_at: Option<OffsetDateTime>,
    pub last_scan_id: Option<Uuid>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A validated schedule (cron parsed, at most one run per 15 minutes, `next_run_at` computed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleInput {
    /// `None` creates a schedule.
    pub id: Option<Uuid>,
    pub project_id: Uuid,
    pub cron: String,
    pub time_zone: String,
    pub branch: Option<String>,
    pub enabled: bool,
    pub next_run_at: Option<OffsetDateTime>,
    pub by: Uuid,
}

/// Most schedules per project (checked by the API).
pub const MAX_PER_PROJECT: usize = 20;

/// Shortest allowed interval between two runs of one schedule (§ 17).
pub const MIN_INTERVAL: time::Duration = time::Duration::minutes(15);

/// Why a cron expression or time zone was refused (the `FieldError.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleRefused {
    /// Not five whitespace-separated fields, or croner refused it.
    InvalidCron,
    /// Two runs closer than [`MIN_INTERVAL`].
    TooFrequent,
    /// The pattern never matches.
    NeverRuns,
    /// Not an IANA time zone name.
    InvalidTimeZone,
}

impl ScheduleRefused {
    pub fn field(self) -> &'static str {
        match self {
            Self::InvalidTimeZone => "time_zone",
            _ => "cron",
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidCron => "invalid_format",
            Self::TooFrequent => "too_frequent",
            Self::NeverRuns => "never_runs",
            Self::InvalidTimeZone => "invalid_format",
        }
    }
}

/// A parsed schedule: computes occurrences in its time zone.
#[derive(Debug, Clone)]
pub struct CronSchedule {
    cron: croner::Cron,
    tz: chrono_tz::Tz,
}

fn to_chrono(t: OffsetDateTime, tz: chrono_tz::Tz) -> Option<chrono::DateTime<chrono_tz::Tz>> {
    let nanos = t.unix_timestamp_nanos();
    let secs = i64::try_from(nanos.div_euclid(1_000_000_000)).ok()?;
    let sub = u32::try_from(nanos.rem_euclid(1_000_000_000)).ok()?;
    chrono::DateTime::from_timestamp(secs, sub).map(|d| d.with_timezone(&tz))
}

fn to_time(t: &chrono::DateTime<chrono_tz::Tz>) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(t.timestamp()).ok()
}

impl CronSchedule {
    /// Parses a standard 5-field cron expression (no seconds, no years, no `@` aliases) and an
    /// IANA time zone name.
    pub fn parse(cron: &str, time_zone: &str) -> Result<Self, ScheduleRefused> {
        if cron.len() > 100 || cron.split_whitespace().count() != 5 || cron.contains('@') {
            return Err(ScheduleRefused::InvalidCron);
        }
        if time_zone.is_empty() || time_zone.len() > 64 {
            return Err(ScheduleRefused::InvalidTimeZone);
        }
        let tz: chrono_tz::Tz = time_zone
            .parse()
            .map_err(|_| ScheduleRefused::InvalidTimeZone)?;
        let cron = croner::parser::CronParser::builder()
            .seconds(croner::parser::Seconds::Disallowed)
            .year(croner::parser::Year::Disallowed)
            .build()
            .parse(cron)
            .map_err(|_| ScheduleRefused::InvalidCron)?;
        Ok(Self { cron, tz })
    }

    /// The first `n` occurrences strictly after `after` (fewer when the pattern ends).
    pub fn next_runs(&self, after: OffsetDateTime, n: usize) -> Vec<OffsetDateTime> {
        let Some(start) = to_chrono(after, self.tz) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(n);
        let mut cur = start;
        while out.len() < n {
            match self.cron.find_next_occurrence(&cur, false) {
                Ok(next) => {
                    let Some(t) = to_time(&next) else { break };
                    out.push(t);
                    cur = next;
                }
                Err(_) => break,
            }
        }
        out
    }

    /// The next occurrence strictly after `after`.
    pub fn next_run(&self, after: OffsetDateTime) -> Option<OffsetDateTime> {
        self.next_runs(after, 1).into_iter().next()
    }

    /// § 17: at most one run per 15 minutes. Cron fields are a product (minutes x hours x days
    /// x months), so a too-short gap shows on the first day that has one; the scan covers 5,000
    /// occurrences or five years from `from` (leap days included), whichever ends first.
    pub fn check_interval(&self, from: OffsetDateTime) -> Result<(), ScheduleRefused> {
        let Some(mut cur) = to_chrono(from, self.tz) else {
            return Err(ScheduleRefused::NeverRuns);
        };
        let horizon = from + time::Duration::days(5 * 366);
        let mut prev: Option<OffsetDateTime> = None;
        for _ in 0..5000 {
            let Ok(next) = self.cron.find_next_occurrence(&cur, false) else {
                break;
            };
            let Some(t) = to_time(&next) else { break };
            if let Some(p) = prev
                && t - p < MIN_INTERVAL
            {
                return Err(ScheduleRefused::TooFrequent);
            }
            if t > horizon {
                break;
            }
            prev = Some(t);
            cur = next;
        }
        if prev.is_none() {
            return Err(ScheduleRefused::NeverRuns);
        }
        Ok(())
    }
}

const COLUMNS: &str = "id, project_id, cron, time_zone, branch, enabled, next_run_at, \
    last_run_at, last_scan_id, created_by, created_at, updated_at";

#[derive(FromRow)]
struct ScheduleDb {
    id: Uuid,
    project_id: Uuid,
    cron: String,
    time_zone: String,
    branch: Option<String>,
    enabled: bool,
    next_run_at: Option<OffsetDateTime>,
    last_run_at: Option<OffsetDateTime>,
    last_scan_id: Option<Uuid>,
    created_by: Option<Uuid>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl From<ScheduleDb> for ScheduleRow {
    fn from(d: ScheduleDb) -> Self {
        Self {
            id: d.id,
            project_id: d.project_id,
            cron: d.cron,
            time_zone: d.time_zone,
            branch: d.branch,
            enabled: d.enabled,
            next_run_at: d.next_run_at,
            last_run_at: d.last_run_at,
            last_scan_id: d.last_scan_id,
            created_by: d.created_by,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

/// The project's schedules, oldest first.
pub async fn list(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<ScheduleRow>> {
    let rows = sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM scan_schedules WHERE project_id = $1 ORDER BY created_at, id"
    )))
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(Into::into).collect())
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<ScheduleRow>> {
    Ok(sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM scan_schedules WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(Into::into))
}

/// Number of schedules of a project (the API's [`MAX_PER_PROJECT`] check). Call it inside the
/// transaction that inserts: it takes a per-project transaction lock first, so two concurrent
/// creations cannot both pass the check.
pub async fn count(conn: &mut PgConnection, project_id: Uuid) -> AppResult<i64> {
    super::findings::advisory_lock(&mut *conn, "scan_schedules", project_id).await?;
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM scan_schedules WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(conn)
            .await?,
    )
}

fn map_write(e: sqlx::Error) -> AppError {
    if error::is_check_violation(&e, None) {
        return AppError::invalid_field("cron", "invalid_format");
    }
    if error::is_foreign_key_violation(&e) {
        return AppError::not_found();
    }
    e.into()
}

/// `not_found` when `input.id` names a schedule of another project (or none).
pub async fn upsert(
    conn: &mut PgConnection,
    input: &ScheduleInput,
) -> AppResult<(Option<ScheduleRow>, ScheduleRow)> {
    match input.id {
        None => {
            let row = sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
                "INSERT INTO scan_schedules (project_id, cron, time_zone, branch, enabled, \
                   next_run_at, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {COLUMNS}"
            )))
            .bind(input.project_id)
            .bind(&input.cron)
            .bind(&input.time_zone)
            .bind(&input.branch)
            .bind(input.enabled)
            .bind(input.next_run_at)
            .bind(input.by)
            .fetch_one(conn)
            .await
            .map_err(map_write)?;
            Ok((None, row.into()))
        }
        Some(id) => {
            let before: ScheduleRow =
                sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
                    "SELECT {COLUMNS} FROM scan_schedules WHERE id = $1 AND project_id = $2 \
                     FOR UPDATE"
                )))
                .bind(id)
                .bind(input.project_id)
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(AppError::not_found)?
                .into();
            let after = sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
                "UPDATE scan_schedules SET cron = $2, time_zone = $3, branch = $4, enabled = $5, \
                   next_run_at = $6 WHERE id = $1 RETURNING {COLUMNS}"
            )))
            .bind(id)
            .bind(&input.cron)
            .bind(&input.time_zone)
            .bind(&input.branch)
            .bind(input.enabled)
            .bind(input.next_run_at)
            .fetch_one(conn)
            .await
            .map_err(map_write)?;
            Ok((Some(before), after.into()))
        }
    }
}

/// Deletes a schedule; returns the deleted row (`None` when absent).
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<ScheduleRow>> {
    Ok(sqlx::query_as::<_, ScheduleDb>(sqlx::AssertSqlSafe(format!(
        "DELETE FROM scan_schedules WHERE id = $1 RETURNING {COLUMNS}"
    )))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .map(Into::into))
}

/// Scheduler tick: enabled schedules of active projects due at `now`, locked
/// `FOR UPDATE SKIP LOCKED` in the caller's transaction.
pub async fn claim_due(
    conn: &mut PgConnection,
    now: OffsetDateTime,
    limit: i64,
) -> AppResult<Vec<ScheduleRow>> {
    // WP5 (scheduler tick, § 17).
    type Row = (
        Uuid,
        Uuid,
        String,
        String,
        Option<String>,
        bool,
        Option<OffsetDateTime>,
        Option<OffsetDateTime>,
        Option<Uuid>,
        Option<Uuid>,
        OffsetDateTime,
        OffsetDateTime,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.project_id, s.cron, s.time_zone, s.branch, s.enabled, s.next_run_at, \
           s.last_run_at, s.last_scan_id, s.created_by, s.created_at, s.updated_at \
         FROM scan_schedules s JOIN projects p ON p.id = s.project_id \
         WHERE s.enabled AND s.next_run_at <= $1 AND p.archived_at IS NULL \
         ORDER BY s.next_run_at, s.id LIMIT $2 FOR UPDATE OF s SKIP LOCKED",
    )
    .bind(now)
    .bind(limit.max(0))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ScheduleRow {
            id: r.0,
            project_id: r.1,
            cron: r.2,
            time_zone: r.3,
            branch: r.4,
            enabled: r.5,
            next_run_at: r.6,
            last_run_at: r.7,
            last_scan_id: r.8,
            created_by: r.9,
            created_at: r.10,
            updated_at: r.11,
        })
        .collect())
}

/// Records a run (or a skipped run: `scan_id = None`) and the next occurrence.
pub async fn record_run(
    conn: &mut PgConnection,
    id: Uuid,
    ran_at: OffsetDateTime,
    scan_id: Option<Uuid>,
    next_run_at: Option<OffsetDateTime>,
) -> AppResult<()> {
    // WP5: the worker may update only these three columns (§ 3.9). A skipped run keeps the
    // previous `last_scan_id`.
    sqlx::query(
        "UPDATE scan_schedules SET last_run_at = $2, \
           last_scan_id = coalesce($3, last_scan_id), next_run_at = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(ran_at)
    .bind(scan_id)
    .bind(next_run_at)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn parses_five_field_expressions_only() {
        assert!(CronSchedule::parse("0 3 * * *", "UTC").is_ok());
        assert!(CronSchedule::parse("*/15 * * * 1-5", "Europe/Prague").is_ok());
        for bad in [
            "0 3 * *",
            "0 0 3 * * *",
            "@daily",
            "x 3 * * *",
            "0 3 * * * 2027",
        ] {
            assert_eq!(
                CronSchedule::parse(bad, "UTC").unwrap_err(),
                ScheduleRefused::InvalidCron,
                "{bad}"
            );
        }
        assert_eq!(
            CronSchedule::parse("0 3 * * *", "Mars/Olympus").unwrap_err(),
            ScheduleRefused::InvalidTimeZone
        );
    }

    #[test]
    fn at_most_one_run_per_fifteen_minutes() {
        let now = datetime!(2026-12-20 10:07 UTC);
        let ok = ["*/15 * * * *", "0 3 * * *", "0,30 * * * *", "0 0 29 2 *"];
        for c in ok {
            assert_eq!(
                CronSchedule::parse(c, "UTC").unwrap().check_interval(now),
                Ok(()),
                "{c}"
            );
        }
        for c in ["* * * * *", "*/5 * * * *", "0,10 3 * * *"] {
            assert_eq!(
                CronSchedule::parse(c, "UTC").unwrap().check_interval(now),
                Err(ScheduleRefused::TooFrequent),
                "{c}"
            );
        }
        // Across midnight: 23:55 and 00:05.
        let s = CronSchedule::parse("55,5 23,0 * * *", "UTC").unwrap();
        assert_eq!(s.check_interval(now), Err(ScheduleRefused::TooFrequent));
        // A day that does not exist never runs.
        assert_eq!(
            CronSchedule::parse("0 0 31 2 *", "UTC").map(|s| s.check_interval(now)),
            Ok(Err(ScheduleRefused::NeverRuns))
        );
    }

    #[test]
    fn next_runs_follow_the_time_zone() {
        let s = CronSchedule::parse("0 3 * * *", "Europe/Prague").unwrap();
        let runs = s.next_runs(datetime!(2026-12-20 10:00 UTC), 3);
        assert_eq!(
            runs,
            vec![
                datetime!(2026-12-21 2:00 UTC),
                datetime!(2026-12-22 2:00 UTC),
                datetime!(2026-12-23 2:00 UTC)
            ]
        );
        // Summer time: 03:00 CEST is 01:00 UTC.
        let summer = s.next_run(datetime!(2027-07-01 12:00 UTC)).unwrap();
        assert_eq!(summer, datetime!(2027-07-02 1:00 UTC));
    }
}
