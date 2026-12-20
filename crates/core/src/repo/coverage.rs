//! `scan_unit_coverage` (WP5; `docs/design/stage2.md` § 3.8, § 9.6, D1).

// Row tuples of `query_as` are spelled out where they are read.
#![allow(clippy::type_complexity)]

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{AgentClass, CoverageReason, class_bit};
use crate::repo::scans::parse_db;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageRow {
    /// `path#qualified_name`, stable across snapshots.
    pub unit_ref: String,
    pub file_path: String,
    pub tier: i16,
    pub priority: i32,
    /// Bitmask of [`crate::domain::class_bit`].
    pub classes_planned: i16,
    pub classes_done: i16,
    pub reason: Option<CoverageReason>,
}

/// One aggregated node of `scans.coverage` (directory, file or unit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageNodeRow {
    pub path: String,
    /// `dir`, `file` or `unit`.
    pub kind: &'static str,
    pub units: i32,
    pub units_complete: i32,
    pub gaps: i32,
    pub reasons: Vec<CoverageReason>,
    pub tier: Option<i16>,
}

/// Inserts the plan (one row per planned unit); a re-run of `scan.plan` keeps existing rows
/// (`ON CONFLICT DO NOTHING`). Returns the number inserted.
pub async fn insert_plan(
    conn: &mut PgConnection,
    scan_id: Uuid,
    rows: &[CoverageRow],
) -> AppResult<u64> {
    let mut inserted = 0;
    for chunk in rows.chunks(5000) {
        let refs: Vec<&str> = chunk.iter().map(|r| r.unit_ref.as_str()).collect();
        let paths: Vec<&str> = chunk.iter().map(|r| r.file_path.as_str()).collect();
        let tiers: Vec<i16> = chunk.iter().map(|r| r.tier).collect();
        let prios: Vec<i32> = chunk.iter().map(|r| r.priority).collect();
        let planned: Vec<i16> = chunk.iter().map(|r| r.classes_planned).collect();
        let done: Vec<i16> = chunk.iter().map(|r| r.classes_done).collect();
        let reasons: Vec<Option<&str>> =
            chunk.iter().map(|r| r.reason.map(|x| x.as_str())).collect();
        let r = sqlx::query(
            "INSERT INTO scan_unit_coverage (scan_id, unit_ref, file_path, tier, priority, \
               classes_planned, classes_done, reason) \
             SELECT $1, * FROM unnest($2::text[], $3::text[], $4::smallint[], $5::int[], \
               $6::smallint[], $7::smallint[], $8::text[]) \
             ON CONFLICT (scan_id, unit_ref) DO NOTHING",
        )
        .bind(scan_id)
        .bind(&refs)
        .bind(&paths)
        .bind(&tiers)
        .bind(&prios)
        .bind(&planned)
        .bind(&done)
        .bind(&reasons)
        .execute(&mut *conn)
        .await?;
        inserted += r.rows_affected();
    }
    Ok(inserted)
}

/// Sets the class bit for the primary target units of a completed hunt task.
pub async fn mark_done(
    conn: &mut PgConnection,
    scan_id: Uuid,
    unit_refs: &[String],
    class: AgentClass,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE scan_unit_coverage SET classes_done = classes_done | ($3::smallint & classes_planned) \
         WHERE scan_id = $1 AND unit_ref = ANY($2)",
    )
    .bind(scan_id)
    .bind(unit_refs)
    .bind(class_bit(class))
    .execute(conn)
    .await?;
    Ok(())
}

/// Records `reason` on every unit with open classes that has no reason yet (finalise).
pub async fn set_gap_reason(
    conn: &mut PgConnection,
    scan_id: Uuid,
    reason: CoverageReason,
) -> AppResult<u64> {
    let r = sqlx::query(
        "UPDATE scan_unit_coverage SET reason = $2 \
         WHERE scan_id = $1 AND classes_done <> classes_planned AND reason IS NULL",
    )
    .bind(scan_id)
    .bind(reason.as_str())
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Records `reason` on the given units when they still have open classes (a failed task's
/// targets get `task_failed` before the global reason of finalise).
pub async fn set_reason_for(
    conn: &mut PgConnection,
    scan_id: Uuid,
    unit_refs: &[String],
    reason: CoverageReason,
) -> AppResult<u64> {
    let r = sqlx::query(
        "UPDATE scan_unit_coverage SET reason = $3 \
         WHERE scan_id = $1 AND unit_ref = ANY($2) AND classes_done <> classes_planned \
           AND reason IS NULL",
    )
    .bind(scan_id)
    .bind(unit_refs)
    .bind(reason.as_str())
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Every coverage row of a scan, by path then unit (tests, benchmark output).
pub async fn rows(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<CoverageRow>> {
    let list: Vec<(String, String, i16, i32, i16, i16, Option<String>)> = sqlx::query_as(
        "SELECT unit_ref, file_path, tier, priority, classes_planned, classes_done, reason \
         FROM scan_unit_coverage WHERE scan_id = $1 ORDER BY file_path, unit_ref",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(
            |(unit_ref, file_path, tier, priority, planned, done, reason)| {
                Ok(CoverageRow {
                    unit_ref,
                    file_path,
                    tier,
                    priority,
                    classes_planned: planned,
                    classes_done: done,
                    reason: reason
                        .as_deref()
                        .map(|r| parse_db(r, CoverageReason::parse, "coverage reason"))
                        .transpose()?,
                })
            },
        )
        .collect()
}

fn reasons_of(list: Vec<String>) -> AppResult<Vec<CoverageReason>> {
    let mut out: Vec<CoverageReason> = list
        .iter()
        .map(|r| parse_db(r, CoverageReason::parse, "coverage reason"))
        .collect::<AppResult<_>>()?;
    out.sort();
    out.dedup();
    Ok(out)
}

/// Aggregation below `path_prefix` (one level of directories, files, or a file's units).
///
/// - `path_prefix = None` or a directory (`src/routes`): one node per child directory and file
///   directly below it;
/// - `path_prefix` naming a file exactly: one node per unit of that file.
///
/// `gaps_only` keeps nodes with at least one gap. Returns the page (1-based) and the total.
pub async fn aggregate(
    pool: &PgPool,
    scan_id: Uuid,
    path_prefix: Option<&str>,
    gaps_only: bool,
    page: u32,
    per_page: u32,
) -> AppResult<(Vec<CoverageNodeRow>, i64)> {
    let (page, per_page) = super::clamp_page(Some(page), Some(per_page));
    let offset = super::offset(page, per_page);
    let prefix = path_prefix
        .map(|p| p.trim_matches('/').to_owned())
        .filter(|p| !p.is_empty());

    // A file: its units.
    if let Some(p) = &prefix {
        let is_file: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scan_unit_coverage WHERE scan_id = $1 AND file_path = $2)",
        )
        .bind(scan_id)
        .bind(p)
        .fetch_one(pool)
        .await?;
        if is_file {
            let total: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM scan_unit_coverage WHERE scan_id = $1 AND file_path = $2 \
                 AND (NOT $3 OR classes_done <> classes_planned)",
            )
            .bind(scan_id)
            .bind(p)
            .bind(gaps_only)
            .fetch_one(pool)
            .await?;
            let list: Vec<(String, i16, i16, i16, Option<String>)> = sqlx::query_as(
                "SELECT unit_ref, tier, classes_planned, classes_done, reason FROM scan_unit_coverage \
                 WHERE scan_id = $1 AND file_path = $2 AND (NOT $3 OR classes_done <> classes_planned) \
                 ORDER BY unit_ref LIMIT $4 OFFSET $5",
            )
            .bind(scan_id)
            .bind(p)
            .bind(gaps_only)
            .bind(i64::from(per_page))
            .bind(offset)
            .fetch_all(pool)
            .await?;
            let nodes = list
                .into_iter()
                .map(|(unit_ref, tier, planned, done, reason)| {
                    let gap = planned != done;
                    Ok(CoverageNodeRow {
                        path: unit_ref,
                        kind: "unit",
                        units: 1,
                        units_complete: i32::from(!gap),
                        gaps: i32::from(gap),
                        reasons: reasons_of(reason.into_iter().collect())?,
                        tier: Some(tier),
                    })
                })
                .collect::<AppResult<Vec<_>>>()?;
            return Ok((nodes, total));
        }
    }

    // A directory level: group by the next path segment below the prefix.
    let base = prefix.as_ref().map(|p| format!("{p}/")).unwrap_or_default();
    let like = format!("{}%", super::like_escape(&base));
    let list: Vec<(String, bool, i64, i64, Vec<String>, Option<i16>)> = sqlx::query_as(
        "WITH rel AS ( \
           SELECT substr(file_path, char_length($2) + 1) AS rest, classes_planned, classes_done, \
             reason, tier FROM scan_unit_coverage \
           WHERE scan_id = $1 AND file_path LIKE $3 ESCAPE '\\' ), \
         grouped AS ( \
           SELECT split_part(rest, '/', 1) AS head, position('/' in rest) = 0 AS is_file, \
             count(*) AS units, count(*) FILTER (WHERE classes_done = classes_planned) AS complete, \
             coalesce(array_agg(DISTINCT reason) FILTER (WHERE reason IS NOT NULL), '{}') AS reasons, \
             min(tier) AS tier \
           FROM rel GROUP BY 1, 2 ) \
         SELECT head, is_file, units, complete, reasons, tier FROM grouped \
         WHERE NOT $4 OR units > complete ORDER BY is_file, head",
    )
    .bind(scan_id)
    .bind(&base)
    .bind(&like)
    .bind(gaps_only)
    .fetch_all(pool)
    .await?;
    let total = list.len() as i64;
    let nodes = list
        .into_iter()
        .skip(offset.max(0) as usize)
        .take(per_page as usize)
        .map(|(head, is_file, units, complete, reasons, tier)| {
            Ok(CoverageNodeRow {
                path: format!("{base}{head}"),
                kind: if is_file { "file" } else { "dir" },
                units: units as i32,
                units_complete: complete as i32,
                gaps: (units - complete) as i32,
                reasons: reasons_of(reasons)?,
                tier,
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
    Ok((nodes, total))
}

/// Units the project's previous finished full scan left with open classes (carry-over, § 9.2).
pub async fn previous_gaps(pool: &PgPool, project_id: Uuid) -> AppResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT c.unit_ref FROM scan_unit_coverage c WHERE c.scan_id = ( \
           SELECT id FROM scans WHERE project_id = $1 AND kind = 'full' \
             AND status IN ('completed', 'partial', 'cancelled') \
           ORDER BY finished_at DESC NULLS LAST, created_at DESC LIMIT 1) \
         AND c.classes_done <> c.classes_planned ORDER BY c.unit_ref",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}
