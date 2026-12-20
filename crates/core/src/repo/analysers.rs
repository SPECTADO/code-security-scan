//! `analyser_runs` and `analyser_hits` (WP5; `docs/design/stage2.md` § 3.5, § 19). The worker
//! records each tool run and its normalised hits (parsed by `crates/analysers`, WP11), Hunters'
//! dispositions update the hits, and `scans.analyser_hits` (WP8) lists them. Hits never become
//! findings by themselves; gitleaks hits are stored redacted only.

use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{AnalyserRunStatus, AnalyserTool, HitDisposition};
use crate::repo::scans::parse_db;

/// One `analyser_runs` row.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyserRunRow {
    pub scan_id: Uuid,
    pub tool: AnalyserTool,
    pub tool_version: Option<String>,
    pub image_digest: Option<String>,
    pub rules_source: Option<String>,
    pub status: AnalyserRunStatus,
    pub exit_code: Option<i32>,
    pub stats: serde_json::Value,
}

/// A hit to insert (from `analysers::AnalyserHit`, already redacted and size-capped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAnalyserHit {
    pub tool: AnalyserTool,
    pub rule_id: String,
    pub file_path: String,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub tool_severity: Option<String>,
    /// CVSS base score of the advisory (`0.0`..`10.0`, one decimal), dependency hits only.
    pub cvss_score: Option<String>,
    pub message: String,
    pub cwe: Vec<String>,
    pub package: Option<String>,
    pub package_version: Option<String>,
    pub advisory_id: Option<String>,
    pub secret_redacted: bool,
    pub hit_fingerprint: String,
}

/// One stored hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyserHitRow {
    pub id: i64,
    pub scan_id: Uuid,
    pub hit: NewAnalyserHit,
    pub disposition: HitDisposition,
}

/// Filter of `scans.analyser_hits`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HitFilter {
    pub tool: Option<AnalyserTool>,
    pub disposition: Option<HitDisposition>,
    pub path_prefix: Option<String>,
}

/// Inserts or replaces the run row of `run.tool` (idempotent phase re-run).
pub async fn upsert_run(conn: &mut PgConnection, run: &AnalyserRunRow) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO analyser_runs (scan_id, tool, tool_version, image_digest, rules_source, status, \
           exit_code, stats) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (scan_id, tool) DO UPDATE SET tool_version = EXCLUDED.tool_version, \
           image_digest = EXCLUDED.image_digest, rules_source = EXCLUDED.rules_source, \
           status = EXCLUDED.status, exit_code = EXCLUDED.exit_code, stats = EXCLUDED.stats",
    )
    .bind(run.scan_id)
    .bind(run.tool.as_str())
    .bind(&run.tool_version)
    .bind(&run.image_digest)
    .bind(&run.rules_source)
    .bind(run.status.as_str())
    .bind(run.exit_code)
    .bind(&run.stats)
    .execute(conn)
    .await?;
    Ok(())
}

type RunTuple = (
    Uuid,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    Option<i32>,
    serde_json::Value,
);

pub async fn runs(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<AnalyserRunRow>> {
    let list: Vec<RunTuple> = sqlx::query_as(
        "SELECT scan_id, tool, tool_version, image_digest, rules_source, status, exit_code, stats \
         FROM analyser_runs WHERE scan_id = $1 ORDER BY tool",
    )
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(
            |(
                scan_id,
                tool,
                tool_version,
                image_digest,
                rules_source,
                status,
                exit_code,
                stats,
            )| {
                Ok(AnalyserRunRow {
                    scan_id,
                    tool: parse_db(&tool, AnalyserTool::parse, "analyser tool")?,
                    tool_version,
                    image_digest,
                    rules_source,
                    status: parse_db(&status, AnalyserRunStatus::parse, "analyser run status")?,
                    exit_code,
                    stats,
                })
            },
        )
        .collect()
}

/// Replaces the hits of one tool in one scan (delete + insert in one transaction, so a re-run
/// of the phase leaves exactly one set); returns the new ids in input order.
pub async fn replace_hits(
    conn: &mut PgConnection,
    scan_id: Uuid,
    tool: AnalyserTool,
    hits: &[NewAnalyserHit],
) -> AppResult<Vec<i64>> {
    let mut tx = conn.begin().await?;
    sqlx::query("DELETE FROM analyser_hits WHERE scan_id = $1 AND tool = $2")
        .bind(scan_id)
        .bind(tool.as_str())
        .execute(&mut *tx)
        .await?;
    let mut ids = Vec::with_capacity(hits.len());
    for h in hits {
        if h.tool != tool {
            return Err(crate::error::AppError::bad_request("hit of another tool"));
        }
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO analyser_hits (scan_id, tool, rule_id, file_path, start_line, end_line, \
               tool_severity, message, cwe, package, package_version, advisory_id, secret_redacted, \
               hit_fingerprint, cvss_score) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id",
        )
        .bind(scan_id)
        .bind(tool.as_str())
        .bind(&h.rule_id)
        .bind(&h.file_path)
        .bind(h.start_line)
        .bind(h.end_line)
        .bind(&h.tool_severity)
        .bind(&h.message)
        .bind(&h.cwe)
        .bind(&h.package)
        .bind(&h.package_version)
        .bind(&h.advisory_id)
        .bind(h.secret_redacted)
        .bind(&h.hit_fingerprint)
        .bind(&h.cvss_score)
        .fetch_one(&mut *tx)
        .await?;
        ids.push(id);
    }
    tx.commit().await?;
    Ok(ids)
}

#[derive(sqlx::FromRow)]
struct HitDb {
    id: i64,
    scan_id: Uuid,
    tool: String,
    rule_id: String,
    file_path: String,
    start_line: Option<i32>,
    end_line: Option<i32>,
    tool_severity: Option<String>,
    cvss_score: Option<String>,
    message: String,
    cwe: Vec<String>,
    package: Option<String>,
    package_version: Option<String>,
    advisory_id: Option<String>,
    secret_redacted: bool,
    hit_fingerprint: String,
    disposition: String,
}

const HIT_COLS: &str = "id, scan_id, tool, rule_id, file_path, start_line, end_line, tool_severity, \
     cvss_score, message, cwe, package, package_version, advisory_id, secret_redacted, \
     hit_fingerprint, disposition";

fn hit_row(t: HitDb) -> AppResult<AnalyserHitRow> {
    Ok(AnalyserHitRow {
        id: t.id,
        scan_id: t.scan_id,
        hit: NewAnalyserHit {
            tool: parse_db(&t.tool, AnalyserTool::parse, "analyser tool")?,
            rule_id: t.rule_id,
            file_path: t.file_path,
            start_line: t.start_line,
            end_line: t.end_line,
            tool_severity: t.tool_severity,
            cvss_score: t.cvss_score,
            message: t.message,
            cwe: t.cwe,
            package: t.package,
            package_version: t.package_version,
            advisory_id: t.advisory_id,
            secret_redacted: t.secret_redacted,
            hit_fingerprint: t.hit_fingerprint,
        },
        disposition: parse_db(&t.disposition, HitDisposition::parse, "hit disposition")?,
    })
}

/// Hits by id within one scan (Hunter input, `get_analyser_hits` tool).
pub async fn hits_by_id(
    pool: &PgPool,
    scan_id: Uuid,
    ids: &[i64],
) -> AppResult<Vec<AnalyserHitRow>> {
    let list: Vec<HitDb> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HIT_COLS} FROM analyser_hits WHERE scan_id = $1 AND id = ANY($2) ORDER BY id"
    )))
    .bind(scan_id)
    .bind(ids)
    .fetch_all(pool)
    .await?;
    list.into_iter().map(hit_row).collect()
}

/// Every hit of a scan, by tool, path and line (planner input).
pub async fn all_hits(pool: &PgPool, scan_id: Uuid) -> AppResult<Vec<AnalyserHitRow>> {
    let list: Vec<HitDb> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HIT_COLS} FROM analyser_hits WHERE scan_id = $1 \
         ORDER BY tool, file_path, start_line NULLS FIRST, id"
    )))
    .bind(scan_id)
    .fetch_all(pool)
    .await?;
    list.into_iter().map(hit_row).collect()
}

/// Sets the disposition of hits of one scan (Hunter results; `not_reviewed` at finalise for
/// everything still `pending`). A hit already `used_in_candidate` keeps that disposition.
pub async fn set_dispositions(
    conn: &mut PgConnection,
    scan_id: Uuid,
    ids: &[i64],
    disposition: HitDisposition,
) -> AppResult<u64> {
    let r = sqlx::query(
        "UPDATE analyser_hits SET disposition = $3 WHERE scan_id = $1 AND id = ANY($2) \
           AND disposition <> 'used_in_candidate'",
    )
    .bind(scan_id)
    .bind(ids)
    .bind(disposition.as_str())
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Marks every `pending` hit of the scan `not_reviewed` (finalise).
pub async fn finalise_pending(conn: &mut PgConnection, scan_id: Uuid) -> AppResult<u64> {
    let r = sqlx::query(
        "UPDATE analyser_hits SET disposition = 'not_reviewed' \
         WHERE scan_id = $1 AND disposition = 'pending'",
    )
    .bind(scan_id)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Largest page [`list_hits`] returns: every hit of one tool run (`analysers::MAX_HITS`), so
/// the agents' masking set can read all gitleaks hits at once. The API clamps its own pages.
pub const MAX_HIT_PAGE: u32 = 20_000;

/// `scans.analyser_hits`: offset page ordered by tool, path, line; returns the page and the
/// total count.
pub async fn list_hits(
    pool: &PgPool,
    scan_id: Uuid,
    filter: &HitFilter,
    limit: u32,
    offset: u32,
) -> AppResult<(Vec<AnalyserHitRow>, i64)> {
    let like = filter
        .path_prefix
        .as_deref()
        .map(|p| format!("{}%", super::like_escape(p)));
    let cond = "scan_id = $1 AND ($2::text IS NULL OR tool = $2) \
         AND ($3::text IS NULL OR disposition = $3) \
         AND ($4::text IS NULL OR file_path LIKE $4 ESCAPE '\\')";
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM analyser_hits WHERE {cond}"
    )))
    .bind(scan_id)
    .bind(filter.tool.map(|t| t.as_str()))
    .bind(filter.disposition.map(|d| d.as_str()))
    .bind(&like)
    .fetch_one(pool)
    .await?;
    let list: Vec<HitDb> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HIT_COLS} FROM analyser_hits WHERE {cond} \
         ORDER BY tool, file_path, start_line NULLS FIRST, id LIMIT $5 OFFSET $6"
    )))
    .bind(scan_id)
    .bind(filter.tool.map(|t| t.as_str()))
    .bind(filter.disposition.map(|d| d.as_str()))
    .bind(&like)
    .bind(i64::from(limit.clamp(1, MAX_HIT_PAGE)))
    .bind(i64::from(offset))
    .fetch_all(pool)
    .await?;
    Ok((
        list.into_iter().map(hit_row).collect::<AppResult<_>>()?,
        total,
    ))
}
