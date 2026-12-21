//! Index snapshots and their tables (WP5 imports, WP6 tools read; `docs/design/stage2.md` § 3.5,
//! § 8.4). Rows mirror the tables; the worker maps validated `index.v1` records
//! (`crates/indexer`) to them and imports them in one transaction per snapshot (batched
//! `INSERT ... SELECT FROM unnest(...)`, bound arrays only).

// Row tuples of `query_as` are spelled out where they are read.
#![allow(clippy::type_complexity)]

use std::collections::BTreeMap;

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AppResult;
use crate::domain::{EdgeKind, EntryPointKind, FileTier, MarkerKind, ParseStatus, UnitKind};
use crate::error::AppError;
use crate::repo::scans::parse_db;

#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub commit_sha: String,
    pub indexer_version: String,
    pub stats: Value,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFileRow {
    pub id: i64,
    pub path: String,
    pub language: String,
    pub tier: FileTier,
    pub sha256: String,
    pub bytes: Option<i32>,
    pub lines: Option<i32>,
    /// `test`, `vendored`, `generated`, `config`, `minified`.
    pub flags: Vec<String>,
    pub parse_status: ParseStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeUnitRow {
    pub id: i64,
    pub file_id: i64,
    pub kind: UnitKind,
    pub name: String,
    pub qualified_name: String,
    pub start_line: Option<i32>,
    pub end_line: Option<i32>,
    pub start_byte: Option<i32>,
    pub end_byte: Option<i32>,
    pub body_hash: String,
    pub exported: bool,
    pub entry_distance: Option<i32>,
    pub context_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeEdgeRow {
    pub caller_id: i64,
    pub callee_id: i64,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPointRow {
    pub id: i64,
    pub unit_id: i64,
    pub kind: EntryPointKind,
    pub framework: Option<String>,
    pub http_method: Option<String>,
    pub route: Option<String>,
    pub rule_id: String,
    /// `index` or `llm_promoted`.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSinkRow {
    pub unit_id: i64,
    pub line: i32,
    pub sink_kind: String,
    pub callee: Option<String>,
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeMarkerRow {
    pub file_id: i64,
    pub unit_id: Option<i64>,
    pub line: i32,
    pub kind: MarkerKind,
    pub rule_id: String,
    pub detail: Option<String>,
}

/// Everything of one snapshot, validated by the worker (ids referenced exist, paths inside the
/// snapshot, sizes).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IndexImport {
    pub files: Vec<CodeFileRow>,
    pub units: Vec<CodeUnitRow>,
    pub edges: Vec<CodeEdgeRow>,
    pub entry_points: Vec<EntryPointRow>,
    pub sinks: Vec<CodeSinkRow>,
    pub markers: Vec<CodeMarkerRow>,
    pub stats: Value,
}

/// The whole graph of a snapshot as the planner reads it (one round trip per table).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SnapshotGraph {
    pub files: Vec<CodeFileRow>,
    pub units: Vec<CodeUnitRow>,
    pub edges: Vec<CodeEdgeRow>,
    pub entry_points: Vec<EntryPointRow>,
    pub sinks: Vec<CodeSinkRow>,
    pub markers: Vec<CodeMarkerRow>,
}

const BATCH: usize = 5000;

#[derive(FromRow)]
struct SnapDb {
    id: Uuid,
    project_id: Uuid,
    commit_sha: String,
    indexer_version: String,
    stats: Value,
    created_at: OffsetDateTime,
}

impl From<SnapDb> for SnapshotRow {
    fn from(s: SnapDb) -> Self {
        Self {
            id: s.id,
            project_id: s.project_id,
            commit_sha: s.commit_sha,
            indexer_version: s.indexer_version,
            stats: s.stats,
            created_at: s.created_at,
        }
    }
}

/// A reusable snapshot of the same commit and indexer version (§ 8.4).
pub async fn find_snapshot(
    pool: &PgPool,
    project_id: Uuid,
    commit_sha: &str,
    indexer_version: &str,
) -> AppResult<Option<SnapshotRow>> {
    Ok(sqlx::query_as::<_, SnapDb>(
        "SELECT id, project_id, commit_sha, indexer_version, stats, created_at FROM index_snapshots \
         WHERE project_id = $1 AND commit_sha = $2 AND indexer_version = $3",
    )
    .bind(project_id)
    .bind(commit_sha)
    .bind(indexer_version)
    .fetch_optional(pool)
    .await?
    .map(Into::into))
}

pub async fn get_snapshot(pool: &PgPool, id: Uuid) -> AppResult<Option<SnapshotRow>> {
    Ok(sqlx::query_as::<_, SnapDb>(
        "SELECT id, project_id, commit_sha, indexer_version, stats, created_at FROM index_snapshots \
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(Into::into))
}

/// Creates the snapshot and imports every row (in a transaction of its own, or a savepoint of
/// the caller's). `conflict` when a snapshot of the same commit and indexer version exists.
pub async fn import(
    conn: &mut PgConnection,
    project_id: Uuid,
    commit_sha: &str,
    indexer_version: &str,
    data: &IndexImport,
) -> AppResult<SnapshotRow> {
    let mut tx = conn.begin().await?;
    let snap: SnapshotRow = sqlx::query_as::<_, SnapDb>(
        "INSERT INTO index_snapshots (project_id, commit_sha, indexer_version, stats) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (project_id, commit_sha, indexer_version) DO NOTHING \
         RETURNING id, project_id, commit_sha, indexer_version, stats, created_at",
    )
    .bind(project_id)
    .bind(commit_sha)
    .bind(indexer_version)
    .bind(&data.stats)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::conflict("snapshot exists"))?
    .into();
    let sid = snap.id;

    for c in data.files.chunks(BATCH) {
        let ids: Vec<i64> = c.iter().map(|f| f.id).collect();
        let paths: Vec<&str> = c.iter().map(|f| f.path.as_str()).collect();
        let langs: Vec<&str> = c.iter().map(|f| f.language.as_str()).collect();
        let tiers: Vec<&str> = c.iter().map(|f| f.tier.as_str()).collect();
        let shas: Vec<&str> = c.iter().map(|f| f.sha256.as_str()).collect();
        let bytes: Vec<Option<i32>> = c.iter().map(|f| f.bytes).collect();
        let lines: Vec<Option<i32>> = c.iter().map(|f| f.lines).collect();
        // Postgres has no ragged arrays: flags travel as one comma-joined string per file.
        let flags: Vec<String> = c.iter().map(|f| f.flags.join(",")).collect();
        let status: Vec<&str> = c.iter().map(|f| f.parse_status.as_str()).collect();
        sqlx::query(
            "INSERT INTO code_files (snapshot_id, id, path, language, tier, sha256, bytes, lines, \
               flags, parse_status) \
             SELECT $1, id, path, lang, tier, sha, b, l, \
               CASE WHEN fl = '' THEN '{}'::text[] ELSE string_to_array(fl, ',') END, st \
             FROM unnest($2::bigint[], $3::text[], $4::text[], $5::text[], $6::text[], $7::int[], \
               $8::int[], $9::text[], $10::text[]) AS t(id, path, lang, tier, sha, b, l, fl, st)",
        )
        .bind(sid)
        .bind(&ids)
        .bind(&paths)
        .bind(&langs)
        .bind(&tiers)
        .bind(&shas)
        .bind(&bytes)
        .bind(&lines)
        .bind(&flags)
        .bind(&status)
        .execute(&mut *tx)
        .await?;
    }
    for c in data.units.chunks(BATCH) {
        sqlx::query(
            "INSERT INTO code_units (snapshot_id, id, file_id, kind, name, qualified_name, start_line, \
               end_line, start_byte, end_byte, body_hash, exported, entry_distance, context_hash) \
             SELECT $1, * FROM unnest($2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[], \
               $7::int[], $8::int[], $9::int[], $10::int[], $11::text[], $12::bool[], $13::int[], \
               $14::text[])",
        )
        .bind(sid)
        .bind(c.iter().map(|u| u.id).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.file_id).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.kind.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.name.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.qualified_name.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.start_line).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.end_line).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.start_byte).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.end_byte).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.body_hash.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.exported).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.entry_distance).collect::<Vec<_>>())
        .bind(c.iter().map(|u| u.context_hash.as_str()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    for c in data.edges.chunks(BATCH) {
        sqlx::query(
            "INSERT INTO code_edges (snapshot_id, caller_id, callee_id, kind) \
             SELECT DISTINCT $1, * FROM unnest($2::bigint[], $3::bigint[], $4::text[]) \
             ON CONFLICT DO NOTHING",
        )
        .bind(sid)
        .bind(c.iter().map(|e| e.caller_id).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.callee_id).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    for c in data.entry_points.chunks(BATCH) {
        sqlx::query(
            "INSERT INTO entry_points (snapshot_id, id, unit_id, kind, framework, http_method, route, \
               rule_id, source) \
             SELECT $1, * FROM unnest($2::bigint[], $3::bigint[], $4::text[], $5::text[], $6::text[], \
               $7::text[], $8::text[], $9::text[])",
        )
        .bind(sid)
        .bind(c.iter().map(|e| e.id).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.unit_id).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.framework.as_deref()).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.http_method.as_deref()).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.route.as_deref()).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.rule_id.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|e| e.source.as_str()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    for c in data.sinks.chunks(BATCH) {
        sqlx::query(
            "INSERT INTO code_sinks (snapshot_id, unit_id, line, sink_kind, callee, rule_id) \
             SELECT $1, * FROM unnest($2::bigint[], $3::int[], $4::text[], $5::text[], $6::text[])",
        )
        .bind(sid)
        .bind(c.iter().map(|s| s.unit_id).collect::<Vec<_>>())
        .bind(c.iter().map(|s| s.line).collect::<Vec<_>>())
        .bind(c.iter().map(|s| s.sink_kind.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|s| s.callee.as_deref()).collect::<Vec<_>>())
        .bind(c.iter().map(|s| s.rule_id.as_str()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    for c in data.markers.chunks(BATCH) {
        sqlx::query(
            "INSERT INTO code_markers (snapshot_id, file_id, unit_id, line, kind, rule_id, detail) \
             SELECT $1, * FROM unnest($2::bigint[], $3::bigint[], $4::int[], $5::text[], $6::text[], \
               $7::text[])",
        )
        .bind(sid)
        .bind(c.iter().map(|m| m.file_id).collect::<Vec<_>>())
        .bind(c.iter().map(|m| m.unit_id).collect::<Vec<_>>())
        .bind(c.iter().map(|m| m.line).collect::<Vec<_>>())
        .bind(c.iter().map(|m| m.kind.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|m| m.rule_id.as_str()).collect::<Vec<_>>())
        .bind(c.iter().map(|m| m.detail.as_deref()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(snap)
}

type FileTuple = (
    i64,
    String,
    String,
    String,
    String,
    Option<i32>,
    Option<i32>,
    Vec<String>,
    String,
);

fn file_row(t: FileTuple) -> AppResult<CodeFileRow> {
    let (id, path, language, tier, sha256, bytes, lines, flags, status) = t;
    Ok(CodeFileRow {
        id,
        path,
        language,
        tier: parse_db(&tier, FileTier::parse, "file tier")?,
        sha256,
        bytes,
        lines,
        flags,
        parse_status: parse_db(&status, ParseStatus::parse, "parse status")?,
    })
}

const FILE_COLS: &str = "id, path, language, tier, sha256, bytes, lines, flags, parse_status";

pub async fn files(pool: &PgPool, snapshot_id: Uuid) -> AppResult<Vec<CodeFileRow>> {
    let list: Vec<FileTuple> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FILE_COLS} FROM code_files WHERE snapshot_id = $1 ORDER BY path"
    )))
    .bind(snapshot_id)
    .fetch_all(pool)
    .await?;
    list.into_iter().map(file_row).collect()
}

/// The file with `path` in the snapshot.
pub async fn file_by_path(
    pool: &PgPool,
    snapshot_id: Uuid,
    path: &str,
) -> AppResult<Option<CodeFileRow>> {
    let row: Option<FileTuple> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {FILE_COLS} FROM code_files WHERE snapshot_id = $1 AND path = $2"
    )))
    .bind(snapshot_id)
    .bind(path)
    .fetch_optional(pool)
    .await?;
    row.map(file_row).transpose()
}

#[derive(FromRow)]
struct UnitDb {
    id: i64,
    file_id: i64,
    kind: String,
    name: String,
    qualified_name: String,
    start_line: Option<i32>,
    end_line: Option<i32>,
    start_byte: Option<i32>,
    end_byte: Option<i32>,
    body_hash: String,
    exported: bool,
    entry_distance: Option<i32>,
    context_hash: String,
}

impl UnitDb {
    fn into_row(self) -> AppResult<CodeUnitRow> {
        Ok(CodeUnitRow {
            id: self.id,
            file_id: self.file_id,
            kind: parse_db(&self.kind, UnitKind::parse, "unit kind")?,
            name: self.name,
            qualified_name: self.qualified_name,
            start_line: self.start_line,
            end_line: self.end_line,
            start_byte: self.start_byte,
            end_byte: self.end_byte,
            body_hash: self.body_hash,
            exported: self.exported,
            entry_distance: self.entry_distance,
            context_hash: self.context_hash,
        })
    }
}

const UNIT_COLS: &str = "u.id, u.file_id, u.kind, u.name, u.qualified_name, u.start_line, u.end_line, \
     u.start_byte, u.end_byte, u.body_hash, u.exported, u.entry_distance, u.context_hash";

fn units(list: Vec<UnitDb>) -> AppResult<Vec<CodeUnitRow>> {
    list.into_iter().map(UnitDb::into_row).collect()
}

pub async fn units_of_file(
    pool: &PgPool,
    snapshot_id: Uuid,
    file_id: i64,
) -> AppResult<Vec<CodeUnitRow>> {
    units(
        sqlx::query_as::<_, UnitDb>(sqlx::AssertSqlSafe(format!(
            "SELECT {UNIT_COLS} FROM code_units u WHERE u.snapshot_id = $1 AND u.file_id = $2 \
             ORDER BY u.start_line NULLS FIRST, u.id"
        )))
        .bind(snapshot_id)
        .bind(file_id)
        .fetch_all(pool)
        .await?,
    )
}

/// The innermost unit of `path` containing `line` (fingerprints resolve the enclosing unit
/// from the index, never from model text, § 14.1). The narrowest line range wins; a `module` or
/// `file` unit only when nothing narrower contains the line.
pub async fn enclosing_unit(
    pool: &PgPool,
    snapshot_id: Uuid,
    path: &str,
    line: i32,
) -> AppResult<Option<CodeUnitRow>> {
    sqlx::query_as::<_, UnitDb>(sqlx::AssertSqlSafe(format!(
        "SELECT {UNIT_COLS} FROM code_units u JOIN code_files f \
           ON f.snapshot_id = u.snapshot_id AND f.id = u.file_id \
         WHERE u.snapshot_id = $1 AND f.path = $2 AND u.start_line <= $3 AND u.end_line >= $3 \
         ORDER BY (u.kind IN ('module', 'file')), (u.end_line - u.start_line), u.id LIMIT 1"
    )))
    .bind(snapshot_id)
    .bind(path)
    .bind(line)
    .fetch_optional(pool)
    .await?
    .map(UnitDb::into_row)
    .transpose()
}

/// Direct callers (`incoming = true`) or callees of a unit (`import` edges excluded).
pub async fn neighbours(
    pool: &PgPool,
    snapshot_id: Uuid,
    unit_id: i64,
    incoming: bool,
) -> AppResult<Vec<CodeUnitRow>> {
    let (from, to) = if incoming {
        ("callee_id", "caller_id")
    } else {
        ("caller_id", "callee_id")
    };
    units(
        sqlx::query_as::<_, UnitDb>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT {UNIT_COLS} FROM code_edges e JOIN code_units u \
               ON u.snapshot_id = e.snapshot_id AND u.id = e.{to} \
             WHERE e.snapshot_id = $1 AND e.{from} = $2 AND e.kind <> 'import' ORDER BY u.id"
        )))
        .bind(snapshot_id)
        .bind(unit_id)
        .fetch_all(pool)
        .await?,
    )
}

pub async fn entry_points(pool: &PgPool, snapshot_id: Uuid) -> AppResult<Vec<EntryPointRow>> {
    let list: Vec<(
        i64,
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, unit_id, kind, framework, http_method, route, rule_id, source \
             FROM entry_points WHERE snapshot_id = $1 ORDER BY id",
    )
    .bind(snapshot_id)
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(
            |(id, unit_id, kind, framework, http_method, route, rule_id, source)| {
                Ok(EntryPointRow {
                    id,
                    unit_id,
                    kind: parse_db(&kind, EntryPointKind::parse, "entry point kind")?,
                    framework,
                    http_method,
                    route,
                    rule_id,
                    source,
                })
            },
        )
        .collect()
}

/// Mapping's promoted entry points (`source = llm_promoted`, never removes any, § 8.2): units
/// of the snapshot that are not entry points yet get one record. The model's notion of the kind
/// is not trusted, so promoted entries are recorded as `exported_api` with rule id
/// `llm_promoted`. Returns the number added.
pub async fn promote_entry_points(
    conn: &mut PgConnection,
    snapshot_id: Uuid,
    unit_ids: &[i64],
) -> AppResult<u64> {
    let r = sqlx::query(
        "INSERT INTO entry_points (snapshot_id, id, unit_id, kind, rule_id, source) \
         SELECT $1, (SELECT coalesce(max(id), 0) FROM entry_points WHERE snapshot_id = $1) \
                    + row_number() OVER (ORDER BY u), u, 'exported_api', 'llm_promoted', 'llm_promoted' \
         FROM (SELECT DISTINCT unnest($2::bigint[]) AS u) x \
         WHERE EXISTS (SELECT 1 FROM code_units c WHERE c.snapshot_id = $1 AND c.id = x.u) \
           AND NOT EXISTS (SELECT 1 FROM entry_points e WHERE e.snapshot_id = $1 AND e.unit_id = x.u)",
    )
    .bind(snapshot_id)
    .bind(unit_ids)
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

/// Sinks of `path` on lines `from..=to`.
pub async fn sinks_at(
    pool: &PgPool,
    snapshot_id: Uuid,
    path: &str,
    from: i32,
    to: i32,
) -> AppResult<Vec<CodeSinkRow>> {
    let list: Vec<(i64, i32, String, Option<String>, String)> = sqlx::query_as(
        "SELECT s.unit_id, s.line, s.sink_kind, s.callee, s.rule_id FROM code_sinks s \
         JOIN code_units u ON u.snapshot_id = s.snapshot_id AND u.id = s.unit_id \
         JOIN code_files f ON f.snapshot_id = u.snapshot_id AND f.id = u.file_id \
         WHERE s.snapshot_id = $1 AND f.path = $2 AND s.line BETWEEN $3 AND $4 \
         ORDER BY s.line, s.sink_kind, s.callee",
    )
    .bind(snapshot_id)
    .bind(path)
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await?;
    Ok(list
        .into_iter()
        .map(|(unit_id, line, sink_kind, callee, rule_id)| CodeSinkRow {
            unit_id,
            line,
            sink_kind,
            callee,
            rule_id,
        })
        .collect())
}

pub async fn markers(
    pool: &PgPool,
    snapshot_id: Uuid,
    kind: Option<MarkerKind>,
) -> AppResult<Vec<CodeMarkerRow>> {
    let list: Vec<(i64, Option<i64>, i32, String, String, Option<String>)> = sqlx::query_as(
        "SELECT file_id, unit_id, line, kind, rule_id, detail FROM code_markers \
         WHERE snapshot_id = $1 AND ($2::text IS NULL OR kind = $2) ORDER BY file_id, line",
    )
    .bind(snapshot_id)
    .bind(kind.map(|k| k.as_str()))
    .fetch_all(pool)
    .await?;
    list.into_iter()
        .map(|(file_id, unit_id, line, kind, rule_id, detail)| {
            Ok(CodeMarkerRow {
                file_id,
                unit_id,
                line,
                kind: parse_db(&kind, MarkerKind::parse, "marker kind")?,
                rule_id,
                detail,
            })
        })
        .collect()
}

/// The whole snapshot (planner input).
pub async fn graph(pool: &PgPool, snapshot_id: Uuid) -> AppResult<SnapshotGraph> {
    let all_units = units(
        sqlx::query_as::<_, UnitDb>(sqlx::AssertSqlSafe(format!(
            "SELECT {UNIT_COLS} FROM code_units u WHERE u.snapshot_id = $1 ORDER BY u.id"
        )))
        .bind(snapshot_id)
        .fetch_all(pool)
        .await?,
    )?;
    let edges: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT caller_id, callee_id, kind FROM code_edges WHERE snapshot_id = $1 \
         ORDER BY caller_id, callee_id, kind",
    )
    .bind(snapshot_id)
    .fetch_all(pool)
    .await?;
    let sinks: Vec<(i64, i32, String, Option<String>, String)> = sqlx::query_as(
        "SELECT unit_id, line, sink_kind, callee, rule_id FROM code_sinks WHERE snapshot_id = $1 \
         ORDER BY unit_id, line, sink_kind",
    )
    .bind(snapshot_id)
    .fetch_all(pool)
    .await?;
    Ok(SnapshotGraph {
        files: files(pool, snapshot_id).await?,
        units: all_units,
        edges: edges
            .into_iter()
            .map(|(caller_id, callee_id, kind)| {
                Ok(CodeEdgeRow {
                    caller_id,
                    callee_id,
                    kind: parse_db(&kind, EdgeKind::parse, "edge kind")?,
                })
            })
            .collect::<AppResult<_>>()?,
        entry_points: entry_points(pool, snapshot_id).await?,
        sinks: sinks
            .into_iter()
            .map(|(unit_id, line, sink_kind, callee, rule_id)| CodeSinkRow {
                unit_id,
                line,
                sink_kind,
                callee,
                rule_id,
            })
            .collect(),
        markers: markers(pool, snapshot_id, None).await?,
    })
}

/// `unit_ref` (`path#qualified_name`) -> `body_hash` for the given refs that resolve in the
/// snapshot (code context fingerprints over a frozen set, § 14.2).
pub async fn body_hashes(
    pool: &PgPool,
    snapshot_id: Uuid,
    unit_refs: &[String],
) -> AppResult<BTreeMap<String, String>> {
    let list: Vec<(String, String)> = sqlx::query_as(
        "SELECT f.path || '#' || u.qualified_name AS r, u.body_hash FROM code_units u \
         JOIN code_files f ON f.snapshot_id = u.snapshot_id AND f.id = u.file_id \
         WHERE u.snapshot_id = $1 AND f.path || '#' || u.qualified_name = ANY($2)",
    )
    .bind(snapshot_id)
    .bind(unit_refs)
    .fetch_all(pool)
    .await?;
    Ok(list.into_iter().collect())
}

/// Retention: deletes snapshots of the project no queued or running scan references, except
/// the newest `keep`.
pub async fn prune(conn: &mut PgConnection, project_id: Uuid, keep: i64) -> AppResult<u64> {
    let r = sqlx::query(
        "DELETE FROM index_snapshots s WHERE s.project_id = $1 \
           AND s.id NOT IN (SELECT id FROM index_snapshots WHERE project_id = $1 \
                            ORDER BY created_at DESC LIMIT $2) \
           AND NOT EXISTS (SELECT 1 FROM scans c WHERE c.index_snapshot_id = s.id \
                           AND c.status IN ('queued', 'running'))",
    )
    .bind(project_id)
    .bind(keep.max(0))
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

// --- manifest facts (docs/design/stage2.md § 31.5, package B2) ---

/// The snapshot's manifest facts (`index_snapshots.manifests`): `None` when the snapshot was
/// indexed before manifest collection existed (or does not exist).
pub async fn manifests(pool: &PgPool, snapshot_id: Uuid) -> AppResult<Option<Value>> {
    Ok(
        sqlx::query_scalar("SELECT manifests FROM index_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(pool)
            .await?
            .flatten(),
    )
}

/// Whether the snapshot still needs its manifest facts (`manifests IS NULL`).
pub async fn manifests_missing(pool: &PgPool, snapshot_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM index_snapshots WHERE id = $1 AND manifests IS NULL)",
    )
    .bind(snapshot_id)
    .fetch_one(pool)
    .await?)
}

/// Stores the manifest facts once per snapshot (a concurrent writer of the same snapshot wins
/// first; the facts of one commit are the same). Returns whether this call stored them.
pub async fn set_manifests(
    conn: &mut PgConnection,
    snapshot_id: Uuid,
    facts: &Value,
) -> AppResult<bool> {
    let n = sqlx::query(
        "UPDATE index_snapshots SET manifests = $2 WHERE id = $1 AND manifests IS NULL",
    )
    .bind(snapshot_id)
    .bind(facts)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Adds the (masked) README excerpt to the snapshot's facts unless it has one (`scan.finalise`;
/// not part of the fingerprint).
pub async fn set_readme(conn: &mut PgConnection, snapshot_id: Uuid, readme: &str) -> AppResult<()> {
    sqlx::query(
        "UPDATE index_snapshots SET manifests = manifests || jsonb_build_object('readme', $2::text) \
         WHERE id = $1 AND manifests IS NOT NULL AND NOT (manifests ? 'readme')",
    )
    .bind(snapshot_id)
    .bind(readme)
    .execute(conn)
    .await?;
    Ok(())
}
