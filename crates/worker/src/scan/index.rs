//! `scan.index` (§ 8.1, § 8.4): reuse the snapshot of the same commit and indexer version, or run
//! `css-indexer` in the sandbox, validate every record (schema `index.v1`, sizes, referenced ids
//! exist, paths inside the snapshot) and import it in one transaction.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use anyhow::Context as _;
use app_core::domain::{
    EdgeKind, EntryPointKind, FileTier, MarkerKind, ParseStatus, ScanErrorCode, UnitKind,
};
use app_core::repo::index::{
    self as repo_index, CodeEdgeRow, CodeFileRow, CodeMarkerRow, CodeSinkRow, CodeUnitRow,
    EntryPointRow, IndexImport,
};
use app_core::repo::scans::{self, ScanRow};
use broker::client::Step;
use indexer::Record;
use serde::Serialize;
use serde_json::{Value, json};

use super::ScanEnv;
use super::source::safe_relative;
use super::state::Outcome;

/// Limits on one snapshot (the indexer enforces its own; these protect the database).
const MAX_RECORDS: usize = 5_000_000;
const MAX_TEXT: usize = 2048;

fn validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let schema: Value = serde_json::from_str(indexer::SCHEMA_JSON).expect("schema is JSON");
        jsonschema::validator_for(&schema).expect("schema compiles")
    })
}

/// A snake_case serde enum as the domain enum of the same spelling.
fn conv<A: Serialize, B>(a: &A, parse: fn(&str) -> Option<B>, what: &str) -> anyhow::Result<B> {
    let v = serde_json::to_value(a)?;
    v.as_str()
        .and_then(parse)
        .with_context(|| format!("unknown {what} {v}"))
}

fn text(s: &str, what: &str) -> anyhow::Result<String> {
    anyhow::ensure!(s.len() <= MAX_TEXT, "{what} too long");
    anyhow::ensure!(!s.contains('\0'), "{what} contains NUL");
    Ok(s.to_owned())
}

fn i32_of(v: Option<u32>) -> Option<i32> {
    v.and_then(|x| i32::try_from(x).ok())
}

/// Parses and validates the indexer's NDJSON output.
pub fn parse_output(bytes: &[u8]) -> anyhow::Result<IndexImport> {
    let mut out = IndexImport::default();
    let mut file_ids = HashSet::new();
    let mut paths = HashSet::new();
    let mut unit_ids = HashSet::new();
    let mut ep_ids = HashSet::new();
    let mut stats: Option<Value> = None;
    let mut deferred_edges = Vec::new();
    let mut deferred_eps = Vec::new();
    let mut deferred_sinks = Vec::new();
    let mut deferred_markers = Vec::new();
    for (n, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        anyhow::ensure!(n < MAX_RECORDS, "too many index records");
        anyhow::ensure!(stats.is_none(), "records after the stats record");
        let v: Value = serde_json::from_slice(line).with_context(|| format!("line {}", n + 1))?;
        anyhow::ensure!(
            validator().is_valid(&v),
            "line {} does not match index.v1",
            n + 1
        );
        let rec: Record =
            serde_json::from_value(v.clone()).with_context(|| format!("line {}", n + 1))?;
        match rec {
            Record::File(f) => {
                anyhow::ensure!(file_ids.insert(f.id), "duplicate file id");
                anyhow::ensure!(
                    f.path.len() <= 1024 && safe_relative(&f.path).is_some(),
                    "file path outside the snapshot"
                );
                anyhow::ensure!(paths.insert(f.path.clone()), "duplicate file path");
                anyhow::ensure!(
                    f.sha256.len() == 64 && f.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid sha256"
                );
                let flags = f
                    .flags
                    .iter()
                    .map(|x| {
                        serde_json::to_value(x)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .context("flag")
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                out.files.push(CodeFileRow {
                    id: f.id,
                    path: f.path,
                    language: text(&f.language, "language")?,
                    tier: conv(&f.tier, FileTier::parse, "tier")?,
                    sha256: f.sha256,
                    bytes: i32::try_from(f.bytes).ok(),
                    lines: i32::try_from(f.lines).ok(),
                    flags,
                    parse_status: conv(&f.parse_status, ParseStatus::parse, "parse status")?,
                });
            }
            Record::Unit(u) => {
                anyhow::ensure!(file_ids.contains(&u.file_id), "unit of an unknown file");
                anyhow::ensure!(unit_ids.insert(u.id), "duplicate unit id");
                out.units.push(CodeUnitRow {
                    id: u.id,
                    file_id: u.file_id,
                    kind: conv(&u.kind, UnitKind::parse, "unit kind")?,
                    name: text(&u.name, "unit name")?,
                    qualified_name: text(&u.qualified_name, "qualified name")?,
                    start_line: i32_of(u.start_line),
                    end_line: i32_of(u.end_line),
                    start_byte: i32_of(u.start_byte),
                    end_byte: i32_of(u.end_byte),
                    body_hash: text(&u.body_hash, "body hash")?,
                    exported: u.exported,
                    entry_distance: i32_of(u.entry_distance),
                    context_hash: text(&u.context_hash, "context hash")?,
                });
            }
            Record::Edge(e) => deferred_edges.push(e),
            Record::EntryPoint(e) => deferred_eps.push(e),
            Record::Sink(s) => deferred_sinks.push(s),
            Record::Marker(m) => deferred_markers.push(m),
            Record::Stats(s) => {
                anyhow::ensure!(
                    s.indexer_version == indexer::INDEXER_VERSION,
                    "indexer version mismatch"
                );
                stats = Some(serde_json::to_value(&s)?);
            }
        }
    }
    let stats = stats.context("the index output has no stats record")?;
    for e in deferred_edges {
        anyhow::ensure!(
            unit_ids.contains(&e.caller_id) && unit_ids.contains(&e.callee_id),
            "edge between unknown units"
        );
        out.edges.push(CodeEdgeRow {
            caller_id: e.caller_id,
            callee_id: e.callee_id,
            kind: conv(&e.kind, EdgeKind::parse, "edge kind")?,
        });
    }
    for e in deferred_eps {
        anyhow::ensure!(
            unit_ids.contains(&e.unit_id),
            "entry point of an unknown unit"
        );
        anyhow::ensure!(ep_ids.insert(e.id), "duplicate entry point id");
        out.entry_points.push(EntryPointRow {
            id: e.id,
            unit_id: e.unit_id,
            kind: conv(&e.kind, EntryPointKind::parse, "entry point kind")?,
            framework: e
                .framework
                .as_deref()
                .map(|s| text(s, "framework"))
                .transpose()?,
            http_method: e
                .http_method
                .as_deref()
                .map(|s| text(s, "method"))
                .transpose()?,
            route: e.route.as_deref().map(|s| text(s, "route")).transpose()?,
            rule_id: text(&e.rule_id, "rule id")?,
            source: "index".into(),
        });
    }
    for s in deferred_sinks {
        anyhow::ensure!(unit_ids.contains(&s.unit_id), "sink of an unknown unit");
        out.sinks.push(CodeSinkRow {
            unit_id: s.unit_id,
            line: i32::try_from(s.line).unwrap_or(i32::MAX),
            sink_kind: text(&s.sink_kind, "sink kind")?,
            callee: s.callee.as_deref().map(|c| text(c, "callee")).transpose()?,
            rule_id: text(&s.rule_id, "rule id")?,
        });
    }
    for m in deferred_markers {
        anyhow::ensure!(file_ids.contains(&m.file_id), "marker of an unknown file");
        if let Some(u) = m.unit_id {
            anyhow::ensure!(unit_ids.contains(&u), "marker of an unknown unit");
        }
        out.markers.push(CodeMarkerRow {
            file_id: m.file_id,
            unit_id: m.unit_id,
            line: i32::try_from(m.line).unwrap_or(i32::MAX),
            kind: conv(&m.kind, MarkerKind::parse, "marker kind")?,
            rule_id: text(&m.rule_id, "rule id")?,
            detail: m.detail.as_deref().map(|d| text(d, "detail")).transpose()?,
        });
    }
    out.stats = stats;
    Ok(out)
}

pub async fn run(env: &Arc<ScanEnv>, scan: &ScanRow) -> anyhow::Result<Outcome> {
    let commit = scan.commit_sha.clone().context("no commit")?;
    if let Some(s) = repo_index::find_snapshot(
        &env.pool,
        scan.project_id,
        &commit,
        indexer::INDEXER_VERSION,
    )
    .await?
    {
        let mut conn = env.pool.acquire().await?;
        scans::set_index_snapshot(&mut conn, scan.id, s.id).await?;
        drop(conn);
        store_manifests(env, scan, s.id).await;
        return Ok(Outcome::done(json!({"snapshot_id": s.id, "reused": true})));
    }
    let sandbox = super::sandbox::sandbox_id(env, scan.id)
        .await?
        .context("no sandbox")?;
    let rt = env.runtime.get(env, scan.id);
    let r = super::sandbox::run_step(env, &sandbox, &Step::Index, &rt.cancel).await?;
    if !r.ok() {
        return Ok(Outcome::fail(
            ScanErrorCode::IndexFailed,
            &format!(
                "the indexer failed (exit code {:?}{})",
                r.status.exit_code,
                if r.status.timed_out {
                    ", timed out"
                } else {
                    ""
                }
            ),
        ));
    }
    let data = match tokio::task::spawn_blocking(move || parse_output(&r.stdout)).await? {
        Ok(d) => d,
        Err(e) => {
            return Ok(Outcome::fail(
                ScanErrorCode::IndexFailed,
                &format!("invalid index output: {e}"),
            ));
        }
    };
    let mut conn = env.pool.acquire().await?;
    let snap = match repo_index::import(
        &mut conn,
        scan.project_id,
        &commit,
        indexer::INDEXER_VERSION,
        &data,
    )
    .await
    {
        Ok(s) => s,
        // A concurrent scan of the same commit imported first: reuse it.
        Err(e) if e.code() == api_types::ErrorCode::Conflict => repo_index::find_snapshot(
            &env.pool,
            scan.project_id,
            &commit,
            indexer::INDEXER_VERSION,
        )
        .await?
        .context("snapshot vanished")?,
        Err(e) => return Err(e.into()),
    };
    scans::set_index_snapshot(&mut conn, scan.id, snap.id).await?;
    drop(conn);
    store_manifests(env, scan, snap.id).await;
    let library_mode = data.entry_points.is_empty();
    Ok(Outcome::done(json!({
        "snapshot_id": snap.id,
        "reused": false,
        "files": data.files.len(),
        "units": data.units.len(),
        "entry_points": data.entry_points.len(),
        "library_mode": library_mode,
    })))
}

/// Collects the manifest facts of the project profile (§ 31.5) from the pristine source copy
/// once per snapshot (`index_snapshots.manifests IS NULL`). Never fails the scan: an error is
/// logged and the profile then reports `manifests_missing`.
async fn store_manifests(env: &Arc<ScanEnv>, scan: &ScanRow, snapshot_id: uuid::Uuid) {
    let r: anyhow::Result<()> = async {
        if !repo_index::manifests_missing(&env.pool, snapshot_id).await? {
            return Ok(());
        }
        let root = super::source::root(env, scan).await?;
        let facts =
            tokio::task::spawn_blocking(move || crate::profile::collect::collect(&root)).await?;
        let value = serde_json::to_value(&facts)?;
        let mut conn = env.pool.acquire().await?;
        repo_index::set_manifests(&mut conn, snapshot_id, &value).await?;
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(scan_id = %scan.id, error = %e, "manifest facts not collected");
    }
}
