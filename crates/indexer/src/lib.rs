//! Code indexer (`docs/design/stage2.md` § 8; D8). Runs as `css-indexer` inside the scan
//! sandbox on `/work/src` with no network and writes newline-delimited JSON records of schema
//! `index.v1` (`schema/index.v1.json`) to stdout. The worker validates every record and imports
//! with `COPY` (`app_core::repo::index`).
//!
//! Record types and schema are the WP1 contract; WP4 implements [`index_tree`]: tree-sitter
//! grammars through the `tree-sitter-language` ABI shim, language rules as data under
//! `rules/<lang>/` (compiled in). The crate stays free of database, network and `app-core`
//! dependencies.
//!
//! The input is untrusted: symlinks are never followed, only regular files inside the root are
//! read, every file is bounded in size (`Options::max_parse_bytes`), parse time
//! (`Options::parse_timeout`) and syntax depth (`Options::max_ast_depth`), and a panic while
//! extracting one file only marks that file `failed`.

mod classify;
mod fsutil;
mod graph;
mod lang;
mod model;
mod pipeline;
mod resolve;
mod rules;
mod syntax;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Schema id written into the `stats` record.
pub const SCHEMA: &str = "index.v1";
/// The JSON Schema of one record.
pub const SCHEMA_JSON: &str = include_str!("../schema/index.v1.json");
/// Written into the `stats` record and used as the snapshot's `indexer_version` (§ 8.4).
pub const INDEXER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Limits applied to untrusted input (docs/design/stage2.md § 8.1). The defaults are the
/// production values; tests lower them.
#[derive(Debug, Clone)]
pub struct Options {
    /// Files listed at most; the rest is skipped with a warning on stderr.
    pub max_files: usize,
    /// Directory depth below the root.
    pub max_depth: usize,
    /// Repository-relative path length in bytes (schema and database bound).
    pub max_path_bytes: usize,
    /// Files above this size are indexed as text units only (flag `minified`).
    pub max_parse_bytes: u64,
    /// Files with a longer line are indexed as text units only (flag `minified`).
    pub max_line_bytes: u64,
    /// Parse time per file; on timeout the file falls back to text units (`failed`).
    pub parse_timeout: Duration,
    /// Syntax nesting followed by the extractors; deeper code is skipped (`partial`).
    pub max_ast_depth: usize,
    /// Text-tier window size in lines.
    pub window_lines: u32,
    /// Text-tier windows per file (the last one takes the rest of the file).
    pub max_windows: usize,
    pub max_units_per_file: usize,
    pub max_calls_per_file: usize,
    pub max_markers_per_file: usize,
    /// `name_only` candidates per call; more candidates than this means no edge.
    pub max_name_only_candidates: usize,
    /// `package.json`, `tsconfig.json`, `go.mod`, `Cargo.toml` read at most.
    pub max_config_bytes: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_files: 200_000,
            max_depth: 64,
            max_path_bytes: 1024,
            max_parse_bytes: 1024 * 1024,
            max_line_bytes: 10_000,
            parse_timeout: Duration::from_secs(5),
            max_ast_depth: 2_000,
            window_lines: 400,
            max_windows: 2_000,
            max_units_per_file: 10_000,
            max_calls_per_file: 100_000,
            max_markers_per_file: 50,
            max_name_only_candidates: 16,
            max_config_bytes: 1024 * 1024,
        }
    }
}

/// Stack of the indexing thread: deeply nested (hostile) input is walked recursively up to
/// `Options::max_ast_depth`.
const INDEX_STACK_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Full,
    Basic,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFlag {
    Test,
    Vendored,
    Generated,
    Config,
    Minified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Ok,
    Partial,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitKind {
    Function,
    Method,
    Class,
    Module,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Call,
    Dispatch,
    Import,
    NameOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryPointKind {
    HttpRoute,
    Rpc,
    Cli,
    MessageHandler,
    Scheduled,
    Main,
    Serverless,
    ExportedApi,
    ServerAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerKind {
    /// Instruction-like text aimed at models (§ 5.4 item 6).
    Injection,
    /// Middleware registration: auth, CSRF, rate limiting (§ 8.3).
    Control,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    pub id: i64,
    /// Repository-relative, forward slashes, at most 1024 bytes.
    pub path: String,
    pub language: String,
    pub tier: Tier,
    pub sha256: String,
    pub bytes: u64,
    pub lines: u64,
    pub flags: Vec<FileFlag>,
    pub parse_status: ParseStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitRecord {
    pub id: i64,
    pub file_id: i64,
    pub kind: UnitKind,
    pub name: String,
    pub qualified_name: String,
    pub start_line: Option<u32>,
    pub end_line: Option<u32>,
    pub start_byte: Option<u32>,
    pub end_byte: Option<u32>,
    /// sha256 of the whitespace-normalised body, comments kept.
    pub body_hash: String,
    pub exported: bool,
    /// BFS hops from the nearest entry point; `None` = unreachable.
    pub entry_distance: Option<u32>,
    /// sha256 of the body and its 1-hop callers and callees.
    pub context_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRecord {
    pub caller_id: i64,
    pub callee_id: i64,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryPointRecord {
    pub id: i64,
    pub unit_id: i64,
    pub kind: EntryPointKind,
    pub framework: Option<String>,
    pub http_method: Option<String>,
    pub route: Option<String>,
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkRecord {
    pub unit_id: i64,
    pub line: u32,
    pub sink_kind: String,
    /// The dangerous API, e.g. `db.query` (part of the finding fingerprint, § 14.1).
    pub callee: Option<String>,
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerRecord {
    pub file_id: i64,
    pub unit_id: Option<i64>,
    pub line: u32,
    pub kind: MarkerKind,
    pub rule_id: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsRecord {
    pub schema: String,
    pub indexer_version: String,
    pub files: u64,
    pub units: u64,
    pub edges: u64,
    pub entry_points: u64,
    pub sinks: u64,
    pub markers: u64,
    pub parse_failures: u64,
    pub duration_ms: u64,
}

/// One NDJSON line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Record {
    File(FileRecord),
    Unit(UnitRecord),
    Edge(EdgeRecord),
    EntryPoint(EntryPointRecord),
    Sink(SinkRecord),
    Marker(MarkerRecord),
    /// Always the last record.
    Stats(StatsRecord),
}

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    /// Kept from the WP1 skeleton (the binary maps it to exit code 2); no longer returned.
    #[error("{item} is not implemented yet (work package {package})")]
    NotImplemented {
        package: &'static str,
        item: &'static str,
    },
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialisation: {0}")]
    Json(#[from] serde_json::Error),
    #[error("indexer failed internally: {0}")]
    Internal(String),
}

/// Indexes the tree under `root` and writes the records to `out` (default [`Options`]).
pub fn index_tree(root: &Path, out: &mut dyn Write) -> Result<StatsRecord, IndexError> {
    index_tree_with(root, out, &Options::default())
}

/// Indexes the tree under `root` with explicit limits and writes one JSON record per line:
/// files, units, edges, entry points, sinks, markers, then the stats record.
pub fn index_tree_with(
    root: &Path,
    out: &mut dyn Write,
    opts: &Options,
) -> Result<StatsRecord, IndexError> {
    let records = index_records(root, opts)?;
    let mut stats = None;
    for r in &records {
        serde_json::to_writer(&mut *out, r)?;
        out.write_all(b"\n")?;
        if let Record::Stats(s) = r {
            stats = Some(s.clone());
        }
    }
    out.flush()?;
    stats.ok_or_else(|| IndexError::Internal("no stats record".into()))
}

/// Indexes the tree under `root` and returns the records (the last one is the stats record).
pub fn index_records(root: &Path, opts: &Options) -> Result<Vec<Record>, IndexError> {
    let result = std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("css-indexer".into())
            .stack_size(INDEX_STACK_BYTES)
            .spawn_scoped(s, || pipeline::run(root, opts))
            .map(|h| h.join())
    });
    match result {
        Ok(Ok(r)) => r.map(|o| {
            let _ = &o.stats;
            o.records
        }),
        Ok(Err(_)) => Err(IndexError::Internal("indexing thread panicked".into())),
        Err(e) => Err(IndexError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn examples() -> Vec<Record> {
        vec![
            Record::File(FileRecord {
                id: 1,
                path: "src/app.ts".into(),
                language: "typescript".into(),
                tier: Tier::Full,
                sha256: "a".repeat(64),
                bytes: 120,
                lines: 9,
                flags: vec![FileFlag::Test],
                parse_status: ParseStatus::Ok,
            }),
            Record::Unit(UnitRecord {
                id: 2,
                file_id: 1,
                kind: UnitKind::Function,
                name: "handler".into(),
                qualified_name: "app.handler".into(),
                start_line: Some(1),
                end_line: Some(9),
                start_byte: Some(0),
                end_byte: Some(120),
                body_hash: "b".repeat(64),
                exported: true,
                entry_distance: Some(0),
                context_hash: "c".repeat(64),
            }),
            Record::Edge(EdgeRecord {
                caller_id: 2,
                callee_id: 3,
                kind: EdgeKind::Call,
            }),
            Record::EntryPoint(EntryPointRecord {
                id: 4,
                unit_id: 2,
                kind: EntryPointKind::HttpRoute,
                framework: Some("express".into()),
                http_method: Some("GET".into()),
                route: Some("/items/:id".into()),
                rule_id: "ts.express.route".into(),
            }),
            Record::Sink(SinkRecord {
                unit_id: 2,
                line: 5,
                sink_kind: "sql".into(),
                callee: Some("db.query".into()),
                rule_id: "ts.sql.query".into(),
            }),
            Record::Marker(MarkerRecord {
                file_id: 1,
                unit_id: None,
                line: 1,
                kind: MarkerKind::Injection,
                rule_id: "any.injection.instruction".into(),
                detail: None,
            }),
            Record::Stats(StatsRecord {
                schema: SCHEMA.into(),
                indexer_version: "0.1.0".into(),
                files: 1,
                units: 1,
                edges: 1,
                entry_points: 1,
                sinks: 1,
                markers: 1,
                parse_failures: 0,
                duration_ms: 3,
            }),
        ]
    }

    fn validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(SCHEMA_JSON).expect("schema is JSON");
        jsonschema::validator_for(&schema).expect("schema compiles")
    }

    #[test]
    fn every_record_kind_validates_against_the_schema() {
        let v = validator();
        for r in examples() {
            let value = serde_json::to_value(&r).unwrap();
            assert!(v.is_valid(&value), "{value}");
            let back: Record = serde_json::from_value(value).unwrap();
            assert_eq!(back, r);
        }
    }

    #[test]
    fn schema_refuses_unknown_types_fields_and_bad_hashes() {
        let v = validator();
        for bad in [
            json!({"type": "secret", "id": 1}),
            json!({"type": "edge", "caller_id": 1, "callee_id": 2, "kind": "call", "extra": 1}),
            json!({"type": "edge", "caller_id": 1, "callee_id": 2, "kind": "teleport"}),
            json!({"type": "unit", "id": 2, "file_id": 1, "kind": "function", "name": "f", "qualified_name": "f",
                   "start_line": 1, "end_line": 2, "start_byte": 0, "end_byte": 1, "body_hash": "xyz",
                   "exported": false, "entry_distance": null, "context_hash": "c"}),
        ] {
            assert!(!v.is_valid(&bad), "{bad}");
        }
    }

    #[test]
    fn a_missing_root_is_an_io_error() {
        let mut out = Vec::new();
        assert!(matches!(
            index_tree(Path::new("/nonexistent/css-indexer-root"), &mut out),
            Err(IndexError::Io(_))
        ));
        assert!(out.is_empty());
    }
}
