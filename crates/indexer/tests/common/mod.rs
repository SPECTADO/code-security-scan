//! Shared helpers for the indexer integration tests: run the indexer, check every record
//! against the schema and the referential rules the worker applies, and render readable views.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use indexer::{Options, Record, SCHEMA_JSON};
use serde_json::Value;

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(SCHEMA_JSON).expect("schema is JSON");
    jsonschema::validator_for(&schema).expect("schema compiles")
}

/// Runs the indexer through the NDJSON writer and parses the lines back, validating each one.
pub fn index(root: &Path, opts: &Options) -> Vec<Record> {
    let mut out = Vec::new();
    let stats = indexer::index_tree_with(root, &mut out, opts).expect("indexing succeeds");
    let v = validator();
    let text = String::from_utf8(out).expect("output is UTF-8");
    let mut records = Vec::new();
    for line in text.lines() {
        let value: Value = serde_json::from_str(line).expect("each line is JSON");
        if !v.is_valid(&value) {
            let errs: Vec<String> = v.iter_errors(&value).map(|e| e.to_string()).collect();
            panic!("record does not validate: {value}\n{errs:?}");
        }
        records.push(serde_json::from_value::<Record>(value).expect("record type"));
    }
    check_integrity(&records);
    match records.last() {
        Some(Record::Stats(s)) => assert_eq!(s, &stats),
        other => panic!("last record must be stats, got {other:?}"),
    }
    records
}

/// The checks of docs/design/stage2.md § 8.1 the worker performs: ids unique, references exist,
/// paths relative and inside the snapshot, counts in the stats record.
pub fn check_integrity(records: &[Record]) {
    let mut files = HashMap::new();
    let mut units = HashMap::new();
    let mut paths = BTreeSet::new();
    let (mut ne, mut nep, mut ns, mut nm) = (0u64, 0u64, 0u64, 0u64);
    let mut ep_ids = BTreeSet::new();
    for r in records {
        match r {
            Record::File(f) => {
                assert!(
                    files.insert(f.id, f.path.clone()).is_none(),
                    "file id unique"
                );
                assert!(paths.insert(f.path.clone()), "file path unique");
                assert!(!f.path.starts_with('/') && !f.path.contains('\\'));
                assert!(
                    f.path
                        .split('/')
                        .all(|c| !c.is_empty() && c != "." && c != ".."),
                    "{}",
                    f.path
                );
            }
            Record::Unit(u) => {
                assert!(files.contains_key(&u.file_id), "unit file exists");
                assert!(units.insert(u.id, u.file_id).is_none(), "unit id unique");
                if let (Some(s), Some(e)) = (u.start_line, u.end_line) {
                    assert!(s <= e);
                }
            }
            Record::Edge(e) => {
                ne += 1;
                assert!(units.contains_key(&e.caller_id) && units.contains_key(&e.callee_id));
            }
            Record::EntryPoint(e) => {
                nep += 1;
                assert!(ep_ids.insert(e.id));
                assert!(units.contains_key(&e.unit_id));
            }
            Record::Sink(s) => {
                ns += 1;
                assert!(units.contains_key(&s.unit_id));
            }
            Record::Marker(m) => {
                nm += 1;
                assert!(files.contains_key(&m.file_id));
                if let Some(u) = m.unit_id {
                    assert_eq!(units.get(&u), Some(&m.file_id), "marker unit in its file");
                }
            }
            Record::Stats(s) => {
                assert_eq!(s.files as usize, files.len());
                assert_eq!(s.units as usize, units.len());
                assert_eq!(
                    (s.edges, s.entry_points, s.sinks, s.markers),
                    (ne, nep, ns, nm)
                );
            }
        }
    }
}

/// Readable views keyed like the fixture expectation files.
#[derive(Debug, Default, Clone)]
pub struct Views {
    pub units: Vec<String>,
    pub edges: Vec<String>,
    pub imports: Vec<String>,
    pub entry_points: Vec<String>,
    pub sinks: Vec<String>,
    pub markers: Vec<String>,
    pub files: Vec<String>,
    /// (caller ref, callee ref, kind) for call, dispatch and name_only edges.
    pub call_pairs: BTreeSet<(String, String, String)>,
    pub distances: BTreeMap<String, Option<u32>>,
}

pub fn views(records: &[Record]) -> Views {
    let mut files = HashMap::new();
    let mut units = HashMap::new();
    let mut v = Views::default();
    for r in records {
        match r {
            Record::File(f) => {
                files.insert(f.id, f.path.clone());
                let flags: Vec<String> = f.flags.iter().map(en).collect();
                v.files.push(format!(
                    "{} {} {} {} [{}]",
                    f.path,
                    f.language,
                    en(&f.tier),
                    en(&f.parse_status),
                    flags.join(",")
                ));
            }
            Record::Unit(u) => {
                let r = format!("{}#{}", files[&u.file_id], u.qualified_name);
                units.insert(u.id, (r.clone(), u.kind));
                v.distances.insert(r.clone(), u.entry_distance);
                if !matches!(u.kind, indexer::UnitKind::Module) {
                    v.units
                        .push(format!("{r} {}", format!("{:?}", u.kind).to_lowercase()));
                }
            }
            Record::Edge(e) => {
                let a = &units[&e.caller_id].0;
                let b = &units[&e.callee_id].0;
                let k = format!("{:?}", e.kind).to_lowercase();
                if e.kind == indexer::EdgeKind::Import {
                    let pa = a.split('#').next().unwrap();
                    let pb = b.split('#').next().unwrap();
                    v.imports.push(format!("{pa} -> {pb}"));
                } else {
                    let k = if k == "nameonly" {
                        "name_only".to_string()
                    } else {
                        k
                    };
                    v.edges.push(format!("{a} -> {b} {k}"));
                    v.call_pairs.insert((a.clone(), b.clone(), k));
                }
            }
            Record::EntryPoint(e) => {
                let u = &units[&e.unit_id].0;
                v.entry_points.push(format!(
                    "{u} {} {} {} {} {}",
                    snake(&format!("{:?}", e.kind)),
                    e.framework.as_deref().unwrap_or("-"),
                    e.http_method.as_deref().unwrap_or("-"),
                    e.route.as_deref().unwrap_or("-"),
                    e.rule_id
                ));
            }
            Record::Sink(s) => {
                let u = &units[&s.unit_id].0;
                v.sinks.push(format!(
                    "{u} L{} {} {} {}",
                    s.line,
                    s.sink_kind,
                    s.callee.as_deref().unwrap_or("-"),
                    s.rule_id
                ));
            }
            Record::Marker(m) => {
                let u = m
                    .unit_id
                    .map(|u| units[&u].0.clone())
                    .unwrap_or_else(|| files[&m.file_id].clone());
                v.markers.push(format!(
                    "{u} L{} {} {} {}",
                    m.line,
                    format!("{:?}", m.kind).to_lowercase(),
                    m.rule_id,
                    m.detail.as_deref().unwrap_or("-")
                ));
            }
            Record::Stats(_) => {}
        }
    }
    for list in [
        &mut v.units,
        &mut v.edges,
        &mut v.imports,
        &mut v.entry_points,
        &mut v.sinks,
        &mut v.markers,
        &mut v.files,
    ] {
        list.sort();
        list.dedup();
    }
    v
}

/// Wire name of an enum value.
pub fn en<T: serde::Serialize>(x: &T) -> String {
    serde_json::to_value(x)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Renders the views as an expectation file (used to inspect a fixture while writing it).
pub fn render(v: &Views) -> String {
    let mut s = String::new();
    for (name, list) in [
        ("files", &v.files),
        ("units", &v.units),
        ("edges", &v.edges),
        ("imports", &v.imports),
        ("entry_points", &v.entry_points),
        ("sinks", &v.sinks),
        ("markers", &v.markers),
    ] {
        s.push_str(&format!("{name} = [\n"));
        for item in list {
            s.push_str(&format!("  {},\n", toml_str(item)));
        }
        s.push_str("]\n");
    }
    s
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
