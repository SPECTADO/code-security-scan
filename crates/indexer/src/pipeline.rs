//! Orchestration: walk, classify, extract per file (each file isolated against panics, bounded
//! in size and parse time), resolve across files, and build the `index.v1` records.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use crate::classify::{content_flags, language, path_flags};
use crate::fsutil::{self, Entry, TextFacts, file_name, read_capped, text_facts};
use crate::graph::{self, FileIn};
use crate::lang::{self, FileCtx, MAX_DETAIL, MAX_NAME, MAX_QUALIFIED};
use crate::model::{FileSummary, Lang, MarkerDraft, SinkDraft, UnitDraft};
use crate::resolve::Resolver;
use crate::rules::rules;
use crate::syntax::{self, clip};
use crate::{
    EdgeRecord, EntryPointRecord, FileFlag, FileRecord, IndexError, MarkerRecord, Options,
    ParseStatus, Record, SinkRecord, StatsRecord, Tier, UnitKind, UnitRecord,
};

/// Configuration files read for module resolution.
fn is_config(path: &str) -> bool {
    matches!(
        file_name(path),
        "package.json" | "tsconfig.json" | "jsconfig.json" | "go.mod" | "Cargo.toml"
    )
}

struct Prepared {
    path: String,
    language: String,
    tier: Tier,
    flags: Vec<FileFlag>,
    facts: TextFacts,
    parse_status: ParseStatus,
    sum: Option<FileSummary>,
}

pub(crate) struct Output {
    pub records: Vec<Record>,
    pub stats: StatsRecord,
}

pub(crate) fn run(root: &Path, opts: &Options) -> Result<Output, IndexError> {
    let start = std::time::Instant::now();
    let walked = fsutil::walk(root, opts)?;
    if walked.truncated {
        eprintln!(
            "css-indexer: file limit of {} reached; remaining files are not indexed",
            opts.max_files
        );
    }
    let paths: Vec<String> = walked.entries.iter().map(|e| e.rel.clone()).collect();
    let mut configs: HashMap<String, Vec<u8>> = HashMap::new();
    for e in &walked.entries {
        if is_config(&e.rel)
            && !path_flags(&e.rel).contains(&FileFlag::Vendored)
            && let Ok(Some(data)) = read_capped(e, opts.max_config_bytes)
        {
            configs.insert(e.rel.clone(), data);
        }
    }
    let resolver = Resolver::new(&paths, &configs);

    let mut prepared: Vec<Prepared> = Vec::with_capacity(walked.entries.len());
    for e in &walked.entries {
        prepared.push(prepare_file(e, &resolver, opts));
    }

    // package.json `bin` entries -> cli entry points on the bin file's module unit.
    let mut pkg_dirs: Vec<&String> = resolver.package_dirs.keys().collect();
    pkg_dirs.sort();
    for dir in pkg_dirs {
        let Some(pkg) = resolver.packages.get(&resolver.package_dirs[dir]) else {
            continue;
        };
        for bin in &pkg.bin {
            let Some(fi) = resolver.resolve_bin(dir, bin) else {
                continue;
            };
            if let Some(sum) = prepared[fi].sum.as_mut()
                && sum.lang.is_ts_family()
                && !sum.units.is_empty()
            {
                sum.entries.push(crate::model::EntryCand {
                    kind: crate::EntryPointKind::Cli,
                    framework: None,
                    http_method: None,
                    route: Some(clip(bin, lang::MAX_ROUTE)),
                    rule_id: "ts.package.bin".into(),
                    target: crate::model::HandlerRef::Module,
                });
            }
        }
    }

    let files: Vec<FileIn> = prepared
        .iter_mut()
        .map(|p| FileIn {
            path: p.path.clone(),
            tier: p.tier,
            is_test: p.flags.contains(&FileFlag::Test),
            sum: p.sum.take(),
        })
        .collect();
    let g = graph::build(&files, &resolver, opts.max_name_only_candidates);

    // Ids: files 1..; units 1.. in file order; entry points 1...
    let mut records: Vec<Record> = Vec::new();
    let mut offsets: Vec<i64> = Vec::with_capacity(files.len());
    let mut next_unit: i64 = 1;
    for f in &files {
        offsets.push(next_unit);
        next_unit += f.sum.as_ref().map(|s| s.units.len()).unwrap_or(0) as i64;
    }
    let gid = |f: usize, u: usize| offsets[f] + u as i64;
    let mut parse_failures = 0u64;
    for (i, p) in prepared.iter().enumerate() {
        if matches!(p.parse_status, ParseStatus::Failed | ParseStatus::Partial) {
            parse_failures += 1;
        }
        records.push(Record::File(FileRecord {
            id: i as i64 + 1,
            path: p.path.clone(),
            language: clip(&p.language, 64),
            tier: p.tier,
            sha256: p.facts.sha256.clone(),
            bytes: p.facts.bytes,
            lines: p.facts.lines,
            flags: p.flags.clone(),
            parse_status: p.parse_status,
        }));
    }
    let mut n_units = 0u64;
    for (fi, f) in files.iter().enumerate() {
        let Some(s) = &f.sum else { continue };
        for (ui, u) in s.units.iter().enumerate() {
            n_units += 1;
            records.push(Record::Unit(unit_record(
                u,
                gid(fi, ui),
                fi as i64 + 1,
                g.distance[fi][ui],
                &g.context[fi][ui],
            )));
        }
    }
    let n_edges = g.edges.len() as u64;
    for (a, b, k) in &g.edges {
        records.push(Record::Edge(EdgeRecord {
            caller_id: gid(a.0, a.1),
            callee_id: gid(b.0, b.1),
            kind: *k,
        }));
    }
    for (i, e) in g.entries.iter().enumerate() {
        records.push(Record::EntryPoint(EntryPointRecord {
            id: i as i64 + 1,
            unit_id: gid(e.file, e.unit),
            kind: e.kind,
            framework: e.framework.clone().filter(|x| !x.is_empty()),
            http_method: e.http_method.clone().filter(|x| !x.is_empty()),
            route: e.route.clone(),
            rule_id: clip(&e.rule_id, 200),
        }));
    }
    let mut n_sinks = 0u64;
    let mut n_markers = 0u64;
    for (fi, f) in files.iter().enumerate() {
        let Some(s) = &f.sum else { continue };
        for sk in &s.sinks {
            n_sinks += 1;
            records.push(Record::Sink(sink_record(sk, gid(fi, sk.unit))));
        }
        for m in &s.markers {
            n_markers += 1;
            let unit = m.unit.or_else(|| innermost_unit(&s.units, m.line));
            records.push(Record::Marker(marker_record(
                m,
                fi as i64 + 1,
                unit.map(|u| gid(fi, u)),
            )));
        }
    }
    let stats = StatsRecord {
        schema: crate::SCHEMA.into(),
        indexer_version: crate::INDEXER_VERSION.into(),
        files: prepared.len() as u64,
        units: n_units,
        edges: n_edges,
        entry_points: g.entries.len() as u64,
        sinks: n_sinks,
        markers: n_markers,
        parse_failures,
        duration_ms: start.elapsed().as_millis() as u64,
    };
    records.push(Record::Stats(stats.clone()));
    Ok(Output { records, stats })
}

fn to_u32(v: u64) -> Option<u32> {
    u32::try_from(v).ok()
}

fn unit_record(u: &UnitDraft, id: i64, file_id: i64, dist: Option<u32>, ctx: &str) -> UnitRecord {
    UnitRecord {
        id,
        file_id,
        kind: u.kind,
        name: clip(&u.name, MAX_NAME),
        qualified_name: clip(&u.qualified_name, MAX_QUALIFIED),
        start_line: Some(u.start_line.max(1)),
        end_line: Some(u.end_line.max(u.start_line).max(1)),
        start_byte: to_u32(u.start_byte),
        end_byte: to_u32(u.end_byte),
        body_hash: u.body_hash.clone(),
        exported: u.exported,
        entry_distance: dist,
        context_hash: ctx.to_string(),
    }
}

fn sink_record(s: &SinkDraft, unit_id: i64) -> SinkRecord {
    SinkRecord {
        unit_id,
        line: s.line.max(1),
        sink_kind: clip(&s.kind, 64),
        callee: s.callee.clone(),
        rule_id: clip(&s.rule_id, 200),
    }
}

fn marker_record(m: &MarkerDraft, file_id: i64, unit_id: Option<i64>) -> MarkerRecord {
    MarkerRecord {
        file_id,
        unit_id,
        line: m.line.max(1),
        kind: m.kind,
        rule_id: clip(&m.rule_id, 200),
        detail: m.detail.as_ref().map(|d| clip(d, MAX_DETAIL)),
    }
}

/// The smallest unit whose line span contains `line`.
fn innermost_unit(units: &[UnitDraft], line: u32) -> Option<usize> {
    units
        .iter()
        .enumerate()
        .filter(|(_, u)| u.start_line <= line && line <= u.end_line)
        .min_by_key(|(_, u)| (u.end_line - u.start_line, std::cmp::Reverse(u.start_line)))
        .map(|(i, _)| i)
}

fn prepare_file(e: &Entry, resolver: &Resolver, opts: &Options) -> Prepared {
    let (lang, lang_name) = language(&e.rel);
    let mut flags = path_flags(&e.rel);
    let mut out = Prepared {
        path: e.rel.clone(),
        language: lang_name.to_string(),
        tier: lang.tier(),
        flags: Vec::new(),
        facts: TextFacts {
            sha256: fsutil::sha256_hex(b""),
            bytes: 0,
            lines: 0,
            max_line_bytes: 0,
            has_nul: false,
            windows: Vec::new(),
        },
        parse_status: ParseStatus::Skipped,
        sum: None,
    };
    let vendored = flags.contains(&FileFlag::Vendored);
    // Large and vendored files: stream for facts and text windows only (vendored code is not
    // parsed but still gets units, so it appears in the plan, ranked last: § 6.6).
    if e.size > opts.max_parse_bytes || vendored {
        match fsutil::open(e).and_then(|f| text_facts(f, opts.window_lines, opts.max_windows)) {
            Ok(facts) => {
                out.facts = facts;
                if e.size > opts.max_parse_bytes {
                    flags.push(FileFlag::Minified);
                }
                out.tier = Tier::Text;
                if !out.facts.has_nul {
                    out.sum = Some(text_summary(&e.rel, lang_name, &out.facts, None));
                }
            }
            Err(_) => out.parse_status = ParseStatus::Failed,
        }
        if out.facts.has_nul {
            out.language = "binary".into();
            out.tier = Tier::Text;
        }
        out.flags = flags;
        return out;
    }
    let data = match read_capped(e, opts.max_parse_bytes) {
        Ok(Some(d)) => d,
        Ok(None) | Err(_) => {
            out.parse_status = ParseStatus::Failed;
            out.flags = flags;
            return out;
        }
    };
    out.facts = match text_facts(&data[..], opts.window_lines, opts.max_windows) {
        Ok(f) => f,
        Err(_) => {
            out.parse_status = ParseStatus::Failed;
            out.flags = flags;
            return out;
        }
    };
    content_flags(&e.rel, &data, &mut flags);
    if out.facts.has_nul {
        out.language = "binary".into();
        out.tier = Tier::Text;
        out.flags = flags;
        return out;
    }
    let minified = out.facts.max_line_bytes > opts.max_line_bytes;
    if minified {
        flags.push(FileFlag::Minified);
    }
    let ctx = FileCtx {
        is_test: flags.contains(&FileFlag::Test),
        deps: if lang.is_ts_family() {
            resolver.deps_for(&e.rel)
        } else {
            Vec::new()
        },
    };
    out.flags = flags;
    if lang == Lang::Text || minified {
        out.tier = Tier::Text;
        out.parse_status = if minified {
            ParseStatus::Skipped
        } else {
            ParseStatus::Ok
        };
        out.sum = Some(text_summary(&e.rel, lang_name, &out.facts, Some(&data)));
        return out;
    }
    // Full and basic tiers: parse with a deadline, isolated against panics.
    let result = catch_unwind(AssertUnwindSafe(|| {
        extract_parsed(&data, &e.rel, lang, opts, &ctx)
    }));
    match result {
        Ok(Some(sum)) => {
            out.parse_status = sum.parse_status;
            out.sum = Some(sum);
        }
        Ok(None) | Err(_) => {
            out.parse_status = ParseStatus::Failed;
            out.tier = Tier::Text;
            out.sum = Some(text_summary(&e.rel, lang_name, &out.facts, Some(&data)));
        }
    }
    out
}

fn extract_parsed(
    data: &[u8],
    path: &str,
    lang: Lang,
    opts: &Options,
    ctx: &FileCtx,
) -> Option<FileSummary> {
    let language = syntax::language_of(lang)?;
    let tree = syntax::parse(&language, data, opts.parse_timeout)?;
    let mut sum = match lang {
        Lang::TypeScript | Lang::Tsx | Lang::JavaScript => {
            lang::ts::extract(&tree, data, path, lang, opts, ctx)
        }
        Lang::Go => lang::go::extract(&tree, data, path, opts, ctx),
        Lang::Rust | Lang::Swift | Lang::Kotlin => {
            lang::basic::extract(&tree, data, path, lang, opts, ctx)
        }
        Lang::Text => return None,
    };
    let markers = syntax::injection_markers(data, Some(&tree), opts.max_markers_per_file);
    sum.markers.extend(markers);
    Some(sum)
}

/// Text tier: one unit per file or per line window, text sink patterns, injection markers.
fn text_summary(
    path: &str,
    lang_name: &str,
    facts: &TextFacts,
    data: Option<&[u8]>,
) -> FileSummary {
    let mut sum = FileSummary::empty(Lang::Text, ParseStatus::Ok);
    let name = file_name(path);
    let single = facts.windows.len() <= 1;
    for (i, (sl, el, sb, eb, h)) in facts.windows.iter().enumerate() {
        let (n, q) = if single {
            (name.to_string(), path.to_string())
        } else {
            (format!("{name}#{}", i + 1), format!("{path}#{}", i + 1))
        };
        sum.units.push(UnitDraft {
            kind: UnitKind::File,
            name: clip(&n, MAX_NAME),
            qualified_name: clip(&q, MAX_QUALIFIED),
            start_line: *sl,
            end_line: (*el).max(*sl),
            start_byte: *sb,
            end_byte: *eb,
            body_hash: h.clone(),
            exported: false,
            parent: None,
            local_name: None,
            owner: None,
            vars: HashMap::new(),
        });
    }
    let Some(data) = data else { return sum };
    let r = rules();
    let window_of = |line: u32| {
        facts
            .windows
            .iter()
            .position(|w| w.0 <= line && line <= w.1)
            .unwrap_or(0)
    };
    'lines: for (i, raw) in data.split(|&b| b == b'\n').enumerate() {
        if sum.sinks.len() >= 10_000 {
            break;
        }
        if raw.len() > 20_000 {
            continue;
        }
        let line = String::from_utf8_lossy(raw);
        let ln = i as u32 + 1;
        for rule in &r.text_sinks.sink {
            if !rule.languages.is_empty() && !rule.languages.iter().any(|l| l == lang_name) {
                continue;
            }
            if let Some((at, p)) = rule
                .patterns
                .iter()
                .find_map(|p| line.find(p.as_str()).map(|at| (at, p)))
            {
                // The matched text extended over a following dotted name: `subprocess.` ->
                // `subprocess.check_output`.
                let rest = &line[at + p.len()..];
                let tail_len = if p.ends_with('.') {
                    rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                        .unwrap_or(rest.len())
                } else {
                    0
                };
                let label = format!("{p}{}", &rest[..tail_len]);
                let label = label.trim_end_matches(['(', '.']);
                sum.sinks.push(SinkDraft {
                    unit: window_of(ln),
                    line: ln,
                    kind: rule.kind.clone(),
                    callee: Some(clip(label, lang::MAX_CALLEE)),
                    rule_id: rule.id.clone(),
                });
                continue 'lines;
            }
        }
    }
    let mut markers = syntax::injection_markers(data, None, 50);
    for m in &mut markers {
        m.unit = Some(window_of(m.line));
    }
    sum.markers = markers;
    sum
}
