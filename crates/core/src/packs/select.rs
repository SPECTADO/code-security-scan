//! The code units a question check is asked about (`docs/design/stage2.md` § 36.2
//! "Selection", `packs/README.md` "Selection").
//!
//! All keys of a `select` are combined with AND, the values of one key with OR. Matching uses
//! what the code index records, with the semantics of the profile rules (§ 31.5): `callees`
//! match a sink's callee or rule id or a control marker's text (case-insensitive substring),
//! `files` are the profile globs ([`crate::profile::rules::glob_match`]), `tech` keeps units of
//! files where the technology has code evidence (`detect::Detection.file_tech`).

use std::collections::{BTreeMap, BTreeSet};

use api_types::profile::ArchitectureMap;

use super::Select;
use crate::domain::{MapLayer, MarkerKind, UnitKind};
use crate::profile::map::{module_of, node_for_dir};
use crate::profile::rules::glob_match;
use crate::repo::index::SnapshotGraph;

/// The index of one snapshot, prepared once per scan for every check's selection.
#[derive(Debug, Clone)]
pub struct SelectionIndex<'a> {
    graph: &'a SnapshotGraph,
    file_tech: &'a BTreeMap<i64, BTreeSet<String>>,
    /// File id -> the layer of its map node (`None`: no module or a v1 map).
    file_layer: BTreeMap<i64, MapLayer>,
    /// File id -> whether it is the project's own code (not test, vendored, generated or
    /// minified).
    own: BTreeMap<i64, bool>,
    /// Unit id -> sink count.
    sinks: BTreeMap<i64, usize>,
    /// Unit id -> lower-case texts a `callees` token may match (sink callees and rule ids,
    /// control marker texts).
    callee_texts: BTreeMap<i64, Vec<String>>,
}

/// The selected units of one check, in run order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitSelection {
    /// `code_units.id`, at most `max_units`.
    pub units: Vec<i64>,
    /// Units that matched beyond `max_units` (`ScanCheck.units_over_cap`).
    pub over_cap: u32,
}

impl UnitSelection {
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Batches of at most [`super::UNITS_PER_TASK`] units: one Hunter task each.
    pub fn batches(&self) -> impl Iterator<Item = &[i64]> {
        self.units.chunks(super::UNITS_PER_TASK)
    }
}

/// The unit that holds `line` in `file_id`: the innermost unit whose span contains it, else the
/// file's module or file unit.
fn unit_at(g: &SnapshotGraph, file_id: i64, line: i32) -> Option<i64> {
    let in_file = g.units.iter().filter(|u| u.file_id == file_id);
    let containing = in_file
        .clone()
        .filter(|u| {
            u.start_line.is_some_and(|s| s <= line) && u.end_line.is_some_and(|e| line <= e)
        })
        .min_by_key(|u| u.end_line.unwrap_or(i32::MAX) - u.start_line.unwrap_or(0));
    containing
        .or_else(|| {
            in_file
                .clone()
                .find(|u| matches!(u.kind, UnitKind::Module | UnitKind::File))
        })
        .map(|u| u.id)
}

impl<'a> SelectionIndex<'a> {
    /// `file_tech` is `detect::Detection.file_tech` of the same snapshot; `map` its
    /// architecture map (layers are `None` for a v1 map, so a `layers` selection is empty).
    pub fn new(
        graph: &'a SnapshotGraph,
        file_tech: &'a BTreeMap<i64, BTreeSet<String>>,
        map: Option<&ArchitectureMap>,
    ) -> Self {
        let mut file_layer = BTreeMap::new();
        if let Some(map) = map {
            let ids: BTreeSet<&str> = map.nodes.iter().map(|n| n.id.as_str()).collect();
            let layers: BTreeMap<&str, MapLayer> = map
                .nodes
                .iter()
                .filter_map(|n| n.layer.map(|l| (n.id.as_str(), l)))
                .collect();
            for f in &graph.files {
                if let Some(dir) = module_of(f.tier, &f.flags, &f.path)
                    && let Some(node) = node_for_dir(&ids, &dir)
                    && let Some(l) = layers.get(node.as_str())
                {
                    file_layer.insert(f.id, *l);
                }
            }
        }
        let own = graph
            .files
            .iter()
            .map(|f| {
                let excluded = f
                    .flags
                    .iter()
                    .any(|x| matches!(x.as_str(), "test" | "vendored" | "generated" | "minified"));
                (f.id, !excluded)
            })
            .collect();
        let mut sinks: BTreeMap<i64, usize> = BTreeMap::new();
        let mut callee_texts: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        for s in &graph.sinks {
            *sinks.entry(s.unit_id).or_default() += 1;
            let texts = callee_texts.entry(s.unit_id).or_default();
            if let Some(c) = &s.callee {
                texts.push(c.to_lowercase());
            }
            texts.push(s.rule_id.to_lowercase());
        }
        for m in graph
            .markers
            .iter()
            .filter(|m| m.kind == MarkerKind::Control)
        {
            let Some(detail) = &m.detail else { continue };
            let unit = m.unit_id.or_else(|| unit_at(graph, m.file_id, m.line));
            if let Some(u) = unit {
                callee_texts
                    .entry(u)
                    .or_default()
                    .push(detail.to_lowercase());
            }
        }
        Self {
            graph,
            file_tech,
            file_layer,
            own,
            sinks,
            callee_texts,
        }
    }
}

/// Selects the units of one question check (§ 36.2): test, vendored and generated files are
/// left out; order: entry-reachable units first (by entry distance), then by sink count
/// (descending), then path and line; at most `max_units`, the rest counted in `over_cap`.
pub fn select_units(sel: &Select, ix: &SelectionIndex<'_>) -> UnitSelection {
    let g = ix.graph;
    let files: BTreeMap<i64, &str> = g.files.iter().map(|f| (f.id, f.path.as_str())).collect();
    let lower = |v: &[String]| v.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>();
    let callees = lower(&sel.callees);
    let routes = lower(&sel.route_contains);
    let mut entry_kinds: BTreeMap<i64, Vec<&crate::repo::index::EntryPointRow>> = BTreeMap::new();
    for e in &g.entry_points {
        entry_kinds.entry(e.unit_id).or_default().push(e);
    }
    let mut picked: Vec<&crate::repo::index::CodeUnitRow> = g
        .units
        .iter()
        .filter(|u| ix.own.get(&u.file_id).copied().unwrap_or(false))
        .filter(|u| {
            sel.tech.is_empty()
                || ix
                    .file_tech
                    .get(&u.file_id)
                    .is_some_and(|t| sel.tech.iter().any(|x| t.contains(x)))
        })
        .filter(|u| {
            sel.entry_kinds.is_empty()
                || entry_kinds.get(&u.id).is_some_and(|es| {
                    es.iter()
                        .any(|e| sel.entry_kinds.iter().any(|k| k == e.kind.as_str()))
                })
        })
        .filter(|u| {
            routes.is_empty()
                || entry_kinds.get(&u.id).is_some_and(|es| {
                    es.iter().any(|e| {
                        e.route.as_deref().is_some_and(|r| {
                            let r = r.to_lowercase();
                            routes.iter().any(|t| r.contains(t.as_str()))
                        })
                    })
                })
        })
        .filter(|u| {
            callees.is_empty()
                || ix.callee_texts.get(&u.id).is_some_and(|texts| {
                    texts
                        .iter()
                        .any(|t| callees.iter().any(|c| t.contains(c.as_str())))
                })
        })
        .filter(|u| {
            sel.files.is_empty()
                || files
                    .get(&u.file_id)
                    .is_some_and(|p| sel.files.iter().any(|gl| glob_match(gl, p)))
        })
        .filter(|u| {
            sel.layers.is_empty()
                || ix
                    .file_layer
                    .get(&u.file_id)
                    .is_some_and(|l| sel.layers.contains(l))
        })
        .collect();
    picked.sort_by(|a, b| {
        let reach = |u: &crate::repo::index::CodeUnitRow| u.entry_distance.unwrap_or(i32::MAX);
        let sinks = |u: &crate::repo::index::CodeUnitRow| ix.sinks.get(&u.id).copied().unwrap_or(0);
        reach(a)
            .cmp(&reach(b))
            .then(sinks(b).cmp(&sinks(a)))
            .then(files.get(&a.file_id).cmp(&files.get(&b.file_id)))
            .then(a.start_line.cmp(&b.start_line))
            .then(a.id.cmp(&b.id))
    });
    let cap = sel.max_units as usize;
    let over_cap = picked.len().saturating_sub(cap) as u32;
    UnitSelection {
        units: picked.into_iter().take(cap).map(|u| u.id).collect(),
        over_cap,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{EntryPointKind, FileTier, ParseStatus};
    use crate::repo::index::{CodeFileRow, CodeMarkerRow, CodeSinkRow, CodeUnitRow, EntryPointRow};

    fn file(id: i64, path: &str, flags: &[&str]) -> CodeFileRow {
        CodeFileRow {
            id,
            path: path.into(),
            language: "javascript".into(),
            tier: FileTier::Full,
            sha256: "0".repeat(64),
            bytes: Some(10),
            lines: Some(100),
            flags: flags.iter().map(|f| (*f).into()).collect(),
            parse_status: ParseStatus::Ok,
        }
    }

    fn unit(id: i64, file_id: i64, lines: (i32, i32), dist: Option<i32>) -> CodeUnitRow {
        CodeUnitRow {
            id,
            file_id,
            kind: UnitKind::Function,
            name: format!("u{id}"),
            qualified_name: format!("u{id}"),
            start_line: Some(lines.0),
            end_line: Some(lines.1),
            start_byte: None,
            end_byte: None,
            body_hash: "0".repeat(64),
            exported: false,
            entry_distance: dist,
            context_hash: "0".repeat(64),
        }
    }

    fn route(unit_id: i64, path: &str) -> EntryPointRow {
        EntryPointRow {
            id: unit_id,
            unit_id,
            kind: EntryPointKind::HttpRoute,
            framework: Some("express".into()),
            http_method: Some("POST".into()),
            route: Some(path.into()),
            rule_id: "js.express.route".into(),
            source: "index".into(),
        }
    }

    fn graph() -> SnapshotGraph {
        SnapshotGraph {
            files: vec![
                file(1, "src/routes/auth.js", &[]),
                file(2, "src/routes/files.js", &[]),
                file(3, "test/auth.test.js", &["test"]),
                file(4, "app.js", &[]),
            ],
            units: vec![
                unit(10, 1, (1, 20), Some(0)),
                unit(11, 1, (21, 40), Some(1)),
                unit(20, 2, (1, 30), Some(0)),
                unit(30, 3, (1, 10), Some(0)),
                unit(40, 4, (1, 50), None),
            ],
            edges: vec![],
            entry_points: vec![
                route(10, "/api/login"),
                route(11, "/api/me"),
                route(20, "/files/:name"),
                route(30, "/api/login"),
            ],
            sinks: vec![CodeSinkRow {
                unit_id: 20,
                line: 5,
                sink_kind: "path".into(),
                callee: Some("res.sendFile".into()),
                rule_id: "js.path.sendfile".into(),
            }],
            markers: vec![CodeMarkerRow {
                file_id: 4,
                unit_id: None,
                line: 7,
                kind: MarkerKind::Control,
                rule_id: "js.control.rate_limit".into(),
                detail: Some("rate_limit: rateLimit({ windowMs })".into()),
            }],
        }
    }

    fn sel() -> Select {
        Select {
            max_units: 40,
            ..Select::default()
        }
    }

    #[test]
    fn keys_are_and_values_are_or_and_tests_are_left_out() {
        let g = graph();
        let tech: BTreeMap<i64, BTreeSet<String>> = [
            (1, ["express".to_string()].into()),
            (2, ["express".to_string()].into()),
        ]
        .into();
        let ix = SelectionIndex::new(&g, &tech, None);
        let mut s = sel();
        s.tech = vec!["express".into()];
        s.entry_kinds = vec!["http_route".into()];
        s.route_contains = vec!["LOGIN".into(), "token".into()];
        assert_eq!(select_units(&s, &ix).units, vec![10], "test file left out");

        let mut s = sel();
        s.callees = vec!["sendFile".into(), "download".into()];
        s.entry_kinds = vec!["http_route".into()];
        assert_eq!(select_units(&s, &ix).units, vec![20]);

        // A file-level control marker belongs to the unit holding its line.
        let mut s = sel();
        s.callees = vec!["rate_limit:".into()];
        assert_eq!(select_units(&s, &ix).units, vec![40]);

        let mut s = sel();
        s.files = vec!["app.js".into(), "server.js".into()];
        assert_eq!(select_units(&s, &ix).units, vec![40]);

        // Layers need a v2 map: without one nothing is selected.
        let mut s = sel();
        s.layers = vec![MapLayer::Entry];
        assert!(select_units(&s, &ix).is_empty());
    }

    #[test]
    fn order_and_cap() {
        let g = graph();
        let tech = BTreeMap::new();
        let ix = SelectionIndex::new(&g, &tech, None);
        let mut s = sel();
        s.entry_kinds = vec!["http_route".into()];
        // Distance 0 first; among those the unit with a sink first.
        assert_eq!(select_units(&s, &ix).units, vec![20, 10, 11]);
        s.max_units = 2;
        let r = select_units(&s, &ix);
        assert_eq!((r.units.len(), r.over_cap), (2, 1));
        assert_eq!(r.batches().count(), 1);
    }
}
