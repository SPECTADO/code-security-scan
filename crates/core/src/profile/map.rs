//! The architecture map (`architecture_map.v1`, `docs/design/stage2.md` § 31.6): our own
//! rendering of the index (only the idea comes from Floorplan, no code).
//!
//! - **Modules** are directories holding `full`/`basic` code files that are not flagged test,
//!   vendored or generated (Go: the package directory; TS/JS: the directory).
//! - **Collapsing:** while there are more than [`MAP_MAX_MODULE_NODES`] module and group nodes,
//!   the one with the fewest units (ties: deeper first, then path) is folded into its parent
//!   directory, which becomes a `group` node (a module of that directory is folded into the
//!   group as well). Every remaining node under a group gets it as `parent`.
//! - **Other nodes** (at most [`MAP_MAX_OTHER_NODES`]): `client:http` when there are HTTP routes,
//!   one `db:<id>` per detected datastore, one `svc:<id>` per detected cloud SDK or queue.
//! - **Edges:** `import` and `call` (`call` and `dispatch` of the index; `name_only` guesses are
//!   left out) aggregated between nodes, `uses_datastore`/`uses_service` from modules whose files
//!   show code evidence of a driver, ORM, SDK or queue, `serves` from `client:http` to modules
//!   with routes; at most [`MAP_MAX_EDGES`], highest weight first.
//! - **Routes:** entry points attached to their node, at most [`MAP_MAX_ROUTES`].
//!
//! Pure and deterministic: the same snapshot and detection give the same map.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use api_types::profile::{
    ArchitectureMap, MapEdge, MapEdgeKind, MapNode, MapNodeKind, MapOmitted, MapRoute,
};

use crate::domain::{EdgeKind, EntryPointKind, FileTier, TechCategory};
use crate::repo::index::SnapshotGraph;

use super::detect::Detection;
use super::manifest::clean;
use super::rules::RuleSet;
use super::{
    MAP_MAX_EDGES, MAP_MAX_MODULE_NODES, MAP_MAX_OTHER_NODES, MAP_MAX_ROUTES, MAP_VERSION,
};

/// Largest stored map (the column allows 256 KiB).
pub const MAP_MAX_BYTES: usize = 250 * 1024;

/// The module directory of a file, or `None` when the file is not part of any module.
pub fn module_of(tier: FileTier, flags: &[String], path: &str) -> Option<String> {
    if tier == FileTier::Text
        || flags
            .iter()
            .any(|f| matches!(f.as_str(), "test" | "vendored" | "generated"))
    {
        return None;
    }
    Some(match path.rsplit_once('/') {
        Some((d, _)) => d.to_owned(),
        None => ".".to_owned(),
    })
}

fn parent_dir(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((d, _)) => d.to_owned(),
        None => ".".to_owned(),
    }
}

fn depth(path: &str) -> usize {
    if path == "." {
        0
    } else {
        path.split('/').count()
    }
}

#[derive(Debug, Clone, Default)]
struct Agg {
    files: i64,
    units: i64,
    entry_points: i64,
    sinks: i64,
    tech: BTreeSet<String>,
    languages: BTreeMap<String, i64>,
}

impl Agg {
    fn merge(&mut self, o: Agg) {
        self.files += o.files;
        self.units += o.units;
        self.entry_points += o.entry_points;
        self.sinks += o.sinks;
        self.tech.extend(o.tech);
        for (l, n) in o.languages {
            *self.languages.entry(l).or_default() += n;
        }
    }

    fn language(&self) -> Option<String> {
        self.languages
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
            .map(|(l, _)| l.clone())
    }
}

fn i32_of(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn resolve(redirect: &HashMap<String, String>, id: &str) -> String {
    let mut cur = id.to_owned();
    let mut hops = 0;
    while let Some(n) = redirect.get(&cur) {
        cur = n.clone();
        hops += 1;
        if hops > 10_000 {
            break;
        }
    }
    cur
}

/// Builds the map of a snapshot.
pub fn build_map(rules: &RuleSet, g: &SnapshotGraph, det: &Detection) -> ArchitectureMap {
    // --- modules ---
    let mut file_module: HashMap<i64, String> = HashMap::new();
    let mut aggs: BTreeMap<String, Agg> = BTreeMap::new();
    for f in &g.files {
        if let Some(m) = module_of(f.tier, &f.flags, &f.path) {
            let a = aggs.entry(m.clone()).or_default();
            a.files += 1;
            *a.languages.entry(f.language.clone()).or_default() += 1;
            if let Some(t) = det.file_tech.get(&f.id) {
                a.tech.extend(t.iter().cloned());
            }
            file_module.insert(f.id, m);
        }
    }
    let unit_module: HashMap<i64, &String> = g
        .units
        .iter()
        .filter_map(|u| file_module.get(&u.file_id).map(|m| (u.id, m)))
        .collect();
    for u in &g.units {
        if let Some(m) = unit_module.get(&u.id)
            && let Some(a) = aggs.get_mut(*m)
        {
            a.units += 1;
        }
    }
    for e in &g.entry_points {
        if let Some(m) = unit_module.get(&e.unit_id)
            && let Some(a) = aggs.get_mut(*m)
        {
            a.entry_points += 1;
        }
    }
    for s in &g.sinks {
        if let Some(m) = unit_module.get(&s.unit_id)
            && let Some(a) = aggs.get_mut(*m)
        {
            a.sinks += 1;
        }
    }

    // --- collapsing ---
    // id -> (kind, path, depth, agg)
    let mut alive: BTreeMap<String, (MapNodeKind, String, usize, Agg)> = aggs
        .into_iter()
        .map(|(p, a)| {
            let d = depth(&p);
            (format!("m:{p}"), (MapNodeKind::Module, p, d, a))
        })
        .collect();
    let mut redirect: HashMap<String, String> = HashMap::new();
    let mut collapsed = false;
    while alive.len() > MAP_MAX_MODULE_NODES {
        let pick = alive
            .iter()
            .filter(|(_, (_, _, d, _))| *d > 0)
            .min_by(|a, b| {
                let (ka, kb) = (&a.1, &b.1);
                (ka.3.units, std::cmp::Reverse(ka.2), &ka.1).cmp(&(
                    kb.3.units,
                    std::cmp::Reverse(kb.2),
                    &kb.1,
                ))
            })
            .map(|(id, _)| id.clone());
        let Some(id) = pick else { break };
        let (_, path, _, agg) = alive.remove(&id).expect("picked from alive");
        let parent = parent_dir(&path);
        let gid = format!("g:{parent}");
        let mut group = alive.remove(&gid).map(|x| x.3).unwrap_or_default();
        group.merge(agg);
        let mid = format!("m:{parent}");
        if let Some((_, _, _, a)) = alive.remove(&mid) {
            group.merge(a);
            redirect.insert(mid, gid.clone());
        }
        redirect.insert(id, gid.clone());
        let d = depth(&parent);
        alive.insert(gid, (MapNodeKind::Group, parent, d, group));
        collapsed = true;
    }
    let groups: BTreeSet<String> = alive
        .iter()
        .filter(|(_, (k, _, _, _))| *k == MapNodeKind::Group)
        .map(|(_, (_, p, _, _))| p.clone())
        .collect();
    let parent_of = |path: &str| -> Option<String> {
        if path == "." {
            return None;
        }
        let mut cur = path.to_owned();
        loop {
            let p = parent_dir(&cur);
            if groups.contains(&p) {
                return Some(format!("g:{p}"));
            }
            if p == "." {
                return None;
            }
            cur = p;
        }
    };

    let mut nodes: Vec<MapNode> = alive
        .iter()
        .map(|(id, (kind, path, _, a))| MapNode {
            id: clean(id, 1100),
            kind: *kind,
            label: clean(path, 200),
            path: Some(clean(path, 1024)),
            parent: parent_of(path),
            language: a.language(),
            files: i32_of(a.files),
            units: i32_of(a.units),
            entry_points: i32_of(a.entry_points),
            sinks: i32_of(a.sinks),
            tech: a.tech.iter().cloned().collect(),
        })
        .collect();
    let node_of_module = |m: &str| resolve(&redirect, &format!("m:{m}"));

    // --- other nodes ---
    let mut omitted = MapOmitted::default();
    let has_routes = g
        .entry_points
        .iter()
        .any(|e| e.kind == EntryPointKind::HttpRoute);
    let mut others: Vec<MapNode> = Vec::new();
    let other = |id: String, kind: MapNodeKind, label: &str, tech: Vec<String>| MapNode {
        id,
        kind,
        label: clean(label, 200),
        path: None,
        parent: None,
        language: None,
        files: 0,
        units: 0,
        entry_points: 0,
        sinks: 0,
        tech,
    };
    if has_routes {
        others.push(other(
            "client:http".into(),
            MapNodeKind::Client,
            "HTTP clients",
            Vec::new(),
        ));
    }
    for cat in [
        TechCategory::Datastore,
        TechCategory::CloudSdk,
        TechCategory::Queue,
    ] {
        for t in det.technologies.iter().filter(|t| t.category == cat) {
            let (prefix, kind) = if cat == TechCategory::Datastore {
                ("db", MapNodeKind::Datastore)
            } else {
                ("svc", MapNodeKind::ExternalService)
            };
            others.push(other(
                format!("{prefix}:{}", t.id),
                kind,
                &t.name,
                vec![t.id.clone()],
            ));
        }
    }
    if others.len() > MAP_MAX_OTHER_NODES {
        omitted.nodes += i32_of((others.len() - MAP_MAX_OTHER_NODES) as i64);
        others.truncate(MAP_MAX_OTHER_NODES);
    }
    let other_ids: BTreeSet<String> = others.iter().map(|n| n.id.clone()).collect();
    nodes.extend(others);

    // --- edges ---
    let mut weights: BTreeMap<(String, String, MapEdgeKind), i64> = BTreeMap::new();
    let unit_node: HashMap<i64, String> = unit_module
        .iter()
        .map(|(u, m)| (*u, node_of_module(m)))
        .collect();
    for e in &g.edges {
        let kind = match e.kind {
            EdgeKind::Import => MapEdgeKind::Import,
            EdgeKind::Call | EdgeKind::Dispatch => MapEdgeKind::Call,
            EdgeKind::NameOnly => continue,
        };
        if let (Some(a), Some(b)) = (unit_node.get(&e.caller_id), unit_node.get(&e.callee_id))
            && a != b
        {
            *weights.entry((a.clone(), b.clone(), kind)).or_default() += 1;
        }
    }
    // uses_datastore / uses_service: files with code evidence of a technology.
    for f in &g.files {
        let (Some(m), Some(techs)) = (file_module.get(&f.id), det.file_tech.get(&f.id)) else {
            continue;
        };
        let from = node_of_module(m);
        for t in techs {
            let Some(rule) = rules.get(t) else { continue };
            let mut targets: Vec<(String, MapEdgeKind)> = Vec::new();
            match rule.category {
                Some(TechCategory::Datastore) => {
                    targets.push((format!("db:{t}"), MapEdgeKind::UsesDatastore))
                }
                Some(TechCategory::CloudSdk | TechCategory::Queue) => {
                    targets.push((format!("svc:{t}"), MapEdgeKind::UsesService))
                }
                _ => {}
            }
            for d in &rule.datastores {
                targets.push((format!("db:{d}"), MapEdgeKind::UsesDatastore));
            }
            for (to, kind) in targets {
                if other_ids.contains(&to) {
                    *weights.entry((from.clone(), to, kind)).or_default() += 1;
                }
            }
        }
    }
    let mut route_count: BTreeMap<String, i64> = BTreeMap::new();
    for e in g
        .entry_points
        .iter()
        .filter(|e| e.kind == EntryPointKind::HttpRoute)
    {
        if let Some(n) = unit_node.get(&e.unit_id) {
            *route_count.entry(n.clone()).or_default() += 1;
        }
    }
    if other_ids.contains("client:http") {
        for (n, c) in &route_count {
            weights.insert(("client:http".into(), n.clone(), MapEdgeKind::Serves), *c);
        }
    }
    let mut edges: Vec<MapEdge> = weights
        .into_iter()
        .map(|((from, to, kind), w)| MapEdge {
            from,
            to,
            kind,
            weight: i32_of(w),
        })
        .collect();
    edges.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| (&a.from, &a.to, a.kind).cmp(&(&b.from, &b.to, b.kind)))
    });
    if edges.len() > MAP_MAX_EDGES {
        omitted.edges += i32_of((edges.len() - MAP_MAX_EDGES) as i64);
        edges.truncate(MAP_MAX_EDGES);
    }

    // --- routes ---
    let mut routes: Vec<MapRoute> = g
        .entry_points
        .iter()
        .filter_map(|e| {
            unit_node.get(&e.unit_id).map(|n| MapRoute {
                node: n.clone(),
                kind: e.kind.as_str().to_owned(),
                method: e.http_method.as_deref().map(|m| clean(m, 16)),
                route: e.route.as_deref().map(|r| clean(r, 300)),
                framework: e.framework.as_deref().map(|f| clean(f, 64)),
            })
        })
        .collect();
    routes.sort_by(|a, b| {
        (&a.node, &a.route, &a.method, &a.kind).cmp(&(&b.node, &b.route, &b.method, &b.kind))
    });
    if routes.len() > MAP_MAX_ROUTES {
        omitted.routes += i32_of((routes.len() - MAP_MAX_ROUTES) as i64);
        routes.truncate(MAP_MAX_ROUTES);
    }
    let mut map = ArchitectureMap {
        version: MAP_VERSION,
        collapsed,
        nodes,
        edges,
        routes,
        omitted,
    };
    // Size guard (long paths): routes first, then edges.
    while serde_json::to_vec(&map).map(|v| v.len()).unwrap_or(0) > MAP_MAX_BYTES {
        if map.routes.pop().is_some() {
            map.omitted.routes += 1;
        } else if map.edges.pop().is_some() {
            map.omitted.edges += 1;
        } else {
            break;
        }
    }
    map
}

/// The map node a module directory ended up in: its module node, else the group of the same
/// directory, else the nearest ancestor group (collapsing only folds upwards).
pub fn node_for_dir(ids: &BTreeSet<&str>, dir: &str) -> Option<String> {
    let m = format!("m:{dir}");
    if ids.contains(m.as_str()) {
        return Some(m);
    }
    let mut cur = dir.to_owned();
    loop {
        let g = format!("g:{cur}");
        if ids.contains(g.as_str()) {
            return Some(g);
        }
        if cur == "." {
            return None;
        }
        cur = parent_dir(&cur);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ParseStatus, UnitKind};
    use crate::repo::index::{CodeEdgeRow, CodeFileRow, CodeUnitRow, EntryPointRow};

    fn rules() -> RuleSet {
        RuleSet::parse(
            r#"
[[tech]]
id = "postgresql"
name = "PostgreSQL"
category = "datastore"

[[tech]]
id = "prisma"
name = "Prisma"
category = "orm"
datastores = ["postgresql"]
"#,
        )
        .unwrap()
    }

    /// `dirs` directories with `units_per` units each (one file per directory), a chain of call
    /// edges between consecutive directories and one HTTP route per directory.
    fn synthetic(dirs: usize, units_per: usize) -> SnapshotGraph {
        let mut g = SnapshotGraph::default();
        let mut uid = 0i64;
        for d in 0..dirs {
            let fid = d as i64 + 1;
            g.files.push(CodeFileRow {
                id: fid,
                path: format!("svc/area{}/mod{d:04}/index.ts", d % 7),
                language: "typescript".into(),
                tier: FileTier::Full,
                sha256: "0".repeat(64),
                bytes: Some(1),
                lines: Some(1),
                flags: vec![],
                parse_status: ParseStatus::Ok,
            });
            for k in 0..(units_per + d % 3) {
                uid += 1;
                g.units.push(CodeUnitRow {
                    id: uid,
                    file_id: fid,
                    kind: UnitKind::Function,
                    name: format!("f{k}"),
                    qualified_name: format!("f{k}"),
                    start_line: Some(1),
                    end_line: Some(2),
                    start_byte: None,
                    end_byte: None,
                    body_hash: "h".into(),
                    exported: true,
                    entry_distance: None,
                    context_hash: "c".into(),
                });
                if uid > 1 {
                    g.edges.push(CodeEdgeRow {
                        caller_id: uid - 1,
                        callee_id: uid,
                        kind: EdgeKind::Call,
                    });
                }
            }
            g.entry_points.push(EntryPointRow {
                id: d as i64 + 1,
                unit_id: uid,
                kind: EntryPointKind::HttpRoute,
                framework: Some("express".into()),
                http_method: Some("GET".into()),
                route: Some(format!("/r/{d}")),
                rule_id: "r".into(),
                source: "index".into(),
            });
        }
        g
    }

    #[test]
    fn a_small_project_is_not_collapsed() {
        let g = synthetic(5, 2);
        let m = build_map(&rules(), &g, &Detection::default());
        assert!(!m.collapsed);
        let modules = m
            .nodes
            .iter()
            .filter(|n| n.kind == MapNodeKind::Module)
            .count();
        assert_eq!(modules, 5);
        assert!(m.nodes.iter().any(|n| n.id == "client:http"));
        assert!(m.edges.iter().any(|e| e.kind == MapEdgeKind::Serves));
        assert!(m.edges.iter().any(|e| e.kind == MapEdgeKind::Call));
        assert_eq!(m.routes.len(), 5);
        assert_eq!(m.omitted, MapOmitted::default());
    }

    #[test]
    fn a_large_index_is_collapsed_under_every_cap() {
        let g = synthetic(5000, 3);
        let det = Detection::default();
        let m = build_map(&rules(), &g, &det);
        let module_like = m
            .nodes
            .iter()
            .filter(|n| matches!(n.kind, MapNodeKind::Module | MapNodeKind::Group))
            .count();
        assert!(m.collapsed);
        assert!(module_like <= MAP_MAX_MODULE_NODES, "{module_like}");
        assert!(m.edges.len() <= MAP_MAX_EDGES);
        assert!(m.routes.len() <= MAP_MAX_ROUTES);
        assert_eq!(m.omitted.routes, 5000 - MAP_MAX_ROUTES as i32);
        assert!(serde_json::to_vec(&m).unwrap().len() <= MAP_MAX_BYTES);
        // Nothing is lost by folding: every unit and file is still counted.
        let units: i64 = m.nodes.iter().map(|n| i64::from(n.units)).sum();
        assert_eq!(units, g.units.len() as i64);
        // Parents point at existing groups; ids are unique.
        let ids: BTreeSet<&str> = m.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids.len(), m.nodes.len());
        for n in &m.nodes {
            if let Some(p) = &n.parent {
                assert!(p.starts_with("g:") && ids.contains(p.as_str()), "{p}");
            }
        }
        for e in &m.edges {
            assert!(ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()));
        }
        // Deterministic.
        assert_eq!(m, build_map(&rules(), &g, &det));
        // Every module file finds its node.
        for f in &g.files {
            let dir = parent_dir(&f.path);
            assert!(node_for_dir(&ids, &dir).is_some(), "{dir}");
        }
    }

    #[test]
    fn tests_vendored_and_text_files_are_not_modules_and_datastores_get_edges() {
        let mut g = synthetic(2, 1);
        g.files[1].flags = vec!["test".into()];
        let mut det = Detection::default();
        det.technologies.push(api_types::profile::Technology {
            id: "postgresql".into(),
            name: "PostgreSQL".into(),
            category: TechCategory::Datastore,
            confidence: crate::domain::TechConfidence::Declared,
            version: None,
            evidence: vec![],
        });
        det.file_tech.insert(1, ["prisma".to_string()].into());
        let m = build_map(&rules(), &g, &det);
        assert_eq!(
            m.nodes
                .iter()
                .filter(|n| n.kind == MapNodeKind::Module)
                .count(),
            1
        );
        assert!(m.nodes.iter().any(|n| n.id == "db:postgresql"));
        assert!(
            m.edges
                .iter()
                .any(|e| e.kind == MapEdgeKind::UsesDatastore && e.to == "db:postgresql")
        );
    }
}
