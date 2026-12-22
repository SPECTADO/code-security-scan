//! The architecture map (`architecture_map.v2`, `docs/design/stage2.md` § 31.6, § 35.3 and
//! § 35.10): our own rendering of the index (only the idea comes from Floorplan, no code).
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
//! - **v2:** every parentless module or group gets a container by repository structure
//!   ([`super::hierarchy`]); one edge per pair ([`merge_edges`]); `used_by` and `hub`
//!   ([`mark_hubs`]; a hub's edges are kept, the web hides the incoming ones until it is
//!   selected); `layer` ([`assign_layers`]).
//!
//! Pure and deterministic: the same snapshot and detection give the same map.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use api_types::profile::{
    ArchitectureMap, MapEdge, MapEdgeKind, MapLayer, MapNode, MapNodeKind, MapOmitted, MapRoute,
};

use crate::domain::{EdgeKind, EntryPointKind, FileTier, TechCategory};
use crate::repo::index::SnapshotGraph;

use super::detect::Detection;
use super::hierarchy::{Item, hierarchy};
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

    let node_of_module = |m: &str| resolve(&redirect, &format!("m:{m}"));
    let unit_node: HashMap<i64, String> = unit_module
        .iter()
        .map(|(u, m)| (*u, node_of_module(m)))
        .collect();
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

    // --- hierarchy (v2): every parentless module-like node gets a container ---
    let items: Vec<Item> = alive
        .iter()
        .filter(|(_, (_, path, _, _))| parent_of(path).is_none())
        .map(|(id, (_, path, _, _))| Item {
            id: id.clone(),
            path: path.clone(),
            routes: route_count.get(id).copied().unwrap_or(0),
        })
        .collect();
    let tree = hierarchy(&items);

    let mut nodes: Vec<MapNode> = alive
        .iter()
        .map(|(id, (kind, path, _, a))| MapNode {
            id: clean(id, 1100),
            kind: *kind,
            label: clean(path, 200),
            path: Some(clean(path, 1024)),
            parent: parent_of(path).or_else(|| tree.parent.get(id).cloned()),
            language: a.language(),
            files: i32_of(a.files),
            units: i32_of(a.units),
            entry_points: i32_of(a.entry_points),
            sinks: i32_of(a.sinks),
            tech: a.tech.iter().cloned().collect(),
            layer: None,
            hub: false,
            used_by: 0,
        })
        .collect();
    for c in tree.containers.iter().filter(|c| !c.reuses) {
        nodes.push(MapNode {
            id: clean(&c.id, 1100),
            kind: c.kind,
            label: clean(&c.path, 200),
            path: Some(clean(&c.path, 1024)),
            parent: c.parent.clone(),
            language: None,
            files: 0,
            units: 0,
            entry_points: 0,
            sinks: 0,
            tech: Vec::new(),
            layer: None,
            hub: false,
            used_by: 0,
        });
    }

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
        layer: None,
        hub: false,
        used_by: 0,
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
    if other_ids.contains("client:http") {
        for (n, c) in &route_count {
            weights.insert(("client:http".into(), n.clone(), MapEdgeKind::Serves), *c);
        }
    }
    let mut edges = merge_edges(&weights);
    mark_hubs(&mut nodes, &weights);
    assign_layers(&mut nodes, &weights, &route_count);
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

/// A node that holds code itself: a module, or a `group` made by collapsing (containers added
/// by the hierarchy hold no files of their own).
pub fn holds_code(n: &MapNode) -> bool {
    n.kind == MapNodeKind::Module || (n.kind == MapNodeKind::Group && n.files > 0)
}

/// A widely used module (§ 35.10): used through imports or calls by at least
/// [`HUB_MIN_USERS`] modules, and either by more than 30 % of all modules or by at least 40 % of
/// the modules of its own top-level container.
pub const HUB_MIN_USERS: usize = 6;

/// One edge per unordered pair of nodes (§ 35.3): `from`/`to` follow the heavier direction (ties:
/// the smaller id first), `kind` is the heaviest kind (ties: the first in [`MapEdgeKind`] order),
/// `kinds` every kind in that order, `weight` the sum of both directions, `both_ways` whether
/// both directions occur. Sorted by weight, highest first, then by `from` and `to`.
pub fn merge_edges(weights: &BTreeMap<(String, String, MapEdgeKind), i64>) -> Vec<MapEdge> {
    #[derive(Default)]
    struct Pair {
        forward: i64,
        backward: i64,
        kinds: BTreeMap<MapEdgeKind, i64>,
    }
    let mut pairs: BTreeMap<(&str, &str), Pair> = BTreeMap::new();
    for ((a, b, kind), w) in weights {
        if a == b || *w <= 0 {
            continue;
        }
        let (key, forward) = if a < b {
            ((a.as_str(), b.as_str()), true)
        } else {
            ((b.as_str(), a.as_str()), false)
        };
        let p = pairs.entry(key).or_default();
        if forward {
            p.forward += w;
        } else {
            p.backward += w;
        }
        *p.kinds.entry(*kind).or_default() += w;
    }
    let mut edges: Vec<MapEdge> = pairs
        .into_iter()
        .map(|((a, b), p)| {
            let (from, to) = if p.backward > p.forward {
                (b, a)
            } else {
                (a, b)
            };
            let kind = p
                .kinds
                .iter()
                .max_by(|x, y| x.1.cmp(y.1).then(y.0.cmp(x.0)))
                .map(|(k, _)| *k)
                .unwrap_or(MapEdgeKind::Import);
            MapEdge {
                from: from.to_owned(),
                to: to.to_owned(),
                kind,
                weight: i32_of(p.forward + p.backward),
                kinds: p.kinds.keys().copied().collect(),
                both_ways: p.forward > 0 && p.backward > 0,
            }
        })
        .collect();
    edges.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| (&a.from, &a.to).cmp(&(&b.from, &b.to)))
    });
    edges
}

/// The top-level container (or the node itself) of every node.
fn tops(nodes: &[MapNode]) -> HashMap<String, String> {
    let parent: HashMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| n.parent.as_deref().map(|p| (n.id.as_str(), p)))
        .collect();
    nodes
        .iter()
        .map(|n| {
            let mut cur = n.id.as_str();
            for _ in 0..16 {
                match parent.get(cur) {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            (n.id.clone(), cur.to_owned())
        })
        .collect()
}

/// Sets `used_by` (distinct code-holding nodes with any edge except `serves` into the node) and
/// `hub` (see [`HUB_MIN_USERS`]) from the directed edge weights.
pub fn mark_hubs(nodes: &mut [MapNode], weights: &BTreeMap<(String, String, MapEdgeKind), i64>) {
    let code: BTreeSet<String> = nodes
        .iter()
        .filter(|n| holds_code(n))
        .map(|n| n.id.clone())
        .collect();
    let top = tops(nodes);
    let mut per_top: HashMap<&str, usize> = HashMap::new();
    for id in &code {
        if let Some(t) = top.get(id) {
            *per_top.entry(t.as_str()).or_default() += 1;
        }
    }
    let mut users: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    let mut code_users: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for (from, to, kind) in weights.keys() {
        if from == to || *kind == MapEdgeKind::Serves || !code.contains(from) {
            continue;
        }
        users.entry(to.as_str()).or_default().insert(from.as_str());
        if matches!(kind, MapEdgeKind::Import | MapEdgeKind::Call) && code.contains(to) {
            code_users
                .entry(to.as_str())
                .or_default()
                .insert(from.as_str());
        }
    }
    let all = code.len();
    for n in nodes.iter_mut() {
        n.used_by = users
            .get(n.id.as_str())
            .map_or(0, |u| i32_of(u.len() as i64));
        let Some(u) = code_users.get(n.id.as_str()) else {
            continue;
        };
        let t = top.get(&n.id).map(String::as_str).unwrap_or("");
        let in_top = u
            .iter()
            .filter(|s| top.get(**s).map(String::as_str) == Some(t))
            .count();
        let size_top = per_top.get(t).copied().unwrap_or(0);
        n.hub = u.len() >= HUB_MIN_USERS
            && (u.len() * 10 > all * 3 || (size_top > 0 && in_top * 10 >= size_top * 4));
    }
}

/// Sets `layer` (§ 35.3): clients, datastores and outside services by kind; a code-holding node
/// is `shared` when it is a hub or inside a package, `entry` when it has routes or entry points,
/// `data_access` when it uses a datastore, else `service`. Applications are `entry`, packages
/// `shared`, and other groups take the topmost layer of the code below them.
pub fn assign_layers(
    nodes: &mut [MapNode],
    weights: &BTreeMap<(String, String, MapEdgeKind), i64>,
    route_count: &BTreeMap<String, i64>,
) {
    let data: BTreeSet<&str> = weights
        .keys()
        .filter(|(_, _, k)| *k == MapEdgeKind::UsesDatastore)
        .map(|(f, _, _)| f.as_str())
        .collect();
    let kind_of: HashMap<String, MapNodeKind> =
        nodes.iter().map(|n| (n.id.clone(), n.kind)).collect();
    let parent: HashMap<String, Option<String>> = nodes
        .iter()
        .map(|n| (n.id.clone(), n.parent.clone()))
        .collect();
    let ancestors = |id: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = parent.get(id).cloned().flatten();
        while let Some(p) = cur {
            if out.len() >= 16 || out.contains(&p) {
                break;
            }
            cur = parent.get(&p).cloned().flatten();
            out.push(p);
        }
        out
    };
    let mut below: HashMap<String, MapLayer> = HashMap::new();
    for n in nodes.iter_mut() {
        let layer = match n.kind {
            MapNodeKind::Client => MapLayer::Client,
            MapNodeKind::Datastore => MapLayer::Datastore,
            MapNodeKind::ExternalService => MapLayer::External,
            _ if !holds_code(n) => continue,
            _ => {
                let up = ancestors(&n.id);
                let in_package = up
                    .iter()
                    .any(|a| kind_of.get(a) == Some(&MapNodeKind::Package));
                let l = if n.hub || in_package {
                    MapLayer::Shared
                } else if route_count.get(&n.id).copied().unwrap_or(0) > 0 || n.entry_points > 0 {
                    MapLayer::Entry
                } else if data.contains(n.id.as_str()) {
                    MapLayer::DataAccess
                } else {
                    MapLayer::Service
                };
                for a in up {
                    below.entry(a).and_modify(|x| *x = (*x).min(l)).or_insert(l);
                }
                l
            }
        };
        n.layer = Some(layer);
    }
    for n in nodes.iter_mut().filter(|n| n.layer.is_none()) {
        n.layer = Some(match n.kind {
            MapNodeKind::App => MapLayer::Entry,
            MapNodeKind::Package => MapLayer::Shared,
            _ => below.get(&n.id).copied().unwrap_or(MapLayer::Service),
        });
    }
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
        let module_like = m.nodes.iter().filter(|n| holds_code(n)).count();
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
                assert!(ids.contains(p.as_str()), "{p}");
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

    /// An invented monorepo: two applications and two packages, one file per directory with
    /// `units` units, HTTP routes in the route modules, and edges given as
    /// `(from dir, to dir, import edges, call edges)`.
    fn monorepo() -> (SnapshotGraph, Vec<&'static str>) {
        let dirs: Vec<(&'static str, usize, bool)> = vec![
            ("apps/shop/src", 4, true),
            ("apps/shop/src/config", 2, false),
            ("apps/shop/src/lib", 6, false),
            ("apps/shop/src/features/cart", 5, true),
            ("apps/shop/src/features/orders", 5, true),
            ("apps/shop/src/features/users", 5, true),
            ("apps/shop/src/features/search", 5, true),
            ("apps/shop/src/features/billing", 5, true),
            ("apps/shop/src/features/reviews", 5, true),
            ("apps/admin/src", 3, false),
            ("apps/admin/src/pages", 4, false),
            ("apps/admin/src/widgets", 4, false),
            ("packages/types/src", 3, false),
            ("packages/db/prisma", 2, false),
        ];
        let mut g = SnapshotGraph::default();
        let mut first_unit: Vec<i64> = Vec::new();
        let mut uid = 0i64;
        for (i, (dir, units, routes)) in dirs.iter().enumerate() {
            let fid = i as i64 + 1;
            g.files.push(CodeFileRow {
                id: fid,
                path: format!("{dir}/index.ts"),
                language: "typescript".into(),
                tier: FileTier::Full,
                sha256: "0".repeat(64),
                bytes: Some(1),
                lines: Some(1),
                flags: vec![],
                parse_status: ParseStatus::Ok,
            });
            first_unit.push(uid + 1);
            for k in 0..*units {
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
            }
            if *routes {
                g.entry_points.push(EntryPointRow {
                    id: fid,
                    unit_id: uid,
                    kind: EntryPointKind::HttpRoute,
                    framework: Some("express".into()),
                    http_method: Some("GET".into()),
                    route: Some(format!("/r/{i}")),
                    rule_id: "r".into(),
                    source: "index".into(),
                });
            }
        }
        let at = |d: &str| dirs.iter().position(|x| x.0 == d).unwrap();
        let mut link = |from: &str, to: &str, imports: usize, calls: usize| {
            let (a, b) = (first_unit[at(from)], first_unit[at(to)]);
            for _ in 0..imports {
                g.edges.push(CodeEdgeRow {
                    caller_id: a,
                    callee_id: b,
                    kind: EdgeKind::Import,
                });
            }
            for _ in 0..calls {
                g.edges.push(CodeEdgeRow {
                    caller_id: a,
                    callee_id: b,
                    kind: EdgeKind::Call,
                });
            }
        };
        // every feature and the shop root use the shared library: a hub of the shop
        for f in [
            "apps/shop/src",
            "apps/shop/src/features/cart",
            "apps/shop/src/features/orders",
            "apps/shop/src/features/users",
            "apps/shop/src/features/search",
            "apps/shop/src/features/billing",
            "apps/shop/src/features/reviews",
        ] {
            link(f, "apps/shop/src/lib", 1, 2);
        }
        link(
            "apps/shop/src/features/cart",
            "apps/shop/src/features/orders",
            2,
            3,
        );
        link(
            "apps/shop/src/features/orders",
            "apps/shop/src/features/cart",
            0,
            1,
        );
        link("apps/shop/src/features/orders", "packages/types/src", 1, 0);
        link("apps/admin/src/pages", "packages/types/src", 1, 0);
        link("apps/admin/src/pages", "apps/admin/src/widgets", 1, 1);
        (g, dirs.iter().map(|d| d.0).collect())
    }

    fn edge<'a>(m: &'a ArchitectureMap, a: &str, b: &str) -> Option<&'a MapEdge> {
        m.edges
            .iter()
            .find(|e| (e.from == a && e.to == b) || (e.from == b && e.to == a))
    }

    #[test]
    fn every_module_of_a_monorepo_has_a_container_by_workspace_member() {
        let (g, dirs) = monorepo();
        let m = build_map(&rules(), &g, &Detection::default());
        assert_eq!(m.version, 2);
        let by: BTreeMap<&str, &MapNode> = m.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        for d in &dirs {
            let n = by[format!("m:{d}").as_str()];
            assert!(n.parent.is_some(), "{d} has no container");
        }
        let tops: Vec<(&str, MapNodeKind)> = m
            .nodes
            .iter()
            .filter(|n| n.parent.is_none() && !holds_code(n) && n.path.is_some())
            .map(|n| (n.id.as_str(), n.kind))
            .collect();
        assert_eq!(
            tops,
            vec![
                ("app:apps/admin", MapNodeKind::App),
                ("app:apps/shop", MapNodeKind::App),
                ("pkg:packages/db", MapNodeKind::Package),
                ("pkg:packages/types", MapNodeKind::Package),
            ]
        );
        assert_eq!(
            by["m:apps/shop/src/features/cart"].parent.as_deref(),
            Some("g:apps/shop/src/features")
        );
        assert_eq!(
            by["g:apps/shop/src/features"].parent.as_deref(),
            Some("app:apps/shop")
        );
        assert_eq!(
            by["m:apps/shop/src/lib"].parent.as_deref(),
            Some("app:apps/shop")
        );
        // containers carry no counts of their own: totals are unchanged
        let units: i64 = m.nodes.iter().map(|n| i64::from(n.units)).sum();
        assert_eq!(units, g.units.len() as i64);
    }

    #[test]
    fn import_and_call_between_the_same_pair_become_one_edge() {
        let (g, _) = monorepo();
        let m = build_map(&rules(), &g, &Detection::default());
        let mut seen = BTreeSet::new();
        for e in &m.edges {
            let key = if e.from < e.to {
                (e.from.as_str(), e.to.as_str())
            } else {
                (e.to.as_str(), e.from.as_str())
            };
            assert!(seen.insert(key), "two edges for {key:?}");
        }
        // cart -> orders: 2 imports + 3 calls; orders -> cart: 1 call
        let e = edge(
            &m,
            "m:apps/shop/src/features/cart",
            "m:apps/shop/src/features/orders",
        )
        .unwrap();
        assert_eq!(e.from, "m:apps/shop/src/features/cart");
        assert_eq!(e.weight, 6);
        assert_eq!(e.kind, MapEdgeKind::Call);
        assert_eq!(e.kinds, vec![MapEdgeKind::Import, MapEdgeKind::Call]);
        assert!(e.both_ways);
        let one = edge(&m, "m:apps/admin/src/pages", "m:packages/types/src").unwrap();
        assert_eq!(
            (one.kind, one.kinds.clone(), one.both_ways),
            (MapEdgeKind::Import, vec![MapEdgeKind::Import], false)
        );
    }

    #[test]
    fn merge_edges_keeps_the_heavier_direction_and_breaks_ties_by_id() {
        let mut w: BTreeMap<(String, String, MapEdgeKind), i64> = BTreeMap::new();
        w.insert(("b".into(), "a".into(), MapEdgeKind::Import), 3);
        w.insert(("a".into(), "b".into(), MapEdgeKind::Call), 1);
        w.insert(("c".into(), "d".into(), MapEdgeKind::Import), 2);
        w.insert(("c".into(), "d".into(), MapEdgeKind::Call), 2);
        w.insert(("x".into(), "x".into(), MapEdgeKind::Call), 9);
        let e = merge_edges(&w);
        assert_eq!(e.len(), 2);
        assert_eq!(
            (e[0].from.as_str(), e[0].to.as_str(), e[0].weight),
            ("b", "a", 4)
        );
        assert_eq!(e[0].kind, MapEdgeKind::Import);
        assert!(e[0].both_ways);
        // equal weights of two kinds: the first kind in enum order wins
        assert_eq!((e[1].from.as_str(), e[1].kind), ("c", MapEdgeKind::Import));
        assert!(!e[1].both_ways);
    }

    #[test]
    fn a_module_used_by_most_of_its_application_is_a_hub_and_keeps_its_edges() {
        let (g, _) = monorepo();
        let m = build_map(&rules(), &g, &Detection::default());
        let by: BTreeMap<&str, &MapNode> = m.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let lib = by["m:apps/shop/src/lib"];
        // 7 users of 9 shop modules (>= 40 %) and at least 6
        assert!(lib.hub);
        assert_eq!(lib.used_by, 7);
        assert_eq!(lib.layer, Some(MapLayer::Shared));
        assert!(edge(&m, "m:apps/shop/src/features/cart", "m:apps/shop/src/lib").is_some());
        // two users are not enough
        let types = by["m:packages/types/src"];
        assert!(!types.hub);
        assert_eq!(types.used_by, 2);
    }

    #[test]
    fn the_hub_rule_needs_six_users_and_a_large_share() {
        let node = |id: &str, parent: Option<&str>| MapNode {
            id: id.into(),
            kind: MapNodeKind::Module,
            label: id.into(),
            path: Some(id.into()),
            parent: parent.map(Into::into),
            language: None,
            files: 1,
            units: 1,
            entry_points: 0,
            sinks: 0,
            tech: vec![],
            layer: None,
            hub: false,
            used_by: 0,
        };
        // 20 modules in one app; "lib" used by 5 (too few), "core" by 7 of 20 (35 % > 30 %)
        let mut nodes: Vec<MapNode> = (0..18)
            .map(|i| node(&format!("m{i:02}"), Some("app:x")))
            .collect();
        nodes.push(node("lib", Some("app:x")));
        nodes.push(node("core", Some("app:x")));
        let mut app = node("app:x", None);
        app.kind = MapNodeKind::App;
        app.files = 0;
        nodes.push(app);
        let mut w: BTreeMap<(String, String, MapEdgeKind), i64> = BTreeMap::new();
        for i in 0..5 {
            w.insert((format!("m{i:02}"), "lib".into(), MapEdgeKind::Import), 1);
        }
        for i in 0..7 {
            w.insert((format!("m{i:02}"), "core".into(), MapEdgeKind::Call), 1);
        }
        mark_hubs(&mut nodes, &w);
        let get = |id: &str| nodes.iter().find(|n| n.id == id).unwrap();
        assert!(!get("lib").hub);
        assert_eq!(get("lib").used_by, 5);
        assert!(get("core").hub);
    }

    #[test]
    fn layers_place_clients_entry_points_shared_code_and_data_from_top_to_bottom() {
        let (g, _) = monorepo();
        let mut det = Detection::default();
        det.technologies.push(api_types::profile::Technology {
            id: "postgresql".into(),
            name: "PostgreSQL".into(),
            category: TechCategory::Datastore,
            confidence: crate::domain::TechConfidence::Declared,
            version: None,
            evidence: vec![],
        });
        // the admin widgets file talks to the database
        det.file_tech.insert(12, ["prisma".to_string()].into());
        let m = build_map(&rules(), &g, &det);
        let layer = |id: &str| m.nodes.iter().find(|n| n.id == id).unwrap().layer;
        assert_eq!(layer("client:http"), Some(MapLayer::Client));
        assert_eq!(
            layer("m:apps/shop/src/features/cart"),
            Some(MapLayer::Entry)
        );
        assert_eq!(
            layer("m:apps/admin/src/widgets"),
            Some(MapLayer::DataAccess)
        );
        assert_eq!(layer("m:apps/admin/src/pages"), Some(MapLayer::Service));
        assert_eq!(layer("m:packages/types/src"), Some(MapLayer::Shared));
        assert_eq!(layer("db:postgresql"), Some(MapLayer::Datastore));
        assert_eq!(layer("app:apps/shop"), Some(MapLayer::Entry));
        assert_eq!(layer("pkg:packages/types"), Some(MapLayer::Shared));
        assert_eq!(layer("g:apps/shop/src/features"), Some(MapLayer::Entry));
        assert!(m.nodes.iter().all(|n| n.layer.is_some()));
    }

    #[test]
    fn the_v2_map_is_deterministic_and_a_stored_v1_map_still_reads() {
        let (g, _) = monorepo();
        let a = build_map(&rules(), &g, &Detection::default());
        let mut shuffled = g.clone();
        shuffled.edges.reverse();
        shuffled.files.reverse();
        shuffled.units.reverse();
        assert_eq!(a, build_map(&rules(), &shuffled, &Detection::default()));
        let v1 = r#"{"version":1,"collapsed":false,"nodes":[{"id":"m:src","kind":"module",
            "label":"src","path":"src","parent":null,"language":"rust","files":1,"units":1,
            "entry_points":0,"sinks":0,"tech":[]}],"edges":[{"from":"m:src","to":"m:src",
            "kind":"call","weight":1}],"routes":[],"omitted":{"nodes":0,"edges":0,"routes":0}}"#;
        let old: ArchitectureMap = serde_json::from_str(v1).unwrap();
        assert_eq!(old.version, 1);
        assert_eq!((old.nodes[0].layer, old.nodes[0].hub), (None, false));
        assert!(old.edges[0].kinds.is_empty());
    }

    /// A larger invented monorepo (about 60 modules in three applications and two packages,
    /// with widely used helpers): the top level stays calm. With `MAP_DUMP=<file>` the map is
    /// also written there, to look at it in the web (docs/design/stage2.md § 35.10).
    #[test]
    fn an_invented_large_monorepo_opens_with_a_calm_top_level() {
        let features = [
            "accounts",
            "alerts",
            "audit",
            "billing",
            "catalog",
            "checkout",
            "coupons",
            "export",
            "files",
            "imports",
            "inventory",
            "invoices",
            "mail",
            "notes",
            "orders",
            "payments",
            "profiles",
            "ratings",
            "reports",
            "search",
            "sessions",
            "shipping",
        ];
        let mut dirs: Vec<(String, usize, bool)> = vec![
            ("apps/backend/src".into(), 6, true),
            ("apps/backend/src/config".into(), 4, false),
            ("apps/backend/src/lib".into(), 30, false),
            ("apps/backend/src/middleware".into(), 12, false),
            ("apps/backend/src/jobs".into(), 9, false),
        ];
        for f in features {
            dirs.push((format!("apps/backend/src/modules/{f}"), 8, true));
        }
        for d in [
            "components",
            "components/forms",
            "routes",
            "lib",
            "lib/charts",
            "hooks",
            "i18n",
        ] {
            dirs.push((format!("apps/console/src/{d}"), 20, false));
        }
        for d in ["", "/pipeline", "/sources", "/sinks", "/health", "/util"] {
            dirs.push((format!("apps/relay/src{d}"), 10, false));
        }
        for d in ["", "/dto", "/events", "/auth", "/util"] {
            dirs.push((format!("packages/contracts/src{d}"), 6, false));
        }
        dirs.push(("packages/storage/prisma".into(), 3, false));
        let mut g = SnapshotGraph::default();
        let mut first: Vec<i64> = Vec::new();
        let mut uid = 0i64;
        for (i, (dir, units, routes)) in dirs.iter().enumerate() {
            let fid = i as i64 + 1;
            g.files.push(CodeFileRow {
                id: fid,
                path: format!("{dir}/index.ts"),
                language: "typescript".into(),
                tier: FileTier::Full,
                sha256: "0".repeat(64),
                bytes: Some(1),
                lines: Some(1),
                flags: vec![],
                parse_status: ParseStatus::Ok,
            });
            first.push(uid + 1);
            for k in 0..*units {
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
            }
            if *routes {
                g.entry_points.push(EntryPointRow {
                    id: fid,
                    unit_id: uid,
                    kind: EntryPointKind::HttpRoute,
                    framework: Some("express".into()),
                    http_method: Some("GET".into()),
                    route: Some(format!("/r/{i}")),
                    rule_id: "r".into(),
                    source: "index".into(),
                });
            }
        }
        let at = |d: &str| dirs.iter().position(|x| x.0 == d).unwrap();
        let mut link = |from: &str, to: &str, n: usize| {
            let (a, b) = (first[at(from)], first[at(to)]);
            for k in 0..n {
                g.edges.push(CodeEdgeRow {
                    caller_id: a,
                    callee_id: b,
                    kind: if k % 2 == 0 {
                        EdgeKind::Import
                    } else {
                        EdgeKind::Call
                    },
                });
            }
        };
        for (i, f) in features.iter().enumerate() {
            let me = format!("apps/backend/src/modules/{f}");
            link(&me, "apps/backend/src/lib", 3);
            link(&me, "apps/backend/src/middleware", 2);
            link(&me, "packages/contracts/src", 2);
            let next = features[(i * 7 + 3) % features.len()];
            if next != *f {
                link(&me, &format!("apps/backend/src/modules/{next}"), 1 + i % 3);
            }
        }
        link("apps/backend/src", "apps/backend/src/config", 4);
        link("apps/backend/src/jobs", "apps/backend/src/modules/mail", 2);
        link("apps/console/src/routes", "apps/console/src/components", 6);
        link("apps/console/src/components", "apps/console/src/lib", 5);
        link("apps/console/src/lib", "packages/contracts/src/dto", 3);
        link("apps/relay/src/pipeline", "apps/relay/src/sources", 4);
        link("apps/relay/src/pipeline", "apps/relay/src/sinks", 4);
        link("apps/relay/src", "packages/contracts/src/events", 2);
        let mut det = Detection::default();
        det.technologies.push(api_types::profile::Technology {
            id: "postgresql".into(),
            name: "PostgreSQL".into(),
            category: TechCategory::Datastore,
            confidence: crate::domain::TechConfidence::Declared,
            version: None,
            evidence: vec![],
        });
        let storage = at("packages/storage/prisma") as i64 + 1;
        let lib = at("apps/backend/src/lib") as i64 + 1;
        det.file_tech.insert(storage, ["prisma".to_string()].into());
        det.file_tech.insert(lib, ["prisma".to_string()].into());
        let m = build_map(&rules(), &g, &det);
        let tops = m.nodes.iter().filter(|n| n.parent.is_none()).count();
        assert!((5..=12).contains(&tops), "{tops} top-level boxes");
        assert!(
            m.nodes
                .iter()
                .filter(|n| holds_code(n))
                .all(|n| n.parent.is_some())
        );
        let hubs: Vec<&str> = m
            .nodes
            .iter()
            .filter(|n| n.hub)
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(
            hubs,
            vec![
                "m:apps/backend/src/lib",
                "m:apps/backend/src/middleware",
                "m:packages/contracts/src"
            ]
        );
        if let Ok(path) = std::env::var("MAP_DUMP") {
            std::fs::write(path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
        }
    }
}
