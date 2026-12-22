//! Grouping of the architecture map by repository structure (`architecture_map.v2`,
//! `docs/design/stage2.md` § 35.3 and § 35.10). Pure and deterministic.
//!
//! Input: the module-like nodes (modules and the `group` nodes made by collapsing) that have no
//! parent yet. Output: container nodes and a parent for every input node, at most two container
//! levels deep:
//!
//! - **Workspace members:** a path under one of [`APP_ROOTS`] or [`PACKAGE_ROOTS`] belongs to the
//!   member `<root>/<name>`. A member is an `app` (`app:<path>`) when its root is an application
//!   root or one of its modules serves HTTP routes, else a `package` (`pkg:<path>`).
//! - **Everything else** is grouped by its top directories: single-child directory chains are
//!   skipped (so `src/` of a single-application repository is looked through), and every
//!   directory with at least two nodes becomes a `group` (`g:<path>`). Single nodes, the node
//!   at the shared prefix itself and the groups beyond the budget go into one group of the
//!   shared prefix (`g:<prefix>`, `g:.` at the repository root).
//! - **Inside a top container** the same chain skipping finds the level where the paths part;
//!   a directory with at least [`MIN_SUBGROUP`] nodes becomes a second-level `group`.
//! - At most [`MAX_TOP`] top-level containers when possible: beyond that, the members of a
//!   workspace root are wrapped into a group of that root (largest roots first), and then the
//!   members hold their nodes directly (still two levels).
//! - A container whose id equals an input node (a collapsed `g:` group of the same path) reuses
//!   that node instead of adding a new one.

use std::collections::{BTreeMap, BTreeSet};

use api_types::profile::MapNodeKind;

/// Workspace roots whose members are applications.
pub const APP_ROOTS: &[&str] = &["apps", "services", "cmd"];
/// Workspace roots whose members are shared packages (unless they serve HTTP routes).
pub const PACKAGE_ROOTS: &[&str] = &["packages", "crates", "libs", "pkg"];
/// Most top-level containers aimed for (the default view shows about 5 to 12 boxes).
pub const MAX_TOP: usize = 12;
/// Fewest nodes of a second-level group.
pub const MIN_SUBGROUP: usize = 3;

/// A parentless module-like node to place.
#[derive(Debug, Clone)]
pub struct Item {
    pub id: String,
    pub path: String,
    /// HTTP routes served by the node.
    pub routes: i64,
}

/// A container node to add (or, when `reuses` is set, an input node that acts as one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub kind: MapNodeKind,
    pub path: String,
    pub parent: Option<String>,
    /// The id is an input node: no new node, only its parent changes.
    pub reuses: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hierarchy {
    /// In creation order (parents before children).
    pub containers: Vec<Container>,
    /// Input node id -> its container.
    pub parent: BTreeMap<String, String>,
}

/// `path` relative to `prefix` ("" when equal; `prefix` "" is the repository root).
fn rel<'a>(path: &'a str, prefix: &str) -> &'a str {
    if prefix.is_empty() {
        return if path == "." { "" } else { path };
    }
    if path == prefix {
        return "";
    }
    path.strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('/'))
        .unwrap_or(path)
}

fn join(prefix: &str, seg: &str) -> String {
    if prefix.is_empty() {
        seg.to_owned()
    } else {
        format!("{prefix}/{seg}")
    }
}

fn first_seg(r: &str) -> &str {
    r.split('/').next().unwrap_or(r)
}

/// The workspace member of a path: `(root, member path)`.
pub fn member_of(path: &str) -> Option<(&str, String)> {
    let mut segs = path.split('/');
    let root = segs.next()?;
    let name = segs.next()?;
    (APP_ROOTS.contains(&root) || PACKAGE_ROOTS.contains(&root))
        .then(|| (root, format!("{root}/{name}")))
}

/// Skips single-child directory chains below `prefix`. Returns the new prefix and the items that
/// sit exactly on a skipped level (they belong to the container itself).
fn compress<'a>(mut prefix: String, items: &[&'a Item]) -> (String, Vec<&'a Item>) {
    let mut at: Vec<&Item> = Vec::new();
    let mut rest: Vec<&Item> = items.to_vec();
    loop {
        let (here, below): (Vec<&Item>, Vec<&Item>) =
            rest.iter().partition(|i| rel(&i.path, &prefix).is_empty());
        at.extend(here);
        rest = below;
        let segs: BTreeSet<&str> = rest
            .iter()
            .map(|i| first_seg(rel(&i.path, &prefix)))
            .collect();
        if segs.len() != 1 || rest.len() < 2 {
            return (prefix, at);
        }
        let seg = segs.into_iter().next().unwrap_or_default().to_owned();
        prefix = join(&prefix, &seg);
    }
}

/// Items below `prefix` by their next directory (items exactly on `prefix` are left out).
fn buckets<'a>(prefix: &str, items: &[&'a Item]) -> BTreeMap<String, Vec<&'a Item>> {
    let mut out: BTreeMap<String, Vec<&Item>> = BTreeMap::new();
    for i in items {
        let r = rel(&i.path, prefix);
        if !r.is_empty() {
            out.entry(join(prefix, first_seg(r))).or_default().push(i);
        }
    }
    out
}

struct Builder<'a> {
    ids: BTreeSet<&'a str>,
    out: Hierarchy,
}

impl Builder<'_> {
    /// Adds a container (or reuses the input node of the same id) and returns its id.
    fn container(&mut self, kind: MapNodeKind, path: &str, parent: Option<&str>) -> String {
        let prefix = match kind {
            MapNodeKind::App => "app",
            MapNodeKind::Package => "pkg",
            _ => "g",
        };
        let path = if path.is_empty() { "." } else { path };
        let id = format!("{prefix}:{path}");
        let reuses = self.ids.contains(id.as_str());
        if reuses && let Some(p) = parent {
            self.out.parent.insert(id.clone(), p.to_owned());
        }
        self.out.containers.push(Container {
            id: id.clone(),
            kind,
            path: path.to_owned(),
            parent: parent.map(str::to_owned),
            reuses,
        });
        id
    }

    fn attach(&mut self, item: &Item, to: &str) {
        if item.id != to {
            self.out.parent.insert(item.id.clone(), to.to_owned());
        }
    }

    /// Places `items` inside the top container `top` whose path is `path`: second-level groups
    /// for directories with at least [`MIN_SUBGROUP`] nodes when `nest`, the rest directly.
    fn fill(&mut self, top: &str, path: &str, items: &[&Item], nest: bool) {
        let (prefix, at) = compress(path.to_owned(), items);
        for i in at {
            self.attach(i, top);
        }
        let total = items.len();
        for (dir, list) in buckets(&prefix, items) {
            if nest && list.len() >= MIN_SUBGROUP && list.len() < total {
                let g = self.container(MapNodeKind::Group, &dir, Some(top));
                for i in list {
                    self.attach(i, &g);
                }
            } else {
                for i in list {
                    self.attach(i, top);
                }
            }
        }
    }
}

/// Groups the parentless module-like nodes (see the module docs).
pub fn hierarchy(items: &[Item]) -> Hierarchy {
    let mut b = Builder {
        ids: items.iter().map(|i| i.id.as_str()).collect(),
        out: Hierarchy::default(),
    };
    // --- workspace members and the rest
    let mut members: BTreeMap<String, (&str, Vec<&Item>)> = BTreeMap::new();
    let mut rest: Vec<&Item> = Vec::new();
    for i in items {
        match member_of(&i.path) {
            Some((root, m)) => members.entry(m).or_insert((root, Vec::new())).1.push(i),
            None => rest.push(i),
        }
    }
    // Fallback groups of the rest (top directories after skipping single-child chains).
    let (prefix, leftovers) = compress(String::new(), &rest);
    let mut candidates: Vec<(String, Vec<&Item>)> = Vec::new();
    let mut singles: Vec<&Item> = Vec::new();
    for (dir, list) in buckets(&prefix, &rest) {
        if list.len() >= 2 {
            candidates.push((dir, list));
        } else {
            singles.extend(list);
        }
    }

    // Wrap workspace roots while there are too many top containers (largest roots first).
    let mut per_root: BTreeMap<&str, usize> = BTreeMap::new();
    for (root, _) in members.values() {
        *per_root.entry(*root).or_default() += 1;
    }
    let mut roots: Vec<(&str, usize)> = per_root.into_iter().filter(|(_, n)| *n >= 2).collect();
    roots.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let fallback_min = usize::from(!rest.is_empty());
    let mut top_count = members.len() + candidates.len().max(fallback_min);
    let mut wrapped: BTreeSet<&str> = BTreeSet::new();
    for (root, n) in roots {
        if top_count <= MAX_TOP {
            break;
        }
        wrapped.insert(root);
        top_count = top_count + 1 - n;
    }

    // --- members
    let mut wrappers: BTreeMap<&str, String> = BTreeMap::new();
    for (path, (root, list)) in &members {
        let parent = if wrapped.contains(root) {
            if !wrappers.contains_key(root) {
                let g = b.container(MapNodeKind::Group, root, None);
                wrappers.insert(root, g);
            }
            wrappers.get(root).cloned()
        } else {
            None
        };
        let app = APP_ROOTS.contains(root) || list.iter().any(|i| i.routes > 0);
        let kind = if app {
            MapNodeKind::App
        } else {
            MapNodeKind::Package
        };
        let id = b.container(kind, path, parent.as_deref());
        b.fill(&id, path, list, parent.is_none());
    }

    // --- the rest: groups by top directory within the budget, the remainder in the prefix group
    if !rest.is_empty() {
        let members_top = members
            .values()
            .filter(|(r, _)| !wrapped.contains(r))
            .count()
            + wrapped.len();
        let budget = MAX_TOP.saturating_sub(members_top).max(2);
        candidates.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
        let fits = leftovers.is_empty() && singles.is_empty() && candidates.len() <= budget;
        let keep = if fits { candidates.len() } else { budget - 1 };
        let mut overflow: Vec<&Item> = leftovers;
        overflow.extend(singles);
        let mut kept: Vec<(String, Vec<&Item>)> = Vec::new();
        for (i, c) in candidates.into_iter().enumerate() {
            if i < keep {
                kept.push(c);
            } else {
                overflow.extend(c.1);
            }
        }
        kept.sort_by(|a, b| a.0.cmp(&b.0));
        for (dir, list) in kept {
            let g = b.container(MapNodeKind::Group, &dir, None);
            b.fill(&g, &dir, &list, true);
        }
        if !overflow.is_empty() {
            overflow.sort_by(|a, b| a.id.cmp(&b.id));
            let g = b.container(MapNodeKind::Group, &prefix, None);
            b.fill(&g, &prefix, &overflow, true);
        }
    }
    b.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(paths: &[&str]) -> Vec<Item> {
        paths
            .iter()
            .map(|p| Item {
                id: format!("m:{p}"),
                path: (*p).to_owned(),
                routes: 0,
            })
            .collect()
    }

    fn parent<'a>(h: &'a Hierarchy, id: &str) -> Option<&'a str> {
        h.parent.get(id).map(String::as_str)
    }

    #[test]
    fn a_monorepo_is_grouped_by_workspace_member_with_second_level_groups() {
        let mut it = items(&[
            "apps/shop/src",
            "apps/shop/src/config",
            "apps/shop/src/lib",
            "apps/shop/src/features/cart",
            "apps/shop/src/features/orders",
            "apps/shop/src/features/users",
            "apps/admin",
            "apps/admin/src/lib",
            "apps/admin/src/lib/charts",
            "apps/admin/src/lib/tables",
            "apps/admin/src/pages",
            "packages/db/prisma",
            "packages/types/src",
            "packages/types/src/dto",
        ]);
        it[0].routes = 3;
        let h = hierarchy(&it);
        let ids: Vec<(&str, Option<&str>)> = h
            .containers
            .iter()
            .map(|c| (c.id.as_str(), c.parent.as_deref()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("app:apps/admin", None),
                ("g:apps/admin/src/lib", Some("app:apps/admin")),
                ("app:apps/shop", None),
                ("g:apps/shop/src/features", Some("app:apps/shop")),
                ("pkg:packages/db", None),
                ("pkg:packages/types", None),
            ]
        );
        assert_eq!(parent(&h, "m:apps/shop/src"), Some("app:apps/shop"));
        assert_eq!(parent(&h, "m:apps/shop/src/lib"), Some("app:apps/shop"));
        assert_eq!(
            parent(&h, "m:apps/shop/src/features/cart"),
            Some("g:apps/shop/src/features")
        );
        assert_eq!(parent(&h, "m:apps/admin"), Some("app:apps/admin"));
        assert_eq!(
            parent(&h, "m:apps/admin/src/lib/charts"),
            Some("g:apps/admin/src/lib")
        );
        assert_eq!(parent(&h, "m:packages/db/prisma"), Some("pkg:packages/db"));
        // every item has a parent
        assert_eq!(h.parent.len(), it.len());
    }

    #[test]
    fn a_package_that_serves_routes_is_an_app() {
        let mut it = items(&["crates/api/src", "crates/core/src"]);
        it[0].routes = 1;
        let h = hierarchy(&it);
        let kinds: Vec<(&str, MapNodeKind)> = h
            .containers
            .iter()
            .map(|c| (c.id.as_str(), c.kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("app:crates/api", MapNodeKind::App),
                ("pkg:crates/core", MapNodeKind::Package)
            ]
        );
    }

    #[test]
    fn a_single_application_is_grouped_by_its_top_source_directories() {
        let it = items(&[
            "src",
            "src/routes",
            "src/routes/admin",
            "src/services/billing",
            "src/services/mail",
            "src/db",
            "src/util",
        ]);
        let h = hierarchy(&it);
        let ids: Vec<&str> = h.containers.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["g:src/routes", "g:src/services", "g:src"]);
        assert_eq!(parent(&h, "m:src/routes/admin"), Some("g:src/routes"));
        assert_eq!(parent(&h, "m:src/services/mail"), Some("g:src/services"));
        // the module at the prefix and the single directories go into the prefix group
        for m in ["m:src", "m:src/db", "m:src/util"] {
            assert_eq!(parent(&h, m), Some("g:src"), "{m}");
        }
        assert_eq!(h.parent.len(), it.len());
    }

    #[test]
    fn many_workspace_members_are_wrapped_by_root_to_stay_within_the_top_budget() {
        let mut paths: Vec<String> = (0..14).map(|i| format!("packages/p{i:02}/src")).collect();
        paths.push("apps/web/src".into());
        paths.push("apps/web/src/a".into());
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let h = hierarchy(&items(&refs));
        let tops: Vec<&str> = h
            .containers
            .iter()
            .filter(|c| c.parent.is_none())
            .map(|c| c.id.as_str())
            .collect();
        assert_eq!(tops, vec!["app:apps/web", "g:packages"]);
        let p = h
            .containers
            .iter()
            .find(|c| c.id == "pkg:packages/p03")
            .unwrap();
        assert_eq!(p.parent.as_deref(), Some("g:packages"));
        assert_eq!(parent(&h, "m:packages/p03/src"), Some("pkg:packages/p03"));
        // two container levels at most
        for c in &h.containers {
            if let Some(par) = &c.parent {
                let pc = h.containers.iter().find(|x| &x.id == par).unwrap();
                assert!(pc.parent.is_none(), "{} is nested too deep", c.id);
            }
        }
    }

    #[test]
    fn a_collapsed_group_with_the_container_path_is_reused() {
        let it = vec![
            Item {
                id: "g:src".into(),
                path: "src".into(),
                routes: 0,
            },
            Item {
                id: "m:lib".into(),
                path: "lib".into(),
                routes: 0,
            },
        ];
        let h = hierarchy(&it);
        // two single top directories: both go into the root group
        assert_eq!(h.containers.len(), 1);
        assert_eq!(h.containers[0].id, "g:.");
        assert_eq!(parent(&h, "g:src"), Some("g:."));
        let it2 = vec![Item {
            id: "g:.".into(),
            path: ".".into(),
            routes: 0,
        }];
        let h2 = hierarchy(&it2);
        assert!(h2.containers[0].reuses);
        assert!(h2.parent.is_empty(), "a reused node is not its own child");
    }

    #[test]
    fn grouping_is_deterministic_under_input_order() {
        let paths = [
            "apps/a/src/x",
            "apps/a/src/y",
            "apps/b",
            "lib/one",
            "lib/two",
            "tools/gen",
        ];
        let a = hierarchy(&items(&paths));
        let mut rev = items(&paths);
        rev.reverse();
        assert_eq!(a, hierarchy(&rev));
    }
}
