// The readable architecture map (docs/design/stage2.md § 35.3 and § 35.10): the model behind the
// diagram and the phone list, and its layout. Pure and deterministic, no dependencies.
//
// - `normalizeMap` gives every map the `architecture_map.v2` shape. A v2 map from the server is
//   used as it is. A stored v1 map (until the next profile run rebuilds it) is grouped here by
//   the same rules as the server (crates/core/src/profile/hierarchy.rs and map.rs): containers
//   by repository structure, one edge per pair, `used_by` and hubs, layers.
// - `buildModel` indexes the tree; `layoutView` lays out what is visible for a set of expanded
//   containers: rows by layer from the top, top-level boxes ordered by their links, an expanded
//   container drawn as a frame around its children in place.
// Repository text (paths) is untrusted: this file only compares, splits and measures it.

import type {
  ArchitectureMap,
  MapEdge,
  MapEdgeKind,
  MapLayer,
  MapNode,
  MapNodeKind,
} from "@/api/types";

export const APP_ROOTS: readonly string[] = ["apps", "services", "cmd"];
export const PACKAGE_ROOTS: readonly string[] = ["packages", "crates", "libs", "pkg"];
export const MAX_TOP = 12;
export const MIN_SUBGROUP = 3;
export const HUB_MIN_USERS = 6;
/** Maps with at most this many code nodes open fully expanded. */
export const SMALL_MAP = 12;

const EDGE_ORDER: readonly MapEdgeKind[] = [
  "import",
  "call",
  "uses_service",
  "uses_datastore",
  "serves",
];
const LAYER_ORDER: readonly MapLayer[] = [
  "client",
  "entry",
  "service",
  "shared",
  "data_access",
  "datastore",
  "external",
];
const layerRank = (l: MapLayer | null): number => (l ? LAYER_ORDER.indexOf(l) : 2);
const edgeRank = (k: MapEdgeKind): number => EDGE_ORDER.indexOf(k);
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** A node that holds code itself (a module, or a group made by collapsing on the server). */
export const holdsCode = (n: MapNode): boolean =>
  n.kind === "module" || (n.kind === "group" && n.files > 0);

// --- hierarchy (port of crates/core/src/profile/hierarchy.rs) ------------------------------------

export interface HierItem {
  id: string;
  path: string;
  routes: number;
  /** A group node already (it can stand as a top-level container itself). */
  group: boolean;
}
export interface HierContainer {
  id: string;
  kind: MapNodeKind;
  path: string;
  parent: string | null;
  /** An input node acts as this container (no new node). */
  reuses: boolean;
}
export interface Hierarchy {
  containers: HierContainer[];
  parent: Map<string, string>;
}

function rel(path: string, prefix: string): string {
  if (prefix === "") return path === "." ? "" : path;
  if (path === prefix) return "";
  return path.startsWith(`${prefix}/`) ? path.slice(prefix.length + 1) : path;
}
const joinPath = (prefix: string, seg: string) => (prefix === "" ? seg : `${prefix}/${seg}`);
const firstSeg = (r: string) => r.split("/")[0] ?? r;

export function memberOf(path: string): { root: string; member: string } | null {
  const [root, name] = path.split("/");
  if (!root || !name) return null;
  if (!APP_ROOTS.includes(root) && !PACKAGE_ROOTS.includes(root)) return null;
  return { root, member: `${root}/${name}` };
}

function compress(prefix: string, items: HierItem[]): { prefix: string; at: HierItem[] } {
  const at: HierItem[] = [];
  let rest = items;
  let p = prefix;
  for (;;) {
    const here = rest.filter((i) => rel(i.path, p) === "");
    at.push(...here);
    rest = rest.filter((i) => rel(i.path, p) !== "");
    const segs = new Set(rest.map((i) => firstSeg(rel(i.path, p))));
    if (segs.size !== 1 || rest.length < 2) return { prefix: p, at };
    p = joinPath(p, [...segs][0] ?? "");
  }
}

function buckets(prefix: string, items: HierItem[]): [string, HierItem[]][] {
  const out = new Map<string, HierItem[]>();
  for (const i of items) {
    const r = rel(i.path, prefix);
    if (r === "") continue;
    const k = joinPath(prefix, firstSeg(r));
    const list = out.get(k);
    if (list) list.push(i);
    else out.set(k, [i]);
  }
  return [...out.entries()].sort((a, b) => cmp(a[0], b[0]));
}

/** Groups the parentless code nodes by repository structure, like the server does for v2. */
export function hierarchy(items: readonly HierItem[]): Hierarchy {
  const out: Hierarchy = { containers: [], parent: new Map() };
  const groupByPath = new Map(items.filter((i) => i.group).map((i) => [i.path, i.id]));
  const container = (kind: MapNodeKind, path: string, parent: string | null): string => {
    const p = path === "" ? "." : path;
    const prefix = kind === "app" ? "app" : kind === "package" ? "pkg" : "g";
    const reused = kind === "group" ? groupByPath.get(p) : undefined;
    const id = reused ?? `${prefix}:${p}`;
    if (reused && parent) out.parent.set(id, parent);
    out.containers.push({ id, kind, path: p, parent, reuses: reused !== undefined });
    return id;
  };
  const attach = (i: HierItem, to: string) => {
    if (i.id !== to) out.parent.set(i.id, to);
  };
  const fill = (top: string, path: string, list: HierItem[], nest: boolean) => {
    const c = compress(path, list);
    for (const i of c.at) attach(i, top);
    for (const [dir, l] of buckets(c.prefix, list)) {
      if (nest && l.length >= MIN_SUBGROUP && l.length < list.length) {
        const g = container("group", dir, top);
        for (const i of l) attach(i, g);
      } else for (const i of l) attach(i, top);
    }
  };

  const members = new Map<string, { root: string; list: HierItem[] }>();
  const rest: HierItem[] = [];
  for (const i of items) {
    const m = memberOf(i.path);
    if (!m) rest.push(i);
    else {
      const slot = members.get(m.member);
      if (slot) slot.list.push(i);
      else members.set(m.member, { root: m.root, list: [i] });
    }
  }
  const memberKeys = [...members.keys()].sort(cmp);
  const fb = compress("", rest);
  let candidates: [string, HierItem[]][] = [];
  const singles: HierItem[] = [];
  for (const [dir, l] of buckets(fb.prefix, rest)) {
    if (l.length >= 2 || l[0]?.group) candidates.push([dir, l]);
    else singles.push(...l);
  }

  const perRoot = new Map<string, number>();
  for (const k of memberKeys) {
    const r = members.get(k)?.root ?? "";
    perRoot.set(r, (perRoot.get(r) ?? 0) + 1);
  }
  const roots = [...perRoot.entries()]
    .filter(([, n]) => n >= 2)
    .sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
  let topCount = members.size + Math.max(candidates.length, rest.length > 0 ? 1 : 0);
  const wrapped = new Set<string>();
  for (const [root, n] of roots) {
    if (topCount <= MAX_TOP) break;
    wrapped.add(root);
    topCount = topCount + 1 - n;
  }

  const wrappers = new Map<string, string>();
  for (const path of memberKeys) {
    const { root, list } = members.get(path) as { root: string; list: HierItem[] };
    let parent: string | null = null;
    if (wrapped.has(root)) {
      parent = wrappers.get(root) ?? container("group", root, null);
      wrappers.set(root, parent);
    }
    const app = APP_ROOTS.includes(root) || list.some((i) => i.routes > 0);
    const id = container(app ? "app" : "package", path, parent);
    fill(id, path, list, parent === null);
  }

  if (rest.length > 0) {
    const membersTop = memberKeys.filter((k) => !wrapped.has(members.get(k)?.root ?? "")).length;
    const budget = Math.max(2, MAX_TOP - (membersTop + wrapped.size));
    candidates = candidates.sort((a, b) => b[1].length - a[1].length || cmp(a[0], b[0]));
    const fits = fb.at.length === 0 && singles.length === 0 && candidates.length <= budget;
    const keep = fits ? candidates.length : budget - 1;
    const overflow: HierItem[] = [...fb.at, ...singles];
    const kept = candidates.slice(0, keep).sort((a, b) => cmp(a[0], b[0]));
    for (const [, l] of candidates.slice(keep)) overflow.push(...l);
    for (const [dir, l] of kept) fill(container("group", dir, null), dir, l, true);
    if (overflow.length > 0) {
      overflow.sort((a, b) => cmp(a.id, b.id));
      fill(container("group", fb.prefix, null), fb.prefix, overflow, true);
    }
  }
  return out;
}

// --- edges, hubs, layers -------------------------------------------------------------------------

type Directed = { from: string; to: string; kind: MapEdgeKind; weight: number };

/** One edge per unordered pair (same rule as the server's `merge_edges`). */
export function mergeEdges(edges: readonly Directed[]): MapEdge[] {
  const pairs = new Map<
    string,
    { a: string; b: string; fwd: number; back: number; kinds: Map<MapEdgeKind, number> }
  >();
  for (const e of edges) {
    if (e.from === e.to || e.weight <= 0) continue;
    const fwd = e.from < e.to;
    const a = fwd ? e.from : e.to;
    const b = fwd ? e.to : e.from;
    const key = `${a}\u0000${b}`;
    let p = pairs.get(key);
    if (!p) {
      p = { a, b, fwd: 0, back: 0, kinds: new Map() };
      pairs.set(key, p);
    }
    if (fwd) p.fwd += e.weight;
    else p.back += e.weight;
    p.kinds.set(e.kind, (p.kinds.get(e.kind) ?? 0) + e.weight);
  }
  const out: MapEdge[] = [];
  for (const p of pairs.values()) {
    const kinds = [...p.kinds.keys()].sort((x, y) => edgeRank(x) - edgeRank(y));
    let kind = kinds[0] ?? "import";
    for (const k of kinds) if ((p.kinds.get(k) ?? 0) > (p.kinds.get(kind) ?? 0)) kind = k;
    const back = p.back > p.fwd;
    out.push({
      from: back ? p.b : p.a,
      to: back ? p.a : p.b,
      kind,
      weight: p.fwd + p.back,
      kinds,
      both_ways: p.fwd > 0 && p.back > 0,
    });
  }
  return out.sort((x, y) => y.weight - x.weight || cmp(x.from, y.from) || cmp(x.to, y.to));
}

function topOf(by: ReadonlyMap<string, MapNode>, id: string): string {
  let cur = id;
  for (let i = 0; i < 16; i++) {
    const p = by.get(cur)?.parent;
    if (!p || !by.has(p)) break;
    cur = p;
  }
  return cur;
}

/** `used_by` and `hub` from directed edges (same rule as the server's `mark_hubs`). */
export function markHubs(nodes: MapNode[], edges: readonly Directed[]): void {
  const by = new Map(nodes.map((n) => [n.id, n]));
  const code = new Set(nodes.filter(holdsCode).map((n) => n.id));
  const perTop = new Map<string, number>();
  for (const id of code) {
    const t = topOf(by, id);
    perTop.set(t, (perTop.get(t) ?? 0) + 1);
  }
  const users = new Map<string, Set<string>>();
  const codeUsers = new Map<string, Set<string>>();
  const add = (m: Map<string, Set<string>>, k: string, v: string) => {
    const s = m.get(k);
    if (s) s.add(v);
    else m.set(k, new Set([v]));
  };
  for (const e of edges) {
    if (e.from === e.to || e.kind === "serves" || !code.has(e.from)) continue;
    add(users, e.to, e.from);
    if ((e.kind === "import" || e.kind === "call") && code.has(e.to)) add(codeUsers, e.to, e.from);
  }
  for (const n of nodes) {
    n.used_by = users.get(n.id)?.size ?? 0;
    const u = codeUsers.get(n.id);
    n.hub = false;
    if (!u) continue;
    const t = topOf(by, n.id);
    const inTop = [...u].filter((s) => topOf(by, s) === t).length;
    const sizeTop = perTop.get(t) ?? 0;
    n.hub =
      u.size >= HUB_MIN_USERS &&
      (u.size * 10 > code.size * 3 || (sizeTop > 0 && inTop * 10 >= sizeTop * 4));
  }
}

/** `layer` of every node (same rule as the server's `assign_layers`). */
export function assignLayers(
  nodes: MapNode[],
  edges: readonly Directed[],
  routes: ReadonlyMap<string, number>,
): void {
  const by = new Map(nodes.map((n) => [n.id, n]));
  const data = new Set(edges.filter((e) => e.kind === "uses_datastore").map((e) => e.from));
  const below = new Map<string, MapLayer>();
  const ancestors = (id: string): string[] => {
    const out: string[] = [];
    let cur = by.get(id)?.parent ?? null;
    while (cur && out.length < 16 && !out.includes(cur)) {
      out.push(cur);
      cur = by.get(cur)?.parent ?? null;
    }
    return out;
  };
  for (const n of nodes) {
    if (n.kind === "client") n.layer = "client";
    else if (n.kind === "datastore") n.layer = "datastore";
    else if (n.kind === "external_service") n.layer = "external";
    else if (holdsCode(n)) {
      const up = ancestors(n.id);
      const inPackage = up.some((a) => by.get(a)?.kind === "package");
      const l: MapLayer =
        n.hub || inPackage
          ? "shared"
          : (routes.get(n.id) ?? 0) > 0 || n.entry_points > 0
            ? "entry"
            : data.has(n.id)
              ? "data_access"
              : "service";
      n.layer = l;
      for (const a of up) {
        const cur = below.get(a);
        if (cur === undefined || layerRank(l) < layerRank(cur)) below.set(a, l);
      }
    } else n.layer = null;
  }
  for (const n of nodes) {
    if (n.layer !== null) continue;
    n.layer =
      n.kind === "app" ? "entry" : n.kind === "package" ? "shared" : (below.get(n.id) ?? "service");
  }
}

/**
 * The map in the v2 shape. A v2 map is returned as it is; a v1 map is grouped, merged and
 * layered here with the server's rules, so old profiles read well until they are rebuilt.
 */
export function normalizeMap(map: ArchitectureMap): ArchitectureMap {
  if (map.version >= 2) return map;
  const nodes: MapNode[] = map.nodes.map((n) => ({ ...n }));
  const ids = new Set(nodes.map((n) => n.id));
  const directed: Directed[] = map.edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  const routes = new Map<string, number>();
  for (const r of map.routes)
    if (r.kind === "http_route") routes.set(r.node, (routes.get(r.node) ?? 0) + 1);
  const items: HierItem[] = nodes
    .filter((n) => holdsCode(n) && !(n.parent && ids.has(n.parent)) && n.path)
    .map((n) => ({
      id: n.id,
      path: n.path ?? "",
      routes: routes.get(n.id) ?? 0,
      group: n.kind === "group",
    }));
  const h = hierarchy(items);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const [id, p] of h.parent) {
    const n = byId.get(id);
    if (n) n.parent = p;
  }
  for (const c of h.containers) {
    if (c.reuses || byId.has(c.id)) continue;
    const n: MapNode = {
      id: c.id,
      kind: c.kind,
      label: c.path,
      path: c.path,
      parent: c.parent,
      language: null,
      files: 0,
      units: 0,
      entry_points: 0,
      sinks: 0,
      tech: [],
      layer: null,
      hub: false,
      used_by: 0,
    };
    nodes.push(n);
    byId.set(n.id, n);
  }
  markHubs(nodes, directed);
  assignLayers(nodes, directed, routes);
  return { ...map, nodes, edges: mergeEdges(directed) };
}

// --- the tree ------------------------------------------------------------------------------------

export interface MapModel {
  map: ArchitectureMap;
  by: ReadonlyMap<string, MapNode>;
  children: ReadonlyMap<string, readonly string[]>;
  /** Top-level ids: containers and parentless nodes, in a stable order. */
  roots: readonly string[];
  /** Nodes with children (they can be expanded). */
  containers: ReadonlySet<string>;
  /** Code-holding nodes. */
  codeCount: number;
  /** Shown text per node labelled by its path: the part below its container and below the
   * directory all its siblings share (`apps/api/src/lib` in `apps/api` -> `lib`). */
  labels: ReadonlyMap<string, string>;
}

function siblingLabels(by: ReadonlyMap<string, MapNode>, parent: MapNode | null, ids: string[]) {
  const out = new Map<string, string>();
  const base = parent?.path && parent.path !== "." ? parent.path : null;
  const rels: [string, string[]][] = [];
  for (const id of ids) {
    const n = by.get(id);
    if (!n?.path || n.label !== n.path) continue;
    if (base && !n.path.startsWith(`${base}/`)) continue;
    rels.push([id, (base ? n.path.slice(base.length + 1) : n.path).split("/")]);
  }
  let common: string[] = rels[0]?.[1] ?? [];
  for (const [, segs] of rels) {
    let i = 0;
    while (i < common.length && i < segs.length && common[i] === segs[i]) i++;
    common = common.slice(0, i);
  }
  for (const [id, segs] of rels) {
    if (!base && segs.length <= 1) continue;
    const rest = segs.slice(common.length).join("/");
    out.set(id, rest === "" ? segs.join("/") : rest);
  }
  return out;
}

const byLayerThenLabel = (a: MapNode, b: MapNode) =>
  layerRank(a.layer) - layerRank(b.layer) || cmp(a.label, b.label) || cmp(a.id, b.id);

export function buildModel(raw: ArchitectureMap): MapModel {
  const map = normalizeMap(raw);
  const by = new Map(map.nodes.map((n) => [n.id, n]));
  const kids = new Map<string, MapNode[]>();
  const roots: MapNode[] = [];
  for (const n of map.nodes) {
    const p = n.parent && n.parent !== n.id ? by.get(n.parent) : undefined;
    if (p) {
      const l = kids.get(p.id);
      if (l) l.push(n);
      else kids.set(p.id, [n]);
    } else roots.push(n);
  }
  const children = new Map<string, string[]>();
  for (const [k, l] of kids)
    children.set(
      k,
      l.sort(byLayerThenLabel).map((n) => n.id),
    );
  return {
    map,
    by,
    children,
    roots: roots.sort(byLayerThenLabel).map((n) => n.id),
    containers: new Set(children.keys()),
    codeCount: map.nodes.filter(holdsCode).length,
    labels: new Map([
      ...[...children.entries()].flatMap(([k, ids]) => [
        ...siblingLabels(by, by.get(k) ?? null, ids),
      ]),
    ]),
  };
}

export function ancestorsOf(m: MapModel, id: string): string[] {
  const out: string[] = [];
  let cur = m.by.get(id)?.parent ?? null;
  while (cur && m.by.has(cur) && out.length < 16 && !out.includes(cur)) {
    out.push(cur);
    cur = m.by.get(cur)?.parent ?? null;
  }
  return out;
}

export function descendantsOf(m: MapModel, id: string): string[] {
  const out: string[] = [];
  const stack = [...(m.children.get(id) ?? [])];
  while (stack.length > 0 && out.length < 10_000) {
    const c = stack.pop() as string;
    out.push(c);
    stack.push(...(m.children.get(c) ?? []));
  }
  return out;
}

/** The containers expanded when the map opens: everything for a small map, nothing otherwise. */
export function defaultExpanded(m: MapModel): Set<string> {
  return m.codeCount <= SMALL_MAP ? new Set(m.containers) : new Set();
}

/** Expands every ancestor of `id` so that it becomes visible. */
export function reveal(m: MapModel, expanded: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(expanded);
  for (const a of ancestorsOf(m, id)) next.add(a);
  return next;
}

/**
 * The visible representative of a node: its outermost collapsed ancestor, else the node itself
 * (a box, or the frame of an expanded container).
 */
export function representative(m: MapModel, expanded: ReadonlySet<string>, id: string): string {
  const up = ancestorsOf(m, id).reverse();
  for (const a of up) if (!expanded.has(a)) return a;
  return id;
}

/**
 * The text shown on a box: for a node labelled by its path, the path below its container's
 * path; otherwise (a detected name) the label.
 */
export function displayLabel(m: MapModel, n: MapNode): string {
  return m.labels.get(n.id) ?? n.label;
}

export interface Totals {
  files: number;
  units: number;
  entry_points: number;
  sinks: number;
  modules: number;
}

/** Counts of a node and everything below it. */
export function totalsOf(m: MapModel, id: string): Totals {
  const t: Totals = { files: 0, units: 0, entry_points: 0, sinks: 0, modules: 0 };
  for (const x of [id, ...descendantsOf(m, id)]) {
    const n = m.by.get(x);
    if (!n) continue;
    t.files += n.files;
    t.units += n.units;
    t.entry_points += n.entry_points;
    t.sinks += n.sinks;
    if (holdsCode(n)) t.modules += 1;
  }
  return t;
}

export interface Link {
  node: MapNode;
  kinds: MapEdgeKind[];
  weight: number;
  bothWays: boolean;
}

/**
 * What a node uses and what uses it, one entry per other node with every kind and the summed
 * weight. For a container: the links of everything below it to the outside, named by the
 * top-level box of the other end.
 */
export function linksOf(m: MapModel, id: string): { uses: Link[]; usedBy: Link[] } {
  const inside = new Set([id, ...descendantsOf(m, id)]);
  const container = m.containers.has(id);
  const other = (x: string) => (container ? topOf(m.by, x) : x);
  const acc = new Map<string, { dir: "uses" | "usedBy"; l: Link }>();
  const push = (dir: "uses" | "usedBy", x: string, e: MapEdge) => {
    const o = other(x);
    const node = m.by.get(o);
    if (!node || inside.has(o)) return;
    const key = `${dir}\u0000${o}`;
    const cur = acc.get(key);
    const kinds = e.kinds.length > 0 ? e.kinds : [e.kind];
    if (cur) {
      cur.l.weight += e.weight;
      cur.l.bothWays ||= e.both_ways;
      for (const k of kinds) if (!cur.l.kinds.includes(k)) cur.l.kinds.push(k);
      cur.l.kinds.sort((a, b) => edgeRank(a) - edgeRank(b));
    } else
      acc.set(key, {
        dir,
        l: { node, kinds: [...kinds], weight: e.weight, bothWays: e.both_ways },
      });
  };
  for (const e of m.map.edges) {
    const fromIn = inside.has(e.from);
    const toIn = inside.has(e.to);
    if (fromIn === toIn) continue;
    if (fromIn) {
      push("uses", e.to, e);
      if (e.both_ways) push("usedBy", e.to, e);
    } else {
      push("usedBy", e.from, e);
      if (e.both_ways) push("uses", e.from, e);
    }
  }
  const out = { uses: [] as Link[], usedBy: [] as Link[] };
  for (const { dir, l } of acc.values()) out[dir].push(l);
  const order = (a: Link, b: Link) => b.weight - a.weight || cmp(a.node.label, b.node.label);
  out.uses.sort(order);
  out.usedBy.sort(order);
  return out;
}

/** Nodes whose label or path contains the query (case-insensitive), best matches first. */
export function searchNodes(m: MapModel, query: string, limit = 8): MapNode[] {
  const q = query.trim().toLowerCase();
  if (q === "") return [];
  const hits: { n: MapNode; score: number }[] = [];
  for (const n of m.map.nodes) {
    const label = n.label.toLowerCase();
    const path = (n.path ?? "").toLowerCase();
    const last = path.split("/").pop() ?? "";
    let score = -1;
    if (last === q || label === q) score = 0;
    else if (last.startsWith(q) || label.startsWith(q)) score = 1;
    else if (label.includes(q) || path.includes(q)) score = 2;
    if (score >= 0) hits.push({ n, score });
  }
  return hits
    .sort(
      (a, b) =>
        a.score - b.score ||
        (a.n.path ?? a.n.label).length - (b.n.path ?? b.n.label).length ||
        cmp(a.n.id, b.n.id),
    )
    .slice(0, limit)
    .map((h) => h.n);
}

// --- view edges ----------------------------------------------------------------------------------

export interface ViewEdge {
  key: string;
  from: string;
  to: string;
  kind: MapEdgeKind;
  kinds: MapEdgeKind[];
  weight: number;
  bothWays: boolean;
  /** Number of node-level edges drawn as this line. */
  links: number;
  /** Every part goes into a visible hub: hidden until one of its ends is selected. */
  hubOnly: boolean;
}

/** The node-level edges lifted to the visible boxes and merged: one line per visible pair. */
export function viewEdges(m: MapModel, expanded: ReadonlySet<string>): ViewEdge[] {
  const rep = new Map<string, string>();
  const repOf = (id: string) => {
    let r = rep.get(id);
    if (r === undefined) {
      r = representative(m, expanded, id);
      rep.set(id, r);
    }
    return r;
  };
  const isVisibleHub = (id: string) => m.by.get(id)?.hub === true && repOf(id) === id;
  const acc = new Map<
    string,
    {
      a: string;
      b: string;
      fwd: number;
      back: number;
      kinds: Map<MapEdgeKind, number>;
      links: number;
      hubOnly: boolean;
    }
  >();
  for (const e of m.map.edges) {
    if (!m.by.has(e.from) || !m.by.has(e.to)) continue;
    const ra = repOf(e.from);
    const rb = repOf(e.to);
    if (ra === rb) continue;
    const intoHub = isVisibleHub(e.to) || (e.both_ways && isVisibleHub(e.from));
    const fwd = ra < rb;
    const a = fwd ? ra : rb;
    const b = fwd ? rb : ra;
    const key = `${a}\u0000${b}`;
    let p = acc.get(key);
    if (!p) {
      p = { a, b, fwd: 0, back: 0, kinds: new Map(), links: 0, hubOnly: true };
      acc.set(key, p);
    }
    const w = Math.max(1, e.weight);
    if (e.both_ways) {
      // a two-way pair keeps its own split unknown: count it both ways
      p.fwd += w / 2;
      p.back += w / 2;
    } else if (fwd) p.fwd += w;
    else p.back += w;
    for (const k of e.kinds.length > 0 ? e.kinds : [e.kind])
      p.kinds.set(k, (p.kinds.get(k) ?? 0) + (k === e.kind ? w : 0));
    p.links += 1;
    p.hubOnly &&= intoHub;
  }
  const out: ViewEdge[] = [];
  for (const [key, p] of acc) {
    const kinds = [...p.kinds.keys()].sort((x, y) => edgeRank(x) - edgeRank(y));
    let kind = kinds[0] ?? "import";
    for (const k of kinds) if ((p.kinds.get(k) ?? 0) > (p.kinds.get(kind) ?? 0)) kind = k;
    const back = p.back > p.fwd;
    out.push({
      key,
      from: back ? p.b : p.a,
      to: back ? p.a : p.b,
      kind,
      kinds,
      weight: Math.round(p.fwd + p.back),
      bothWays: p.fwd > 0 && p.back > 0,
      links: p.links,
      hubOnly: p.hubOnly,
    });
  }
  return out.sort((x, y) => cmp(x.key, y.key));
}

// --- layout --------------------------------------------------------------------------------------

export const BOX_W = 208;
export const BOX_H = 68;
const GAP_X = 32;
const GAP_IN = 16;
const PAD = 16;
const HEADER = 38;
const ROW_GAP = 84;
const WRAP_GAP = 36;
const MAX_ROW_W = 1280;

export type RowId = "client" | "entry" | "service" | "shared" | "data_access" | "data";
const ROW_ORDER: readonly RowId[] = ["client", "entry", "service", "shared", "data_access", "data"];

export function rowOf(n: MapNode): RowId {
  switch (n.layer) {
    case "client":
      return "client";
    case "entry":
      return "entry";
    case "shared":
      return "shared";
    case "data_access":
      return "data_access";
    case "datastore":
    case "external":
      return "data";
    case "service":
      return "service";
    default:
      return n.kind === "client"
        ? "client"
        : n.kind === "datastore" || n.kind === "external_service"
          ? "data"
          : "service";
  }
}

export interface PlacedBox {
  id: string;
  node: MapNode;
  x: number;
  y: number;
  w: number;
  h: number;
  /** An expanded container drawn as a frame around its children. */
  frame: boolean;
  depth: number;
}
export interface PlacedEdge extends ViewEdge {
  d: string;
}
export interface ViewLayout {
  width: number;
  height: number;
  /** Frames first (outer before inner), then boxes. */
  boxes: PlacedBox[];
  edges: PlacedEdge[];
  rows: { id: RowId; y: number }[];
}

interface Sized {
  id: string;
  w: number;
  h: number;
  /** Child offsets inside a frame. */
  kids: { s: Sized; x: number; y: number }[];
  frame: boolean;
}

function measure(m: MapModel, expanded: ReadonlySet<string>, id: string, depth: number): Sized {
  const kids = m.children.get(id) ?? [];
  if (!expanded.has(id) || kids.length === 0 || depth > 4)
    return { id, w: BOX_W, h: BOX_H, kids: [], frame: false };
  const sized = kids.map((k) => measure(m, expanded, k, depth + 1));
  const n = sized.length;
  const cols = n <= 3 ? n : n <= 4 ? 2 : n <= 9 ? 3 : 4;
  const maxW = Math.max(cols * BOX_W + (cols - 1) * GAP_IN, ...sized.map((s) => s.w));
  const placed: { s: Sized; x: number; y: number }[] = [];
  let x = 0;
  let y = 0;
  let lineH = 0;
  let w = 0;
  for (const s of sized) {
    if (x > 0 && x + s.w > maxW) {
      y += lineH + GAP_IN;
      x = 0;
      lineH = 0;
    }
    placed.push({ s, x: PAD + x, y: HEADER + y });
    x += s.w + GAP_IN;
    lineH = Math.max(lineH, s.h);
    w = Math.max(w, x - GAP_IN);
  }
  return { id, w: w + PAD * 2, h: HEADER + y + lineH + PAD, kids: placed, frame: true };
}

function edgePath(a: Rect, b: Rect): string {
  const ax = a.x + a.w / 2;
  const ay = a.y + a.h / 2;
  const bx = b.x + b.w / 2;
  const by = b.y + b.h / 2;
  const overlapY = a.y < b.y + b.h && b.y < a.y + a.h;
  const insideX = (p: Rect, q: Rect) => q.x >= p.x && q.x + q.w <= p.x + p.w;
  if (!overlapY || insideX(a, b) || insideX(b, a)) {
    const down = by > ay;
    const y1 = down ? a.y + a.h : a.y;
    const y2 = down ? b.y : b.y + b.h;
    const d = Math.max(24, Math.abs(y2 - y1) / 2);
    const s = down ? 1 : -1;
    return `M${r1(ax)} ${r1(y1)} C${r1(ax)} ${r1(y1 + s * d)} ${r1(bx)} ${r1(y2 - s * d)} ${r1(bx)} ${r1(y2)}`;
  }
  const right = bx > ax;
  const x1 = right ? a.x + a.w : a.x;
  const x2 = right ? b.x : b.x + b.w;
  const d = Math.max(28, Math.abs(x2 - x1) / 2);
  const s = right ? 1 : -1;
  return `M${r1(x1)} ${r1(ay)} C${r1(x1 + s * d)} ${r1(ay)} ${r1(x2 - s * d)} ${r1(by)} ${r1(x2)} ${r1(by)}`;
}
const r1 = (n: number) => Math.round(n * 10) / 10;
type Rect = { x: number; y: number; w: number; h: number };

/**
 * Lays out the visible part of the map. Rows from the top: clients, entry points, application
 * code, shared code, data access, then data stores and outside services. The order inside a row
 * comes from the all-collapsed view (each row by the mean position of what it links to in the
 * rows above), so expanding a container opens it in place and its neighbours only move aside.
 */
export function layoutView(m: MapModel, expanded: ReadonlySet<string>): ViewLayout {
  // --- order of the top-level boxes, from the collapsed view
  const collapsed = new Set<string>();
  const topEdges = viewEdges(m, collapsed);
  const rows = new Map<RowId, string[]>();
  for (const id of m.roots) {
    const n = m.by.get(id);
    if (!n) continue;
    const r = rowOf(n);
    const l = rows.get(r);
    if (l) l.push(id);
    else rows.set(r, [id]);
  }
  const slot = new Map<string, number>();
  const neighboursOf = new Map<string, string[]>();
  for (const e of topEdges) {
    neighboursOf.set(e.from, [...(neighboursOf.get(e.from) ?? []), e.to]);
    neighboursOf.set(e.to, [...(neighboursOf.get(e.to) ?? []), e.from]);
  }
  const ordered: [RowId, string[]][] = [];
  // entry first (the anchor), then the rest top-down, clients last (they hang on the entry row)
  const sequence: RowId[] = ["entry", "service", "shared", "data_access", "data", "client"];
  for (const r of sequence) {
    const list = rows.get(r);
    if (!list) continue;
    const bary = (id: string) => {
      const xs = (neighboursOf.get(id) ?? [])
        .map((o) => slot.get(o))
        .filter((v): v is number => v !== undefined);
      return xs.length > 0 ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
    };
    const keyed = list.map((id, i) => ({ id, i, b: bary(id) }));
    const centre = (list.length - 1) / 2;
    keyed.sort((a, b) => (a.b ?? a.i - centre) - (b.b ?? b.i - centre) || cmp(a.id, b.id));
    const offset = (keyed.length - 1) / 2;
    for (const [i, k] of keyed.entries()) slot.set(k.id, i - offset);
    ordered.push([r, keyed.map((k) => k.id)]);
  }
  ordered.sort((a, b) => ROW_ORDER.indexOf(a[0]) - ROW_ORDER.indexOf(b[0]));

  // --- place rows (wrapped when too wide), then centre every line
  const lines: { row: RowId; items: { s: Sized; x: number }[]; y: number; w: number; h: number }[] =
    [];
  let y = 0;
  const rowTops: { id: RowId; y: number }[] = [];
  for (const [row, ids] of ordered) {
    rowTops.push({ id: row, y });
    let cur: { s: Sized; x: number }[] = [];
    let x = 0;
    let h = 0;
    const flush = () => {
      lines.push({ row, items: cur, y, w: Math.max(0, x - GAP_X), h });
      y += h + WRAP_GAP;
      cur = [];
      x = 0;
      h = 0;
    };
    for (const id of ids) {
      const s = measure(m, expanded, id, 0);
      if (x > 0 && x + s.w > MAX_ROW_W) flush();
      cur.push({ s, x });
      x += s.w + GAP_X;
      h = Math.max(h, s.h);
    }
    if (cur.length > 0) flush();
    y += ROW_GAP - WRAP_GAP;
  }
  const width = Math.max(BOX_W, ...lines.map((l) => l.w));
  const height = Math.max(BOX_H, y - ROW_GAP);
  const frames: PlacedBox[] = [];
  const boxes: PlacedBox[] = [];
  const place = (s: Sized, x: number, yy: number, depth: number) => {
    const node = m.by.get(s.id) as MapNode;
    const b: PlacedBox = { id: s.id, node, x, y: yy, w: s.w, h: s.h, frame: s.frame, depth };
    (s.frame ? frames : boxes).push(b);
    for (const k of s.kids) place(k.s, x + k.x, yy + k.y, depth + 1);
  };
  for (const l of lines) {
    const shift = (width - l.w) / 2;
    for (const it of l.items) place(it.s, shift + it.x, l.y, 0);
  }
  frames.sort((a, b) => a.depth - b.depth || cmp(a.id, b.id));
  const rect = new Map<string, Rect>();
  for (const b of [...frames, ...boxes]) rect.set(b.id, b);
  const edges: PlacedEdge[] = [];
  for (const e of viewEdges(m, expanded)) {
    const a = rect.get(e.from);
    const b = rect.get(e.to);
    if (a && b) edges.push({ ...e, d: edgePath(a, b) });
  }
  return { width, height, boxes: [...frames, ...boxes], edges, rows: rowTops };
}

/** Line width for a weight: thin for one link, thicker for many, capped. */
export function strokeFor(weight: number): number {
  return Math.round((1.25 + Math.min(4, Math.log2(1 + Math.max(0, weight)) * 0.6)) * 100) / 100;
}

/** The lines and boxes in focus for a selected node; `null` when nothing is selected. */
export function focusOf(
  m: MapModel,
  edges: readonly ViewEdge[],
  selected: string | null,
): { edges: Set<string>; nodes: Set<string> } | null {
  if (!selected || !m.by.has(selected)) return null;
  const mine = new Set([selected, ...descendantsOf(m, selected)]);
  const hot = new Set<string>();
  const nodes = new Set<string>(mine);
  for (const e of edges) {
    // a selected container lights the lines that leave it, not the ones inside it
    const a = mine.has(e.from);
    const b = mine.has(e.to);
    if (e.from === selected || e.to === selected || a !== b) {
      hot.add(e.key);
      nodes.add(e.from);
      nodes.add(e.to);
    }
  }
  return { edges: hot, nodes };
}
