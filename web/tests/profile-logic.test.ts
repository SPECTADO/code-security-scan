// Logic of the project profile tab (docs/design/stage2.md § 31): grouping, the model layer state,
// cost, hostile repository paths, the layered map layout and the pan/zoom maths.

import { describe, expect, it } from "vitest";
import type { ArchitectureMap, MapEdge, MapNode, Technology } from "@/api/types";
import {
  canRefreshWithModel,
  centreOn,
  clampZoom,
  costShare,
  fitView,
  groupTechnologies,
  languageShares,
  MAX_ZOOM,
  MIN_ZOOM,
  modelStateKind,
  needsStateNotice,
  repoPathUrl,
  shortPath,
  sortFocusAreas,
  waitingKey,
  wrapLabel,
  zoomAt,
} from "@/features/projects/profile/logic";
import {
  ancestorsOf,
  buildModel,
  defaultExpanded,
  displayLabel,
  focusOf,
  type HierItem,
  hierarchy,
  layoutView,
  linksOf,
  mergeEdges,
  normalizeMap,
  representative,
  reveal,
  SMALL_MAP,
  searchNodes,
  strokeFor,
  totalsOf,
  viewEdges,
} from "@/features/projects/profile/mapModel";
import { readEstimate, startedBySystem } from "@/features/scans/logic";

const node = (id: string, kind: MapNode["kind"], over: Partial<MapNode> = {}): MapNode => ({
  id,
  kind,
  label: id,
  path: null,
  parent: null,
  language: null,
  files: 0,
  units: 0,
  entry_points: 0,
  sinks: 0,
  tech: [],
  layer: null,
  hub: false,
  used_by: 0,
  ...over,
});

describe("technologies", () => {
  const tech = (
    id: string,
    category: Technology["category"],
    confidence: Technology["confidence"],
  ): Technology => ({
    id,
    name: id,
    category,
    confidence,
    version: null,
    evidence: [],
  });
  it("groups by category in display order, strongest evidence first", () => {
    const g = groupTechnologies([
      tech("zod", "validation", "used"),
      tech("ts", "language", "strong"),
      tech("go", "language", "declared"),
      tech("rust", "language", "strong"),
    ]);
    expect(g.map((x) => x.category)).toEqual(["language", "validation"]);
    expect(g[0]?.items.map((x) => x.id)).toEqual(["rust", "ts", "go"]);
  });
});

describe("numbers", () => {
  it("shares of lines, collapsing the tail into Other", () => {
    const rows = languageShares(
      [
        { language: "A", files: 1, lines: 50 },
        { language: "B", files: 1, lines: 30 },
        { language: "C", files: 1, lines: 10 },
        { language: "D", files: 1, lines: 6 },
        { language: "E", files: 1, lines: 3 },
        { language: "F", files: 2, lines: 1 },
      ],
      3,
    );
    expect(rows.map((r) => r.language)).toEqual(["A", "B", "C", "Other"]);
    expect(rows[3]).toMatchObject({ files: 4, lines: 10 });
    expect(rows.reduce((a, r) => a + r.pct, 0)).toBeCloseTo(100);
    expect(languageShares([])).toEqual([]);
  });
  it("cost against the ceiling", () => {
    expect(costShare(500_000, 2_000_000)).toEqual({ pct: 25, exhausted: false });
    expect(costShare(1_986_000, 2_000_000).exhausted).toBe(true);
    expect(costShare(3_000_000, 2_000_000).pct).toBe(100);
    expect(costShare(0, 0)).toEqual({ pct: 0, exhausted: true });
  });
});

describe("model layer state", () => {
  it("maps every status to the notice it needs", () => {
    expect(modelStateKind("complete")).toBe("complete");
    expect(modelStateKind("skipped_no_model")).toBe("off_no_model");
    expect(modelStateKind("skipped_zero_budget")).toBe("off_zero_budget");
    expect(modelStateKind("deferred_daily_limit")).toBe("deferred");
    expect(modelStateKind("queued")).toBe("running");
    expect(modelStateKind("none")).toBe("none");
    expect(needsStateNotice("partial")).toBe(true);
    expect(needsStateNotice("complete")).toBe(false);
    expect(needsStateNotice("none")).toBe(false);
  });
  it("a refresh with the model needs a model, a budget and no run in progress", () => {
    expect(canRefreshWithModel("complete")).toBe(true);
    expect(canRefreshWithModel("skipped_no_model")).toBe(false);
    expect(canRefreshWithModel("skipped_zero_budget")).toBe(false);
    expect(canRefreshWithModel("running")).toBe(false);
  });
  it("names the waiting state", () => {
    expect(waitingKey({ waiting_for: "first_scan" })).toBe("profile.waiting_first_scan");
    expect(waitingKey({ waiting_for: null })).toBeNull();
  });
  it("orders focus areas by priority", () => {
    const a = (priority: number, title: string) => ({
      title,
      reason: "",
      node_ids: [],
      classes: [],
      priority,
    });
    expect(sortFocusAreas([a(3, "c"), a(1, "a"), a(2, "b")]).map((x) => x.title)).toEqual([
      "a",
      "b",
      "c",
    ]);
  });
});

describe("repository links", () => {
  const sha = "0123456789abcdef0123456789abcdef01234567";
  it("links a path of a GitHub repository", () => {
    expect(repoPathUrl("https://github.com/acme/shop", sha, "api/src/routes")).toBe(
      `https://github.com/acme/shop/tree/${sha}/api/src/routes`,
    );
    expect(repoPathUrl("https://github.com/acme/shop.git/", sha, "a")).toBe(
      `https://github.com/acme/shop/tree/${sha}/a`,
    );
  });
  it("never leaves the tree and never links another host or a bad commit", () => {
    expect(repoPathUrl("https://github.com/acme/shop", sha, "../../etc/passwd")).toBe(
      `https://github.com/acme/shop/tree/${sha}/etc/passwd`,
    );
    expect(repoPathUrl("https://github.com/acme/shop", sha, "..")).toBeNull();
    expect(repoPathUrl("https://github.com/acme/shop", sha, "a b/c?d#e")).toBe(
      `https://github.com/acme/shop/tree/${sha}/a%20b/c%3Fd%23e`,
    );
    expect(repoPathUrl("https://evil.example/acme/shop", sha, "a")).toBeNull();
    expect(repoPathUrl("https://github.com.evil.example/acme/shop", sha, "a")).toBeNull();
    expect(repoPathUrl("https://github.com/acme/shop", "not-a-sha", "a")).toBeNull();
    expect(repoPathUrl("https://github.com/acme/shop", sha, null)).toBeNull();
  });
});

describe("label fitting", () => {
  it("wraps at spaces and never cuts a word in the middle unless it cannot fit", () => {
    expect(wrapLabel("Payments service", 22)).toEqual(["Payments service"]);
    expect(wrapLabel("Authentication and session handling", 22)).toEqual([
      "Authentication and",
      "session handling",
    ]);
    // a third line is cut with an ellipsis at a word end
    expect(wrapLabel("alpha beta gamma delta epsilon zeta eta theta", 12, 2)).toEqual([
      "alpha beta",
      "gamma delta…",
    ]);
    // one word longer than the line is shortened with an ellipsis, not split over lines
    const w = wrapLabel("Supercalifragilisticexpialidocious", 12);
    expect(w).toHaveLength(1);
    expect(w[0]?.endsWith("…")).toBe(true);
    expect(wrapLabel("   ", 10)).toEqual([""]);
  });
  it("keeps the end of a path", () => {
    expect(shortPath("api/src/services/payments", 40)).toBe("api/src/services/payments");
    expect(shortPath("api/src/services/payments", 20)).toBe("…/services/payments");
    expect(shortPath("a-very-long-single-segment-name-here", 12)).toMatch(/^…/);
  });
});

// An invented monorepo in the stored v1 shape: modules without parents, import and call edges
// apart, HTTP routes in the feature modules.
const SHOP_FEATURES = ["cart", "orders", "users", "search", "billing", "reviews"];
const V1: ArchitectureMap = (() => {
  const mod = (path: string, over: Partial<MapNode> = {}) =>
    node(`m:${path}`, "module", { label: path, path, files: 2, units: 5, ...over });
  const nodes: MapNode[] = [
    node("client:http", "client", { label: "HTTP clients" }),
    mod("apps/shop/src"),
    mod("apps/shop/src/config"),
    mod("apps/shop/src/lib"),
    ...SHOP_FEATURES.map((f) => mod(`apps/shop/src/features/${f}`, { entry_points: 2 })),
    mod("apps/admin/src"),
    mod("apps/admin/src/pages"),
    mod("apps/admin/src/widgets"),
    mod("packages/types/src"),
    mod("packages/db/prisma"),
    node("db:postgresql", "datastore", { label: "PostgreSQL" }),
    node("svc:queue", "external_service", { label: "Queue" }),
  ];
  const e = (from: string, to: string, kind: MapEdge["kind"], weight = 1): MapEdge => ({
    from,
    to,
    kind,
    weight,
    kinds: [],
    both_ways: false,
  });
  const edges: MapEdge[] = [];
  for (const f of ["apps/shop/src", ...SHOP_FEATURES.map((x) => `apps/shop/src/features/${x}`)]) {
    edges.push(e(`m:${f}`, "m:apps/shop/src/lib", "import", 1));
    edges.push(e(`m:${f}`, "m:apps/shop/src/lib", "call", 2));
  }
  edges.push(e("m:apps/shop/src/features/cart", "m:apps/shop/src/features/orders", "import", 2));
  edges.push(e("m:apps/shop/src/features/cart", "m:apps/shop/src/features/orders", "call", 3));
  edges.push(e("m:apps/shop/src/features/orders", "m:apps/shop/src/features/cart", "call", 1));
  edges.push(e("m:apps/shop/src/features/orders", "m:packages/types/src", "import"));
  edges.push(e("m:apps/admin/src/pages", "m:packages/types/src", "import"));
  edges.push(e("m:apps/admin/src/widgets", "db:postgresql", "uses_datastore"));
  edges.push(e("m:apps/shop/src/features/billing", "svc:queue", "uses_service"));
  for (const f of SHOP_FEATURES)
    edges.push(e("client:http", `m:apps/shop/src/features/${f}`, "serves", 2));
  return {
    version: 1,
    collapsed: false,
    nodes,
    edges,
    routes: SHOP_FEATURES.map((f) => ({
      node: `m:apps/shop/src/features/${f}`,
      kind: "http_route",
      method: "GET",
      route: `/${f}`,
      framework: "express",
    })),
    omitted: { nodes: 0, edges: 0, routes: 0 },
  };
})();

describe("map model: a stored v1 map is grouped like the server does", () => {
  const m = buildModel(V1);
  const n = (id: string) => m.by.get(id) as MapNode;
  it("gives every module a container by workspace member, two levels at most", () => {
    expect(m.roots.filter((id) => m.containers.has(id))).toEqual([
      "app:apps/admin",
      "app:apps/shop",
      "pkg:packages/db",
      "pkg:packages/types",
    ]);
    for (const x of m.map.nodes.filter((x) => x.kind === "module"))
      expect(x.parent, x.id).not.toBeNull();
    expect(n("m:apps/shop/src/features/cart").parent).toBe("g:apps/shop/src/features");
    expect(n("g:apps/shop/src/features").parent).toBe("app:apps/shop");
    expect(n("m:apps/shop/src/lib").parent).toBe("app:apps/shop");
    for (const id of m.containers) expect(ancestorsOf(m, id).length).toBeLessThanOrEqual(1);
  });
  it("merges import and call of one pair into one edge with both kinds and the summed weight", () => {
    const pairs = new Set<string>();
    for (const e of m.map.edges) {
      const k = [e.from, e.to].sort().join(" ");
      expect(pairs.has(k), k).toBe(false);
      pairs.add(k);
    }
    const e = m.map.edges.find(
      (x) =>
        x.from === "m:apps/shop/src/features/cart" && x.to === "m:apps/shop/src/features/orders",
    );
    expect(e).toMatchObject({
      weight: 6,
      kind: "call",
      kinds: ["import", "call"],
      both_ways: true,
    });
  });
  it("marks a module used by most of its application as a hub and counts its users", () => {
    expect(n("m:apps/shop/src/lib")).toMatchObject({ hub: true, used_by: 7, layer: "shared" });
    expect(n("m:packages/types/src")).toMatchObject({ hub: false, used_by: 2 });
  });
  it("puts every node in a layer", () => {
    expect(n("client:http").layer).toBe("client");
    expect(n("m:apps/shop/src/features/cart").layer).toBe("entry");
    expect(n("m:apps/admin/src/widgets").layer).toBe("data_access");
    expect(n("m:packages/types/src").layer).toBe("shared");
    expect(n("app:apps/shop").layer).toBe("entry");
    expect(n("pkg:packages/db").layer).toBe("shared");
    expect(n("db:postgresql").layer).toBe("datastore");
    expect(n("svc:queue").layer).toBe("external");
  });
  it("leaves a v2 map as it is", () => {
    const v2 = { ...m.map, version: 2 };
    expect(normalizeMap(v2)).toBe(v2);
  });
});

describe("map hierarchy rules", () => {
  const item = (path: string, over: Partial<HierItem> = {}): HierItem => ({
    id: `m:${path}`,
    path,
    routes: 0,
    group: false,
    ...over,
  });
  it("groups a single application by its top source directories", () => {
    const h = hierarchy(
      ["src", "src/routes", "src/routes/admin", "src/services/a", "src/services/b", "src/db"].map(
        (p) => item(p),
      ),
    );
    expect(h.containers.map((c) => c.id)).toEqual(["g:src/routes", "g:src/services", "g:src"]);
    expect(h.parent.get("m:src/db")).toBe("g:src");
    expect(h.parent.get("m:src")).toBe("g:src");
    expect(h.parent.get("m:src/services/b")).toBe("g:src/services");
  });
  it("wraps many workspace members by root to keep about a dozen top boxes", () => {
    const items = Array.from({ length: 14 }, (_, i) => item(`packages/p${i}/src`));
    items.push(item("apps/web/src"));
    const h = hierarchy(items);
    expect(h.containers.filter((c) => c.parent === null).map((c) => c.id)).toEqual([
      "app:apps/web",
      "g:packages",
    ]);
  });
  it("treats a package that serves HTTP routes as an application", () => {
    const h = hierarchy([item("crates/api/src", { routes: 2 }), item("crates/core/src")]);
    expect(h.containers.map((c) => [c.id, c.kind])).toEqual([
      ["app:crates/api", "app"],
      ["pkg:crates/core", "package"],
    ]);
  });
  it("is the same for any input order", () => {
    const items = ["apps/a/src/x", "apps/a/src/y", "apps/b", "lib/one", "lib/two", "tools/gen"].map(
      (p) => item(p),
    );
    const a = hierarchy(items);
    const b = hierarchy([...items].reverse());
    expect(b.containers).toEqual(a.containers);
    expect([...b.parent.entries()].sort()).toEqual([...a.parent.entries()].sort());
  });
});

describe("map edges", () => {
  it("keeps the heavier direction and marks two-way pairs", () => {
    const e = mergeEdges([
      { from: "b", to: "a", kind: "import", weight: 3 },
      { from: "a", to: "b", kind: "call", weight: 1 },
      { from: "x", to: "x", kind: "call", weight: 5 },
    ]);
    expect(e).toEqual([
      { from: "b", to: "a", kind: "import", weight: 4, kinds: ["import", "call"], both_ways: true },
    ]);
  });
  it("lifts edges to the visible boxes: one line per pair of containers when collapsed", () => {
    const m = buildModel(V1);
    const v = viewEdges(m, new Set());
    const shopTypes = v.find((e) => e.key === "app:apps/shop\u0000pkg:packages/types");
    expect(shopTypes).toMatchObject({ from: "app:apps/shop", to: "pkg:packages/types", links: 1 });
    // edges inside one container are not drawn while it is closed
    expect(v.some((e) => e.from === e.to)).toBe(false);
    expect(v.every((e) => !e.from.startsWith("m:") && !e.to.startsWith("m:"))).toBe(true);
  });
  it("hides the incoming lines of a visible hub until it or the other end is selected", () => {
    const m = buildModel(V1);
    const open = new Set(m.containers);
    const v = viewEdges(m, open);
    const intoHub = v.filter(
      (e) => e.to === "m:apps/shop/src/lib" || e.from === "m:apps/shop/src/lib",
    );
    expect(intoHub.length).toBe(7);
    expect(intoHub.every((e) => e.hubOnly)).toBe(true);
    const f = focusOf(m, v, "m:apps/shop/src/lib");
    expect(intoHub.every((e) => f?.edges.has(e.key))).toBe(true);
    // the group of features closed: the hub's lines from it collapse into one visible line
    const some = new Set(open);
    some.delete("g:apps/shop/src/features");
    const v2 = viewEdges(m, some);
    const fromGroup = v2.find((e) => e.key === "g:apps/shop/src/features\u0000m:apps/shop/src/lib");
    expect(fromGroup).toMatchObject({ links: 6, hubOnly: true });
  });
  it("draws thicker lines for heavier edges, within bounds", () => {
    expect(strokeFor(1)).toBeLessThan(strokeFor(10));
    expect(strokeFor(10)).toBeLessThan(strokeFor(1000));
    expect(strokeFor(1_000_000)).toBeLessThanOrEqual(5.25);
  });
});

describe("map view and layout", () => {
  const m = buildModel(V1);
  it("opens a large map with only the top-level boxes and a small one fully", () => {
    expect(m.codeCount).toBeGreaterThan(SMALL_MAP);
    expect(defaultExpanded(m).size).toBe(0);
    const l = layoutView(m, new Set());
    expect(l.boxes.map((b) => b.id).sort()).toEqual(
      [
        "app:apps/admin",
        "app:apps/shop",
        "client:http",
        "db:postgresql",
        "pkg:packages/db",
        "pkg:packages/types",
        "svc:queue",
      ].sort(),
    );
    const small = buildModel({ ...V1, nodes: V1.nodes.slice(0, 5), edges: [] });
    expect(defaultExpanded(small).size).toBe(small.containers.size);
  });
  it("stacks the rows from clients down to data, and never overlaps two boxes", () => {
    const l = layoutView(m, new Set(["app:apps/shop"]));
    const y = (id: string) => l.boxes.find((b) => b.id === id)?.y ?? -1;
    expect(y("client:http")).toBeLessThan(y("app:apps/admin"));
    expect(y("app:apps/admin")).toBeLessThan(y("pkg:packages/types"));
    expect(y("pkg:packages/types")).toBeLessThan(y("db:postgresql"));
    const top = l.boxes.filter((b) => b.depth === 0);
    for (const a of top)
      for (const b of top) {
        if (a === b) continue;
        const apart = a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y;
        expect(apart, `${a.id} / ${b.id}`).toBe(true);
      }
    expect(l.rows.map((r) => r.id)).toEqual(["client", "entry", "shared", "data"]);
  });
  it("opens a container in place: its children sit inside its frame", () => {
    const l = layoutView(m, new Set(["app:apps/shop", "g:apps/shop/src/features"]));
    const frame = l.boxes.find((b) => b.id === "app:apps/shop");
    expect(frame?.frame).toBe(true);
    const inner = l.boxes.filter((b) => b.node.parent === "app:apps/shop");
    expect(inner.length).toBe(4);
    for (const b of inner) {
      expect(b.x).toBeGreaterThanOrEqual(frame?.x ?? 0);
      expect(b.x + b.w).toBeLessThanOrEqual((frame?.x ?? 0) + (frame?.w ?? 0));
      expect(b.y + b.h).toBeLessThanOrEqual((frame?.y ?? 0) + (frame?.h ?? 0));
    }
    // the order of the top-level boxes does not change when one opens
    const order = (ex: Set<string>) =>
      layoutView(m, ex)
        .boxes.filter((b) => b.depth === 0 && b.node.layer === "entry")
        .sort((a, b) => a.x - b.x)
        .map((b) => b.id);
    expect(order(new Set(["app:apps/shop"]))).toEqual(order(new Set()));
  });
  it("is deterministic and draws every line between two placed boxes", () => {
    const ex = new Set(m.containers);
    const a = layoutView(m, ex);
    expect(layoutView(buildModel(V1), new Set(m.containers))).toEqual(a);
    for (const e of a.edges) expect(e.d).toMatch(/^M[\d. -]+C[\d. -]+$/);
    const ids = new Set(a.boxes.map((b) => b.id));
    for (const e of a.edges) expect(ids.has(e.from) && ids.has(e.to)).toBe(true);
    const empty = layoutView(buildModel({ ...V1, nodes: [], edges: [], routes: [] }), new Set());
    expect(empty.boxes).toEqual([]);
  });
  it("finds a module by name and opens its containers to show it", () => {
    const hits = searchNodes(m, "cart");
    expect(hits[0]?.id).toBe("m:apps/shop/src/features/cart");
    expect(searchNodes(m, "   ")).toEqual([]);
    const ex = reveal(m, new Set(), "m:apps/shop/src/features/cart");
    expect([...ex].sort()).toEqual(["app:apps/shop", "g:apps/shop/src/features"]);
    expect(representative(m, new Set(), "m:apps/shop/src/features/cart")).toBe("app:apps/shop");
    expect(representative(m, ex, "m:apps/shop/src/features/cart")).toBe(
      "m:apps/shop/src/features/cart",
    );
  });
  it("names a box by its path below its container and sums a container's counts", () => {
    expect(displayLabel(m, m.by.get("m:apps/shop/src/features/cart") as MapNode)).toBe("cart");
    expect(displayLabel(m, m.by.get("app:apps/shop") as MapNode)).toBe("apps/shop");
    expect(totalsOf(m, "app:apps/shop")).toMatchObject({ modules: 9, files: 18, units: 45 });
    const links = linksOf(m, "app:apps/admin");
    expect(links.uses.map((x) => x.node.id).sort()).toEqual([
      "db:postgresql",
      "pkg:packages/types",
    ]);
    const lib = linksOf(m, "m:apps/shop/src/lib");
    expect(lib.usedBy).toHaveLength(7);
    expect(lib.usedBy[0]?.kinds).toEqual(["import", "call"]);
  });
});

describe("pan and zoom", () => {
  it("clamps the zoom", () => {
    expect(clampZoom(10)).toBe(MAX_ZOOM);
    expect(clampZoom(0.01)).toBe(MIN_ZOOM);
  });
  it("zooming keeps the point under the cursor where it is", () => {
    const v = { x: 40, y: 10, k: 1 };
    const z = zoomAt(v, 2, 300, 200);
    // the map point under (300, 200) before: ((300-40)/1, (200-10)/1)
    const before = [(300 - v.x) / v.k, (200 - v.y) / v.k];
    const after = [(300 - z.x) / z.k, (200 - z.y) / z.k];
    expect(after[0]).toBeCloseTo(before[0] ?? 0);
    expect(after[1]).toBeCloseTo(before[1] ?? 0);
    expect(z.k).toBe(2);
    expect(zoomAt({ x: 0, y: 0, k: MAX_ZOOM }, 2, 0, 0).k).toBe(MAX_ZOOM);
  });
  it("fits the whole layout and centres it, never magnifying past 1:1", () => {
    const v = fitView({ width: 1000, height: 500 }, { w: 500, h: 400 });
    expect(v.k).toBeLessThan(0.5);
    expect(v.x).toBeCloseTo((500 - 1000 * v.k) / 2);
    expect(fitView({ width: 100, height: 100 }, { w: 900, h: 600 }).k).toBe(1);
  });
  it("keeps the room for the legend free at the bottom", () => {
    const size = { w: 1200, h: 600 };
    const v = fitView({ width: 1000, height: 800 }, size, 24, 56);
    // The layout ends above the legend strip.
    expect(v.y + 800 * v.k).toBeLessThanOrEqual(size.h - 56 + 1e-9);
    expect(v.y).toBeGreaterThanOrEqual(24);
  });
  it("centres on a box", () => {
    const v = centreOn({ x: 100, y: 50, w: 200, h: 64 }, { x: 0, y: 0, k: 2 }, { w: 800, h: 600 });
    expect(v.x).toBe(400 - 200 * 2);
    expect(v.y).toBe(300 - 82 * 2);
  });
});

describe("scan list marker and estimate", () => {
  it("only an automatic scan without a person is started by the system", () => {
    expect(startedBySystem({ trigger: "auto", requested_by: null })).toBe(true);
    expect(startedBySystem({ trigger: "schedule", requested_by: null })).toBe(false);
    expect(
      startedBySystem({
        trigger: "auto",
        requested_by: { id: "u", username: "u", display_name: "U" } as never,
      }),
    ).toBe(false);
  });
  it("reads the task tiers the backend writes as numbers", () => {
    expect(
      readEstimate({ cost_micros: 5, units: null, tasks: 3, tiers_fit: [1, 2] })?.tiersFit,
    ).toEqual(["1", "2"]);
    expect(readEstimate({ tiers_fit: ["full"] })?.tiersFit).toEqual(["full"]);
    expect(readEstimate({ units: null })).toBeNull();
  });
});
