// Logic of the project profile tab (docs/design/stage2.md § 31): grouping, the model layer state,
// cost, hostile repository paths, the layered map layout and the pan/zoom maths.

import { describe, expect, it } from "vitest";
import type { ArchitectureMap, MapNode, Technology } from "@/api/types";
import {
  canRefreshWithModel,
  centreOn,
  clampZoom,
  costShare,
  fitView,
  groupTechnologies,
  languageShares,
  layoutMap,
  MAX_ZOOM,
  MIN_ZOOM,
  modelStateKind,
  moduleGroups,
  NODE_H,
  NODE_W,
  needsStateNotice,
  neighbours,
  repoPathUrl,
  shortPath,
  sortFocusAreas,
  touching,
  waitingKey,
  wrapLabel,
  zoomAt,
} from "@/features/projects/profile/logic";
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
  ...over,
});
const MAP: ArchitectureMap = {
  version: 1,
  collapsed: false,
  nodes: [
    node("browser", "client"),
    node("g-web", "group", { label: "Web" }),
    node("g-api", "group", { label: "API" }),
    node("w1", "module", { parent: "g-web", path: "web/app" }),
    node("a1", "module", { parent: "g-api", path: "api/routes" }),
    node("a2", "module", { parent: "g-api", path: "api/db" }),
    node("loose", "module"),
    node("pg", "datastore"),
    node("stripe", "external_service"),
  ],
  edges: [
    { from: "browser", to: "w1", kind: "serves", weight: 1 },
    { from: "w1", to: "a1", kind: "call", weight: 5 },
    { from: "a1", to: "a2", kind: "import", weight: 3 },
    { from: "a2", to: "pg", kind: "uses_datastore", weight: 1 },
    { from: "a1", to: "stripe", kind: "uses_service", weight: 1 },
  ],
  routes: [{ node: "a1", kind: "http_route", method: "GET", route: "/x", framework: null }],
  omitted: { nodes: 0, edges: 0, routes: 0 },
};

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

describe("map data helpers", () => {
  it("lists modules by component and the loose ones apart", () => {
    const g = moduleGroups(MAP);
    expect(g.map((x) => [x.group?.id ?? null, x.modules.map((m) => m.id)])).toEqual([
      ["g-web", ["w1"]],
      ["g-api", ["a1", "a2"]],
      [null, ["loose"]],
    ]);
  });
  it("finds what a node uses and what uses it", () => {
    const n = neighbours(MAP, "a1");
    expect(n.uses.map((x) => x.node.id)).toEqual(["a2", "stripe"]);
    expect(n.usedBy.map((x) => x.node.id)).toEqual(["w1"]);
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

describe("layered layout", () => {
  const l = layoutMap(MAP);
  const by = new Map(l.nodes.map((n) => [n.node.id, n]));
  it("places every box that is a module, client or outside node, and a frame per component", () => {
    expect(l.nodes.map((n) => n.node.id).sort()).toEqual([
      "a1",
      "a2",
      "browser",
      "loose",
      "pg",
      "stripe",
      "w1",
    ]);
    expect(l.frames.map((f) => f.id).sort()).toEqual(["g-api", "g-web"]);
  });
  it("puts clients on top, modules in the middle and data below", () => {
    expect(by.get("browser")?.layer).toBe("clients");
    const top = by.get("browser")?.y ?? 0;
    const mid = by.get("a1")?.y ?? 0;
    const low = by.get("pg")?.y ?? 0;
    expect(top).toBeLessThan(mid);
    expect(mid).toBeLessThan(low);
  });
  it("never overlaps two boxes and keeps every box inside the bounds", () => {
    for (const a of l.nodes) {
      expect(a.x).toBeGreaterThanOrEqual(0);
      expect(a.x + a.w).toBeLessThanOrEqual(l.width + 0.01);
      expect(a.y + a.h).toBeLessThanOrEqual(l.height + 0.01);
      for (const b of l.nodes) {
        if (a === b) continue;
        const apart = a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y;
        expect(apart).toBe(true);
      }
    }
  });
  it("keeps the boxes of a component inside its frame", () => {
    for (const f of l.frames) {
      const mine = l.nodes.filter((n) => n.node.parent === f.id);
      expect(mine.length).toBeGreaterThan(0);
      for (const n of mine) {
        expect(n.x).toBeGreaterThanOrEqual(f.x);
        expect(n.x + n.w).toBeLessThanOrEqual(f.x + f.w);
        expect(n.y).toBeGreaterThanOrEqual(f.y);
        expect(n.y + n.h).toBeLessThanOrEqual(f.y + f.h);
      }
    }
  });
  it("draws one path per edge whose ends exist", () => {
    expect(l.edges).toHaveLength(MAP.edges.length);
    for (const e of l.edges) expect(e.d).toMatch(/^M[\d. -]+C[\d. -]+$/);
    const dangling = layoutMap({
      ...MAP,
      edges: [...MAP.edges, { from: "a1", to: "gone", kind: "call", weight: 1 }],
    });
    expect(dangling.edges).toHaveLength(MAP.edges.length);
  });
  it("is deterministic and handles an empty or a flat map", () => {
    expect(layoutMap(MAP)).toEqual(l);
    const empty = layoutMap({ ...MAP, nodes: [], edges: [], routes: [] });
    expect(empty.nodes).toEqual([]);
    const flat = layoutMap({ ...MAP, nodes: [node("only", "module")], edges: [], routes: [] });
    expect(flat.nodes).toHaveLength(1);
    expect(flat.width).toBeGreaterThanOrEqual(NODE_W);
    expect(flat.height).toBeGreaterThanOrEqual(NODE_H);
  });
  it("wraps many components onto more rows instead of one endless row", () => {
    const nodes: MapNode[] = [];
    for (let i = 0; i < 9; i++) {
      nodes.push(node(`g${i}`, "group", { label: `G${i}` }));
      nodes.push(node(`m${i}`, "module", { parent: `g${i}` }));
    }
    const wide = layoutMap({ ...MAP, nodes, edges: [], routes: [] });
    expect(wide.width).toBeLessThan(1300);
  });
  it("selects the edges of a node", () => {
    expect(touching(l.edges, "a1").size).toBe(3);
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
