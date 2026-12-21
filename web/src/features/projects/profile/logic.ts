// Pure logic of the project profile tab (docs/design/stage2.md § 31): grouping and ordering of
// what was detected, the layered layout of the architecture map and its pan/zoom maths, the state
// of the model layer and the cost against the ceiling. Repository text (paths, package names,
// routes) and model output are untrusted: this file only measures and orders them, it never
// interprets them.

import type {
  ArchitectureMap,
  FocusArea,
  LanguageStat,
  MapEdge,
  MapEdgeKind,
  MapNode,
  MapNodeKind,
  MapRoute,
  ProfileModelStatus,
  ProfileResponse,
  TechCategory,
  TechConfidence,
  Technology,
} from "@/api/types";

// --- technologies ------------------------------------------------------------------------------

/** Categories in the order they are shown: what the project is, then what it runs on. */
export const TECH_CATEGORY_ORDER: readonly TechCategory[] = [
  "language",
  "runtime",
  "frontend_framework",
  "web_framework",
  "api_style",
  "orm",
  "database_driver",
  "datastore",
  "auth",
  "validation",
  "templating",
  "queue",
  "cloud_sdk",
  "container",
  "orchestration",
  "iac",
  "ci",
  "test_framework",
  "package_manager",
  "build_tool",
];

const CONFIDENCE_RANK: Record<TechConfidence, number> = { strong: 0, declared: 1, used: 2 };

export interface TechGroup {
  category: TechCategory;
  items: Technology[];
}

export function groupTechnologies(techs: readonly Technology[]): TechGroup[] {
  const out: TechGroup[] = [];
  for (const category of TECH_CATEGORY_ORDER) {
    const items = techs
      .filter((x) => x.category === category)
      .sort(
        (a, b) =>
          CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence] ||
          a.name.localeCompare(b.name),
      );
    if (items.length > 0) out.push({ category, items });
  }
  return out;
}

/** Number of distinct places a technology was detected in (paths, or one per evidence without). */
export function evidenceCount(t: Pick<Technology, "evidence">): number {
  return t.evidence.length;
}

// --- numbers ----------------------------------------------------------------------------------

export interface LanguageShare {
  language: string;
  files: number;
  lines: number;
  pct: number;
}

/** Share of lines per language; the tail beyond `max` collapses into "Other" (as given by the server when present). */
export function languageShares(langs: readonly LanguageStat[], max = 5): LanguageShare[] {
  const total = langs.reduce((a, l) => a + l.lines, 0);
  if (total === 0) return [];
  const sorted = [...langs].sort((a, b) => b.lines - a.lines);
  const head = sorted.slice(0, max);
  const tail = sorted.slice(max);
  const rows = head.map((l) => ({ ...l }));
  if (tail.length > 0)
    rows.push({
      language: "Other",
      files: tail.reduce((a, l) => a + l.files, 0),
      lines: tail.reduce((a, l) => a + l.lines, 0),
    });
  return rows.map((l) => ({ ...l, pct: (l.lines / total) * 100 }));
}

// --- cost ---------------------------------------------------------------------------------------

export interface CostShare {
  pct: number;
  exhausted: boolean;
}

/** Spent against the ceiling; a ceiling of 0 is "no budget", shown as exhausted. */
export function costShare(spentMicros: number, ceilingMicros: number): CostShare {
  if (ceilingMicros <= 0) return { pct: 0, exhausted: true };
  const pct = Math.max(0, Math.min(100, (spentMicros / ceilingMicros) * 100));
  return { pct, exhausted: spentMicros >= ceilingMicros * 0.98 };
}

// --- model layer state -------------------------------------------------------------------------

export type ModelStateKind =
  | "complete"
  | "partial"
  | "running"
  | "off_no_model"
  | "off_zero_budget"
  | "deferred"
  | "failed"
  | "cancelled"
  | "none";

/** What the profile says about its model layer, in the words the screen needs. */
export function modelStateKind(status: ProfileModelStatus): ModelStateKind {
  switch (status) {
    case "complete":
      return "complete";
    case "partial":
      return "partial";
    case "queued":
    case "running":
      return "running";
    case "skipped_no_model":
      return "off_no_model";
    case "skipped_zero_budget":
      return "off_zero_budget";
    case "deferred_daily_limit":
      return "deferred";
    case "failed":
      return "failed";
    case "cancelled":
      return "cancelled";
    default:
      return "none";
  }
}

/** The model layer is off or incomplete: the screen says so before anything else. */
export function needsStateNotice(kind: ModelStateKind): boolean {
  return kind !== "complete" && kind !== "none";
}

export function isModelRunActive(status: ProfileModelStatus): boolean {
  return status === "queued" || status === "running";
}

/** A refresh with the model layer makes no sense while the layer is switched off. */
export function canRefreshWithModel(status: ProfileModelStatus): boolean {
  return (
    status !== "skipped_no_model" && status !== "skipped_zero_budget" && !isModelRunActive(status)
  );
}

export function waitingKey(r: Pick<ProfileResponse, "waiting_for">): string | null {
  return r.waiting_for ? `profile.waiting_${r.waiting_for}` : null;
}

export function sortFocusAreas(areas: readonly FocusArea[]): FocusArea[] {
  return [...areas].sort((a, b) => a.priority - b.priority);
}

// --- repository links --------------------------------------------------------------------------

/**
 * A link to a path of the repository on GitHub, or `null`. Only `https://github.com/<owner>/<repo>`
 * is linked; path segments are encoded one by one and `.` / `..` segments are dropped, so a
 * hostile path cannot leave the repository tree.
 */
export function repoPathUrl(repoUrl: string, sha: string, path: string | null): string | null {
  if (!path) return null;
  const m = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(
    repoUrl,
  );
  if (!m || !/^[0-9a-f]{7,64}$/i.test(sha)) return null;
  const segs = path
    .split("/")
    .filter((s) => s !== "" && s !== "." && s !== "..")
    .map(encodeURIComponent);
  if (segs.length === 0) return null;
  return `https://github.com/${m[1]}/${m[2]}/tree/${sha}/${segs.join("/")}`;
}

// --- map: neighbours, routes, grouping ---------------------------------------------------------

export function nodeById(map: ArchitectureMap): Map<string, MapNode> {
  return new Map(map.nodes.map((n) => [n.id, n]));
}

export interface Neighbours {
  uses: { node: MapNode; kind: MapEdgeKind; weight: number }[];
  usedBy: { node: MapNode; kind: MapEdgeKind; weight: number }[];
}

export function neighbours(map: ArchitectureMap, id: string): Neighbours {
  const by = nodeById(map);
  const out: Neighbours = { uses: [], usedBy: [] };
  for (const e of map.edges) {
    if (e.from === id) {
      const node = by.get(e.to);
      if (node) out.uses.push({ node, kind: e.kind, weight: e.weight });
    } else if (e.to === id) {
      const node = by.get(e.from);
      if (node) out.usedBy.push({ node, kind: e.kind, weight: e.weight });
    }
  }
  return out;
}

export function routesOf(map: ArchitectureMap, id: string): MapRoute[] {
  return map.routes.filter((r) => r.node === id);
}

/** Nearest ancestor that is a `group` node (a module's component); `null` when it has none. */
export function groupOf(by: ReadonlyMap<string, MapNode>, n: MapNode): MapNode | null {
  let cur: MapNode | undefined = n.parent ? by.get(n.parent) : undefined;
  for (let i = 0; cur && i < 8; i++) {
    if (cur.kind === "group") return cur;
    cur = cur.parent ? by.get(cur.parent) : undefined;
  }
  return null;
}

export interface ModuleGroup {
  group: MapNode | null;
  modules: MapNode[];
}

/** Modules by component, for the list view (phones) and the diagram's frames. */
export function moduleGroups(map: ArchitectureMap): ModuleGroup[] {
  const by = nodeById(map);
  const groups = map.nodes.filter((n) => n.kind === "group" && !n.parent);
  const out: ModuleGroup[] = groups.map((g) => ({ group: g, modules: [] }));
  const other: ModuleGroup = { group: null, modules: [] };
  for (const n of map.nodes) {
    if (n.kind !== "module") continue;
    const g = groupOf(by, n);
    const slot = g ? out.find((x) => x.group?.id === g.id) : undefined;
    (slot ?? other).modules.push(n);
  }
  return [...out.filter((g) => g.modules.length > 0), ...(other.modules.length ? [other] : [])];
}

export function outsideNodes(map: ArchitectureMap, kind: MapNodeKind): MapNode[] {
  return map.nodes.filter((n) => n.kind === kind);
}

// --- map: text fitting ------------------------------------------------------------------------

/**
 * Wraps a label at spaces and other word breaks into at most `maxLines` lines of `maxChars`
 * characters. A word longer than a line is cut with an ellipsis (never wrapped mid-word).
 */
export function wrapLabel(text: string, maxChars: number, maxLines = 2): string[] {
  const words = text.trim().split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  let cut = false;
  for (const raw of words) {
    const w = raw.length > maxChars ? `${raw.slice(0, Math.max(1, maxChars - 1))}…` : raw;
    if (w !== raw) cut = true;
    if (cur === "") cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur = `${cur} ${w}`;
    else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  if (lines.length > maxLines) {
    const head = lines.slice(0, maxLines);
    const last = head[maxLines - 1] ?? "";
    head[maxLines - 1] = last.length >= maxChars ? `${last.slice(0, maxChars - 1)}…` : `${last}…`;
    return head;
  }
  void cut;
  return lines.length ? lines : [""];
}

/** Keeps the end of a path (the part that tells things apart): `api/src/services/payments` -> `…/services/payments`. */
export function shortPath(path: string, maxChars: number): string {
  if (path.length <= maxChars) return path;
  const segs = path.split("/");
  let out = segs[segs.length - 1] ?? path;
  for (let i = segs.length - 2; i >= 0; i--) {
    const next = `${segs[i]}/${out}`;
    if (next.length + 2 > maxChars) break;
    out = next;
  }
  return out.length + 2 > maxChars ? `…${out.slice(-(maxChars - 1))}` : `…/${out}`;
}

// --- map: layered layout -----------------------------------------------------------------------

export const NODE_W = 200;
export const NODE_H = 64;
const GAP_X = 28;
const GAP_Y = 14;
const PAD = 16;
const HEADER = 34;
const ROW_GAP = 92;
const MAX_ROW_W = 860;

export interface PlacedNode {
  node: MapNode;
  x: number;
  y: number;
  w: number;
  h: number;
  layer: "clients" | "modules" | "data";
}
export interface PlacedFrame {
  id: string;
  label: string;
  x: number;
  y: number;
  w: number;
  h: number;
}
export interface PlacedEdge {
  edge: MapEdge;
  d: string;
}
export interface MapLayout {
  width: number;
  height: number;
  nodes: PlacedNode[];
  frames: PlacedFrame[];
  edges: PlacedEdge[];
  /** Left edge and top of each layer, for the layer captions. */
  layers: { id: PlacedNode["layer"]; y: number }[];
}

function edgePath(a: PlacedNode, b: PlacedNode): string {
  const ax = a.x + a.w / 2;
  const ay = a.y + a.h / 2;
  const bx = b.x + b.w / 2;
  const by = b.y + b.h / 2;
  const dy = by - ay;
  if (Math.abs(dy) >= NODE_H * 0.7) {
    const down = dy > 0;
    const x1 = ax;
    const y1 = down ? a.y + a.h : a.y;
    const x2 = bx;
    const y2 = down ? b.y : b.y + b.h;
    const d = Math.max(24, Math.abs(y2 - y1) / 2);
    const s = down ? 1 : -1;
    return `M${r(x1)} ${r(y1)} C${r(x1)} ${r(y1 + s * d)} ${r(x2)} ${r(y2 - s * d)} ${r(x2)} ${r(y2)}`;
  }
  const right = bx > ax;
  const x1 = right ? a.x + a.w : a.x;
  const x2 = right ? b.x : b.x + b.w;
  const y1 = ay;
  const y2 = by;
  const d = Math.max(28, Math.abs(x2 - x1) / 2);
  const s = right ? 1 : -1;
  return `M${r(x1)} ${r(y1)} C${r(x1 + s * d)} ${r(y1)} ${r(x2 - s * d)} ${r(y2)} ${r(x2)} ${r(y2)}`;
}
const r = (n: number) => Math.round(n * 10) / 10;

/**
 * Layers, top to bottom: clients, the application's modules inside their component frames, then
 * data stores and outside services. Rows of clients and data are ordered by the position of the
 * modules they connect to, so edges stay short. Pure and deterministic.
 */
export function layoutMap(map: ArchitectureMap): MapLayout {
  const by = nodeById(map);
  const placed = new Map<string, PlacedNode>();
  const frames: PlacedFrame[] = [];

  // --- middle row: components with their modules, wrapped when too wide
  const groups = moduleGroups(map);
  const boxes = groups.map((g) => {
    const n = g.modules.length;
    const w = NODE_W + PAD * 2;
    const head = g.group ? HEADER : 0;
    const h = head + PAD * 2 + n * NODE_H + Math.max(0, n - 1) * GAP_Y;
    return { g, w, h, head };
  });
  let x = 0;
  let y = 0;
  let rowH = 0;
  let midW = 0;
  const rows: { y: number; h: number }[] = [];
  for (const b of boxes) {
    if (x > 0 && x + b.w > MAX_ROW_W) {
      rows.push({ y, h: rowH });
      y += rowH + GAP_X;
      x = 0;
      rowH = 0;
    }
    if (b.g.group) frames.push({ id: b.g.group.id, label: b.g.group.label, x, y, w: b.w, h: b.h });
    b.g.modules.forEach((m, i) => {
      placed.set(m.id, {
        node: m,
        x: x + PAD,
        y: y + b.head + PAD + i * (NODE_H + GAP_Y),
        w: NODE_W,
        h: NODE_H,
        layer: "modules",
      });
    });
    x += b.w + GAP_X;
    rowH = Math.max(rowH, b.h);
    midW = Math.max(midW, x - GAP_X);
  }
  rows.push({ y, h: rowH });
  const midH = y + rowH;

  // --- top and bottom rows ordered by the centre of what they connect to
  const centreX = (id: string) => {
    const p = placed.get(id);
    return p ? p.x + p.w / 2 : null;
  };
  const bary = (n: MapNode): number => {
    const xs: number[] = [];
    for (const e of map.edges) {
      const other = e.from === n.id ? e.to : e.to === n.id ? e.from : null;
      const cx = other ? centreX(other) : null;
      if (cx !== null) xs.push(cx);
    }
    return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : midW / 2;
  };
  const clients = map.nodes.filter((n) => n.kind === "client").sort((a, b) => bary(a) - bary(b));
  const data = map.nodes
    .filter((n) => n.kind === "datastore" || n.kind === "external_service")
    .sort((a, b) => (a.kind === b.kind ? 0 : a.kind === "datastore" ? -1 : 1) || bary(a) - bary(b));
  const rowWidth = (k: number) => (k === 0 ? 0 : k * NODE_W + (k - 1) * GAP_X);
  const width = Math.max(midW, rowWidth(clients.length), rowWidth(data.length), NODE_W);

  const topH = clients.length ? NODE_H : 0;
  const midY = clients.length ? topH + ROW_GAP : 0;
  const dataY = midY + midH + (data.length ? ROW_GAP : 0);
  // shift the middle row to the centre of the widest row
  const midShift = (width - midW) / 2;
  for (const f of frames) {
    f.x += midShift;
    f.y += midY;
  }
  for (const p of placed.values()) {
    p.x += midShift;
    p.y += midY;
  }
  const place = (list: MapNode[], rowY: number, layer: PlacedNode["layer"]) => {
    const start = (width - rowWidth(list.length)) / 2;
    for (const [i, n] of list.entries()) {
      placed.set(n.id, {
        node: n,
        x: start + i * (NODE_W + GAP_X),
        y: rowY,
        w: NODE_W,
        h: NODE_H,
        layer,
      });
    }
  };
  place(clients, 0, "clients");
  place(data, dataY, "data");

  const edges: PlacedEdge[] = [];
  for (const e of map.edges) {
    const a = placed.get(e.from);
    const b = placed.get(e.to);
    if (a && b) edges.push({ edge: e, d: edgePath(a, b) });
  }
  const height = data.length ? dataY + NODE_H : midY + midH;
  void by;
  return {
    width,
    height,
    nodes: [...placed.values()],
    frames,
    edges,
    layers: [
      ...(clients.length ? [{ id: "clients" as const, y: 0 }] : []),
      { id: "modules" as const, y: midY },
      ...(data.length ? [{ id: "data" as const, y: dataY }] : []),
    ],
  };
}

// --- pan and zoom ------------------------------------------------------------------------------

export interface View {
  x: number;
  y: number;
  k: number;
}
export const MIN_ZOOM = 0.3;
export const MAX_ZOOM = 2.5;

export function clampZoom(k: number): number {
  return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, k));
}

/** Zooms by `factor` keeping the point (`cx`, `cy`) of the viewport where it is. */
export function zoomAt(v: View, factor: number, cx: number, cy: number): View {
  const k = clampZoom(v.k * factor);
  const f = k / v.k;
  return { k, x: cx - (cx - v.x) * f, y: cy - (cy - v.y) * f };
}

/** The view that shows the whole layout, centred, never magnified past 1:1. */
export function fitView(
  layout: Pick<MapLayout, "width" | "height">,
  size: { w: number; h: number },
  margin = 24,
  bottom = margin,
): View {
  const room = size.h - margin - bottom;
  const k = clampZoom(Math.min((size.w - margin * 2) / layout.width, room / layout.height, 1));
  return {
    k,
    x: (size.w - layout.width * k) / 2,
    y: margin + Math.max(0, (room - layout.height * k) / 2),
  };
}

/** The view that centres a node (when it is chosen from outside the diagram). */
export function centreOn(
  p: Pick<PlacedNode, "x" | "y" | "w" | "h">,
  v: View,
  size: { w: number; h: number },
): View {
  return {
    k: v.k,
    x: size.w / 2 - (p.x + p.w / 2) * v.k,
    y: size.h / 2 - (p.y + p.h / 2) * v.k,
  };
}

/** Ids of the edges that touch a node, to highlight them. */
export function touching(edges: readonly PlacedEdge[], id: string): Set<PlacedEdge> {
  return new Set(edges.filter((e) => e.edge.from === id || e.edge.to === id));
}
