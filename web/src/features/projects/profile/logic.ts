// Pure logic of the project profile tab (docs/design/stage2.md § 31): grouping and ordering of
// what was detected, the pan/zoom maths of the architecture map (its model and layout are in
// mapModel.ts), the state
// of the model layer and the cost against the ceiling. Repository text (paths, package names,
// routes) and model output are untrusted: this file only measures and orders them, it never
// interprets them.

import type {
  ArchitectureMap,
  FocusArea,
  LanguageStat,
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

// --- map: routes ------------------------------------------------------------------------------
// The grouping, edges and layout of the map live in `mapModel.ts`.

export function routesOf(map: ArchitectureMap, id: string): MapRoute[] {
  return map.routes.filter((r) => r.node === id);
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
  layout: { width: number; height: number },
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
  p: { x: number; y: number; w: number; h: number },
  v: View,
  size: { w: number; h: number },
): View {
  return {
    k: v.k,
    x: size.w / 2 - (p.x + p.w / 2) * v.k,
    y: size.h / 2 - (p.y + p.h / 2) * v.k,
  };
}
