// Pure helpers of the scan screens (docs/design/stage2.md § 22): tolerant readers for the JSON
// blobs of a scan (`summary`, `estimate`, `findings_delta`, `config_snapshot`, phase `detail`),
// budget arithmetic, daily-cap counting and formatting. No React here.
//
// The blobs are produced by the worker (WP5) and typed `unknown` on the wire. The readers accept
// what is there and ignore the rest, so a missing or differently shaped field never breaks a
// screen; the shape the UI expects is recorded in docs/design/stage2.md § 29.1 (WP10 item).

import type {
  CoverageNode,
  PartialReason,
  PhaseStatus,
  Scan,
  ScanBudget,
  ScanKind,
  ScanKindAvailability,
  ScanListItem,
  ScanPhase,
  ScanPhaseInfo,
  ScanStatus,
  Severity,
  SubmoduleStatus,
} from "@/api/types";
import { SEVERITIES } from "@/components/viz/SeverityBar";

export type Tone = "neutral" | "outline" | "accent" | "ok" | "warn" | "error" | "info";

export function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null;
}

export function asNumber(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

export function asString(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

// --- status -----------------------------------------------------------------------------------

export const ACTIVE_STATUSES: readonly ScanStatus[] = ["queued", "running"];

export function isActive(status: ScanStatus): boolean {
  return ACTIVE_STATUSES.includes(status);
}

export const STATUS_TONE: Record<ScanStatus, Tone> = {
  queued: "neutral",
  running: "info",
  completed: "ok",
  partial: "warn",
  failed: "error",
  cancelled: "neutral",
};

/** The phases shown in the stepper: the pipeline without the bookends `queued` and `done`. */
export const STEPPER_PHASES: readonly ScanPhase[] = [
  "source",
  "sandbox",
  "prepare",
  "index",
  "analysers",
  "mapping",
  "plan",
  "hunt",
  "isotest",
  "report",
  "finalise",
  "cleanup",
];

/** Phases of the full scan that a targeted scan skips, as the quick scan does. */
export const TARGETED_SKIPPED: readonly ScanPhase[] = ["prepare", "mapping", "isotest"];

export interface StepperPhase {
  phase: ScanPhase;
  status: PhaseStatus;
  progress: { done: number; total: number } | null;
  startedAt: string | null;
  finishedAt: string | null;
}

/** `{done, total}` of a phase's `detail`, when it carries progress counters. */
export function readProgress(detail: unknown): { done: number; total: number } | null {
  const d = asRecord(detail);
  if (!d) return null;
  const done = asNumber(d.done);
  const total = asNumber(d.total);
  if (done === null || total === null || total <= 0) return null;
  return { done: Math.min(done, total), total };
}

/**
 * One entry per pipeline phase, in pipeline order. A phase the server did not list is `pending`;
 * a scan that has ended never shows a phase as still `running` (a cancelled or failed scan).
 */
export function stepperPhases(
  scan: Pick<Scan, "phases" | "status" | "phase"> & { kind?: Scan["kind"] },
): StepperPhase[] {
  const byPhase = new Map<ScanPhase, ScanPhaseInfo>(scan.phases.map((p) => [p.phase, p]));
  const ended = !isActive(scan.status);
  // A targeted scan never runs these (§ 36.9.2): while the server lists them as waiting (or not
  // at all) they are not shown. Once listed as anything else (skipped) they go to the "skipped" line.
  const own = (phase: ScanPhase) =>
    scan.kind !== "targeted" ||
    !TARGETED_SKIPPED.includes(phase) ||
    (byPhase.get(phase)?.status ?? "pending") !== "pending";
  return STEPPER_PHASES.filter(own).map((phase) => {
    const info = byPhase.get(phase);
    let status: PhaseStatus = info?.status ?? "pending";
    if (ended && status === "running") status = scan.status === "failed" ? "failed" : "skipped";
    return {
      phase,
      status,
      progress: status === "running" && info ? readProgress(info.detail) : null,
      startedAt: info?.started_at ?? null,
      finishedAt: info?.finished_at ?? null,
    };
  });
}

// --- budget -----------------------------------------------------------------------------------

export interface BudgetShare {
  /** Percent of the ceiling (0..100), each clamped so that spent + reserved never exceeds 100. */
  spentPct: number;
  reservedPct: number;
  ceilingMicros: number;
  spentMicros: number;
  reservedMicros: number;
  /** Spent and reserved together reach the ceiling. */
  exhausted: boolean;
}

export function budgetShare(b: ScanBudget): BudgetShare {
  const ceiling = Math.max(0, b.cost_ceiling_micros);
  const spent = Math.max(0, b.cost_spent_micros);
  const reserved = Math.max(0, b.cost_reserved_micros);
  if (ceiling === 0) {
    return {
      spentPct: 0,
      reservedPct: 0,
      ceilingMicros: 0,
      spentMicros: spent,
      reservedMicros: reserved,
      exhausted: spent + reserved > 0,
    };
  }
  const spentPct = Math.min(100, (spent / ceiling) * 100);
  const reservedPct = Math.min(100 - spentPct, (reserved / ceiling) * 100);
  return {
    spentPct,
    reservedPct,
    ceilingMicros: ceiling,
    spentMicros: spent,
    reservedMicros: reserved,
    exhausted: spent + reserved >= ceiling,
  };
}

/** Micro-USD as a currency string; amounts under one cent keep four decimals. */
export function formatUsd(micros: number, locale: string): string {
  const usd = micros / 1_000_000;
  const small = usd !== 0 && Math.abs(usd) < 0.01;
  return new Intl.NumberFormat(locale === "cs" ? "cs-CZ" : "en-GB", {
    style: "currency",
    currency: "USD",
    currencyDisplay: "narrowSymbol",
    minimumFractionDigits: small ? 4 : 2,
    maximumFractionDigits: small ? 4 : 2,
  }).format(usd);
}

/** Compact token count: 1 234 -> "1.2k". */
export function formatTokens(n: number, locale: string): string {
  return new Intl.NumberFormat(locale === "cs" ? "cs-CZ" : "en-GB", {
    notation: "compact",
    maximumFractionDigits: 1,
  }).format(n);
}

// --- duration and time --------------------------------------------------------------------------

export function durationMs(
  startedAt: string | null,
  finishedAt: string | null,
  now: number = Date.now(),
): number | null {
  if (!startedAt) return null;
  const start = Date.parse(startedAt);
  if (Number.isNaN(start)) return null;
  const end = finishedAt ? Date.parse(finishedAt) : now;
  if (Number.isNaN(end)) return null;
  return Math.max(0, end - start);
}

/** "1 h 05 min", "4 min 12 s", "38 s". */
export function formatDuration(ms: number): string {
  const total = Math.round(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h} h ${String(m).padStart(2, "0")} min`;
  if (m > 0) return `${m} min ${String(s).padStart(2, "0")} s`;
  return `${s} s`;
}

export function shortSha(sha: string | null): string {
  return sha ? sha.slice(0, 7) : "";
}

// --- summary, delta, estimate -------------------------------------------------------------------

export interface ScanSummary {
  new: number | null;
  fixed: number | null;
  regressions: number | null;
  protected: number | null;
  needsReview: number | null;
  /** Open findings after the scan, when the worker recorded it. */
  open: number | null;
  bySeverity: Partial<Record<Severity, number>>;
  /** The index found no entry point and fell back to the exported API (§ 8.3). */
  libraryMode: boolean;
  /** Present for a quick scan (§ 6.8). */
  quick: QuickSummary | null;
  /** Present for a tools-only scan (§ 6.9). */
  toolsOnly: ToolsOnlySummary | null;
  /** Unverified findings created, open and dismissed by the Critic (ADR 0043); null when absent. */
  unverifiedNew: number | null;
  unverifiedOpen: number | null;
  unverifiedDismissed: number | null;
  /** Connectors the circuit breaker opened (ADR 0041); how many, not which. */
  llmUnreachable: number;
}

/** What a tools-only scan did and did not look for (`summary.tools_only`, § 6.9). */
export interface ToolsOnlySummary {
  tools: { tool: string; status: string }[];
  hits: number | null;
  unverifiedCreated: number | null;
  countedCreated: number | null;
  seenExisting: number | null;
  fixedNotReopened: number | null;
  reusedVerdicts: number | null;
  knownRejected: number | null;
  hitsWithoutClass: number | null;
  overCap: number | null;
  /** Agent classes the scan does not look for; always has authz and business_logic. */
  notLookedFor: string[];
}

export function readToolsOnly(raw: unknown): ToolsOnlySummary | null {
  const r = asRecord(raw);
  if (!r) return null;
  const tools = asRecord(r.tools);
  const notLooked = Array.isArray(r.not_looked_for)
    ? r.not_looked_for.filter((x): x is string => typeof x === "string")
    : [];
  return {
    tools: tools
      ? Object.entries(tools).flatMap(([tool, status]) =>
          typeof status === "string" ? [{ tool, status }] : [],
        )
      : [],
    hits: asNumber(r.hits),
    unverifiedCreated: asNumber(r.unverified_created),
    countedCreated: asNumber(r.counted_created),
    seenExisting: asNumber(r.seen_existing),
    fixedNotReopened: asNumber(r.fixed_not_reopened),
    reusedVerdicts: asNumber(r.reused_verdicts),
    knownRejected: asNumber(r.known_rejected),
    hitsWithoutClass: asNumber(r.hits_without_class),
    overCap: asNumber(r.over_cap),
    notLookedFor: [...new Set<string>([...QUICK_NOT_LOOKED_FOR, ...notLooked])],
  };
}

/** What a quick scan did and did not look for (`summary.quick`, § 6.8). */
export interface QuickSummary {
  /** Analyser tool -> run status (`done`, `skipped`, `failed`, `timeout`). */
  tools: { tool: string; status: string }[];
  hits: number | null;
  candidates: number | null;
  mergedHits: number | null;
  hitsWithoutClass: number | null;
  overCap: number | null;
  /** Agent classes a quick scan does not look for; always has authz and business_logic. */
  notLookedFor: string[];
}

export const QUICK_NOT_LOOKED_FOR = ["authz", "business_logic"] as const;

export function readQuick(raw: unknown): QuickSummary | null {
  const r = asRecord(raw);
  if (!r) return null;
  const tools = asRecord(r.tools);
  const notLooked = Array.isArray(r.not_looked_for)
    ? r.not_looked_for.filter((x): x is string => typeof x === "string")
    : [];
  return {
    tools: tools
      ? Object.entries(tools).flatMap(([tool, status]) =>
          typeof status === "string" ? [{ tool, status }] : [],
        )
      : [],
    hits: asNumber(r.hits),
    candidates: asNumber(r.candidates),
    mergedHits: asNumber(r.merged_hits),
    hitsWithoutClass: asNumber(r.hits_without_class),
    overCap: asNumber(r.over_cap),
    // The two classes are fixed by the design; the server list can only add to them.
    notLookedFor: [...new Set<string>([...QUICK_NOT_LOOKED_FOR, ...notLooked])],
  };
}

export function readSummary(raw: unknown): ScanSummary | null {
  const r = asRecord(raw);
  if (!r) return null;
  const sev = asRecord(r.by_severity ?? r.severity);
  const bySeverity: Partial<Record<Severity, number>> = {};
  if (sev) {
    for (const s of SEVERITIES) {
      const n = asNumber(sev[s]);
      if (n !== null) bySeverity[s] = n;
    }
  }
  return {
    new: asNumber(r.new),
    fixed: asNumber(r.fixed),
    regressions: asNumber(r.regressions),
    protected: asNumber(r.protected),
    needsReview: asNumber(r.needs_review),
    open: asNumber(r.open),
    bySeverity,
    libraryMode: r.library_mode === true,
    quick: readQuick(r.quick),
    toolsOnly: readToolsOnly(r.tools_only),
    unverifiedNew: asNumber(r.unverified_new),
    unverifiedOpen: asNumber(r.unverified_open),
    unverifiedDismissed: asNumber(r.unverified_dismissed),
    llmUnreachable: Array.isArray(r.llm_unreachable_connectors)
      ? r.llm_unreachable_connectors.length
      : 0,
  };
}

export interface ScanDelta {
  new: number;
  fixed: number;
  regressions: number;
  open: number | null;
}

export function readDelta(raw: unknown): ScanDelta | null {
  const r = asRecord(raw);
  if (!r) return null;
  const n = asNumber(r.new);
  const f = asNumber(r.fixed);
  const g = asNumber(r.regressions);
  if (n === null && f === null && g === null) return null;
  return { new: n ?? 0, fixed: f ?? 0, regressions: g ?? 0, open: asNumber(r.open) };
}

export interface ScanEstimate {
  costMicros: number | null;
  units: number | null;
  tasks: number | null;
  /** Tiers expected to fit the ceiling (§ 9.5). */
  tiersFit: string[];
}

export function readEstimate(raw: unknown): ScanEstimate | null {
  const r = asRecord(raw);
  if (!r) return null;
  const tiers = Array.isArray(r.tiers_fit)
    ? // The backend writes the task tiers as whole numbers (1, 2, 3); older records had names.
      r.tiers_fit
        .filter((x): x is string | number => typeof x === "string" || Number.isFinite(x))
        .map(String)
    : [];
  const out: ScanEstimate = {
    costMicros: asNumber(r.cost_micros),
    units: asNumber(r.units),
    tasks: asNumber(r.tasks),
    tiersFit: tiers,
  };
  return out.costMicros === null && out.units === null && out.tasks === null && !tiers.length
    ? null
    : out;
}

/** Open-findings trend, oldest first, from the scans that recorded an `open` count. */
export function openTrend(scans: Pick<ScanListItem, "findings_delta" | "created_at">[]): number[] {
  return [...scans]
    .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at))
    .map((s) => readDelta(s.findings_delta)?.open)
    .filter((n): n is number => typeof n === "number");
}

// --- daily caps (D10) -------------------------------------------------------------------------

const DAY_MS = 24 * 3600 * 1000;

/**
 * How many scans of the project started in the last 24 hours with the given trigger. The server
 * counts and enforces; this is only the hint shown next to the button, so it is approximate.
 */
export function countRecent(
  scans: Pick<ScanListItem, "trigger" | "created_at">[],
  trigger: "manual" | "reverify",
  now: number = Date.now(),
): number {
  return scans.filter((s) => s.trigger === trigger && now - Date.parse(s.created_at) < DAY_MS)
    .length;
}

/** The types a person can start or schedule (`reverify` only comes from a finding). */
export type ChoosableKind = "full" | "quick" | "tools_only";
export const CHOOSABLE_KINDS: readonly ChoosableKind[] = ["full", "quick", "tools_only"];

export function isChoosableKind(k: ScanKind | string | null | undefined): k is ChoosableKind {
  return (CHOOSABLE_KINDS as readonly string[]).includes(k ?? "");
}

/** The kinds of a scan type that show a badge in lists (a full scan is the default). */
export function hasKindBadge(kind: ScanKind): boolean {
  return kind === "quick" || kind === "tools_only" || isTargetedKind(kind);
}

/** A targeted scan is a quick scan with check packs added (stage2.md section 36). */
export function isTargetedKind(kind: string): boolean {
  return kind === "targeted";
}

/** The availability entry of one scan type (`scans.availability`), when the server sent one. */
export function availabilityOf(
  list: readonly ScanKindAvailability[] | undefined,
  kind: ChoosableKind,
): ScanKindAvailability | null {
  return list?.find((a) => a.kind === kind) ?? null;
}

/**
 * Reasons that make a scan type unusable in a schedule. The others (daily cap, a scan running now,
 * a reader) describe the moment, not the type: a schedule is checked when it fires.
 */
export function blocksSchedule(a: ScanKindAvailability | null): boolean {
  return (
    a !== null && !a.available && (a.reason === "no_connector" || a.reason === "no_usable_models")
  );
}

/** The first type that can be started, preferring the given one; `full` when nothing is known. */
export function firstAvailable(
  list: readonly ScanKindAvailability[] | undefined,
  preferred: ChoosableKind,
): ChoosableKind {
  if (!list) return preferred;
  if (availabilityOf(list, preferred)?.available !== false) return preferred;
  return CHOOSABLE_KINDS.find((k) => availabilityOf(list, k)?.available) ?? preferred;
}

// --- partial and not-scanned labels ---------------------------------------------------------------

export const PARTIAL_REASON_KEYS: Record<PartialReason, string> = {
  budget_exhausted: "scans.partial.budget_exhausted",
  token_limit: "scans.partial.token_limit",
  time_limit: "scans.partial.time_limit",
  tasks_failed: "scans.partial.tasks_failed",
  llm_unreachable: "scans.partial.llm_unreachable",
  llm_refused: "scans.partial.llm_refused",
};

/** A submodule with this status was not scanned (D12); `fetched` ones were. */
export function submoduleNotScanned(status: SubmoduleStatus): boolean {
  return status !== "fetched";
}

/** Read the `{label: value}` pairs of an unknown JSON value as display rows (any depth, text). */
export interface KvRow {
  path: string;
  value: string;
}

export function flattenJson(value: unknown, prefix = "", depth = 0, out: KvRow[] = []): KvRow[] {
  if (out.length >= 200) return out;
  if (Array.isArray(value)) {
    if (value.length === 0) {
      if (prefix) out.push({ path: prefix, value: "[]" });
    } else if (value.every((v) => v === null || typeof v !== "object")) {
      out.push({ path: prefix, value: value.map((v) => String(v)).join(", ") });
    } else {
      value.forEach((v, i) => {
        flattenJson(v, `${prefix}[${i}]`, depth + 1, out);
      });
    }
    return out;
  }
  const rec = asRecord(value);
  if (rec) {
    if (depth >= 6) {
      out.push({ path: prefix, value: "{…}" });
      return out;
    }
    for (const [k, v] of Object.entries(rec)) {
      flattenJson(v, prefix ? `${prefix}.${k}` : k, depth + 1, out);
    }
    return out;
  }
  if (prefix) out.push({ path: prefix, value: value === null ? "—" : String(value) });
  return out;
}

// --- coverage tree ---------------------------------------------------------------------------

/** Breadcrumb segments of a path prefix: `a/b/c` -> [{label: "a", path: "a"}, {"b", "a/b"}, ...]. */
export function crumbs(prefix: string): { label: string; path: string }[] {
  const parts = prefix.split("/").filter(Boolean);
  return parts.map((label, i) => ({ label, path: parts.slice(0, i + 1).join("/") }));
}

/** The file part of a unit path (`path#qualified_name`). */
export function unitFile(path: string): string {
  const i = path.indexOf("#");
  return i < 0 ? path : path.slice(0, i);
}

/** The label shown for a node: its last path segment, or the qualified name of a unit. */
export function nodeLabel(node: CoverageNode, prefix: string): string {
  if (node.kind === "unit") {
    const i = node.path.indexOf("#");
    return i < 0 ? node.path : node.path.slice(i + 1);
  }
  const rel =
    prefix && node.path.startsWith(`${prefix}/`) ? node.path.slice(prefix.length + 1) : node.path;
  return rel || node.path;
}

/**
 * A scan the system started by itself (ADR 0045: the automatic first scan of a ready project),
 * not a person and not a schedule. The list marks it so nobody looks for who pressed the button.
 */
export function startedBySystem(scan: Pick<ScanListItem, "trigger" | "requested_by">): boolean {
  return scan.trigger === "auto" && scan.requested_by === null;
}
