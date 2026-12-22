// Pure helpers of the findings screens (docs/design/stage2.md § 15, § 22): the three list tabs,
// filters kept in the URL, the effective-severity presentation (protected reduction, override) and
// the matching of exploit-path steps to evidence excerpts. No React here.

import type {
  AgentClass,
  Finding,
  FindingEvent,
  FindingEvidence,
  FindingListItem,
  FindingListQuery,
  FindingOutcome,
  FindingSort,
  FindingState,
  PathStep,
  Severity,
  SeveritySource,
  VerificationLevel,
} from "@/api/types";
import {
  AGENT_CLASS_VALUES,
  FINDING_SORT_VALUES,
  SEVERITY_VALUES,
  VERIFICATION_LEVEL_VALUES,
} from "@/api/types";

/** `unverified`: findings only the analysers reported (ADR 0043); kept out of the main counts. */
export type FindingTab = "open" | "protected" | "unverified" | "closed";
export const FINDING_TABS: readonly FindingTab[] = ["open", "protected", "unverified", "closed"];

const OPEN_STATES: FindingState[] = ["new", "confirmed"];
const CLOSED_STATES: FindingState[] = ["fixed", "false_positive", "accepted_risk"];

/** States a user can pick inside a tab (the tab fixes the rest). */
export const TAB_STATES: Record<FindingTab, FindingState[]> = {
  open: OPEN_STATES,
  protected: OPEN_STATES,
  unverified: OPEN_STATES,
  closed: CLOSED_STATES,
};

export interface FindingFilters {
  tab: FindingTab;
  severities: Severity[];
  classes: AgentClass[];
  levels: VerificationLevel[];
  states: FindingState[];
  assigneeId: string;
  regression: boolean;
  reviewDue: boolean;
  changedSinceDecision: boolean;
  path: string;
  q: string;
  sort: FindingSort;
  page: number;
}

export const EMPTY_FILTERS: FindingFilters = {
  tab: "open",
  severities: [],
  classes: [],
  levels: [],
  states: [],
  assigneeId: "",
  regression: false,
  reviewDue: false,
  changedSinceDecision: false,
  path: "",
  q: "",
  sort: "severity",
  page: 1,
};

export const PER_PAGE = 25;

function pickList<T extends string>(raw: string | null, allowed: readonly T[]): T[] {
  if (!raw) return [];
  const set = new Set<string>(allowed);
  return [...new Set(raw.split(",").filter((x) => set.has(x)))] as T[];
}

export function filtersFromParams(p: URLSearchParams): FindingFilters {
  const tab = p.get("tab");
  const sort = p.get("sort");
  const tabValue: FindingTab = FINDING_TABS.includes(tab as FindingTab)
    ? (tab as FindingTab)
    : "open";
  return {
    tab: tabValue,
    severities: pickList(p.get("sev"), SEVERITY_VALUES),
    classes: pickList(p.get("class"), AGENT_CLASS_VALUES),
    levels: pickList(p.get("level"), VERIFICATION_LEVEL_VALUES),
    states: pickList(p.get("state"), TAB_STATES[tabValue]),
    assigneeId: p.get("assignee") ?? "",
    regression: p.get("regression") === "1",
    reviewDue: p.get("review_due") === "1",
    changedSinceDecision: p.get("changed") === "1",
    path: p.get("path") ?? "",
    q: p.get("q") ?? "",
    sort: FINDING_SORT_VALUES.includes(sort as FindingSort) ? (sort as FindingSort) : "severity",
    page: Math.max(1, Number(p.get("page") ?? "1") || 1),
  };
}

/** Only non-default values are written, so a clean URL means "no filter". */
export function filtersToParams(f: FindingFilters): URLSearchParams {
  const p = new URLSearchParams();
  if (f.tab !== "open") p.set("tab", f.tab);
  if (f.severities.length) p.set("sev", f.severities.join(","));
  if (f.classes.length) p.set("class", f.classes.join(","));
  if (f.levels.length) p.set("level", f.levels.join(","));
  if (f.states.length) p.set("state", f.states.join(","));
  if (f.assigneeId) p.set("assignee", f.assigneeId);
  if (f.regression) p.set("regression", "1");
  if (f.reviewDue) p.set("review_due", "1");
  if (f.changedSinceDecision) p.set("changed", "1");
  if (f.path.trim()) p.set("path", f.path.trim());
  if (f.q.trim()) p.set("q", f.q.trim());
  if (f.sort !== "severity") p.set("sort", f.sort);
  if (f.page > 1) p.set("page", String(f.page));
  return p;
}

/** True when any filter other than the tab is set. */
export function hasActiveFilters(f: FindingFilters): boolean {
  return (
    f.severities.length > 0 ||
    f.classes.length > 0 ||
    f.levels.length > 0 ||
    f.states.length > 0 ||
    f.assigneeId !== "" ||
    f.regression ||
    f.reviewDue ||
    f.changedSinceDecision ||
    f.path.trim() !== "" ||
    f.q.trim() !== ""
  );
}

/**
 * The `findings.list` query of the filters; the tab decides states, outcomes and scope. The open
 * tab lists the counted findings (verified ones, plus unverified secrets and dependencies); the
 * unverified tab lists every unverified one; the closed tab also shows dismissed unverified ones.
 */
export function buildQuery(
  projectId: string,
  f: FindingFilters,
  paging?: { page: number; perPage: number },
): FindingListQuery {
  const { page, perPage } = paging ?? { page: f.page, perPage: PER_PAGE };
  const outcomes: FindingOutcome[] | undefined =
    f.tab === "open"
      ? ["exploitable", "needs_review", "unverified"]
      : f.tab === "protected"
        ? ["protected"]
        : undefined;
  const q: FindingListQuery = {
    project_id: projectId,
    states: f.states.length ? f.states : TAB_STATES[f.tab],
    sort: f.sort,
    page,
    per_page: perPage,
  };
  if (outcomes) q.outcomes = outcomes;
  if (f.tab === "unverified") q.scope = "unverified";
  else if (f.tab === "closed") q.scope = "all";
  if (f.severities.length) q.severities = f.severities;
  if (f.levels.length) q.levels = f.levels;
  if (f.classes.length) q.classes = f.classes;
  if (f.regression) q.regression = true;
  if (f.assigneeId) q.assignee_id = f.assigneeId;
  if (f.changedSinceDecision) q.changed_since_decision = true;
  if (f.reviewDue) q.review_due = true;
  if (f.path.trim()) q.path_prefix = f.path.trim();
  if (f.q.trim()) q.q = f.q.trim();
  return q;
}

// --- severity presentation -------------------------------------------------------------------

export const SEVERITY_ORDER: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

/** Protected findings lose two levels, never below `low` (info stays info), ADR 0038 D11. */
export function protectedSeverity(computed: Severity): Severity {
  if (computed === "info") return "info";
  const i = SEVERITY_ORDER.indexOf(computed);
  return SEVERITY_ORDER[Math.max(1, i - 2)] ?? "low";
}

export interface SeverityView {
  severity: Severity;
  /** `tool`: the severity is an analyser's estimate, not the fixed rule's (ADR 0043). */
  source: SeveritySource;
  /** Set when the shown severity differs from the computed one and why. */
  original: Severity | null;
  reason: "protected" | "override" | null;
}

export function severityView(
  f: Pick<FindingListItem, "severity" | "computed_severity" | "outcome" | "override_active"> & {
    severity_source?: SeveritySource;
  },
): SeverityView {
  const source = f.severity_source ?? "rule";
  if (f.override_active && f.severity !== f.computed_severity) {
    return { source, severity: f.severity, original: f.computed_severity, reason: "override" };
  }
  if (f.outcome === "protected" && f.severity !== f.computed_severity) {
    return { source, severity: f.severity, original: f.computed_severity, reason: "protected" };
  }
  return {
    source,
    severity: f.severity,
    original: null,
    reason: f.override_active ? "override" : null,
  };
}

// --- state and actions ---------------------------------------------------------------------------

export const isOpenState = (s: FindingState) => s === "new" || s === "confirmed";

export interface FindingActions {
  confirm: boolean;
  falsePositive: boolean;
  acceptRisk: boolean;
  reopen: boolean;
  resolveReview: boolean;
  reverify: boolean;
  proposeSeverity: boolean;
  assign: boolean;
  comment: boolean;
  changeRequest: boolean;
  decideSeverity: boolean;
}

/**
 * What the UI offers. Only a convenience: the API checks every action (`findings.*` are
 * resolver or admin methods; a reader gets none of these).
 */
export function actionsFor(
  f: Pick<Finding, "state" | "outcome" | "pending_override">,
  access: "reader" | "resolver" | "admin",
): FindingActions {
  const can = access !== "reader";
  const open = isOpenState(f.state);
  return {
    confirm: can && f.state === "new" && f.outcome !== "needs_review",
    falsePositive: can && open && f.outcome !== "needs_review",
    acceptRisk: can && open,
    reopen: can && (f.state === "false_positive" || f.state === "accepted_risk"),
    resolveReview: can && open && f.outcome === "needs_review",
    reverify: can && open,
    // The API refuses a severity change on an unverified finding (conflict): not offered.
    proposeSeverity: can && open && f.pending_override === null && f.outcome !== "unverified",
    assign: can && open,
    comment: can,
    changeRequest: can,
    decideSeverity: access === "admin" && f.pending_override !== null,
  };
}

// --- exploit path evidence ---------------------------------------------------------------------------

/** The evidence excerpt that contains a step's line (file match, then line within the range). */
export function evidenceForStep(
  step: Pick<PathStep, "file" | "line">,
  evidence: FindingEvidence[],
): FindingEvidence | null {
  const sameFile = evidence.filter((e) => e.file_path === step.file && e.excerpt);
  if (sameFile.length === 0) return null;
  if (step.line !== null) {
    const hit = sameFile.find(
      (e) =>
        e.start_line !== null &&
        e.end_line !== null &&
        step.line !== null &&
        e.start_line <= step.line &&
        step.line <= e.end_line,
    );
    if (hit) return hit;
  }
  return sameFile[0] ?? null;
}

// --- history ----------------------------------------------------------------------------------

/** Short plain-text detail of a history event from the keys the engine records. */
export function eventDetail(e: Pick<FindingEvent, "data">): string {
  const d = e.data;
  if (d === null || typeof d !== "object" || Array.isArray(d)) return "";
  const r = d as Record<string, unknown>;
  const s = (k: string) => (typeof r[k] === "string" ? (r[k] as string) : null);
  const from = s("from");
  const to = s("to");
  const parts: string[] = [];
  if (from && to) parts.push(`${from} → ${to}`);
  else if (to) parts.push(to);
  const sev = s("severity");
  if (sev && !to) parts.push(sev);
  const reason = s("reason") ?? s("note");
  if (reason) parts.push(reason);
  return parts.join(" · ");
}
