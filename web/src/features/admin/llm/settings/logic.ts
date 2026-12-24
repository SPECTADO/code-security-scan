// Pure logic of the LLM settings page (docs/design/stage2.md § 34.11-34.14, § 34.17): what a model
// row says about its health and evaluation, the seats of an assignment, and the proposal diff.

import { isApiError } from "@/api/errors";
import type {
  AgentGroup,
  AgentGroupConfig,
  ApplyAssignmentGroup,
  AssignmentPlace,
  AssignmentProposal,
  AssignmentRemoval,
  ConnectorTestStatus,
  EvaluationReason,
  GroupProposal,
  HealthCause,
  LlmConnector,
  LlmErrorClass,
  LlmModel,
  ProposalWarning,
  SeatReason,
} from "@/api/types";
import { GROUP_ORDER, GROUPS_NEEDING_TOOLS } from "../logic";

/** The groups of the assignment section; `decision` has its own section (§ 34.14). */
export const SEAT_GROUPS: readonly AgentGroup[] = GROUP_ORDER.filter((g) => g !== "decision");

export const TEST_TONE: Record<ConnectorTestStatus, "neutral" | "ok" | "error"> = {
  untested: "neutral",
  ok: "ok",
  failed: "error",
};

// --- model rows ----------------------------------------------------------------------------------

export type ModelAction =
  | "price"
  | "evaluate"
  | "reevaluate"
  | "evaluate_deep"
  | "cancel"
  | "put_back"
  | "put_back_connector";

export type EvalKind =
  | "needs_price"
  | "none"
  | "queued"
  | "queued_provider"
  | "queued_scan"
  | "running"
  | "paused_scan"
  | "evaluated"
  | "not_evaluated"
  | "outdated";

export interface EvalView {
  kind: EvalKind;
  reason: EvaluationReason | null;
  errorClass: LlmErrorClass | null;
  /** The one button of the state, if any. */
  action: ModelAction | null;
}

export const isUnpriced = (m: Pick<LlmModel, "price_input" | "price_output">): boolean =>
  m.price_input === null || m.price_output === null;

/** What the evaluation column says; an unpriced model that was never evaluated asks for a price. */
export function evalView(m: LlmModel): EvalView {
  const e = m.evaluation;
  const base = { reason: null, errorClass: null };
  if ((e.status === "none" || e.status === "waiting_for_price") && isUnpriced(m))
    return { ...base, kind: "needs_price", action: "price" };
  switch (e.status) {
    case "waiting_for_price":
      return { ...base, kind: "needs_price", action: "price" };
    case "none":
      return { ...base, kind: "none", action: "evaluate" };
    case "queued":
      return {
        ...base,
        kind: e.waiting_for_provider
          ? "queued_provider"
          : e.waiting_for_scan !== null
            ? "queued_scan"
            : "queued",
        action: "cancel",
      };
    case "running":
      return {
        ...base,
        kind: e.waiting_for_scan !== null ? "paused_scan" : "running",
        action: "cancel",
      };
    case "evaluated":
      return { ...base, kind: "evaluated", action: "reevaluate" };
    case "not_evaluated":
      return {
        kind: "not_evaluated",
        reason: e.reason,
        errorClass: e.error_class,
        action: "evaluate",
      };
    case "outdated":
      return { ...base, kind: "outdated", action: "reevaluate" };
  }
}

/** The thorough evaluation can be started: a chat model with a price, enabled and idle (§ 38). */
export const canEvaluateDeep = (m: LlmModel): boolean =>
  m.enabled &&
  !isUnpriced(m) &&
  m.decision_source === null &&
  m.evaluation.status !== "queued" &&
  m.evaluation.status !== "running";

/** Colour of a thorough score (0-100). */
export const scoreBand = (score: number): "good" | "fair" | "poor" =>
  score >= 75 ? "good" : score >= 50 ? "fair" : "poor";

export interface HealthView {
  kind: "healthy" | "out_soft" | "out_hard" | "trial";
  cause: HealthCause | null;
  reasonClass: LlmErrorClass | null;
  failures: number;
  httpStatus: number | null;
  until: string | null;
  message: string | null;
  action: "put_back" | "put_back_connector" | null;
}

export function healthView(m: Pick<LlmModel, "health">): HealthView {
  const h = m.health;
  return {
    kind: h.state,
    cause: h.cause,
    reasonClass: h.reason_class,
    failures: h.soft_failures,
    httpStatus: h.reason_http_status,
    until: h.out_until,
    message: h.reason_message,
    action:
      h.state === "healthy" ? null : h.cause === "connector" ? "put_back_connector" : "put_back",
  };
}

/** Out of rotation (for a time or after a refusal) or being tried again. */
export const isOut = (m: Pick<LlmModel, "health">): boolean => m.health.state !== "healthy";

/** A phone shows these as one compact line: evaluated, in rotation, nothing to do. */
export const isCompact = (m: LlmModel): boolean =>
  m.evaluation.status === "evaluated" && !isOut(m) && m.enabled;

/** Models in the order of the list: enabled first, by score, then by name. */
export function sortModels(models: readonly LlmModel[]): LlmModel[] {
  const rank = (m: LlmModel) => (m.enabled ? 0 : 1);
  return [...models].sort(
    (a, b) =>
      rank(a) - rank(b) ||
      (b.evaluation.score ?? -1) - (a.evaluation.score ?? -1) ||
      a.model_name.localeCompare(b.model_name),
  );
}

export function formatContext(tokens: number): string {
  if (tokens >= 1_000_000) return `${Math.round((tokens / 1_000_000) * 10) / 10}M`;
  return `${Math.round(tokens / 1000)}k`;
}

export const lowerFirst = (s: string): string => s.charAt(0).toLowerCase() + s.slice(1);

/** Prices are micro-USD per million tokens. */
export function priceText(
  m: Pick<LlmModel, "price_input" | "price_output">,
  usd: (micros: number) => string,
  free: string,
): string | null {
  if (m.price_input === null || m.price_output === null) return null;
  if (m.price_input === 0 && m.price_output === 0) return free;
  return `${usd(m.price_input)} / ${usd(m.price_output)}`;
}

/** A price field -> micro-USD; `null` when empty or not a non-negative amount. */
export function parsePrice(text: string): number | null {
  const s = text.trim().replace(",", ".");
  if (!/^\d{1,9}(?:\.\d{1,6})?$/.test(s)) return null;
  const [whole = "0", frac = ""] = s.split(".");
  return Number(whole) * 1_000_000 + Number(frac.padEnd(6, "0"));
}

/** The decision models: recognised by the connector or the catalogue, or marked by hand. */
export const decisionModels = (models: readonly LlmModel[]): LlmModel[] =>
  models.filter((m) => m.decision_source !== null);

// --- assignment ----------------------------------------------------------------------------------

export interface Seat {
  modelId: string;
  /** Headline reason of a proposed seat; `null` for the confirmed assignment. */
  reason: SeatReason | null;
}

/** Primary, backup 1, backup 2. `null` is an empty place. */
export type Seats = readonly [Seat | null, Seat | null, Seat | null];

export interface GroupSeats {
  group: AgentGroup;
  seats: Seats;
  warnings: readonly ProposalWarning[];
  /** The proposal has no model for this group; the confirmed seats are shown instead. */
  kept: boolean;
}

export type Plan = readonly GroupSeats[];

const EMPTY: Seats = [null, null, null];

function toSeats(list: readonly (Seat | undefined)[]): Seats {
  return [list[0] ?? null, list[1] ?? null, list[2] ?? null];
}

export function planFromConfigs(configs: readonly AgentGroupConfig[]): Plan {
  return SEAT_GROUPS.map((group) => {
    const c = configs.find((x) => x.agent_group === group);
    const chain = c ? [c.primary, ...c.backups] : [];
    return {
      group,
      seats: toSeats(chain.map((r) => ({ modelId: r.id, reason: null }))),
      warnings: [],
      kept: false,
    };
  });
}

function seatsOfProposal(g: GroupProposal): Seats {
  return toSeats(
    [g.primary, ...g.backups].map((s) =>
      s ? { modelId: s.model.id, reason: s.headline } : undefined,
    ),
  );
}

/** The proposal as a plan; a group the proposal left out keeps the confirmed seats. */
export function planFromProposal(p: AssignmentProposal, current: Plan): Plan {
  return SEAT_GROUPS.map((group) => {
    const g = p.groups.find((x) => x.agent_group === group);
    if (!g?.primary)
      return {
        group,
        seats: current.find((x) => x.group === group)?.seats ?? EMPTY,
        warnings: g?.warnings ?? [],
        kept: true,
      };
    return { group, seats: seatsOfProposal(g), warnings: g.warnings, kept: false };
  });
}

export const seatIds = (seats: Seats): (string | null)[] => seats.map((s) => s?.modelId ?? null);

/** Places whose model differs between two plans. */
export function changedPlaces(from: Plan, to: Plan): number {
  let n = 0;
  for (const g of to) {
    const was = from.find((x) => x.group === g.group);
    g.seats.forEach((s, i) => {
      if ((s?.modelId ?? null) !== (was?.seats[i]?.modelId ?? null)) n++;
    });
  }
  return n;
}

/**
 * Sets one place and closes the gaps (a chain has no hole): clearing backup 1 moves backup 2 up;
 * picking a model that already sits elsewhere in the group swaps the two places.
 */
export function setSeat(seats: Seats, index: number, modelId: string | null): Seats {
  const list: (Seat | null)[] = [...seats];
  if (modelId !== null) {
    const was = list.findIndex((s) => s?.modelId === modelId);
    if (was >= 0 && was !== index) list[was] = list[index] ?? null;
  }
  list[index] = modelId === null ? null : { modelId, reason: "hand_picked" };
  return toSeats(list.filter((s): s is Seat => s !== null));
}

/**
 * Moves the model at place `from` to place `to` inside one group (drag and drop, or the move
 * buttons). Onto a filled place the two models swap. Onto an empty place the model goes to the end
 * of the chain and the others close the gap, so the primary place is never empty: moving the
 * primary there promotes backup 1. Returns `null` when nothing would change (same place, empty
 * source, a chain that already has that order, or a primary without backups).
 */
export function moveSeat(seats: Seats, from: number, to: number): Seats | null {
  const moved = seats[from];
  if (from === to || !moved || to < 0 || to > 2) return null;
  const hand = (s: Seat): Seat => ({ modelId: s.modelId, reason: "hand_picked" });
  const target = seats[to];
  let next: Seats;
  if (target) {
    const list: (Seat | null)[] = [...seats];
    list[from] = hand(target);
    list[to] = hand(moved);
    next = toSeats(list.filter((s): s is Seat => s !== null));
  } else {
    const rest = seats.filter((s, i): s is Seat => s !== null && i !== from);
    next = toSeats([...rest, hand(moved)]);
  }
  if (!next[0]) return null;
  const same = next.every((s, i) => (s?.modelId ?? null) === (seats[i]?.modelId ?? null));
  return same ? null : next;
}

/** The apply request of a reviewed proposal: every group the proposal filled (§ 34.13). */
export function applyGroups(plan: Plan): ApplyAssignmentGroup[] {
  return plan
    .filter((g) => !g.kept && g.seats[0] !== null)
    .map((g) => ({
      agent_group: g.group,
      primary_model_id: g.seats[0]?.modelId ?? "",
      backup_model_ids: [g.seats[1]?.modelId, g.seats[2]?.modelId].filter(
        (x): x is string => x !== undefined,
      ),
    }));
}

/** Models a place can take: enabled, priced, not a decision engine, with tools where needed. */
export function seatCandidates(group: AgentGroup, models: readonly LlmModel[]): LlmModel[] {
  return sortModels(models).filter(
    (m) =>
      m.enabled &&
      !isUnpriced(m) &&
      m.tier !== "decision" &&
      (!GROUPS_NEEDING_TOOLS.has(group) || m.supports_tools),
  );
}

/** Only a `ready` proposal of the new ranking can be reviewed and applied. */
export const reviewable = (p: AssignmentProposal | null): p is AssignmentProposal =>
  p !== null && p.status === "ready" && !p.legacy;

// --- the tabbed page: providers, filters, removed places (§ 34.29) --------------------------------

/** The label a provider box carries; `ok` has none. */
export type ProviderStatus =
  | "ok"
  | "recovered"
  | "out_credit"
  | "out_auth"
  | "out_other"
  | "out_temporary"
  | "trial"
  | "test_failed"
  | "disabled";

/** A failed connection test the administrator has not accepted yet (§ 34.29.7). */
export const testFailedOpen = (
  c: Pick<LlmConnector, "last_test_status" | "last_tested_at" | "failure_cleared_at">,
): boolean =>
  c.last_test_status === "failed" &&
  !(
    c.failure_cleared_at !== null &&
    c.last_tested_at !== null &&
    Date.parse(c.last_tested_at) <= Date.parse(c.failure_cleared_at)
  );

export function providerStatus(c: LlmConnector): ProviderStatus {
  if (!c.enabled) return "disabled";
  const h = c.health;
  if (h.state === "out_hard") {
    if (h.reason_class === "insufficient_credit") return "out_credit";
    if (h.reason_class === "auth") return "out_auth";
    return "out_other";
  }
  if (h.state === "out_soft") return "out_temporary";
  if (h.state === "trial") return "trial";
  if (c.last_failure) return "recovered";
  if (testFailedOpen(c)) return "test_failed";
  return "ok";
}

/** Out of rotation right now (for good, for a time, or on a trial call): what the tab badge counts.
 * A recovered provider's "Had an error" label and a failed test are not counted. */
export const providerOutNow = (c: Pick<LlmConnector, "enabled" | "health">): boolean =>
  c.enabled && c.health.state !== "healthy";

/** Which method "Reset error" calls: out of rotation -> put back, else only the label goes. */
export const resetMethod = (c: LlmConnector): "put_back" | "clear_failure" | null => {
  const s = providerStatus(c);
  if (s === "ok" || s === "disabled") return null;
  return s === "recovered" || s === "test_failed" ? "clear_failure" : "put_back";
};

export type ModelBucket = "ready" | "out" | "unevaluated";

/** Exclusive buckets for the filter chips: out of rotation first, then not evaluated, else ready. */
export function modelBucket(m: LlmModel): ModelBucket {
  if (isOut(m) || !m.enabled) return "out";
  const s = m.evaluation.status;
  return s === "evaluated" || s === "outdated" ? "ready" : "unevaluated";
}

export type ModelFilter = "all" | ModelBucket;
export const MODEL_FILTERS: readonly ModelFilter[] = ["all", "ready", "out", "unevaluated"];

export function bucketCounts(models: readonly LlmModel[]): Record<ModelFilter, number> {
  const c: Record<ModelFilter, number> = { all: models.length, ready: 0, out: 0, unevaluated: 0 };
  for (const m of models) c[modelBucket(m)] += 1;
  return c;
}

/** A model that is out only because its provider is: the row stays short and links to the provider. */
export const outByProvider = (m: Pick<LlmModel, "health">): boolean =>
  m.health.state !== "healthy" && m.health.cause === "connector";

/** Where a model sits in the confirmed assignment: group, place (0-2) or the ensemble. */
export interface AffectedSlot {
  group: AgentGroup;
  /** 0 = primary, 1 = backup 1, 2 = backup 2, "ensemble" = ensemble member. */
  seat: 0 | 1 | 2 | "ensemble";
  modelName: string;
}

/** The places of the global assignment held by the models `match` picks. */
export function slotsHeldBy(
  configs: readonly AgentGroupConfig[],
  match: (ref: { id: string; connector_id: string }) => boolean,
): AffectedSlot[] {
  const out: AffectedSlot[] = [];
  for (const group of SEAT_GROUPS) {
    const c = configs.find((x) => x.agent_group === group);
    if (!c) continue;
    [c.primary, ...c.backups].forEach((ref, i) => {
      if (match(ref))
        out.push({ group, seat: Math.min(i, 2) as 0 | 1 | 2, modelName: ref.model_name });
    });
    for (const ref of c.ensemble_models)
      if (match(ref)) out.push({ group, seat: "ensemble", modelName: ref.model_name });
  }
  return out;
}

/** The places held by the models of one provider. */
export const affectedSlots = (connectorId: string, configs: readonly AgentGroupConfig[]) =>
  slotsHeldBy(configs, (r) => r.connector_id === connectorId);

/** A model that sits in a place but is out for a time (the backup takes over meanwhile). */
export const isTemporarilyOut = (m: Pick<LlmModel, "health">): boolean =>
  m.health.state === "out_soft" || m.health.state === "trial";

const PLACE_INDEX: Record<AssignmentPlace, number> = {
  primary: 0,
  backup_1: 1,
  backup_2: 2,
  ensemble: -1,
};

export interface RemovalsOfGroup {
  /** Per place of the chain (primary, backup 1, backup 2): the removal that explains it if empty. */
  bySeat: readonly [AssignmentRemoval | null, AssignmentRemoval | null, AssignmentRemoval | null];
  /** Removals of ensemble members, and of chain places there is no empty place for. */
  rest: readonly AssignmentRemoval[];
}

/**
 * Sorts the open removals of one group onto its empty places. The remaining models moved up, so a
 * removed place is explained by an empty place at the end: one that keeps its own number gets
 * that removal, the others fill the remaining empty places in order.
 */
export function removalsOfGroup(
  removals: readonly AssignmentRemoval[],
  group: AgentGroup,
  filled: number,
): RemovalsOfGroup {
  const mine = removals.filter((r) => r.agent_group === group);
  const chain = mine
    .filter((r) => r.place !== "ensemble")
    .sort((a, b) => PLACE_INDEX[a.place] - PLACE_INDEX[b.place]);
  const slots: (AssignmentRemoval | null)[] = [null, null, null];
  const left: AssignmentRemoval[] = [];
  for (const r of chain) {
    const i = PLACE_INDEX[r.place];
    if (i >= filled && slots[i] === null) slots[i] = r;
    else left.push(r);
  }
  const rest: AssignmentRemoval[] = [];
  for (const r of left) {
    const i = slots.findIndex((s, k) => k >= filled && s === null);
    if (i >= 0) slots[i] = r;
    else rest.push(r);
  }
  rest.push(...mine.filter((r) => r.place === "ensemble"));
  return { bySeat: [slots[0] ?? null, slots[1] ?? null, slots[2] ?? null], rest };
}

/** The open removal of the decision model, if any (it is shown under the decision model). */
export const decisionRemoval = (removals: readonly AssignmentRemoval[]): AssignmentRemoval | null =>
  removals.find((r) => r.agent_group === "decision") ?? null;

/** Groups with an empty primary, an open removal or a model that is out. */
export function groupsNeedingAttention(
  configs: readonly AgentGroupConfig[],
  removals: readonly AssignmentRemoval[],
  models: readonly LlmModel[],
): number {
  const byId = new Map(models.map((m) => [m.id, m]));
  const bad = new Set<AgentGroup>(
    removals.map((r) => r.agent_group).filter((g) => SEAT_GROUPS.includes(g)),
  );
  for (const c of configs) {
    if (!SEAT_GROUPS.includes(c.agent_group)) continue;
    for (const ref of [c.primary, ...c.backups]) {
      const m = byId.get(ref.id);
      if (!m || isOut(m)) bad.add(c.agent_group);
    }
  }
  for (const g of SEAT_GROUPS) if (!configs.some((c) => c.agent_group === g)) bad.add(g);
  return bad.size;
}

/** Delete refused: a project's own configuration still uses a model of it (§ 34.29.4). */
export const isProjectOverrideConflict = (e: unknown): boolean =>
  isApiError(e) && e.code === "conflict" && e.fieldReason("id") === "used_by_project_override";
