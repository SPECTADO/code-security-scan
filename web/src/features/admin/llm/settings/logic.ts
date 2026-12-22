// Pure logic of the LLM settings page (docs/design/stage2.md § 34.11-34.14, § 34.17): what a model
// row says about its health and evaluation, the seats of an assignment, and the proposal diff.

import type {
  AgentGroup,
  AgentGroupConfig,
  ApplyAssignmentGroup,
  AssignmentProposal,
  ConnectorTestStatus,
  EvaluationReason,
  GroupProposal,
  HealthCause,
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
  | "cancel"
  | "put_back"
  | "put_back_connector";

export type EvalKind =
  | "needs_price"
  | "none"
  | "queued"
  | "queued_provider"
  | "running"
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
        kind: e.waiting_for_provider ? "queued_provider" : "queued",
        action: "cancel",
      };
    case "running":
      return { ...base, kind: "running", action: "cancel" };
    case "evaluated":
      return { ...base, kind: "evaluated", action: null };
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
