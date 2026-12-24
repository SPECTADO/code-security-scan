// The pure logic of the LLM settings page (docs/design/stage2.md § 34, ADR 0049): the state a model
// shows, the places of the assignment and the apply request.

import { describe, expect, it } from "vitest";
import type { LlmModel } from "@/api/types";
import {
  applyGroups,
  changedPlaces,
  evalView,
  healthView,
  isCompact,
  isUnpriced,
  type Plan,
  parsePrice,
  setSeat,
} from "@/features/admin/llm/settings/logic";
import { fieldReason } from "@/features/admin/scan-settings/reasons";
import { translate } from "@/i18n";

const health = (over: Record<string, unknown> = {}) => ({
  state: "healthy",
  cause: null,
  soft_failures: 0,
  reason_class: null,
  reason_http_status: null,
  reason_message: null,
  out_since: null,
  out_until: null,
  ...over,
});
const evaluation = (over: Record<string, unknown> = {}) => ({
  status: "none",
  reason: null,
  error_class: null,
  waiting_for_provider: false,
  waiting_for_scan: null,
  score: null,
  groups: [],
  run_id: null,
  ...over,
});
const model = (over: Record<string, unknown> = {}) =>
  ({
    id: "m1",
    enabled: true,
    price_input: 1_000_000,
    price_output: 2_000_000,
    health: health(),
    evaluation: evaluation(),
    ...over,
  }) as unknown as LlmModel;

describe("evaluation state of a model", () => {
  it("a model without a price waits for one, whatever the server says", () => {
    const m = model({ price_input: null });
    expect(isUnpriced(m)).toBe(true);
    expect(evalView(m)).toMatchObject({ kind: "needs_price", action: "price" });
  });
  it("offers the right action for each state", () => {
    const of = (status: string, over: Record<string, unknown> = {}) =>
      evalView(model({ evaluation: evaluation({ status, ...over }) }));
    expect(of("none")).toMatchObject({ kind: "none", action: "evaluate" });
    expect(of("queued")).toMatchObject({ kind: "queued", action: "cancel" });
    expect(of("queued", { waiting_for_provider: true }).kind).toBe("queued_provider");
    expect(of("queued", { waiting_for_scan: "Shop" })).toMatchObject({
      kind: "queued_scan",
      action: "cancel",
    });
    expect(of("running")).toMatchObject({ kind: "running", action: "cancel" });
    expect(of("running", { waiting_for_scan: "Shop" })).toMatchObject({
      kind: "paused_scan",
      action: "cancel",
    });
    expect(of("evaluated")).toMatchObject({ kind: "evaluated", action: "reevaluate" });
    expect(of("outdated")).toMatchObject({ kind: "outdated", action: "reevaluate" });
    expect(of("not_evaluated", { reason: "provider_refused", error_class: "auth" })).toMatchObject({
      kind: "not_evaluated",
      errorClass: "auth",
      action: "evaluate",
    });
  });
  it("only an evaluated, healthy model gets the compact phone line", () => {
    expect(isCompact(model({ evaluation: evaluation({ status: "evaluated", score: 80 }) }))).toBe(
      true,
    );
    expect(isCompact(model())).toBe(false);
    expect(
      isCompact(
        model({
          evaluation: evaluation({ status: "evaluated", score: 80 }),
          health: health({ state: "out_hard" }),
        }),
      ),
    ).toBe(false);
  });
});

describe("health of a model", () => {
  it("a model out because of its provider is put back through the provider", () => {
    const m = model({ health: health({ state: "out_hard", cause: "connector" }) });
    expect(healthView(m).action).toBe("put_back_connector");
    expect(
      healthView(model({ health: health({ state: "out_soft", cause: "model" }) })).action,
    ).toBe("put_back");
    expect(healthView(model()).action).toBeNull();
  });
});

describe("price input", () => {
  it("reads dollars per million tokens as micro-dollars", () => {
    expect(parsePrice("3")).toBe(3_000_000);
    expect(parsePrice("0,25")).toBe(250_000);
    expect(parsePrice(" 0.000001 ")).toBe(1);
  });
  it("refuses what is not a price", () => {
    for (const bad of ["", "-1", "abc", "1.2345678", "1e3"]) expect(parsePrice(bad)).toBeNull();
  });
});

describe("places of the assignment", () => {
  const seat = (modelId: string) => ({ modelId, reason: null });
  const plan = (...ids: (string | null)[]): Plan => [
    {
      group: "hunters",
      seats: [ids[0] ?? null, ids[1] ?? null, ids[2] ?? null].map((x) =>
        x ? seat(x) : null,
      ) as never,
      warnings: [],
      kept: false,
    },
  ];
  it("putting a model that sits elsewhere swaps the two places", () => {
    const seats = plan("a", "b", "c")[0]?.seats;
    if (!seats) throw new Error("no seats");
    const next = setSeat(seats, 0, "b");
    expect(next.map((s) => s?.modelId)).toEqual(["b", "a", "c"]);
    expect(next[0]?.reason).toBe("hand_picked");
  });
  it("emptying a place closes the gap", () => {
    const seats = plan("a", "b", "c")[0]?.seats;
    if (!seats) throw new Error("no seats");
    expect(setSeat(seats, 1, null).map((s) => s?.modelId ?? null)).toEqual(["a", "c", null]);
  });
  it("counts the changed places", () => {
    expect(changedPlaces(plan("a", "b"), plan("a", "c", "d"))).toBe(2);
    expect(changedPlaces(plan("a"), plan("a"))).toBe(0);
  });
  it("the apply request lists the groups with a primary and the backups in order", () => {
    expect(applyGroups(plan("a", null, "c"))).toEqual([
      { agent_group: "hunters", primary_model_id: "a", backup_model_ids: ["c"] },
    ]);
  });
  it("a group the proposal left out is not sent", () => {
    const kept: Plan = [{ ...(plan("a")[0] as Plan[number]), kept: true }];
    expect(applyGroups(kept)).toEqual([]);
  });
});

describe("LLM settings refusals in plain words", () => {
  // The server answers these as field reasons (docs/api/stage2.md); without own texts they fell
  // back to the generic "not valid (<reason>)".
  const reasons = [
    "connector_out",
    "in_use_as_decision_model",
    "no_decision_model",
    "not_a_decision_model",
    "decision_model_section",
    "unpriced",
    "out_of_rotation",
    "used_by_project_override",
  ];
  for (const locale of ["en", "cs"] as const) {
    it(`has its own text for each reason (${locale})`, () => {
      const t = (k: Parameters<typeof translate>[1], v?: Record<string, string | number>) =>
        translate(locale, k, v);
      for (const r of reasons) {
        expect(fieldReason(t, r)).not.toBe(translate(locale, "reasons.unknown", { reason: r }));
        expect(fieldReason(t, r)).not.toContain(r);
      }
    });
  }
});
