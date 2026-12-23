// The tabbed LLM settings page (docs/design/stage2.md § 34.29, ADR 0057): provider labels and the
// tab badge, "Reset error", the filters, short rows of out models, where a removal shows in the
// assignment, and the words of the removal reasons in both languages.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/errors";
import type {
  AgentGroupConfig,
  AssignmentPlace,
  AssignmentRemoval,
  LlmConnector,
  LlmModel,
  RemovalReason,
} from "@/api/types";
import {
  affectedSlots,
  bucketCounts,
  decisionRemoval,
  groupsNeedingAttention,
  isProjectOverrideConflict,
  modelBucket,
  outByProvider,
  providerOutNow,
  providerStatus,
  removalsOfGroup,
  resetMethod,
  slotsHeldBy,
  testFailedOpen,
} from "@/features/admin/llm/settings/logic";
import { StateCell } from "@/features/admin/llm/settings/ModelState";
import { ProviderDetails, ProviderImpactDialog } from "@/features/admin/llm/settings/ProviderBox";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

const health = (over: Record<string, unknown> = {}) => ({
  state: "healthy",
  out_count: 0,
  reason_class: null,
  reason_http_status: null,
  reason_message: null,
  out_since: null,
  out_until: null,
  ...over,
});
const connector = (over: Record<string, unknown> = {}) =>
  ({
    id: "c1",
    name: "gw",
    enabled: true,
    last_failure: null,
    last_test_status: "ok",
    last_tested_at: "2026-12-22T10:00:00Z",
    failure_cleared_at: null,
    health: health(),
    ...over,
  }) as unknown as LlmConnector;
const model = (over: Record<string, unknown> = {}) =>
  ({
    id: "m1",
    connector_id: "c1",
    enabled: true,
    health: { ...health(), cause: null, soft_failures: 0 },
    evaluation: { status: "evaluated", score: 80 },
    ...over,
  }) as unknown as LlmModel;
const removal = (over: Partial<AssignmentRemoval> = {}): AssignmentRemoval => ({
  id: "r1",
  agent_group: "hunters",
  place: "backup_1",
  model_id: "m9",
  model_name: "x/y",
  connector_id: "c9",
  connector_name: "spare",
  reason: "insufficient_credit",
  removed_at: "2026-12-22T10:00:00Z",
  removed_by: null,
  ...over,
});

describe("provider labels and the tab badge", () => {
  it("only a provider that is out right now counts for the badge", () => {
    const recovered = connector({ last_failure: { error_class: "timeout" } });
    const out = connector({ health: health({ state: "out_hard", reason_class: "auth" }) });
    const soft = connector({ health: health({ state: "out_soft" }) });
    const off = connector({ enabled: false, health: health({ state: "out_hard" }) });
    expect(providerStatus(recovered)).toBe("recovered");
    expect(providerOutNow(recovered)).toBe(false);
    expect(providerOutNow(out)).toBe(true);
    expect(providerOutNow(soft)).toBe(true);
    // A disabled provider is not "out": it was switched off on purpose.
    expect(providerOutNow(off)).toBe(false);
    expect(providerOutNow(connector({ last_test_status: "failed" }))).toBe(false);
  });
  it("a failed test is hidden once it is older than the reset", () => {
    const failed = { last_test_status: "failed", last_tested_at: "2026-12-22T10:00:00Z" } as const;
    expect(testFailedOpen({ ...failed, failure_cleared_at: null })).toBe(true);
    expect(testFailedOpen({ ...failed, failure_cleared_at: "2026-12-22T11:00:00Z" })).toBe(false);
    expect(testFailedOpen({ ...failed, failure_cleared_at: "2026-12-22T09:00:00Z" })).toBe(true);
    expect(
      providerStatus(connector({ ...failed, failure_cleared_at: "2026-12-22T11:00:00Z" })),
    ).toBe("ok");
  });
  it("Reset error puts back while out and only clears the label when the provider is back", () => {
    expect(resetMethod(connector({ health: health({ state: "out_hard" }) }))).toBe("put_back");
    expect(resetMethod(connector({ health: health({ state: "trial" }) }))).toBe("put_back");
    expect(resetMethod(connector({ last_failure: { error_class: "timeout" } }))).toBe(
      "clear_failure",
    );
    expect(resetMethod(connector({ last_test_status: "failed" }))).toBe("clear_failure");
    expect(resetMethod(connector())).toBeNull();
    expect(resetMethod(connector({ enabled: false }))).toBeNull();
  });
});

describe("the models list", () => {
  it("counts every model once: out first, then not evaluated, else working and ready", () => {
    const out = model({ health: { ...health({ state: "out_soft" }), cause: null } });
    const off = model({ enabled: false });
    const none = model({ evaluation: { status: "none", score: null } });
    const ok = model();
    const outdated = model({ evaluation: { status: "outdated", score: 70 } });
    expect([out, off, none, ok, outdated].map(modelBucket)).toEqual([
      "out",
      "out",
      "unevaluated",
      "ready",
      "ready",
    ]);
    expect(bucketCounts([out, off, none, ok, outdated])).toEqual({
      all: 5,
      ready: 2,
      out: 2,
      unevaluated: 1,
    });
  });
  it("a model that is out only because of its provider is a short row", () => {
    expect(
      outByProvider(model({ health: { ...health({ state: "out_hard" }), cause: "connector" } })),
    ).toBe(true);
    expect(
      outByProvider(model({ health: { ...health({ state: "out_hard" }), cause: "model" } })),
    ).toBe(false);
    expect(outByProvider(model())).toBe(false);
  });
  it("renders the label and a link to the provider, not the provider's text", () => {
    const m = model({
      health: {
        ...health({
          state: "out_hard",
          reason_class: "insufficient_credit",
          reason_http_status: 402,
          reason_message: "Insufficient credits. Buy more.",
        }),
        cause: "connector",
        soft_failures: 0,
      },
    });
    const opened = vi.fn();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <I18nProvider initial="en">
          <StateCell
            model={m}
            connectorName="gw"
            busy={null}
            onAction={() => {}}
            onProviderDetails={opened}
            onDelete={() => {}}
            onEdit={() => {}}
          />
        </I18nProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByText("Provider out of rotation")).toBeTruthy();
    expect(screen.queryByText(/Insufficient credits/)).toBeNull();
    expect(screen.queryByText(/HTTP 402/)).toBeNull();
    // No button is repeated for each model; the way out is the provider's details.
    expect(screen.queryByRole("button", { name: /Put back/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Open the details of provider gw" }));
    expect(opened).toHaveBeenCalledOnce();
  });
});

const cfg = (group: string, ids: string[], ensemble: string[] = []) =>
  ({
    id: group,
    project_id: null,
    agent_group: group,
    primary: ref(ids[0] ?? "none"),
    backups: ids.slice(1).map(ref),
    ensemble_models: ensemble.map(ref),
  }) as unknown as AgentGroupConfig;
const ref = (id: string) => ({
  id,
  connector_id: id.startsWith("a") ? "ca" : "cb",
  connector_name: "x",
  model_name: `name-${id}`,
  display_name: id,
  usable: true,
});

describe("removals in the assignment", () => {
  it("lists the places a provider holds, ensemble members included", () => {
    const slots = affectedSlots("ca", [cfg("hunters", ["b1", "a1", "a2"], ["a3"])]);
    expect(slots).toEqual([
      { group: "hunters", seat: 1, modelName: "name-a1" },
      { group: "hunters", seat: 2, modelName: "name-a2" },
      { group: "hunters", seat: "ensemble", modelName: "name-a3" },
    ]);
    expect(slotsHeldBy([cfg("planner", ["b1"])], (r) => r.id === "b1")).toHaveLength(1);
    // The decision model is not a place of the chain section.
    expect(affectedSlots("ca", [cfg("decision", ["a1"])])).toEqual([]);
  });
  it("puts a removal on the empty place of the same number, the rest in order", () => {
    const one = removalsOfGroup([removal({ place: "backup_1" })], "hunters", 1);
    expect(one.bySeat[1]?.id).toBe("r1");
    expect(one.rest).toEqual([]);
    // The primary was removed and the backups moved up: the empty place is the last one.
    const moved = removalsOfGroup([removal({ place: "primary" })], "hunters", 2);
    expect(moved.bySeat[2]?.id).toBe("r1");
    // Two removals for one place number, and a group that has nothing left.
    const two = removalsOfGroup(
      [removal({ id: "a", place: "primary" }), removal({ id: "b", place: "backup_1" })],
      "hunters",
      0,
    );
    expect(two.bySeat.map((r) => r?.id ?? null)).toEqual(["a", "b", null]);
  });
  it("keeps ensemble removals and surplus ones aside, and ignores other groups", () => {
    const list = [
      removal({ id: "e", place: "ensemble" }),
      removal({ id: "o", agent_group: "planner" }),
      removal({ id: "p1", place: "primary" }),
      removal({ id: "p2", place: "primary" }),
      removal({ id: "p3", place: "primary" }),
    ];
    const r = removalsOfGroup(list, "hunters", 1);
    expect(r.bySeat.map((x) => x?.id ?? null)).toEqual([null, "p1", "p2"]);
    expect(r.rest.map((x) => x.id)).toEqual(["p3", "e"]);
  });
  it("the decision model's removal is separate and does not mark an agent group", () => {
    const d = removal({ id: "d", agent_group: "decision", place: "primary" });
    expect(decisionRemoval([removal(), d])?.id).toBe("d");
    expect(decisionRemoval([removal()])).toBeNull();
    const all = [
      "mapping",
      "planner",
      "first_pass",
      "hunters",
      "critic",
      "reporter",
      "test_writer",
    ];
    const configs = all.map((g) => cfg(g, ["b1"]));
    expect(groupsNeedingAttention(configs, [d], [model({ id: "b1" })])).toBe(0);
    expect(groupsNeedingAttention(configs, [removal()], [model({ id: "b1" })])).toBe(1);
  });
  it("a delete refused because of a project's own configuration is told apart", () => {
    const body = (reason: string) =>
      new ApiError("conflict", {
        status: 409,
        body: {
          code: "conflict",
          message: "x",
          fields: [{ field: "id", reason }],
          request_id: "r",
        },
      });
    expect(isProjectOverrideConflict(body("used_by_project_override"))).toBe(true);
    expect(isProjectOverrideConflict(body("other"))).toBe(false);
    expect(isProjectOverrideConflict(new Error("x"))).toBe(false);
  });
});

describe("words of the removals", () => {
  const reasons: RemovalReason[] = [
    "provider_disabled",
    "provider_deleted",
    "model_deleted",
    "insufficient_credit",
    "auth",
    "model_not_found",
  ];
  const places: AssignmentPlace[] = ["primary", "backup_1", "backup_2", "ensemble"];
  it("every removal reason has a phrase in both languages, and no sample reason is left", () => {
    for (const r of reasons) {
      const k = `llmx.rm_reason_${r}` as keyof typeof en;
      expect(en[k]?.trim()).toBeTruthy();
      expect(cs[k]?.trim()).toBeTruthy();
    }
    expect("llmx.rm_reason_out_temporary" in en).toBe(false);
    expect(places).toHaveLength(4);
  });
});

function Wrap({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial="en">{children}</I18nProvider>
    </QueryClientProvider>
  );
}

describe("provider dialogs", () => {
  it("the details of a recovered provider offer Reset error and say nothing else changes", () => {
    const reset = vi.fn();
    render(
      <Wrap>
        <ProviderDetails
          c={connector({
            last_failure: {
              error_class: "timeout",
              http_status: null,
              model_name: "a/b",
              message: "slow",
              at: "2026-12-22T09:00:00Z",
            },
          })}
          modelCount={2}
          testing={false}
          resetting={false}
          error={null}
          onReset={reset}
          onTest={() => {}}
          onClose={() => {}}
        />
      </Wrap>,
    );
    expect(screen.getByText(/nothing else changes/)).toBeTruthy();
    fireEvent.click(screen.getByTestId("provider-reset"));
    expect(reset).toHaveBeenCalledOnce();
  });
  it("a healthy provider has no Reset error", () => {
    render(
      <Wrap>
        <ProviderDetails
          c={connector()}
          modelCount={1}
          testing={false}
          resetting={false}
          error={null}
          onReset={() => {}}
          onTest={() => {}}
          onClose={() => {}}
        />
      </Wrap>,
    );
    expect(screen.queryByTestId("provider-reset")).toBeNull();
  });
  it("the disable dialog lists the places and the decision model, and the override refusal in words", () => {
    const refused = new ApiError("conflict", {
      status: 409,
      body: {
        code: "conflict",
        message: "x",
        fields: [{ field: "id", reason: "used_by_project_override" }],
        request_id: "r",
      },
    });
    render(
      <Wrap>
        <ProviderImpactDialog
          c={connector({ name: "spare" })}
          action="delete"
          modelCount={2}
          slots={[
            { group: "hunters", seat: 1, modelName: "x" },
            { group: "critic", seat: "ensemble", modelName: "y" },
          ]}
          decisionModel="judge"
          busy={false}
          error={refused}
          onConfirm={() => {}}
          onClose={() => {}}
        />
      </Wrap>,
    );
    expect(screen.getByText("Hunters: backup 1")).toBeTruthy();
    expect(screen.getByText("Critic: ensemble")).toBeTruthy();
    expect(screen.getByText(/judge/)).toBeTruthy();
    expect(screen.getByText(/new proposal will be needed/)).toBeTruthy();
    expect(screen.getByTestId("impact-override").textContent).toContain("own model configuration");
  });
});
