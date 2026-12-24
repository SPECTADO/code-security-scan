// The thorough evaluation in the model list (docs/design/stage2.md § 38, ADR 0060): scores 0-10 per
// agent, why one is missing, the warnings, and when the evaluation can be started.

import { fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import type { GroupSuitability, LlmModel, LlmSettings } from "@/api/types";
import { canEvaluateDeep, scoreBand } from "@/features/admin/llm/settings/logic";
import { StateCell } from "@/features/admin/llm/settings/ModelState";
import { DeepEvaluationDialog, SuitabilityPanel } from "@/features/admin/llm/settings/Suitability";
import { I18nProvider } from "@/i18n";

const group = (over: Partial<GroupSuitability>): GroupSuitability => ({
  agent_group: "critic",
  score: 84,
  gap: null,
  warnings: [],
  cases: 10,
  answered: 10,
  missed: 0,
  false_alarms: 0,
  median_latency_ms: 7400,
  ...over,
});
const model = (over: Record<string, unknown> = {}, evaluation: Record<string, unknown> = {}) =>
  ({
    id: "m1",
    model_name: "gemma4:e4b",
    display_name: "Gemma",
    enabled: true,
    decision_source: null,
    price_input: 0,
    price_output: 0,
    health: { state: "healthy", out_count: 0, cause: null, soft_failures: 0 },
    evaluation: {
      status: "evaluated",
      score: 70,
      waiting_for_scan: null,
      depth: null,
      suitability: null,
      ...evaluation,
    },
    ...over,
  }) as unknown as LlmModel;
const measured = (groups: GroupSuitability[], over: Record<string, unknown> = {}) =>
  model(
    {},
    {
      suitability: {
        run_id: "r1",
        measured_at: "2026-12-23T10:00:00Z",
        outdated: false,
        groups,
        ...over,
      },
    },
  );
const show = (ui: ReactNode) => render(<I18nProvider>{ui}</I18nProvider>);

describe("the scores per agent", () => {
  it("shows nothing for a model that was never measured", () => {
    show(<SuitabilityPanel model={model()} />);
    expect(screen.queryByTestId("suitability-m1")).toBeNull();
  });
  it("shows 0-10 with one decimal, a dash with the reason, and a warning", () => {
    show(
      <SuitabilityPanel
        model={measured([
          group({}),
          group({ agent_group: "hunters", score: null, gap: "no_tools", answered: 0 }),
          group({ agent_group: "planner", score: 100, warnings: ["output_too_small"] }),
          group({ agent_group: "reporter", score: 0 }),
        ])}
      />,
    );
    expect(within(screen.getByTestId("su-critic")).getByText("8.4")).toBeTruthy();
    expect(within(screen.getByTestId("su-planner")).getByText("10.0")).toBeTruthy();
    // Zero is a score, not a missing one.
    expect(within(screen.getByTestId("su-reporter")).getByText("0.0")).toBeTruthy();
    expect(within(screen.getByTestId("su-hunters")).getByText(/cannot call tools/)).toBeTruthy();
    expect(
      within(screen.getByTestId("su-planner")).getByRole("img", { name: /output limit is below/ }),
    ).toBeTruthy();
  });
  it("tells missed vulnerabilities, false alarms and the time on demand", () => {
    show(
      <SuitabilityPanel
        model={measured([group({ missed: 2, false_alarms: 1, answered: 9 })], { outdated: true })}
      />,
    );
    expect(screen.getByText(/older cases/)).toBeTruthy();
    expect(screen.queryByText(/Missed vulnerabilities/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    expect(
      screen.getByText("Answered 9 of 10 cases. Missed vulnerabilities: 2. False alarms: 1."),
    ).toBeTruthy();
    expect(screen.getByText("7.4 s per case")).toBeTruthy();
  });
  it("puts a score in a band", () => {
    expect([100, 75, 74, 50, 49, 0].map(scoreBand)).toEqual([
      "good",
      "good",
      "fair",
      "fair",
      "poor",
      "poor",
    ]);
  });
});

describe("starting a thorough evaluation", () => {
  it("is possible for an idle, enabled, priced model of the agents only", () => {
    expect(canEvaluateDeep(model())).toBe(true);
    expect(canEvaluateDeep(model({}, { status: "none" }))).toBe(true);
    expect(canEvaluateDeep(model({ enabled: false }))).toBe(false);
    expect(canEvaluateDeep(model({ price_input: null }))).toBe(false);
    expect(canEvaluateDeep(model({ decision_source: "manual" }))).toBe(false);
    expect(canEvaluateDeep(model({}, { status: "queued" }))).toBe(false);
    expect(canEvaluateDeep(model({}, { status: "running" }))).toBe(false);
  });
  const cell = (m: LlmModel, onAction = vi.fn()) => {
    show(
      <StateCell
        model={m}
        connectorName="Ollama"
        busy={null}
        onAction={onAction}
        onProviderDetails={() => {}}
        onDelete={() => {}}
        onEdit={() => {}}
      />,
    );
    return onAction;
  };
  it("has its own button and says what is waiting", () => {
    const onAction = cell(model());
    fireEvent.click(screen.getByRole("button", { name: "Evaluate thoroughly" }));
    expect(onAction).toHaveBeenCalledWith("evaluate_deep");
  });
  it("names the queued depth", () => {
    cell(model({}, { status: "queued", depth: "deep", waiting_for_provider: false }));
    expect(screen.getByText("Waits for the thorough evaluation")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Evaluate thoroughly" })).toBeNull();
  });
  it("asks first, with the ceiling for a paid model and none for a free one", () => {
    const settings = {
      deep_evaluation_cases: 25,
      deep_evaluation_ceiling_micros: 2_000_000,
    } as LlmSettings;
    const onConfirm = vi.fn();
    const dialog = (m: LlmModel) => (
      <I18nProvider>
        <DeepEvaluationDialog
          model={m}
          settings={settings}
          busy={false}
          error={null}
          onClose={() => {}}
          onConfirm={onConfirm}
        />
      </I18nProvider>
    );
    const { rerender } = render(dialog(model({ price_input: 1, price_output: 1 })));
    expect(screen.getByText(/25 cases/)).toBeTruthy();
    expect(screen.getByTestId("deep-facts").textContent).toContain("$2");
    rerender(dialog(model()));
    expect(screen.getByTestId("deep-facts").textContent).toContain("costs nothing");
    fireEvent.click(screen.getByRole("button", { name: "Start the evaluation" }));
    expect(onConfirm).toHaveBeenCalledOnce();
  });
});
