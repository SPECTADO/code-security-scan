// The header indicator of LLM work, the notice of a waiting scan and the row actions of a model
// (docs/design/stage2.md § 37, ADR 0059).

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { LlmActivity, LlmActivityModel, LlmModel, Scan } from "@/api/types";
import { LlmActivityIndicator } from "@/components/layout/LlmActivityIndicator";
import { StateCell } from "@/features/admin/llm/settings/ModelState";
import { LlmWaitNotice } from "@/features/scans/failover";
import { I18nProvider } from "@/i18n";

const since = new Date(Date.now() - 6 * 60_000).toISOString();
const work = (over: Partial<LlmActivityModel> = {}): LlmActivityModel => ({
  model_id: "m1",
  model_name: "gemma4:e4b",
  provider_name: "Ollama",
  provider_max_models: 1,
  work: "scan",
  agent_group: "critic",
  scan_id: "s1",
  scan_kind: "quick",
  project_id: "p1",
  project_name: "Shop",
  since,
  active_calls: 4,
  waiting_calls: 0,
  done: 8,
  total: 17,
  ...over,
});

function show(children: ReactNode, activity?: LlmActivity) {
  const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } });
  if (activity) qc.setQueryData(["llm_activity.get"], activity);
  qc.setQueryData(["projects.list", { per_page: 200 }], { items: [{ id: "p1", name: "Shop" }] });
  return render(
    <QueryClientProvider client={qc}>
      <I18nProvider initial="en">
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>,
  );
}
afterEach(cleanup);

describe("the LLM activity indicator", () => {
  it("names the model and its work, and shows the scan, progress, limit and queue on click", () => {
    show(<LlmActivityIndicator />, {
      models: [work()],
      queue: [
        {
          work: "evaluation",
          model_name: "mimo",
          scan_id: null,
          scan_kind: null,
          project_id: null,
          project_name: null,
          waits_for: "scan",
          since,
        },
      ],
    });
    fireEvent.click(
      screen.getByRole("button", { name: "LLM activity: gemma4:e4b, verifies findings" }),
    );
    expect(screen.getByText("Critic verifies findings")).toBeTruthy();
    expect(screen.getByText("Ollama 1 / 1")).toBeTruthy();
    expect(screen.getByText("8 of 17 done, calls running: 4")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Quick scan, Shop" }).getAttribute("href")).toBe(
      "/projects/p1/scans/s1",
    );
    expect(screen.getByText("Evaluation of mimo")).toBeTruthy();
    expect(screen.getByText("Waits for a scan")).toBeTruthy();
  });

  it("counts a model with two kinds of work once and hides a foreign project", () => {
    const hidden = { scan_id: null, scan_kind: null, project_id: null, project_name: null };
    show(<LlmActivityIndicator />, {
      models: [work(hidden), work({ ...hidden, agent_group: "hunters", done: null, total: null })],
      queue: [],
    });
    fireEvent.click(screen.getByTestId("llm-activity"));
    expect(screen.getByText("1 model working")).toBeTruthy();
    expect(screen.getAllByText("A scan of another project")).toHaveLength(2);
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("says when nothing works", () => {
    show(<LlmActivityIndicator />, { models: [], queue: [] });
    expect(screen.getByRole("button", { name: "LLM activity: No model is working" })).toBeTruthy();
  });
});

describe("a scan that waits for its provider", () => {
  const scan = (over: Partial<Scan>) =>
    ({ status: "queued", llm_wait: null, ...over }) as unknown as Scan;
  it("names the scan that goes first when the user may read its project", () => {
    show(
      <LlmWaitNotice scan={scan({ llm_wait: { waits_for: "scan", project_id: "p1", since } })} />,
    );
    expect(screen.getByRole("status").textContent).toContain("waits for the scan of Shop");
    cleanup();
    show(
      <LlmWaitNotice scan={scan({ llm_wait: { waits_for: "scan", project_id: "p2", since } })} />,
    );
    expect(screen.getByRole("status").textContent).toContain("waits for another scan");
  });
  it("shows nothing once the scan runs", () => {
    show(
      <LlmWaitNotice
        scan={scan({
          status: "running",
          llm_wait: { waits_for: "evaluation", project_id: null, since },
        })}
      />,
    );
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("the actions of a model row", () => {
  const model = (over: Record<string, unknown> = {}) =>
    ({
      id: "m1",
      display_name: "Gemma",
      enabled: true,
      price_input: 0,
      price_output: 0,
      health: { state: "healthy", out_count: 0, cause: null, soft_failures: 0 },
      evaluation: { status: "evaluated", score: 70, waiting_for_scan: null },
      ...over,
    }) as unknown as LlmModel;
  const cell = (m: LlmModel, onAction = vi.fn(), onDelete = vi.fn(), onEdit = vi.fn()) => {
    show(
      <StateCell
        model={m}
        connectorName="Ollama"
        busy={null}
        onAction={onAction}
        onProviderDetails={() => {}}
        onDelete={onDelete}
        onEdit={onEdit}
      />,
    );
    return { onAction, onDelete, onEdit };
  };
  it("evaluates again and removes from the row", () => {
    const { onAction, onDelete } = cell(model());
    fireEvent.click(screen.getByRole("button", { name: "Re-evaluate" }));
    expect(onAction).toHaveBeenCalledWith("reevaluate");
    fireEvent.click(screen.getByRole("button", { name: "Remove Gemma" }));
    expect(onDelete).toHaveBeenCalledOnce();
  });
  it("says why a disabled model cannot be evaluated", () => {
    cell(model({ enabled: false }));
    expect(screen.getByRole("button", { name: "Re-evaluate" })).toHaveProperty("disabled", true);
    expect(screen.getByText(/The model is disabled/)).toBeTruthy();
  });
  it("leads to the model's form when its context fits no agent group", () => {
    const { onEdit } = cell(
      model({
        context_tokens: 8192,
        evaluation: { status: "not_evaluated", reason: "no_applicable_group", score: null },
      }),
    );
    expect(screen.getByText(/Its context is 8,192 tokens/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(onEdit).toHaveBeenCalledOnce();
  });
  it("names the scan an evaluation waits for", () => {
    cell(model({ evaluation: { status: "queued", score: null, waiting_for_scan: "Shop" } }));
    expect(screen.getByText("Waits for a scan")).toBeTruthy();
    expect(screen.getByText("Starts when the scan of Shop ends.")).toBeTruthy();
  });
});
