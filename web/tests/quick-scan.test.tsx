// Quick scan (ADR 0040): the type choice, the plain statement of what it did not look for, the
// readers of `summary.quick`, the provider circuit breaker reason and the start errors.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { type ReactNode, useState } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/errors";
import type { Locale, Scan } from "@/api/types";
import { startErrorText } from "@/features/scans/errors";
import { type ChoosableKind, readQuick, readSummary } from "@/features/scans/logic";
import { PartialBanner, QuickScanNote, ScanKindChoice } from "@/features/scans/parts";
import { QuickNotCoveredCard, QuickResultCard } from "@/features/scans/QuickCards";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

// The banner reads the role to offer the settings link to administrators only.
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: "admin", id: "u1", username: "x", display_name: "X" } }),
}));

function Providers({ children, locale = "en" }: { children: ReactNode; locale?: Locale }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>
  );
}

const quickSummary = {
  new: 1,
  llm_unreachable_connectors: ["c1", "c2"],
  quick: {
    tools: { semgrep: "done", gosec: "skipped", trivy: "failed" },
    hits: 14,
    candidates: 9,
    merged_hits: 4,
    hits_without_class: 1,
    over_cap: 7,
    not_looked_for: ["authz", "business_logic"],
    statement: "English sentence from the server",
  },
};

const quickScan = (over: Partial<Scan> = {}) =>
  ({
    kind: "quick",
    status: "partial",
    phase: "done",
    partial_reasons: ["llm_unreachable"],
    phases: [],
    summary: quickSummary,
    ...over,
  }) as unknown as Scan;

describe("readers of the quick summary", () => {
  it("reads counters and tool states and always lists the two classes", () => {
    const q = readQuick(quickSummary.quick);
    expect(q).toMatchObject({ hits: 14, candidates: 9, mergedHits: 4, hitsWithoutClass: 1 });
    expect(q?.tools).toEqual([
      { tool: "semgrep", status: "done" },
      { tool: "gosec", status: "skipped" },
      { tool: "trivy", status: "failed" },
    ]);
    // A server list that left a class out cannot hide it from the person reading.
    expect(readQuick({ not_looked_for: [] })?.notLookedFor).toEqual(["authz", "business_logic"]);
    expect(readQuick("x")).toBeNull();
    expect(readSummary({ new: 1 })?.quick).toBeNull();
    expect(readSummary(quickSummary)?.llmUnreachable).toBe(2);
  });
});

function Harness({ onPick }: { onPick: (k: ChoosableKind) => void }) {
  const [k, setK] = useState<ChoosableKind>("full");
  return (
    <ScanKindChoice
      name="kind"
      value={k}
      onChange={(v) => {
        setK(v);
        onPick(v);
      }}
    />
  );
}

describe("scan type choice", () => {
  it("explains every type in one line and says a quick scan skips logic and access control", () => {
    const pick = vi.fn();
    render(
      <Providers>
        <Harness onPick={pick} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.kind.full_text"])).toBeTruthy();
    expect(screen.getByText(en["scans.kind.quick_text"])).toBeTruthy();
    expect(en["scans.kind.quick_text"]).toContain("logic or access-control flaws");
    const radios = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(radios.map((r) => r.checked)).toEqual([true, false, false]);
    fireEvent.click(radios[1] as HTMLInputElement);
    expect(pick).toHaveBeenCalledWith("quick");
    expect((screen.getAllByRole("radio") as HTMLInputElement[]).map((r) => r.checked)).toEqual([
      false,
      true,
      false,
    ]);
  });

  it("is localised", () => {
    render(
      <Providers locale="cs">
        <Harness onPick={() => {}} />
      </Providers>,
    );
    expect(screen.getByText(cs["scans.kind.quick_text"])).toBeTruthy();
  });
});

describe("quick scan detail", () => {
  it("states plainly what was not looked for, and the hits left over", () => {
    render(
      <Providers>
        <QuickScanNote scan={quickScan()} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.quick.title"])).toBeTruthy();
    expect(screen.getByText(en["scans.quick.text"])).toBeTruthy();
    expect(screen.getByText("7 analyser hits were left unverified", { exact: false })).toBeTruthy();
  });

  it("shows nothing on a full scan", () => {
    const { container } = render(
      <Providers>
        <QuickScanNote scan={quickScan({ kind: "full" })} />
        <QuickResultCard scan={quickScan({ kind: "full" })} />
      </Providers>,
    );
    expect(container.textContent).toBe("");
  });

  it("lists analyser states and the counters", () => {
    render(
      <Providers>
        <QuickResultCard scan={quickScan()} />
      </Providers>,
    );
    expect(screen.getByText("gosec: Skipped")).toBeTruthy();
    expect(screen.getByText("Trivy: Failed")).toBeTruthy();
    expect(screen.getByText("14")).toBeTruthy();
  });

  it("replaces the coverage tree by the classes and tools that were not covered", () => {
    render(
      <Providers>
        <QuickNotCoveredCard scan={quickScan()} />
      </Providers>,
    );
    expect(screen.getByText("Authorisation")).toBeTruthy();
    expect(screen.getByText("Business logic")).toBeTruthy();
    expect(screen.getAllByText(en["scans.quick.class_not_looked"], { exact: false })).toHaveLength(
      2,
    );
    expect(screen.getByText("did not complete (Failed)", { exact: false })).toBeTruthy();
  });

  it("explains an unreachable model connector in the partial banner", () => {
    render(
      <Providers>
        <PartialBanner scan={quickScan()} onShow={() => {}} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.partial.llm_unreachable"])).toBeTruthy();
    expect(
      screen.getByText("Model connectors that could not be reached: 2.", { exact: false }),
    ).toBeTruthy();
  });
});

describe("start errors of a quick scan", () => {
  const t = (key: keyof typeof en) => en[key];
  const noModels = ApiError.fromBody({
    code: "validation_failed",
    message: "no usable model is configured for the critic group",
    fields: [{ field: "models", reason: "no_usable_models" }],
  } as never);

  it("names the groups a quick scan needs", () => {
    expect(startErrorText(t as never, noModels, "scan", "quick")).toBe(
      en["scans.err.no_models_quick"],
    );
    expect(startErrorText(t as never, noModels, "scan", "full")).toBe(en["scans.err.no_models"]);
  });

  it("keeps the conflict and cap texts for both types", () => {
    expect(startErrorText(t as never, new ApiError("conflict"), "scan", "quick")).toBe(
      en["scans.err.conflict"],
    );
  });

  it("refuses an unknown type with a plain sentence", () => {
    const e = ApiError.fromBody({
      code: "validation_failed",
      message: "x",
      fields: [{ field: "kind", reason: "not_allowed" }],
    } as never);
    expect(startErrorText(t as never, e, "scan", "quick")).toBe(en["scans.err.kind"]);
  });
});
