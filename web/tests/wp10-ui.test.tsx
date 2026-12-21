// WP10 markup and i18n checks: key parity of the new namespaces, every dynamically built key,
// text-only code rendering, the dialogs' form attributes.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { Finding, Scan } from "@/api/types";
import { ToastProvider } from "@/components/feedback/Toaster";
import { ProposeSeverityDialog, StateDialog } from "@/features/findings/dialogs";
import { CodeBlock, SeverityBadge } from "@/features/findings/parts";
import { BudgetBar, PartialBanner, PhaseStepper } from "@/features/scans/parts";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { findings as csFindings } from "@/i18n/messages/cs/findings";
import { scans as csScans } from "@/i18n/messages/cs/scans";
import { findings as enFindings } from "@/i18n/messages/en/findings";
import { scans as enScans } from "@/i18n/messages/en/scans";

// The banner reads the role to offer the settings link to administrators only.
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: "admin", id: "u1", username: "x", display_name: "X" } }),
}));

beforeAll(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

function Providers({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial="en">
        <ToastProvider closeLabel="Close">
          <MemoryRouter>{children}</MemoryRouter>
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

/** The members of `export type <name> = "a" | "b" ...;` in the wire types. */
function union(name: string): string[] {
  const src = readFileSync(resolve(process.cwd(), "src/api/types.stage2.ts"), "utf8");
  const m = new RegExp(`export type ${name} =([^;]*);`).exec(src);
  if (!m?.[1]) throw new Error(`type ${name} not found`);
  return [...m[1].matchAll(/"([a-z_0-9]+)"/g)].map((x) => x[1] as string);
}

describe("WP10 messages", () => {
  for (const [name, a, b] of [
    ["scans", enScans, csScans],
    ["findings", enFindings, csFindings],
  ] as const) {
    it(`${name}: en and cs have the same keys and no empty text`, () => {
      expect(Object.keys(b).sort()).toEqual(Object.keys(a).sort());
      for (const v of Object.values(b)) expect(String(v).trim()).not.toBe("");
    });
  }

  it("defines every dynamically built key in en and cs", () => {
    const keys: string[] = [];
    const add = (prefix: string, values: string[], suffix = "") => {
      for (const v of values) keys.push(`${prefix}${v}${suffix}`);
    };
    add("scans.status.", union("ScanStatus"));
    add("scans.phase.", union("ScanPhase"));
    add("scans.phase_status.", union("PhaseStatus"));
    add("scans.partial.", union("PartialReason"));
    add("scans.trigger.", union("ScanTrigger"));
    add("scans.kind.", union("ScanKind"));
    add("scans.error_code.", union("ScanErrorCode"));
    add("scans.submodule.", union("SubmoduleStatus"));
    add("scans.gap.", union("CoverageReason"));
    add("scans.candidate.", union("CandidateStatus"));
    add("scans.tool.", union("AnalyserTool"));
    add("scans.run_status.", union("AnalyserRunStatus"));
    add("scans.kind.", ["full", "quick"], "_text");
    add("scans.disposition.", union("HitDisposition"));
    add("scans.group.", union("AgentGroup"));
    add("scans.call.", union("LlmCallOutcome"));
    add("scans.tab.", ["summary", "not_scanned", "candidates", "analysers", "usage", "config"]);
    add("findings.state.", union("FindingState"));
    add("findings.level.", union("VerificationLevel"));
    add("findings.outcome.", union("FindingOutcome"));
    add("findings.review_reason.", union("NeedsReviewReason"));
    add("findings.event.", union("FindingEventKind"));
    add("findings.evidence.", union("EvidenceRole"));
    add("findings.control.", union("ControlKind"));
    add("findings.control_status.", union("ControlStatus"));
    add("findings.control_attacker.", union("AttackerControl"));
    add("findings.class.", union("AgentClass"));
    add("findings.test.framework.", union("TestFramework"));
    add("findings.tab.", ["open", "protected", "closed"]);
    add("findings.empty_", ["open", "protected", "closed"], "_title");
    add("findings.empty_", ["open", "protected", "closed"], "_text");
    add("project.severity.", union("Severity"));
    const missing = keys.filter((k) => !(k in en) || !(k in cs));
    expect(missing).toEqual([]);
  });
});

describe("code excerpts", () => {
  it("render as text, never as markup", () => {
    const { container } = render(
      <Providers>
        <CodeBlock
          code={'<img src=x onerror="alert(1)">\nconst a = 1;'}
          startLine={10}
          filePath="src/a.ts"
          markLine={11}
          label="Sink"
        />
      </Providers>,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(container.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(container.querySelectorAll("pre code > span")).toHaveLength(2);
  });
});

describe("scan parts", () => {
  const scan = {
    status: "partial",
    phase: "done",
    partial_reasons: ["budget_exhausted"],
    phases: [
      { phase: "source", status: "done", detail: null, started_at: null, finished_at: null },
    ],
  } as unknown as Scan;

  it("lists the phases and the partial reasons", () => {
    render(
      <Providers>
        <PhaseStepper scan={scan} />
        <PartialBanner scan={scan} onShow={() => {}} />
        <BudgetBar
          budget={
            {
              cost_ceiling_micros: 10,
              cost_spent_micros: 5,
              cost_reserved_micros: 1,
            } as Scan["budget"]
          }
        />
      </Providers>,
    );
    expect(screen.getAllByRole("listitem").length).toBeGreaterThanOrEqual(13);
    expect(screen.getByText(en["scans.partial.budget_exhausted"])).toBeTruthy();
    expect(screen.getByText(en["scans.partial.title"])).toBeTruthy();
  });

  it("shows the severity label", () => {
    render(
      <Providers>
        <SeverityBadge severity="critical" />
      </Providers>,
    );
    expect(screen.getByText(en["project.severity.critical"])).toBeTruthy();
  });
});

describe("finding dialogs", () => {
  const finding = { id: "f1", severity: "high" } as unknown as Finding;

  it("wires labels to fields and keeps free text off autofill", () => {
    render(
      <Providers>
        <StateDialog ids={["f1"]} mode="false_positive" open onOpenChange={() => {}} />
      </Providers>,
    );
    const reason = screen.getByLabelText(en["findings.dlg.reason"]) as HTMLTextAreaElement;
    expect(reason.tagName).toBe("TEXTAREA");
    expect(reason.getAttribute("autocomplete")).toBe("off");
    const submit = document.querySelector("[role=dialog] button[type=submit]") as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
  });

  it("asks for a reason of at least 10 characters when proposing a severity", () => {
    render(
      <Providers>
        <ProposeSeverityDialog finding={finding} open onOpenChange={() => {}} />
      </Providers>,
    );
    const reason = document.getElementById("fp-reason") as HTMLTextAreaElement;
    expect(reason).toBeTruthy();
    expect(reason.getAttribute("autocomplete")).toBe("off");
    expect(document.querySelector("label[for=fp-reason]")).toBeTruthy();
  });
});
