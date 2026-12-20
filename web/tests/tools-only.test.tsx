// Tools-only scan and unverified findings (ADR 0042, ADR 0043): the scan type choice with the
// availability reasons, the readers of `summary.tools_only`, the finding tabs and badges.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { type ReactNode, useState } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/errors";
import type { Finding, Locale, Scan, ScanKindAvailability } from "@/api/types";
import { actionsFor, buildQuery, EMPTY_FILTERS, severityView } from "@/features/findings/logic";
import { OutcomeBadge, SeverityCell } from "@/features/findings/parts";
import { reasonView } from "@/features/scans/availability";
import { startErrorText } from "@/features/scans/errors";
import {
  availabilityOf,
  blocksSchedule,
  type ChoosableKind,
  firstAvailable,
  readSummary,
  readToolsOnly,
} from "@/features/scans/logic";
import { ScanKindChoice, ToolsOnlyScanNote } from "@/features/scans/parts";
import { ToolsOnlyNotCoveredCard, ToolsOnlyResultCard } from "@/features/scans/ToolsOnlyCards";
import { I18nProvider, translate } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

// The signed-in role of the test; the components only read `useMe().user.role`.
const session = vi.hoisted(() => ({ role: "user" as "admin" | "user" }));
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: session.role, id: "u1", username: "x", display_name: "X" } }),
}));

function Providers({
  children,
  locale = "en",
  who = "user",
}: {
  children: ReactNode;
  locale?: Locale;
  who?: "admin" | "user";
}) {
  session.role = who;
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>
  );
}

const entry = (over: Partial<ScanKindAvailability>): ScanKindAvailability => ({
  kind: "full",
  available: true,
  reason: null,
  group: null,
  retry_after_seconds: null,
  used_today: 0,
  daily_cap: 4,
  needs_model: true,
  ...over,
});

const noLlm: ScanKindAvailability[] = [
  entry({ kind: "full", available: false, reason: "no_connector" }),
  entry({ kind: "quick", available: false, reason: "no_connector" }),
  entry({ kind: "tools_only", needs_model: false, daily_cap: 24 }),
];

const project = { id: "p1" };

function Harness({ list, who }: { list: ScanKindAvailability[]; who: "admin" | "user" }) {
  const [k, setK] = useState<ChoosableKind>(firstAvailable(list, "full"));
  return (
    <Providers who={who}>
      <ScanKindChoice name="k" value={k} onChange={setK} project={project} availability={list} />
    </Providers>
  );
}

describe("scan type choice with availability", () => {
  it("offers tools-only without any connector and disables the model types with the reason", () => {
    render(<Harness list={noLlm} who="user" />);
    const radios = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(radios.map((r) => r.disabled)).toEqual([true, true, false]);
    // The first startable type is selected when the default is not available.
    expect(radios.map((r) => r.checked)).toEqual([false, false, true]);
    expect(
      screen.getAllByText(en["scans.unavail.no_connector_member"], { exact: false }),
    ).toHaveLength(2);
    expect(screen.getByText(en["scans.kind.tools_only_text"])).toBeTruthy();
    expect(screen.getByText(en["scans.kind.no_model_needed"])).toBeTruthy();
    // A person who cannot fix it gets no link.
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("points an administrator to the connectors", () => {
    render(<Harness list={noLlm} who="admin" />);
    const links = screen.getAllByRole("link") as HTMLAnchorElement[];
    expect(links).toHaveLength(2);
    expect(links[0]?.getAttribute("href")).toBe("/admin/llm");
    expect(links[0]?.textContent).toBe(en["scans.unavail.fix_connectors"]);
  });

  it("names the agent group and links the groups page for an administrator", () => {
    const list = [
      entry({ kind: "full", available: false, reason: "no_usable_models", group: "critic" }),
      entry({ kind: "quick" }),
      entry({ kind: "tools_only", needs_model: false }),
    ];
    render(<Harness list={list} who="admin" />);
    expect(screen.getByText("Critic", { exact: false })).toBeTruthy();
    const link = screen.getByRole("link") as HTMLAnchorElement;
    expect(link.getAttribute("href")).toBe("/admin/llm/groups");
  });

  it("marks a disabled type as such for assistive technology", () => {
    render(
      <Providers>
        <ScanKindChoice
          name="k"
          value="tools_only"
          onChange={() => {}}
          availability={noLlm}
          project={project}
        />
      </Providers>,
    );
    const first = screen.getAllByRole("radio")[0] as HTMLInputElement;
    expect(first.disabled).toBe(true);
    expect(first.closest("label")?.textContent).toContain(en["scans.kind.unavailable"]);
  });

  it("is localised", () => {
    render(
      <Providers locale="cs">
        <ScanKindChoice
          name="k"
          value="tools_only"
          onChange={() => {}}
          availability={noLlm}
          project={project}
        />
      </Providers>,
    );
    expect(screen.getByText(cs["scans.kind.tools_only_text"])).toBeTruthy();
    expect(
      screen.getAllByText(cs["scans.unavail.no_connector_member"], { exact: false }),
    ).toHaveLength(2);
  });
});

describe("availability helpers", () => {
  const t = (k: keyof typeof en, v?: Record<string, string | number>) =>
    translate("en", k as never, v);

  it("explains a reached cap with the time to the reset", () => {
    const v = reasonView(
      entry({ available: false, reason: "cap_reached", used_today: 4, retry_after_seconds: 5400 }),
      project,
      false,
      t as never,
    );
    expect(v?.text).toBe(
      "The daily limit of this scan type is reached (4 of 4 today). It resets in 1 h 30 min.",
    );
    expect(v?.fix).toBeNull();
  });

  it("gives the fix link only to administrators and only where there is something to fix", () => {
    const a = entry({ available: false, reason: "project_not_ready" });
    expect(reasonView(a, project, true, t as never)?.fix?.to).toBe("/projects/p1/settings");
    expect(reasonView(a, project, false, t as never)?.fix).toBeNull();
    expect(
      reasonView(entry({ available: false, reason: "scan_active" }), project, true, t as never)
        ?.fix,
    ).toBeNull();
    expect(reasonView(entry({}), project, true, t as never)).toBeNull();
  });

  it("looks entries up and picks the first startable type", () => {
    expect(availabilityOf(noLlm, "quick")?.kind).toBe("quick");
    expect(availabilityOf(undefined, "quick")).toBeNull();
    expect(firstAvailable(noLlm, "full")).toBe("tools_only");
    expect(firstAvailable(undefined, "full")).toBe("full");
    expect(firstAvailable(noLlm, "tools_only")).toBe("tools_only");
  });

  it("lets a schedule ignore the reasons that belong to the moment", () => {
    expect(blocksSchedule(entry({ available: false, reason: "cap_reached" }))).toBe(false);
    expect(blocksSchedule(entry({ available: false, reason: "scan_active" }))).toBe(false);
    expect(blocksSchedule(entry({ available: false, reason: "no_connector" }))).toBe(true);
    expect(blocksSchedule(entry({ available: false, reason: "no_usable_models" }))).toBe(true);
    expect(blocksSchedule(null)).toBe(false);
  });
});

describe("start errors of a tools-only scan", () => {
  const t = (key: keyof typeof en) => en[key];
  it("says no provider is configured", () => {
    const e = ApiError.fromBody({
      code: "validation_failed",
      message: "no LLM provider is configured",
      fields: [{ field: "models", reason: "no_connector" }],
    } as never);
    expect(startErrorText(t as never, e, "scan", "full")).toBe(en["scans.err.no_connector"]);
  });
});

const toolsSummary = {
  unverified_new: 5,
  unverified_open: 12,
  unverified_dismissed: 1,
  tools_only: {
    tools: { semgrep: "done", gitleaks: "done", trivy: "failed" },
    hits: 30,
    unverified_created: 5,
    counted_created: 2,
    seen_existing: 20,
    fixed_not_reopened: 1,
    reused_verdicts: 3,
    known_rejected: 4,
    hits_without_class: 0,
    over_cap: 0,
    not_looked_for: ["authz", "business_logic"],
    statement: "English sentence from the server",
  },
};

const toolsScan = (over: Partial<Scan> = {}) =>
  ({
    kind: "tools_only",
    status: "completed",
    phase: "done",
    partial_reasons: [],
    phases: [],
    summary: toolsSummary,
    ...over,
  }) as unknown as Scan;

describe("readers of the tools-only summary", () => {
  it("reads counters, tools and the unverified totals", () => {
    const s = readSummary(toolsSummary);
    expect(s).toMatchObject({ unverifiedNew: 5, unverifiedOpen: 12, unverifiedDismissed: 1 });
    expect(s?.toolsOnly).toMatchObject({
      hits: 30,
      unverifiedCreated: 5,
      countedCreated: 2,
      seenExisting: 20,
      fixedNotReopened: 1,
      reusedVerdicts: 3,
      knownRejected: 4,
    });
    expect(s?.toolsOnly?.tools).toEqual([
      { tool: "semgrep", status: "done" },
      { tool: "gitleaks", status: "done" },
      { tool: "trivy", status: "failed" },
    ]);
    expect(readToolsOnly({ not_looked_for: [] })?.notLookedFor).toEqual([
      "authz",
      "business_logic",
    ]);
    expect(readToolsOnly(null)).toBeNull();
    expect(readSummary({ new: 1 })?.toolsOnly).toBeNull();
    expect(readSummary({ new: 1 })?.unverifiedNew).toBeNull();
  });
});

describe("tools-only scan detail", () => {
  it("states that nothing was verified by a model and links to the unverified findings", () => {
    render(
      <Providers>
        <ToolsOnlyScanNote scan={toolsScan()} project={project} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.tools_only.title"])).toBeTruthy();
    expect(screen.getByText(en["scans.tools_only.text"])).toBeTruthy();
    expect(screen.getByRole("link").getAttribute("href")).toBe(
      "/projects/p1/findings?tab=unverified",
    );
  });

  it("shows nothing on another scan type", () => {
    const { container } = render(
      <Providers>
        <ToolsOnlyScanNote scan={toolsScan({ kind: "quick" })} project={project} />
        <ToolsOnlyResultCard scan={toolsScan({ kind: "full" })} />
      </Providers>,
    );
    expect(container.textContent).toBe("");
  });

  it("lists the counters and the tool runs", () => {
    render(
      <Providers>
        <ToolsOnlyResultCard scan={toolsScan()} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.tools_only.created"])).toBeTruthy();
    expect(screen.getByText("30")).toBeTruthy();
    expect(screen.getByText("Trivy: Failed")).toBeTruthy();
  });

  it("lists what was not looked for, including that no model verified anything", () => {
    render(
      <Providers>
        <ToolsOnlyNotCoveredCard scan={toolsScan()} />
      </Providers>,
    );
    expect(screen.getByText(en["scans.tools_only.no_verification"])).toBeTruthy();
    expect(screen.getByText("Authorisation")).toBeTruthy();
    expect(screen.getByText("Business logic")).toBeTruthy();
    expect(screen.getByText("did not complete (Failed)", { exact: false })).toBeTruthy();
  });
});

describe("unverified findings in the lists", () => {
  it("gives the unverified tab its own scope and the closed tab all of them", () => {
    const unv = buildQuery("p1", { ...EMPTY_FILTERS, tab: "unverified" });
    expect(unv.scope).toBe("unverified");
    expect(unv.outcomes).toBeUndefined();
    expect(unv.states).toEqual(["new", "confirmed"]);
    expect(buildQuery("p1", { ...EMPTY_FILTERS, tab: "closed" }).scope).toBe("all");
    // The open tab keeps the default (counted) scope, which includes unverified secrets.
    const open = buildQuery("p1", EMPTY_FILTERS);
    expect(open.scope).toBeUndefined();
    expect(open.outcomes).toContain("unverified");
  });

  it("labels the severity as the tool's estimate and never offers a proposal", () => {
    const view = severityView({
      severity: "high",
      computed_severity: "high",
      outcome: "unverified",
      override_active: false,
      severity_source: "tool",
    });
    expect(view.source).toBe("tool");
    render(
      <Providers>
        <SeverityCell view={view} />
      </Providers>,
    );
    expect(screen.getByText(`(${en["findings.sev.tool_estimate"]})`)).toBeTruthy();
    const f = { state: "new", outcome: "unverified", pending_override: null } as Pick<
      Finding,
      "state" | "outcome" | "pending_override"
    >;
    expect(actionsFor(f, "resolver").proposeSeverity).toBe(false);
    expect(actionsFor(f, "resolver").confirm).toBe(true);
  });

  it("says 'not verified by a model' for a counted one and 'unverified' for the rest", () => {
    render(
      <Providers>
        <OutcomeBadge outcome="unverified" counted />
        <OutcomeBadge outcome="unverified" />
      </Providers>,
    );
    expect(screen.getByText(en["findings.not_model_verified"])).toBeTruthy();
    expect(screen.getByText(en["findings.outcome.unverified"])).toBeTruthy();
  });
});
