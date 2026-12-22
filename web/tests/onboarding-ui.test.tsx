// Markup and text checks of the project profile (package B3): the
// message namespaces have equal key sets and no key of another namespace, every dynamically built
// key exists, repository and model text is rendered as text, and the map answers a click.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { ArchitectureMap, ProfileModelLayer, ProjectProfile, Technology } from "@/api/types";
import { LLM_ERROR_CLASS_VALUES } from "@/api/types";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ArchitectureMapCard } from "@/features/projects/profile/ArchitectureMap";
import { ModelStateNotice, TechnologiesCard } from "@/features/projects/profile/parts";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { profile as csProfile } from "@/i18n/messages/cs/profile";
import { auth } from "@/i18n/messages/en/auth";
import { common } from "@/i18n/messages/en/common";
import { profile as enProfile } from "@/i18n/messages/en/profile";

function Providers({ children, locale = "en" }: { children: ReactNode; locale?: "en" | "cs" }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <TooltipProvider>
          <MemoryRouter>{children}</MemoryRouter>
        </TooltipProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

describe("message namespaces", () => {
  it("English and Czech have equal key sets", () => {
    expect(Object.keys(csProfile).sort()).toEqual(Object.keys(enProfile).sort());
  });
  it("no key of the new namespaces is defined twice across the dictionary", () => {
    const mine = [...Object.keys(enProfile)];
    expect(new Set(mine).size).toBe(mine.length);
    const others = new Set([...Object.keys(common), ...Object.keys(auth)]);
    for (const k of mine) expect(others.has(k)).toBe(false);
    expect(en["setup.title" as keyof typeof en]).toBe("Set up Code Security Scan");
  });
  it("every text is filled in both languages", () => {
    for (const k of Object.keys(enProfile) as (keyof typeof enProfile)[]) {
      expect(en[k].trim()).not.toBe("");
      expect(cs[k].trim()).not.toBe("");
    }
  });
  it("Czech keeps the placeholders of the English text", () => {
    const ph = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    for (const k of Object.keys(enProfile) as (keyof typeof enProfile)[])
      expect(ph(csProfile[k])).toEqual(ph(enProfile[k]));
  });
  it("every dynamically built message key exists", () => {
    const keys = new Set(Object.keys(en));
    const need = (prefix: string, values: readonly string[], suffix = "") => {
      for (const v of values)
        expect(keys.has(`${prefix}${v}${suffix}`), `${prefix}${v}${suffix}`).toBe(true);
    };
    need("llm.err_class.", LLM_ERROR_CLASS_VALUES);
    need("profile.status_", [
      "none",
      "queued",
      "running",
      "complete",
      "partial",
      "failed",
      "skipped_no_model",
      "skipped_zero_budget",
      "deferred_daily_limit",
      "cancelled",
    ]);
    need("profile.cat_", [
      "language",
      "runtime",
      "web_framework",
      "frontend_framework",
      "api_style",
      "orm",
      "database_driver",
      "datastore",
      "auth",
      "validation",
      "templating",
      "queue",
      "cloud_sdk",
      "container",
      "orchestration",
      "ci",
      "iac",
      "test_framework",
      "package_manager",
      "build_tool",
    ]);
    need("profile.confidence_", ["strong", "declared", "used"]);
    need("profile.confidence_help_", ["strong", "declared", "used"]);
    need("profile.evidence_", [
      "manifest_dependency",
      "lockfile",
      "file_present",
      "entry_point",
      "import",
      "marker",
      "config_file",
      "language",
    ]);
    need("profile.node_kind_", ["module", "group", "external_service", "datastore", "client"]);
    need("profile.edge_", ["import", "call", "uses_service", "uses_datastore", "serves"]);
    need("profile.map_layer_", ["clients", "modules", "data"]);
    need("profile.priority_", ["1", "2", "3"]);
    need(
      "profile.state_",
      ["off_no_model", "off_zero", "partial", "deferred", "failed", "running", "cancelled"],
      "_title",
    );
    need("profile.waiting_", ["project_not_ready", "first_scan", "no_scan"], "_title");
    need("profile.waiting_", ["project_not_ready", "first_scan", "no_scan"], "_text");
    expect(keys.has("scans.trigger.auto")).toBe(true);
  });
});

const MAP: ArchitectureMap = {
  version: 1,
  collapsed: false,
  nodes: [
    {
      id: "g1",
      kind: "group",
      label: "API",
      path: "api",
      parent: null,
      language: null,
      files: 1,
      units: 1,
      entry_points: 0,
      sinks: 0,
      tech: [],
      layer: null,
      hub: false,
      used_by: 0,
    },
    {
      id: "m1",
      kind: "module",
      label: "HTTP routes",
      path: "api/routes",
      parent: "g1",
      language: "TypeScript",
      files: 28,
      units: 164,
      entry_points: 24,
      sinks: 9,
      tech: ["express"],
      layer: null,
      hub: false,
      used_by: 0,
    },
    {
      id: "m2",
      kind: "module",
      label: "Data access",
      path: "api/db",
      parent: "g1",
      language: "TypeScript",
      files: 21,
      units: 120,
      entry_points: 0,
      sinks: 18,
      tech: [],
      layer: null,
      hub: false,
      used_by: 0,
    },
    {
      id: "d1",
      kind: "datastore",
      label: "PostgreSQL",
      path: null,
      parent: null,
      language: null,
      files: 0,
      units: 0,
      entry_points: 0,
      sinks: 0,
      tech: [],
      layer: null,
      hub: false,
      used_by: 0,
    },
  ],
  edges: [
    { from: "m1", to: "m2", kind: "import", weight: 3, kinds: [], both_ways: false },
    { from: "m2", to: "d1", kind: "uses_datastore", weight: 1, kinds: [], both_ways: false },
  ],
  routes: [
    { node: "m1", kind: "http_route", method: "GET", route: "/api/invoices", framework: "express" },
  ],
  omitted: { nodes: 0, edges: 0, routes: 0 },
};
const LAYER: ProfileModelLayer = {
  summary: "A shop <b>back end</b>.",
  modules: [
    {
      node_id: "m1",
      name: "HTTP routes",
      description: "The public REST surface <script>x</script>",
    },
  ],
  focus_areas: [],
  model_name: "m",
  generated_at: "2026-12-20T10:00:00Z",
  stale: false,
  partial: false,
};

describe("architecture map", () => {
  it("click a box for its panel with the description as plain text, routes and links", () => {
    const { container } = render(
      <Providers>
        <ArchitectureMapCard
          map={MAP}
          layer={LAYER}
          repoUrl="https://github.com/acme/shop"
          commit="0123456789abcdef0123456789abcdef01234567"
        />
      </Providers>,
    );
    const box = container.querySelector("[data-node='m1']") as SVGGElement;
    expect(box).toBeTruthy();
    expect(box.getAttribute("role")).toBe("button");
    fireEvent.click(box);
    const panel = screen.getByTestId("node-panel");
    expect(within(panel).getByText("The public REST surface <script>x</script>")).toBeTruthy();
    expect(panel.querySelector("script")).toBeNull();
    expect(within(panel).getByText("/api/invoices")).toBeTruthy();
    const link = within(panel).getByRole("link", { name: /Open in GitHub/ }) as HTMLAnchorElement;
    expect(link.href).toBe(
      "https://github.com/acme/shop/tree/0123456789abcdef0123456789abcdef01234567/api/routes",
    );
    expect(link.rel).toContain("noopener");
    // a neighbour in the panel selects that box
    fireEvent.click(within(panel).getByRole("button", { name: /Data access/ }));
    expect(within(screen.getByTestId("node-panel")).getByText(/api\/db/)).toBeTruthy();
  });
  it("is reachable with the keyboard", () => {
    const { container } = render(
      <Providers>
        <ArchitectureMapCard
          map={MAP}
          layer={null}
          repoUrl="https://github.com/acme/shop"
          commit="abcdef1"
        />
      </Providers>,
    );
    const box = container.querySelector("[data-node='m2']") as SVGGElement;
    expect(box.getAttribute("tabindex")).toBe("0");
    fireEvent.keyDown(box, { key: "Enter" });
    expect(box.getAttribute("aria-pressed")).toBe("true");
    expect(
      within(screen.getByTestId("node-panel")).getByText(
        "No description yet. The model layer writes one.",
      ),
    ).toBeTruthy();
  });
  it("offers the phone list with every module, collapsible", () => {
    render(
      <Providers>
        <ArchitectureMapCard
          map={MAP}
          layer={LAYER}
          repoUrl="https://github.com/acme/shop"
          commit="abcdef1"
        />
      </Providers>,
    );
    const list = screen.getByRole("region", { name: "Modules, by component" });
    for (const name of ["HTTP routes", "Data access", "PostgreSQL"])
      expect(list.querySelector(`summary[aria-label="Show details of ${name}"]`)).toBeTruthy();
    expect(list.querySelectorAll("details").length).toBe(3);
  });
  it("says so when the project is large and parts are left out", () => {
    render(
      <Providers>
        <ArchitectureMapCard
          map={{ ...MAP, collapsed: true, omitted: { nodes: 4, edges: 9, routes: 120 } }}
          layer={null}
          repoUrl="https://github.com/acme/shop"
          commit="abcdef1"
        />
      </Providers>,
    );
    expect(screen.getByText("The map is simplified because the project is large.")).toBeTruthy();
    expect(screen.getByText("Not shown: 4 nodes, 9 links, 120 routes.")).toBeTruthy();
  });
  it("names only the parts that were left out", () => {
    render(
      <Providers>
        <ArchitectureMapCard
          map={{ ...MAP, omitted: { nodes: 0, edges: 0, routes: 12 } }}
          layer={null}
          repoUrl="https://github.com/acme/shop"
          commit="abcdef1"
        />
      </Providers>,
    );
    expect(screen.getByText("Not shown: 12 routes.")).toBeTruthy();
  });
});

describe("technologies", () => {
  const techs: Technology[] = [
    {
      id: "express",
      name: "Express",
      category: "web_framework",
      confidence: "strong",
      version: "4.21",
      evidence: [
        { kind: "manifest_dependency", path: "api/package.json", detail: "express ^4.21.2" },
        { kind: "import", path: "api/src/server.ts", detail: null },
      ],
    },
    {
      id: "ts",
      name: "TypeScript",
      category: "language",
      confidence: "declared",
      version: null,
      evidence: [],
    },
  ];
  it("groups chips by category and shows where one was detected", () => {
    render(
      <Providers>
        <TechnologiesCard techs={techs} />
      </Providers>,
    );
    expect(screen.getByRole("region", { name: "Languages" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Web frameworks" })).toBeTruthy();
    const chip = screen.getByRole("button", { name: /Express/ });
    expect(chip.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(chip);
    const ev = screen.getByTestId("tech-evidence");
    expect(within(ev).getByText(/api\/package\.json/)).toBeTruthy();
    expect(within(ev).getByText("Dependency in")).toBeTruthy();
    expect(chip.getAttribute("aria-pressed")).toBe("true");
  });
});

describe("model layer state", () => {
  const base = { next_model_run_after: null, last_run: null } as unknown as ProjectProfile;
  const show = (status: ProjectProfile["model_status"], locale: "en" | "cs" = "en") =>
    render(
      <Providers locale={locale}>
        <ModelStateNotice status={status} profile={base} canConfigure />
      </Providers>,
    );
  it("says clearly that the layer is off, with the reason", () => {
    show("skipped_no_model");
    expect(screen.getByText("The model layer is off")).toBeTruthy();
    expect(screen.getByText(/No model is configured for the first-pass group/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Agent groups" })).toBeTruthy();
  });
  it("says when the layer is only partial", () => {
    show("partial");
    expect(screen.getByText("Only part of the model layer is here")).toBeTruthy();
  });
  it("shows nothing for a complete layer, in either language", () => {
    const { container } = show("complete");
    expect(container.textContent).toBe("");
    show("skipped_zero_budget", "cs");
    expect(screen.getByText("Modelová vrstva je vypnutá")).toBeTruthy();
  });
});
