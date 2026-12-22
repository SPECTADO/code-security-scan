// The per-project ceiling of a targeted scan in Project > Scanning (docs/design/stage2.md § 36.9):
// an administrator edits it next to the other scan limits, everyone else sees the value in use.
// The backend decides who may change it (`projects.scan_config.put` is admin-only); these tests
// check the words, the patch that is sent and that a member gets no input.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Locale, Project, ProjectScanConfig } from "@/api/types";
import { buildConfigPatch, configForm, validateConfig } from "@/features/projects/scanning/logic";
import { ScanningSettings } from "@/features/projects/scanning/ScanningSettings";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

const rpc = vi.hoisted(() => ({ data: null as unknown, mutate: vi.fn() }));
vi.mock("@/api/queries", () => ({
  useRpc: () => ({ data: rpc.data, isPending: false, isError: false }),
  useRpcMutation: () => ({ mutate: rpc.mutate, reset: vi.fn(), isPending: false, error: null }),
}));
vi.mock("@/components/feedback/Toaster", () => ({ useToast: () => vi.fn() }));
vi.mock("@/features/admin/hooks", () => ({ useTopic: () => undefined }));
vi.mock("@/features/projects/scanning/ModelOverrides", () => ({ ModelOverrides: () => null }));
vi.mock("@/features/projects/scanning/RegistriesCard", () => ({ RegistriesCard: () => null }));
vi.mock("@/features/projects/scanning/SettingsNav", () => ({ ProjectSettingsNav: () => null }));

function config(over: Partial<ProjectScanConfig> = {}, admin = true): ProjectScanConfig {
  return {
    project_id: "p1",
    branch: null,
    cost_ceiling_micros: null,
    token_ceiling: null,
    wall_clock_limit_secs: null,
    isolated_tests: null,
    decision_mode: "inherit",
    install_mode: "auto",
    build_mode: "auto",
    ignore_install_scripts: true,
    deprioritised_paths: [],
    manual_scans_per_day: null,
    reverify_per_day: null,
    tools_only_scans_per_day: null,
    profile_ceiling_micros: null,
    targeted_cost_ceiling_micros: null,
    submodules: "list",
    admin: admin ? { install_command: null, build_command: null, extra_egress_hosts: [] } : null,
    effective: {
      branch: "main",
      cost_ceiling_micros: 20_000_000,
      token_ceiling: null,
      wall_clock_limit_secs: 21600,
      isolated_tests: false,
      decision_mode: "off",
      manual_scans_per_day: 4,
      reverify_per_day: 20,
      tools_only_scans_per_day: 24,
      profile_ceiling_micros: 0,
      targeted_cost_ceiling_micros: 10_000_000,
    },
    ...over,
  } as ProjectScanConfig;
}

const project = (access: "admin" | "resolver") =>
  ({ id: "p1", default_branch: "main", my_access: access }) as Project;

function show(locale: Locale, access: "admin" | "resolver", c: ProjectScanConfig) {
  rpc.data = c;
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>
          <ScanningSettings project={project(access)} />
        </MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  rpc.mutate.mockReset();
  // Radix switches measure themselves; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

describe("the targeted ceiling of a project", () => {
  it("is an editable field for an administrator, with the inherited value shown", () => {
    show("en", "admin", config());
    const input = screen.getByLabelText(en["scan_settings.targeted_cost_ceiling"]);
    expect((input as HTMLInputElement).value).toBe("");
    expect((input as HTMLInputElement).placeholder).toBe("$10.00");
    expect(
      screen.getAllByText(
        new RegExp(en["scan_settings.targeted_cost_ceiling_project_help"].slice(0, 30)),
      ).length,
    ).toBeGreaterThan(0);
  });

  it("sends only the ceiling, in micro-USD, and null to go back to the inherited value", () => {
    const { unmount } = show("en", "admin", config());
    const input = screen.getByLabelText(en["scan_settings.targeted_cost_ceiling"]);
    fireEvent.change(input, { target: { value: "3.5" } });
    fireEvent.click(screen.getByRole("button", { name: en["common.save"] }));
    expect(rpc.mutate).toHaveBeenCalledWith({
      project_id: "p1",
      patch: { targeted_cost_ceiling_micros: 3_500_000 },
    });
    unmount();
    rpc.mutate.mockReset();
    show("en", "admin", config({ targeted_cost_ceiling_micros: 3_500_000 }));
    const set = screen.getByLabelText(en["scan_settings.targeted_cost_ceiling"]);
    expect((set as HTMLInputElement).value).toBe("3.5");
    fireEvent.change(set, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: en["common.save"] }));
    expect(rpc.mutate).toHaveBeenCalledWith({
      project_id: "p1",
      patch: { targeted_cost_ceiling_micros: null },
    });
  });

  it("refuses text that is not money before anything is sent", () => {
    show("en", "admin", config());
    const input = screen.getByLabelText(en["scan_settings.targeted_cost_ceiling"]);
    fireEvent.change(input, { target: { value: "abc" } });
    fireEvent.click(screen.getByRole("button", { name: en["common.save"] }));
    expect(rpc.mutate).not.toHaveBeenCalled();
    expect(validateConfig({ ...configForm(config()), targeted_cost_ceiling: "abc" })).toEqual({
      targeted_cost_ceiling: "invalid_format",
    });
  });

  it("is only the value in use, with no input, for a member who is not an administrator", () => {
    show("en", "resolver", config({}, false));
    expect(screen.queryByLabelText(en["scan_settings.targeted_cost_ceiling"])).toBeNull();
    expect(screen.getByText(en["scan_settings.targeted_cost_ceiling"])).toBeTruthy();
    expect(screen.getByText("$10.00")).toBeTruthy();
  });

  it("has Czech texts and leaves other fields out of the patch", () => {
    show("cs", "admin", config());
    expect(screen.getByLabelText(cs["scan_settings.targeted_cost_ceiling"])).toBeTruthy();
    const f = { ...configForm(config()), targeted_cost_ceiling: "2" };
    expect(buildConfigPatch(config(), f)).toEqual({ targeted_cost_ceiling_micros: 2_000_000 });
    expect(buildConfigPatch(config(), configForm(config()))).toEqual({});
  });
});
