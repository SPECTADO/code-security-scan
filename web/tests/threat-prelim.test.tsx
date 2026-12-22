// The preliminary threat model on the project's threat model tab (ADR 0050, docs/design/stage2.md
// § 36.5): the draft made from the profile is clearly labelled, never shown as the approved
// model, shows its ranked threats as plain text, and only a project admin can decide it.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  Locale,
  Project,
  ThreatModelContent,
  ThreatModelVersion,
  ThreatModelVersionSummary,
} from "@/api/types";
import { isPreliminary, preliminaryDraft } from "@/features/threat-model/logic";
import { ThreatModelTab } from "@/features/threat-model/ThreatModelTab";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

const rpc = vi.hoisted(() => ({
  data: {} as Record<string, unknown>,
  mutate: vi.fn(),
}));
vi.mock("@/components/feedback/Toaster", () => ({ useToast: () => vi.fn() }));
vi.mock("@/features/admin/hooks", () => ({ useTopic: () => undefined }));
vi.mock("@/features/threat-model/ChangeRequests", () => ({
  ChangeRequestsCard: () => null,
  ChangeRequestDialog: () => null,
}));
vi.mock("@/api/queries", () => ({
  useRpc: (method: string) => ({
    data: rpc.data[method],
    isPending: false,
    isError: false,
    error: null,
    refetch: vi.fn(),
  }),
  useRpcMutation: (method: string) => ({
    mutate: (v: unknown) => rpc.mutate(method, v),
    reset: vi.fn(),
    isPending: false,
    error: null,
  }),
}));

const content: ThreatModelContent = {
  application: { type: "web application or API", purpose: "Preliminary description." },
  assets: [],
  trust_boundaries: [],
  entry_surfaces: [],
  roles: [],
  attacker_profiles: [],
  security_controls: [],
  not_a_vulnerability: [],
  assumptions: [{ id: "as-preliminary", statement: "Made from the profile." }],
};
const draft = (over: Partial<ThreatModelVersion> = {}): ThreatModelVersion => ({
  id: "v1",
  project_id: "p1",
  version_no: 1,
  status: "draft",
  origin: "profile",
  content,
  content_hash: "h",
  base_version_id: null,
  generated_by_scan_id: null,
  decided_by: null,
  decided_at: null,
  decision_note: null,
  threats: [
    {
      id: "t-m1",
      title: "Price manipulation <img src=x onerror=alert(1)>",
      cwe: ["CWE-840"],
      rank: 2,
      tech: [],
      origin: "model",
    },
    {
      id: "t-authz",
      title: "Missing or wrong permission checks on requests",
      cwe: ["CWE-862", "CWE-639"],
      rank: 1,
      tech: [],
      origin: "rule",
    },
  ],
  profile_version_id: "pr1",
  preliminary_fill: "rules_and_model",
  created_at: "2026-12-22T10:00:00Z",
  ...over,
});
const summary = (v: ThreatModelVersion): ThreatModelVersionSummary => ({
  id: v.id,
  version_no: v.version_no,
  status: v.status,
  origin: v.origin,
  generated_by_scan_id: null,
  decided_by: null,
  decided_at: null,
  created_at: v.created_at,
});
const project = (access: "admin" | "resolver" | "reader") =>
  ({ id: "p1", my_access: access }) as Project;

function Providers({ children, locale = "en" }: { children: ReactNode; locale?: Locale }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>
  );
}

function show(v: ThreatModelVersion, access: "admin" | "resolver" | "reader", locale?: Locale) {
  rpc.data = { "threat_models.versions": [summary(v)], "threat_models.get": v };
  return render(
    <Providers locale={locale}>
      <ThreatModelTab project={project(access)} />
    </Providers>,
  );
}

beforeEach(() => {
  rpc.mutate.mockReset();
});

describe("preliminary threat model: logic", () => {
  it("is only a draft with origin profile", () => {
    expect(isPreliminary({ status: "draft", origin: "profile" })).toBe(true);
    expect(isPreliminary({ status: "approved", origin: "profile" })).toBe(false);
    expect(isPreliminary({ status: "draft", origin: "mapping" })).toBe(false);
    const a = summary(draft());
    const b = { ...summary(draft({ id: "v2", version_no: 3 })) };
    const c = { ...summary(draft({ id: "v3", version_no: 4, status: "superseded" })) };
    expect(preliminaryDraft([a, b, c])?.id).toBe("v2");
    expect(preliminaryDraft([c])).toBeUndefined();
  });
});

describe("preliminary threat model: the tab", () => {
  it("labels the draft as preliminary and not approved, in en and cs", () => {
    for (const [locale, m] of [
      ["en", en],
      ["cs", cs],
    ] as const) {
      const { unmount } = show(draft(), "reader", locale);
      expect(screen.getByTestId("tm-prelim-label").textContent).toBe(
        m["threat_model.prelim_label"],
      );
      expect(screen.getByText(m["threat_model.prelim_text"])).toBeTruthy();
      expect(screen.getByText(m["threat_model.prelim_fill_rules_and_model"])).toBeTruthy();
      // It is not shown as the approved model.
      expect(screen.queryByTestId("tm-approved")).toBeNull();
      expect(screen.queryByText(m["threat_model.empty_title"])).toBeNull();
      unmount();
    }
  });

  it("lists the threats by rank as plain text, marking what a model suggested", () => {
    show(draft(), "reader");
    const list = screen.getByTestId("tm-prelim-threats");
    const [first, second] = within(list).getAllByRole("listitem");
    if (!first || !second) throw new Error("two threats expected");
    expect(first.textContent).toContain("Missing or wrong permission checks on requests");
    expect(first.textContent).toContain("CWE: CWE-862, CWE-639");
    expect(second.textContent).toContain("Price manipulation <img src=x onerror=alert(1)>");
    expect(within(second).getByText(en["threat_model.prelim_threat_origin_model"])).toBeTruthy();
    expect(list.querySelector("img")).toBeNull();
    expect(screen.getByText(en["threat_model.prelim_threats_note"])).toBeTruthy();
  });

  it("offers approve and reject only to a project admin, and rejecting needs a note", () => {
    const { unmount } = show(draft(), "resolver");
    expect(screen.queryByRole("button", { name: en["threat_model.approve"] })).toBeNull();
    expect(screen.queryByRole("button", { name: en["threat_model.reject"] })).toBeNull();
    // A resolver cannot edit or propose against a model that is not approved.
    expect(screen.queryByRole("button", { name: en["threat_model.edit"] })).toBeNull();
    expect(screen.queryByRole("button", { name: en["threat_model.cr_open"] })).toBeNull();
    unmount();

    show(draft(), "admin");
    fireEvent.click(screen.getByRole("button", { name: en["threat_model.reject"] }));
    const dialog = screen.getByRole("dialog");
    const submit = within(dialog).getByRole("button", {
      name: en["threat_model.reject"],
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "not useful" } });
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);
    expect(rpc.mutate).toHaveBeenCalledWith("threat_models.reject", {
      id: "v1",
      note: "not useful",
    });
  });

  it("approves the draft as it is with an optional note", () => {
    show(draft(), "admin");
    fireEvent.click(screen.getByRole("button", { name: en["threat_model.approve"] }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(en["threat_model.prelim_approve_title"])).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: en["threat_model.approve"] }));
    expect(rpc.mutate).toHaveBeenCalledWith("threat_models.approve", { id: "v1", note: null });
  });

  it("shows an approved model as before, without the preliminary panel", () => {
    show(draft({ status: "approved", origin: "admin_edit", preliminary_fill: null }), "reader");
    expect(screen.getByTestId("tm-approved")).toBeTruthy();
    expect(screen.queryByTestId("tm-prelim-label")).toBeNull();
  });

  it("has the same preliminary texts in both languages", () => {
    const keys = Object.keys(en).filter((k) => k.startsWith("threat_model.prelim_"));
    expect(keys.length).toBeGreaterThan(10);
    for (const k of keys) {
      expect((cs as Record<string, string>)[k], k).toBeTruthy();
    }
    expect(en["threat_model.origin_profile"]).toBe(en["threat_model.prelim_label"]);
  });
});
