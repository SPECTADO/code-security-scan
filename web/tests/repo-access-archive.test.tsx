// Part 35 of the web (docs/design/stage2.md § 35): the repository access state and its manual
// check, the archived projects view and its delete dialog, and the model swap of the assignment.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { type AnyErrorCode, ApiError } from "@/api/errors";
import type { LlmModel, Project, RepoAccess } from "@/api/types";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { access as csAccess } from "@/i18n/messages/cs/access";
import { access as enAccess } from "@/i18n/messages/en/access";

const session = vi.hoisted(() => ({ role: "admin" }));
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: session.role, id: "u1", username: "x", display_name: "X" } }),
}));
const rpc = vi.hoisted(() => ({
  data: {} as Record<string, unknown>,
  mutate: vi.fn(),
  errors: {} as Record<string, unknown>,
  options: {} as Record<
    string,
    { onSuccess?: (r: unknown) => void; onError?: (e: unknown) => void }
  >,
}));
vi.mock("@/components/feedback/Toaster", () => ({ useToast: () => vi.fn() }));
vi.mock("@/api/queries", () => ({
  useRpc: (method: string) => ({
    data: rpc.data[method],
    isPending: false,
    isError: false,
    refetch: vi.fn(),
  }),
  useRpcMutation: (method: string, options: never) => {
    rpc.options[method] = options;
    return {
      mutate: (params: unknown) => rpc.mutate(method, params),
      reset: vi.fn(),
      isPending: false,
      error: rpc.errors[method] ?? null,
      variables: undefined,
    };
  },
}));

import { AssignmentSection } from "@/features/admin/llm/settings/AssignmentSection";
import { moveSeat, type Seats } from "@/features/admin/llm/settings/logic";
import { ArchivedProjects } from "@/features/projects/ArchivedProjects";
import { deleteRefusal, hasActiveWork, nameMatches } from "@/features/projects/archived";
import { RepoAccessSummary } from "@/features/projects/RepoAccessCard";
import {
  accessFails,
  accessTextKey,
  accessTone,
  lockedUntil,
  secondsUntil,
} from "@/features/projects/repoAccess";
import { reasonView } from "@/features/scans/availability";
import { startErrorText } from "@/features/scans/errors";

function Providers({ children, locale = "en" }: { children: ReactNode; locale?: "en" | "cs" }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>
  );
}

const fail = (
  code: AnyErrorCode,
  fields: { field: string; reason: string }[] = [],
  retry: number | null = null,
) =>
  new ApiError(code, {
    status: 400,
    body: { code, message: "x", fields, retry_after_seconds: retry, request_id: null } as never,
  });

const access = (over: Partial<RepoAccess> = {}): RepoAccess => ({
  state: "repo_not_visible",
  reason: "missing_permission_or_approval",
  checked_at: new Date(Date.now() - 120000).toISOString(),
  may_check: true,
  next_manual_check_at: null,
  admin: null,
  ...over,
});
const project = (a: RepoAccess | null): Project => ({ id: "p1", repo_access: a }) as Project;

beforeEach(() => {
  session.role = "admin";
  rpc.mutate.mockReset();
  rpc.data = {};
  rpc.errors = {};
});

describe("access texts", () => {
  it("en and cs have the same keys and no empty text", () => {
    expect(Object.keys(csAccess).sort()).toEqual(Object.keys(enAccess).sort());
    for (const v of Object.values(csAccess)) expect(v.trim()).not.toBe("");
  });
  it("defines every dynamically built key", () => {
    for (const s of [
      "unchecked",
      "ok",
      "token_invalid",
      "repo_not_visible",
      "rate_limited",
      "unreachable",
    ] as const) {
      expect(`access.state_${s}` in en).toBe(true);
      expect(`access.state_${s}` in cs).toBe(true);
      expect(accessTextKey({ state: s, reason: null }) in en).toBe(true);
    }
    for (const r of ["missing_permission_or_approval", "sso_required", "token_expired"] as const) {
      expect(accessTextKey({ state: "repo_not_visible", reason: r }) in cs).toBe(true);
    }
  });
});

describe("access logic", () => {
  it("only an invalid token and an invisible repository block", () => {
    expect(accessFails({ state: "token_invalid" })).toBe(true);
    expect(accessFails({ state: "repo_not_visible" })).toBe(true);
    for (const s of ["unchecked", "ok", "rate_limited", "unreachable"] as const) {
      expect(accessFails({ state: s })).toBe(false);
    }
    expect(accessFails(null)).toBe(false);
    expect(accessTone("ok")).toBe("ok");
    expect(accessTone("rate_limited")).toBe("warn");
  });
  it("names the reason in plain words", () => {
    expect(accessTextKey({ state: "repo_not_visible", reason: "sso_required" })).toBe(
      "access.text_sso_required",
    );
    expect(accessTextKey({ state: "token_invalid", reason: "token_expired" })).toBe(
      "access.text_token_expired",
    );
  });
  it("counts seconds up and takes the later lock", () => {
    const now = 1_000_000;
    expect(secondsUntil(now + 1500, now)).toBe(2);
    expect(secondsUntil(now - 5, now)).toBe(0);
    expect(secondsUntil(null, now)).toBe(0);
    expect(lockedUntil(null, null)).toBeNull();
    expect(lockedUntil(new Date(now + 5000).toISOString(), now + 9000)).toBe(now + 9000);
    expect(lockedUntil(new Date(now + 5000).toISOString(), null)).toBe(now + 5000);
  });
});

describe("repository access summary", () => {
  it("shows state, reason and the time of the last check; a resolver can check again", () => {
    render(<RepoAccessSummary project={project(access())} />, { wrapper: Providers });
    expect(screen.getByTestId("repo-access-state").textContent).toBe("Repository not visible");
    expect(screen.getByText(/waiting for approval by the organisation/)).toBeTruthy();
    expect(screen.getByText(/Checked/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Check again" }));
    expect(rpc.mutate).toHaveBeenCalledWith("projects.repo_access.check", { project_id: "p1" });
  });
  it("says that SSO is not authorised when the server gives that reason", () => {
    render(<RepoAccessSummary project={project(access({ reason: "sso_required" }))} />, {
      wrapper: Providers,
    });
    expect(screen.getByText(/single sign-on/)).toBeTruthy();
  });
  it("a reader sees the state only, with no button", () => {
    render(<RepoAccessSummary project={project(access({ may_check: false }))} />, {
      wrapper: Providers,
    });
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByText("Only resolvers and administrators can check again.")).toBeTruthy();
  });
  it("shows no token name or HTTP status to a member (admin detail is null)", () => {
    render(<RepoAccessSummary project={project(access())} />, { wrapper: Providers });
    expect(screen.queryByText(/Token:/)).toBeNull();
    expect(screen.queryByText(/GitHub answered/)).toBeNull();
  });
  it("shows the token, status and an expiry warning to an administrator", () => {
    const soon = new Date(Date.now() + 5 * 86400000).toISOString();
    const a = access({
      admin: {
        credential: { id: "c1", name: "ci-read" },
        http_status: 404,
        token_expires_at: soon,
        expiry_warning: true,
      },
    });
    render(<RepoAccessSummary project={project(a)} />, { wrapper: Providers });
    expect(screen.getByText(/Token: ci-read/)).toBeTruthy();
    expect(screen.getByText(/GitHub answered 404/)).toBeTruthy();
    expect(screen.getByText(/The token expires/)).toBeTruthy();
  });
  it("disables the button with a countdown while the limit holds", () => {
    const next = new Date(Date.now() + 45000).toISOString();
    render(<RepoAccessSummary project={project(access({ next_manual_check_at: next }))} />, {
      wrapper: Providers,
    });
    const b = screen.getByRole("button", { name: /Check again in \d+ s/ });
    expect((b as HTMLButtonElement).disabled).toBe(true);
  });
  it("explains a refused check and keeps the countdown from retry-after", () => {
    rpc.errors["projects.repo_access.check"] = fail("too_many_requests", [], 30);
    render(<RepoAccessSummary project={project(access())} />, { wrapper: Providers });
    expect(screen.getByText(/Too many checks\. You can check again in 30 s\./)).toBeTruthy();
  });
  it("explains a project without a credential", () => {
    rpc.errors["projects.repo_access.check"] = fail("validation_failed", [
      { field: "github_credential", reason: "required" },
    ]);
    render(<RepoAccessSummary project={project(access())} />, { wrapper: Providers });
    expect(screen.getByText("The project has no GitHub token to check.")).toBeTruthy();
  });
  it("speaks Czech", () => {
    render(<RepoAccessSummary project={project(access())} />, {
      wrapper: ({ children }) => <Providers locale="cs">{children}</Providers>,
    });
    expect(screen.getByRole("button", { name: "Zkontrolovat znovu" })).toBeTruthy();
    expect(screen.getByText(/čeká na schválení organizací/)).toBeTruthy();
  });
});

describe("scan start refusals", () => {
  const t = (k: string, v?: Record<string, unknown>) => (v ? `${k}|${JSON.stringify(v)}` : k);
  it("tells the typed refusal apart from a missing credential", () => {
    const typed = fail("validation_failed", [
      { field: "repository", reason: "repository_not_accessible" },
    ]);
    expect(startErrorText(t as never, typed, "scan")).toBe("scans.err.repository_not_accessible");
    const missing = fail("validation_failed", [
      { field: "credential_required", reason: "required" },
    ]);
    expect(startErrorText(t as never, missing, "scan")).toBe("scans.err.no_access");
  });
  it("gives the short unavailable reason; the plain detail sits beside the check", () => {
    const tt = (k: string) => (en as Record<string, string>)[k] ?? k;
    const view = reasonView(
      {
        kind: "full",
        available: false,
        reason: "repository_not_accessible",
        group: null,
        retry_after_seconds: null,
        used_today: 0,
        daily_cap: null,
        needs_model: true,
      },
      { id: "p1", repo_access: access({ reason: "sso_required" }) },
      false,
      tt as never,
    );
    expect(view?.text).toBe("The project's GitHub token cannot read the repository.");
  });
});

describe("archived projects", () => {
  const item = (over: Record<string, unknown> = {}) => ({
    id: "a1",
    slug: "legacy",
    name: "Legacy Portal",
    repo_url: "https://github.com/acme/legacy",
    archived_at: new Date(Date.now() - 86400000).toISOString(),
    scans: 41,
    findings: 212,
    active_scans: 0,
    active_profile_runs: 0,
    created_at: new Date().toISOString(),
    ...over,
  });
  it("helpers follow the server rules", () => {
    expect(hasActiveWork(item() as never)).toBe(false);
    expect(hasActiveWork(item({ active_scans: 1 }) as never)).toBe(true);
    expect(nameMatches("  Legacy Portal ", "Legacy Portal")).toBe(true);
    expect(nameMatches("legacy portal", "Legacy Portal")).toBe(false);
    expect(nameMatches("", "")).toBe(false);
    expect(
      deleteRefusal(fail("validation_failed", [{ field: "project", reason: "scan_active" }])),
    ).toBe("active");
    expect(
      deleteRefusal(
        fail("validation_failed", [{ field: "project", reason: "profile_run_active" }]),
      ),
    ).toBe("active");
    expect(
      deleteRefusal(fail("validation_failed", [{ field: "confirm_name", reason: "mismatch" }])),
    ).toBe("mismatch");
    expect(deleteRefusal(fail("forbidden"))).toBeNull();
  });
  it("lists projects with restore and delete", () => {
    rpc.data["projects.archived.list"] = {
      items: [item(), item({ id: "a2", slug: "batch", name: "Batch", active_scans: 1 })],
      total: 2,
    };
    render(<ArchivedProjects />, { wrapper: Providers });
    expect(screen.getByTestId("archived-legacy")).toBeTruthy();
    expect(screen.getByText("A scan or profile run is still active")).toBeTruthy();
    fireEvent.click(
      within(screen.getByTestId("archived-legacy")).getByRole("button", { name: "Restore" }),
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Restore" }).at(-1) as HTMLElement);
    expect(rpc.mutate).toHaveBeenCalledWith("projects.restore", { id: "a1" });
  });
  it("delete needs the typed name, lists what goes and what stays, then sends it", () => {
    rpc.data["projects.archived.list"] = { items: [item()], total: 1 };
    render(<ArchivedProjects />, { wrapper: Providers });
    fireEvent.click(
      within(screen.getByTestId("archived-legacy")).getByRole("button", {
        name: "Delete for good",
      }),
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/41 scans and 212 findings/)).toBeTruthy();
    expect(within(dialog).getByText(/entries of the audit log/)).toBeTruthy();
    const confirm = within(dialog).getByRole("button", {
      name: "Delete for good",
    }) as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Type the project name to confirm"), {
      target: { value: "Legacy Portal" },
    });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    expect(rpc.mutate).toHaveBeenCalledWith("projects.delete", {
      id: "a1",
      confirm_name: "Legacy Portal",
    });
  });
  it("explains the refusal while a scan is running", () => {
    rpc.data["projects.archived.list"] = { items: [item({ active_scans: 1 })], total: 1 };
    rpc.errors["projects.delete"] = fail("validation_failed", [
      { field: "project", reason: "scan_active" },
    ]);
    render(<ArchivedProjects />, { wrapper: Providers });
    fireEvent.click(
      within(screen.getByTestId("archived-legacy")).getByRole("button", {
        name: "Delete for good",
      }),
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getAllByText(/still active/).length).toBeGreaterThan(0);
  });
  it("shows an empty state", () => {
    rpc.data["projects.archived.list"] = { items: [], total: 0 };
    render(<ArchivedProjects />, { wrapper: Providers });
    expect(screen.getByText("No archived projects")).toBeTruthy();
  });
});

describe("moving models within a row", () => {
  const seat = (id: string) => ({ modelId: id, reason: null });
  const ids = (s: Seats | null) => s?.map((x) => x?.modelId ?? null) ?? null;
  const row = (...x: (string | null)[]): Seats => [
    x[0] ? seat(x[0]) : null,
    x[1] ? seat(x[1]) : null,
    x[2] ? seat(x[2]) : null,
  ];
  it("swaps two filled places", () => {
    expect(ids(moveSeat(row("a", "b", "c"), 0, 2))).toEqual(["c", "b", "a"]);
    expect(ids(moveSeat(row("a", "b", "c"), 2, 1))).toEqual(["a", "c", "b"]);
  });
  it("marks the moved places as hand picked", () => {
    const next = moveSeat(row("a", "b"), 0, 1);
    expect(next?.[0]?.reason).toBe("hand_picked");
    expect(next?.[1]?.reason).toBe("hand_picked");
  });
  it("onto an empty place the model goes last and the primary is never empty", () => {
    expect(ids(moveSeat(row("a", "b", null), 0, 2))).toEqual(["b", "a", null]);
    expect(ids(moveSeat(row("a", null, null), 0, 2))).toBeNull();
    expect(ids(moveSeat(row("a", "b", null), 1, 2))).toBeNull();
  });
  it("does nothing for the same place or an empty source", () => {
    expect(moveSeat(row("a", "b"), 1, 1)).toBeNull();
    expect(moveSeat(row("a", null), 1, 0)).toBeNull();
    expect(moveSeat(row("a", "b"), 0, 3)).toBeNull();
  });
});

describe("assignment drag and drop", () => {
  const ref = (id: string, name: string) => ({
    id,
    connector_id: "k1",
    connector_name: "prov",
    model_name: name,
    display_name: name,
  });
  const llm = (id: string, name: string) =>
    ({
      id,
      connector_id: "k1",
      model_name: name,
      enabled: true,
      price_input: 1,
      price_output: 1,
      supports_tools: true,
      tier: "standard",
      health: { state: "healthy" },
      evaluation: { status: "evaluated", score: 80 },
    }) as unknown as LlmModel;
  const models = [llm("m1", "alpha"), llm("m2", "beta"), llm("m3", "gamma")];
  const cfg = (group: string, chain: string[]) => ({
    id: `c-${group}`,
    project_id: null,
    agent_group: group,
    primary: ref(chain[0] as string, chain[0] as string),
    backups: chain.slice(1).map((c) => ref(c, c)),
    ensemble_models: [],
    max_iterations: 10,
    max_output_tokens: null,
    decision_engine: null,
  });
  const dt = () => ({ setData: vi.fn(), effectAllowed: "", dropEffect: "" });
  function mount() {
    rpc.data["agent_configs.get"] = {
      global: [cfg("hunters", ["m1", "m2", "m3"]), cfg("critic", ["m2", "m1"])],
    };
    rpc.data["llm_assignment.get"] = { proposal: null };
    render(
      <AssignmentSection
        models={models}
        connectorNames={new Map([["k1", "prov"]])}
        settings={undefined}
      />,
      { wrapper: Providers },
    );
  }
  it("a drop on another place of the row swaps the two models and saves like a hand edit", () => {
    mount();
    const from = screen.getByTestId("seat-hunters-0");
    const to = screen.getByTestId("seat-hunters-2");
    fireEvent.dragStart(from, { dataTransfer: dt() });
    expect(to.getAttribute("data-drop-target")).toBe("true");
    fireEvent.dragOver(to, { dataTransfer: dt() });
    fireEvent.drop(to, { dataTransfer: dt() });
    expect(rpc.mutate).toHaveBeenCalledWith(
      "agent_configs.put",
      expect.objectContaining({
        agent_group: "hunters",
        primary_model_id: "m3",
        backup_model_ids: ["m2", "m1"],
      }),
    );
  });
  it("another row is not a drop target", () => {
    mount();
    fireEvent.dragStart(screen.getByTestId("seat-hunters-0"), { dataTransfer: dt() });
    const other = screen.getByTestId("seat-critic-1");
    expect(other.getAttribute("data-drop-target")).toBeNull();
    fireEvent.drop(other, { dataTransfer: dt() });
    expect(rpc.mutate).not.toHaveBeenCalled();
  });
  it("move buttons swap with the neighbour and are off at the ends", () => {
    mount();
    const left = (g: string, i: number) =>
      screen
        .getAllByRole("button", { name: /one place left/ })
        .filter((b) => b.closest(`[data-testid="seat-${g}-${i}"]`))[0] as HTMLButtonElement;
    const right = (g: string, i: number) =>
      screen
        .getAllByRole("button", { name: /one place right/ })
        .filter((b) => b.closest(`[data-testid="seat-${g}-${i}"]`))[0] as HTMLButtonElement;
    expect(left("hunters", 0).disabled).toBe(true);
    expect(right("hunters", 2).disabled).toBe(true);
    expect(right("critic", 1).disabled).toBe(true);
    fireEvent.click(right("hunters", 0));
    expect(rpc.mutate).toHaveBeenCalledWith(
      "agent_configs.put",
      expect.objectContaining({ primary_model_id: "m2", backup_model_ids: ["m1", "m3"] }),
    );
  });
  it("inside a proposal under review a swap only reorders the proposal", () => {
    const seatOf = (id: string) => ({
      model: ref(id, id),
      headline: "best_score",
      reasons: [],
      score: 80,
      price_input: 1,
      price_output: 1,
    });
    rpc.data["agent_configs.get"] = { global: [cfg("hunters", ["m1", "m2", "m3"])] };
    rpc.data["llm_assignment.get"] = {
      proposal: {
        id: "pr1",
        status: "ready",
        origin: "manual",
        method: "rule",
        method_applied: "rule",
        referee_model: null,
        legacy: false,
        error: null,
        cost_spent_micros: 0,
        groups: [
          {
            agent_group: "hunters",
            primary: seatOf("m3"),
            backups: [seatOf("m2"), seatOf("m1")],
            candidates: [],
            warnings: [],
            better: true,
          },
        ],
        better_groups: ["hunters"],
      },
    };
    render(
      <AssignmentSection
        models={models}
        connectorNames={new Map([["k1", "prov"]])}
        settings={undefined}
      />,
      { wrapper: Providers },
    );
    fireEvent.click(screen.getByRole("button", { name: "Review proposal" }));
    const from = screen.getByTestId("seat-hunters-0");
    const to = screen.getByTestId("seat-hunters-1");
    fireEvent.dragStart(from, { dataTransfer: dt() });
    fireEvent.drop(to, { dataTransfer: dt() });
    expect(rpc.mutate).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm assignment" }));
    expect(rpc.mutate).toHaveBeenCalledWith(
      "llm_assignment.apply",
      expect.objectContaining({
        proposal_id: "pr1",
        groups: [
          { agent_group: "hunters", primary_model_id: "m2", backup_model_ids: ["m3", "m1"] },
        ],
      }),
    );
  });
  it("discarding a proposal asks the server and hides it", () => {
    const seatOf = (id: string) => ({
      model: ref(id, id),
      headline: "best_score",
      reasons: [],
      score: 80,
      price_input: 1,
      price_output: 1,
    });
    rpc.data["agent_configs.get"] = { global: [cfg("hunters", ["m1", "m2", "m3"])] };
    rpc.data["llm_assignment.get"] = {
      proposal: {
        id: "pr7",
        status: "ready",
        origin: "auto",
        method: "rule",
        method_applied: "rule",
        referee_model: null,
        legacy: false,
        error: null,
        cost_spent_micros: 0,
        groups: [
          {
            agent_group: "hunters",
            primary: seatOf("m3"),
            backups: [seatOf("m2"), seatOf("m1")],
            candidates: [],
            warnings: [],
            better: true,
          },
        ],
        better_groups: ["hunters"],
      },
    };
    render(
      <AssignmentSection
        models={models}
        connectorNames={new Map([["k1", "prov"]])}
        settings={undefined}
      />,
      { wrapper: Providers },
    );
    fireEvent.click(screen.getByRole("button", { name: "Review proposal" }));
    fireEvent.click(screen.getByRole("button", { name: "Discard proposal" }));
    expect(rpc.mutate).toHaveBeenCalledWith("llm_assignment.discard", { proposal_id: "pr7" });
    expect(screen.queryByRole("button", { name: "Confirm assignment" })).toBeNull();
  });
});
