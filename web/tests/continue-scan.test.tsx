// Continuing an unfinished scan (ADR 0046, docs/design/stage2.md § 32): what the screens show of
// the server's `continuation` answer. The web never decides eligibility; these tests feed answers
// and check the words, the links, the disabled states and the refusals of `scans.continue`.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { type AnyErrorCode, ApiError } from "@/api/errors";
import type {
  Locale,
  Project,
  Scan,
  ScanChain,
  ScanContinuation,
  ScanContinueReason,
  ScanStatus,
} from "@/api/types";
import { SCAN_CONTINUE_REASON_VALUES } from "@/api/types";
import {
  ChainCard,
  ChainMarkers,
  ContinueAction,
  ContinueScanDialog,
} from "@/features/scans/Continue";
import { chainLink, continueAction, inChain, unitTotals } from "@/features/scans/continuation";
import { continueErrorText } from "@/features/scans/errors";
import { I18nProvider, translate } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

const session = vi.hoisted(() => ({ role: "user" as "admin" | "user" }));
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: session.role, id: "u1", username: "x", display_name: "X" } }),
}));

// The dialog reads three methods and writes one; the answers are set per test.
const rpc = vi.hoisted(() => ({
  data: {} as Record<string, unknown>,
  mutate: vi.fn(),
  error: null as unknown,
}));
vi.mock("@/components/feedback/Toaster", () => ({ useToast: () => vi.fn() }));
vi.mock("react-router", async (orig) => ({
  ...(await orig<typeof import("react-router")>()),
  useNavigate: () => vi.fn(),
}));
vi.mock("@/api/queries", () => ({
  useRpc: (method: string) => ({ data: rpc.data[method], isPending: false, isError: false }),
  useRpcMutation: () => ({
    mutate: rpc.mutate,
    reset: vi.fn(),
    isPending: false,
    error: rpc.error,
  }),
}));

const project = { id: "p1" } as Project;
const fail = (code: AnyErrorCode, fields: { field: string; reason: string }[] = [], status = 400) =>
  new ApiError(code, {
    status,
    body: { code, message: "x", fields, retry_after_seconds: null, request_id: null } as never,
  });
const t =
  (locale: Locale) => (k: Parameters<typeof translate>[1], v?: Record<string, string | number>) =>
    translate(locale, k, v);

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

const cont = (over: Partial<ScanContinuation> = {}): ScanContinuation => ({
  scan_id: "s1",
  kind: "full",
  available: true,
  reason: null,
  group: null,
  retry_after_seconds: null,
  used_today: 1,
  daily_cap: 4,
  continuable_until: "2026-12-30T10:00:00Z",
  ...over,
});
const unavailable = (reason: ScanContinueReason, over: Partial<ScanContinuation> = {}) =>
  cont({ available: false, reason, ...over });
const scan = (status: ScanStatus, continuation: ScanContinuation | null) => ({
  status,
  continuation,
});

describe("continueAction: what the answer turns into", () => {
  const act = (s: ReturnType<typeof scan>, admin = false) =>
    continueAction(s, project, admin, t("en"));

  it("enables the action for an eligible partial or failed scan", () => {
    expect(act(scan("partial", cont()))).toEqual({ mode: "enabled" });
    expect(act(scan("failed", cont()))).toEqual({ mode: "enabled" });
  });

  it("offers nothing where the action does not apply", () => {
    expect(act(scan("partial", null)).mode).toBe("none");
    for (const r of [
      "not_allowed",
      "kind_not_continuable",
      "not_unfinished",
      "already_continued",
    ] as const) {
      expect(act(scan("partial", unavailable(r))).mode).toBe("none");
    }
    // A completed scan never gets the action, whatever the answer says.
    expect(act(scan("completed", cont())).mode).toBe("none");
  });

  it("disables it with the reason in words for every other reason", () => {
    const own: [ScanContinueReason, string][] = [
      ["no_usable_work", en["scans.continue.reason.no_usable_work"]],
      ["superseded", en["scans.continue.reason.superseded"]],
      ["too_old", en["scans.continue.reason.too_old"]],
      ["data_pruned", en["scans.continue.reason.data_pruned"]],
      ["project_not_ready", en["scans.unavail.project_not_ready"]],
      ["scan_active", en["scans.unavail.scan_active"]],
    ];
    for (const [reason, text] of own) {
      const a = act(scan("partial", unavailable(reason)));
      expect(a.mode, reason).toBe("disabled");
      if (a.mode === "disabled") expect(a.text, reason).toContain(text.slice(0, 25));
    }
  });

  it("reuses the start texts: cap with the time left, models with the group, links for admins", () => {
    const cap = act(
      scan(
        "partial",
        unavailable("cap_reached", { retry_after_seconds: 7200, used_today: 4, daily_cap: 4 }),
      ),
    );
    expect(cap.mode === "disabled" && cap.text).toContain("4 of 4");
    const models = act(scan("partial", unavailable("no_usable_models", { group: "critic" })), true);
    expect(models.mode === "disabled" && models.fix?.to).toBe("/admin/llm");
    const member = act(scan("partial", unavailable("no_connector")), false);
    expect(member.mode === "disabled" && member.fix).toBeNull();
  });

  it("has a text for every reason the server can give (none falls through)", () => {
    for (const reason of SCAN_CONTINUE_REASON_VALUES) {
      const a = act(scan("partial", unavailable(reason, { retry_after_seconds: 60 })));
      if (a.mode === "disabled") {
        expect(a.text.length, reason).toBeGreaterThan(10);
        expect(a.text, reason).not.toContain("scans.");
      }
    }
  });
});

describe("ContinueAction rendering", () => {
  it("renders an enabled button that opens", () => {
    const open = vi.fn();
    render(
      <Providers>
        <ContinueAction project={project} scan={scan("partial", cont())} onOpen={open} />
      </Providers>,
    );
    const b = screen.getByRole("button", {
      name: en["scans.continue.action"],
    }) as HTMLButtonElement;
    expect(b.disabled).toBe(false);
    fireEvent.click(b);
    expect(open).toHaveBeenCalledTimes(1);
  });

  for (const reason of ["no_usable_work", "superseded", "too_old", "data_pruned"] as const) {
    it(`renders ${reason} as a disabled button with its text, in en and cs`, () => {
      for (const [locale, msgs] of [
        ["en", en],
        ["cs", cs],
      ] as const) {
        const { unmount } = render(
          <Providers locale={locale}>
            <ContinueAction
              project={project}
              scan={scan("partial", unavailable(reason))}
              onOpen={vi.fn()}
            />
          </Providers>,
        );
        const b = screen.getByRole("button") as HTMLButtonElement;
        expect(b.disabled).toBe(true);
        const hint = screen.getByText(msgs[`scans.continue.reason.${reason}`]);
        expect(b.getAttribute("aria-describedby")).toBe(hint.id);
        unmount();
      }
    });
  }

  it("renders nothing for a reader and for a scan that was already continued", () => {
    const { container, rerender } = render(
      <Providers>
        <ContinueAction
          project={project}
          scan={scan("partial", unavailable("not_allowed"))}
          onOpen={vi.fn()}
        />
      </Providers>,
    );
    expect(container.querySelector("button")).toBeNull();
    rerender(
      <Providers>
        <ContinueAction
          project={project}
          scan={scan("partial", unavailable("already_continued"))}
          onOpen={vi.fn()}
        />
      </Providers>,
    );
    expect(container.querySelector("button")).toBeNull();
  });

  it("shows the cap text and no fix link to a member, a link to an administrator", () => {
    const c = unavailable("no_connector");
    const { unmount } = render(
      <Providers who="user">
        <ContinueAction project={project} scan={scan("failed", c)} onOpen={vi.fn()} />
      </Providers>,
    );
    expect(screen.queryByRole("link")).toBeNull();
    unmount();
    render(
      <Providers who="admin">
        <ContinueAction project={project} scan={scan("failed", c)} onOpen={vi.fn()} />
      </Providers>,
    );
    expect(screen.getByRole("link").getAttribute("href")).toBe("/admin/llm");
  });
});

describe("chain card, markers and helpers", () => {
  const chain: ScanChain = {
    root_scan_id: "a",
    links: [
      {
        id: "a",
        status: "partial",
        partial_reasons: ["budget_exhausted"],
        created_at: "2026-12-18T10:00:00Z",
        finished_at: "2026-12-18T11:00:00Z",
      },
      {
        id: "b",
        status: "completed",
        partial_reasons: [],
        created_at: "2026-12-19T10:00:00Z",
        finished_at: "2026-12-19T11:00:00Z",
      },
    ],
    totals: {
      cost_spent_micros: 14_800_000,
      cost_incomplete: true,
      tokens_in: 2_000_000,
      tokens_out: 300_000,
      llm_calls: 592,
      duration_seconds: 5400,
      findings_new: 5,
    },
  };
  const detail = (over: Partial<Scan>) =>
    ({ id: "b", continues_scan_id: "a", continued_by_scan_id: null, chain, ...over }) as Scan;

  it("links both ways and shows the totals once", () => {
    const { unmount } = render(
      <Providers>
        <ChainCard project={project} scan={detail({})} />
      </Providers>,
    );
    const earlier = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    expect(earlier).toContain("/projects/p1/scans/a");
    expect(screen.getByText(/Continues the scan of/)).toBeTruthy();
    expect(screen.getByText("$14.80")).toBeTruthy();
    expect(screen.getByText("(incomplete)")).toBeTruthy();
    expect(screen.getByText("592")).toBeTruthy();
    unmount();
    render(
      <Providers>
        <ChainCard
          project={project}
          scan={detail({ id: "a", continues_scan_id: null, continued_by_scan_id: "b" })}
        />
      </Providers>,
    );
    expect(screen.getByText(/Continued by the scan of/)).toBeTruthy();
    expect(screen.getAllByRole("link").map((a) => a.getAttribute("href"))).toContain(
      "/projects/p1/scans/b",
    );
  });

  it("renders nothing for a scan outside any chain", () => {
    const { container } = render(
      <Providers>
        <ChainCard project={project} scan={detail({ continues_scan_id: null, chain: null })} />
      </Providers>,
    );
    expect(container.firstChild).toBeNull();
  });

  it("marks both ends in the list", () => {
    render(
      <Providers>
        <ChainMarkers scan={{ continues_scan_id: "a", continued_by_scan_id: "c" }} />
      </Providers>,
    );
    expect(screen.getByTestId("marker-continuation").textContent).toContain(
      en["scans.continue.marker_continues"],
    );
    expect(screen.getByTestId("marker-continued").textContent).toContain(
      en["scans.continue.marker_continued"],
    );
  });

  it("helpers", () => {
    expect(chainLink(chain, "a")?.status).toBe("partial");
    expect(chainLink(chain, "zz")).toBeNull();
    expect(chainLink(null, "a")).toBeNull();
    expect(inChain({ continues_scan_id: null, continued_by_scan_id: null })).toBe(false);
    expect(inChain({ continues_scan_id: "a", continued_by_scan_id: null })).toBe(true);
    expect(
      unitTotals(
        [
          { units: 10, units_complete: 7 },
          { units: 4, units_complete: 4 },
        ],
        2,
      ),
    ).toEqual({ done: 11, total: 14 });
    // Not every row was read: no invented numbers.
    expect(unitTotals([{ units: 10, units_complete: 7 }], 3)).toBeNull();
    expect(unitTotals([], 0)).toBeNull();
  });
});

describe("confirm dialog", () => {
  beforeEach(() => {
    rpc.mutate.mockReset();
    rpc.error = null;
    rpc.data = {
      "projects.scan_config.get": { effective: { cost_ceiling_micros: 20_000_000 } },
      "scans.coverage": { items: [{ units: 120, units_complete: 90 }], total: 1 },
      "scans.candidates": { total: 6 },
    };
  });
  const dialog = (
    kind: "full" | "quick",
    who: "admin" | "user",
    c = cont({ kind }),
    locale: Locale = "en",
    status: "partial" | "failed" = "partial",
  ) =>
    render(
      <Providers who={who} locale={locale}>
        <ContinueScanDialog
          project={project}
          scan={{
            id: "s1",
            status,
            kind,
            commit_sha: "0123456789abcdef",
            continuation: c,
          }}
          open
          onOpenChange={vi.fn()}
        />
      </Providers>,
    );

  it("states the commit, what is taken over, the cap with used/cap and the fresh ceiling", () => {
    dialog("full", "user");
    const facts = screen.getByTestId("continue-facts").textContent ?? "";
    expect(facts).toContain("0123456");
    expect(facts).not.toContain("0123456789");
    expect(facts).toContain("units done: 90 of 120; candidates waiting for the Critic: 6");
    expect(facts).toContain("1 of 4");
    expect(facts).toContain("$20.00");
    expect(facts).toContain(en["scans.continue.caveat"]);
    expect(screen.getByText(/can be continued until/)).toBeTruthy();
  });

  it("tells a quick scan apart and leaves out the threat model caveat", () => {
    dialog("quick", "user");
    const facts = screen.getByTestId("continue-facts").textContent ?? "";
    expect(facts).toContain("locations already judged are not paid for again");
    expect(facts).not.toContain(en["scans.continue.caveat"]);
  });

  it("says administrators are not limited", () => {
    dialog("full", "admin", cont({ daily_cap: null }));
    expect(screen.getByTestId("continue-facts").textContent).toContain(
      en["scans.continue.cap_admin"],
    );
  });

  it("falls back to a plain sentence while the counts are not known", () => {
    rpc.data = { "projects.scan_config.get": undefined };
    dialog("full", "user");
    expect(screen.getByTestId("continue-facts").textContent).toContain("0123456");
    expect(screen.getByTestId("continue-facts").textContent).not.toContain("units done");
  });

  it("gives no counts for a failed scan, whose waiting candidates are not listed", () => {
    // A failed scan never ran finalise: its waiting candidates are still `pending`, which
    // `scans.candidates` does not list, so a count would understate what is carried over.
    dialog("full", "user", cont(), "en", "failed");
    const facts = screen.getByTestId("continue-facts").textContent ?? "";
    expect(facts).toContain("0123456");
    expect(facts).not.toContain("units done");
    expect(facts).toContain(en["scans.continue.what_full_plain"].split("{")[0]);
  });

  it("sends only the scan id when confirmed", () => {
    dialog("full", "user");
    fireEvent.click(screen.getByRole("button", { name: en["scans.continue.action"] }));
    expect(rpc.mutate).toHaveBeenCalledWith({ scan_id: "s1" });
  });

  it("shows the server's refusal inside the dialog, in Czech too", () => {
    rpc.error = fail("validation_failed", [{ field: "scan_id", reason: "superseded" }]);
    dialog("full", "user", cont(), "cs");
    expect(screen.getByRole("alert").textContent).toContain(cs["scans.continue.reason.superseded"]);
  });
});

describe("continueErrorText", () => {
  const text = (e: unknown) => continueErrorText(t("en"), e, "full");

  it("turns each continuation refusal into its sentence", () => {
    for (const r of [
      "kind_not_continuable",
      "not_unfinished",
      "no_usable_work",
      "already_continued",
      "superseded",
      "too_old",
      "data_pruned",
    ] as const) {
      expect(text(fail("validation_failed", [{ field: "scan_id", reason: r }]))).toBe(
        en[`scans.continue.reason.${r}`],
      );
    }
    expect(text(fail("validation_failed", [{ field: "scan_id", reason: "weird" }]))).toBe(
      en["scans.continue.reason.unknown"],
    );
  });

  it("falls back to the start refusals for the rest", () => {
    expect(text(fail("conflict", [], 409))).toBe(en["scans.err.conflict"]);
    expect(text(fail("too_many_requests", [], 429))).toBe(en["scans.err.cap"]);
    expect(text(fail("validation_failed", [{ field: "models", reason: "no_usable_models" }]))).toBe(
      en["scans.err.no_models"],
    );
  });
});

describe("messages", () => {
  it("has the same continuation keys in en and cs", () => {
    const pick = (m: Record<string, string>) =>
      Object.keys(m)
        .filter((k) => /^scans\.(continue|chain)\.|^scans\.ns\.continue/.test(k))
        .sort();
    expect(pick(cs)).toEqual(pick(en));
    expect(pick(en).length).toBeGreaterThan(40);
  });

  it("keeps the placeholders of every continuation text in both languages", () => {
    const vars = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort().join();
    for (const k of Object.keys(en).filter((x) => /^scans\.(continue|chain)\./.test(x))) {
      expect(vars(cs[k as keyof typeof cs]), k).toBe(vars(en[k as keyof typeof en]));
    }
  });
});
