// Administration screens: pure logic (users, credentials, audit log), the per-day bars and the
// password-manager markup of the credential forms an admin fills in for someone else.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import type { AuditEntry, Project, User } from "@/api/types";
import { ToastProvider } from "@/components/feedback/Toaster";
import { DayBars } from "@/components/viz/DayBars";
import { CreateUserDialog } from "@/features/admin/CreateUserDialog";
import { CreateCredentialDialog, ReplaceTokenDialog } from "@/features/admin/CredentialDialogs";
import {
  auditFiltersFromParams,
  auditFiltersToParams,
  auditQuery,
  bucketByDay,
  buildUserPatch,
  dateInputToRfc3339,
  EMPTY_AUDIT_FILTERS,
  expiryState,
  flattenSummary,
  generatePassword,
  projectsByCredential,
  rfc3339ToDateInput,
  summaryLabel,
  userCapabilities,
  userForm,
  userStatus,
} from "@/features/admin/logic";
import { ResetPasswordDialog } from "@/features/admin/ResetPasswordDialog";
import { I18nProvider } from "@/i18n";

function user(extra: Partial<User> = {}): User {
  return {
    id: "u2",
    username: "carol",
    display_name: "Carol",
    email: "carol@example.test",
    role: "user",
    locale: "en",
    auth_source: "local",
    is_bootstrap_admin: false,
    disabled: false,
    locked_until: null,
    password_change_required: false,
    totp_enabled: false,
    passkey_count: 0,
    last_login_at: null,
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
    ...extra,
  };
}

function entry(id: number, at: string, outcome: AuditEntry["outcome"] = "success"): AuditEntry {
  return {
    id,
    occurred_at: at,
    actor: { kind: "user", user_id: "u1", label: "admin" },
    action: "user.created",
    target_type: "user",
    target_id: "u2",
    outcome,
    summary: null,
    ip: null,
    user_agent: null,
    request_id: null,
  };
}

describe("generatePassword", () => {
  it("has the requested length, only unambiguous characters, and differs between calls", () => {
    const a = generatePassword(24);
    expect(a).toHaveLength(24);
    expect(a).not.toMatch(/[0O1lI]/);
    expect(generatePassword(24)).not.toBe(a);
  });

  it("rejects biased bytes instead of folding them (rejection sampling)", () => {
    let calls = 0;
    const rng = {
      getRandomValues: (buf: Uint8Array) => {
        calls++;
        buf.fill(calls === 1 ? 255 : 0); // 255 is above the unbiased limit
        return buf;
      },
    } as unknown as Crypto;
    expect(generatePassword(4, rng)).toBe("aaaa");
    expect(calls).toBe(2);
  });
});

describe("users", () => {
  it("picks the most important status", () => {
    const now = Date.parse("2026-12-19T10:00:00Z");
    expect(userStatus(user(), now)).toBe("active");
    expect(userStatus(user({ password_change_required: true }), now)).toBe("password_pending");
    expect(userStatus(user({ locked_until: "2026-12-19T10:30:00Z" }), now)).toBe("locked");
    expect(userStatus(user({ locked_until: "2026-12-19T09:00:00Z" }), now)).toBe("active");
    expect(userStatus(user({ disabled: true, locked_until: "2026-12-20T00:00:00Z" }), now)).toBe(
      "disabled",
    );
  });

  it("builds a patch of changed fields only, clearing an emptied e-mail with null", () => {
    const u = user();
    expect(buildUserPatch(u, userForm(u))).toEqual({});
    expect(
      buildUserPatch(u, { ...userForm(u), display_name: " Carol S. ", email: "", role: "admin" }),
    ).toEqual({ display_name: "Carol S.", email: null, role: "admin" });
  });

  it("offers nothing destructive for the bootstrap admin or the own account", () => {
    const boot = userCapabilities(user({ id: "b", role: "admin", is_bootstrap_admin: true }), "me");
    expect(boot.protectedAdmin).toBe(true);
    expect([boot.canDelete, boot.canDisable, boot.canResetMfa, boot.canResetPassword]).toEqual([
      false,
      false,
      false,
      false,
    ]);
    const self = userCapabilities(user({ id: "me", role: "admin" }), "me");
    expect(self.self && !self.canChangeRole && !self.canDelete).toBe(true);
    const other = userCapabilities(user(), "me");
    expect(other.canDelete && other.canResetPassword && other.canChangeRole).toBe(true);
    expect(userCapabilities(user({ auth_source: "oidc" }), "me").canResetPassword).toBe(false);
  });
});

describe("GitHub credentials", () => {
  it("classifies the expiry", () => {
    const now = Date.parse("2026-12-19T00:00:00Z");
    expect(expiryState(null, false, now)).toBe("none");
    expect(expiryState("2026-12-01T00:00:00Z", true, now)).toBe("expired");
    expect(expiryState("2026-12-25T00:00:00Z", true, now)).toBe("soon");
    expect(expiryState("2027-06-01T00:00:00Z", false, now)).toBe("ok");
  });

  it("converts date inputs both ways and refuses garbage", () => {
    expect(dateInputToRfc3339("2027-06-01")).toBe("2027-06-01T00:00:00Z");
    expect(dateInputToRfc3339("")).toBeNull();
    expect(dateInputToRfc3339("06/01/2027")).toBeNull();
    expect(rfc3339ToDateInput("2027-06-01T00:00:00Z")).toBe("2027-06-01");
    expect(rfc3339ToDateInput(null)).toBe("");
  });

  it("groups projects by their credential", () => {
    const p = (id: string, cred: string | null) =>
      ({ id, name: id, github_credential: cred ? { id: cred, name: cred } : null }) as Project;
    const m = projectsByCredential([p("a", "c1"), p("b", null), p("c", "c1"), p("d", "c2")]);
    expect(m.get("c1")?.map((x) => x.id)).toEqual(["a", "c"]);
    expect(m.get("c2")).toHaveLength(1);
    expect(m.has("b")).toBe(false);
  });
});

describe("audit log", () => {
  it("round-trips filters through the URL and drops empty ones", () => {
    const f = { ...EMPTY_AUDIT_FILTERS, action: "auth.", target_type: "user" };
    const p = auditFiltersToParams(f);
    expect(p.toString()).toBe("action=auth.&target_type=user");
    expect(auditFiltersFromParams(p)).toEqual(f);
  });

  it("builds the query: whole local days, inclusive, and only a well-formed actor id", () => {
    const q = auditQuery(
      { ...EMPTY_AUDIT_FILTERS, actor_id: "not-a-uuid", from: "2026-12-01", to: "2026-12-02" },
      50,
    );
    expect(q.actor_id).toBeUndefined();
    expect(q.limit).toBe(50);
    expect(new Date(q.from as string).getTime()).toBe(new Date(2026, 11, 1).getTime());
    expect(new Date(q.to as string).getTime()).toBe(new Date(2026, 11, 3).getTime() - 1);
    const id = "0b9a4c1e-3f00-4c7a-9f53-1a2b3c4d5e6f";
    expect(auditQuery({ ...EMPTY_AUDIT_FILTERS, actor_id: id }, 10).actor_id).toBe(id);
  });

  it("flattens the summary into text lines without interpreting it", () => {
    expect(
      flattenSummary({
        name: "<img src=x onerror=alert(1)>",
        before: null,
        after: { level: "reader", tags: ["a", "b"] },
        empty: {},
      }),
    ).toEqual([
      { path: "name", value: "<img src=x onerror=alert(1)>" },
      { path: "before", value: "null" },
      { path: "after.level", value: "reader" },
      { path: "after.tags[0]", value: "a" },
      { path: "after.tags[1]", value: "b" },
      { path: "empty", value: "{}" },
    ]);
    expect(flattenSummary(null)).toEqual([{ path: "value", value: "null" }]);
    expect(flattenSummary(42)).toEqual([{ path: "value", value: "42" }]);
  });

  it("labels targets from the summary when possible", () => {
    expect(summaryLabel({ name: "acme" })).toBe("acme");
    expect(summaryLabel({ username: "bob" })).toBe("bob");
    expect(summaryLabel(["x"])).toBeNull();
    expect(summaryLabel(null)).toBeNull();
    // Updates: the new name, else the old one.
    expect(summaryLabel({ before: { name: "ci" }, after: { name: "ci-scans" } })).toBe("ci-scans");
    expect(summaryLabel({ before: { name: "ci" }, after: { description: "x" } })).toBe("ci");
    expect(summaryLabel({ before: { stage_url: null }, after: { stage_url: "x" } })).toBeNull();
  });

  it("counts loaded entries per local day, including empty days in between", () => {
    const at = (d: number, h: number) => new Date(2026, 11, d, h).toISOString();
    const days = bucketByDay([
      entry(4, at(19, 10)),
      entry(3, at(19, 8), "failure"),
      entry(2, at(17, 12), "denied"),
      entry(1, at(16, 9)),
    ]);
    expect(days.map((d) => [d.day, d.total, d.failed])).toEqual([
      ["2026-12-16", 1, 0],
      ["2026-12-17", 1, 1],
      ["2026-12-18", 0, 0],
      ["2026-12-19", 2, 1],
    ]);
    expect(bucketByDay([])).toEqual([]);
    expect(bucketByDay([entry(2, at(19, 1)), entry(1, at(1, 1))], 5)).toHaveLength(5);
  });
});

describe("DayBars", () => {
  it("draws one bar per non-empty day and describes every day in text", () => {
    const { container } = render(
      <DayBars
        label="Entries per day"
        bars={[
          { label: "17 Dec", total: 2, highlighted: 1 },
          { label: "18 Dec", total: 0 },
          { label: "19 Dec", total: 4 },
        ]}
      />,
    );
    expect(
      screen.getByRole("img", { name: "Entries per day. 17 Dec: 2, 18 Dec: 0, 19 Dec: 4" }),
    ).toBeTruthy();
    // Volume is neutral; only the failures carry a (state) colour.
    expect(container.querySelectorAll('rect[class~="fill-muted-foreground/35"]')).toHaveLength(2);
    expect(container.querySelectorAll("rect.fill-state-error")).toHaveLength(1);
  });

  it("names the highlighted part in the text alternative and the tooltips", () => {
    const { container } = render(
      <DayBars
        label="Entries per day"
        highlightLabel="failed"
        bars={[
          { label: "17 Dec", total: 2, highlighted: 1 },
          { label: "18 Dec", total: 3 },
        ]}
      />,
    );
    expect(
      screen.getByRole("img", { name: "Entries per day. 17 Dec: 2 (failed 1), 18 Dec: 3" }),
    ).toBeTruthy();
    expect([...container.querySelectorAll("title")].map((t) => t.textContent)).toEqual([
      "17 Dec: 2 (failed 1)",
      "18 Dec: 3",
    ]);
  });
});

function Providers({ children }: { children: ReactNode }) {
  const qc = new QueryClient();
  return (
    <QueryClientProvider client={qc}>
      <I18nProvider initial="en">
        <ToastProvider closeLabel="Close">
          <MemoryRouter>{children}</MemoryRouter>
        </ToastProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}

function field(id: string): HTMLInputElement {
  const el = document.getElementById(id) as HTMLInputElement | null;
  if (!el) throw new Error(`missing #${id}`);
  return el;
}

describe("credential forms of the administration screens", () => {
  it("create user: a real form; the new user's name and password never use the admin's autofill", () => {
    render(
      <Providers>
        <CreateUserDialog open onOpenChange={() => undefined} />
      </Providers>,
    );
    const form = document.getElementById("create-user-form");
    expect(form?.tagName).toBe("FORM");
    expect(form?.querySelector("button[type=submit]")).not.toBeNull();
    const pw = field("cu-password");
    expect(pw.type).toBe("password");
    expect(pw.name).toBe("initial_password");
    expect(pw.getAttribute("autocomplete")).toBe("off");
    expect(field("cu-username").getAttribute("autocomplete")).toBe("off");
    expect(document.querySelector('label[for="cu-password"]')).not.toBeNull();
    expect(document.querySelector('label[for="cu-username"]')).not.toBeNull();
  });

  it("reset password: autocomplete off on the password set for someone else", () => {
    render(
      <Providers>
        <ResetPasswordDialog user={user()} open onOpenChange={() => undefined} />
      </Providers>,
    );
    expect(document.getElementById("reset-password-form")?.tagName).toBe("FORM");
    const pw = field("rp-password");
    expect([pw.type, pw.name, pw.getAttribute("autocomplete")]).toEqual([
      "password",
      "new_password",
      "off",
    ]);
  });

  it("GitHub token: type=password, autocomplete off, never prefilled", () => {
    const cred = {
      id: "c1",
      name: "acme",
      description: "",
      token_hint: "x9Qz",
      expires_at: null,
      expiry_warning: false,
      check_status: "ok" as const,
      last_checked_at: null,
      project_count: 1,
      reported_expires_at: null,
      failing_projects: [],
      created_by: null,
      created_at: "2026-12-01T00:00:00Z",
      updated_at: "2026-12-01T00:00:00Z",
    };
    render(
      <Providers>
        <CreateCredentialDialog open onOpenChange={() => undefined} />
        <ReplaceTokenDialog credential={cred} onClose={() => undefined} />
      </Providers>,
    );
    for (const id of ["gc-token", "gr-token"]) {
      const tok = field(id);
      expect([tok.type, tok.name, tok.getAttribute("autocomplete"), tok.value]).toEqual([
        "password",
        "token",
        "off",
        "",
      ]);
    }
  });
});
