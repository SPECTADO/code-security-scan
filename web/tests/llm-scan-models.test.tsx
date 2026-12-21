// What a scan says about its models (docs/design/stage2.md § 34.17): the switch events in words,
// the provider's text never shown to members, and the link to the settings for administrators.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import type { ModelSwitch, Scan } from "@/api/types";
import { ModelSwitchesNotice } from "@/features/scans/failover";
import { I18nProvider } from "@/i18n";

const session = vi.hoisted(() => ({ role: "admin" as "admin" | "user" }));
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: session.role, id: "u1", username: "x", display_name: "X" } }),
}));

function Providers({ children, locale = "en" }: { children: ReactNode; locale?: "en" | "cs" }) {
  return (
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider initial={locale}>
        <MemoryRouter>{children}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>
  );
}

const sw = (over: Partial<ModelSwitch>): ModelSwitch => ({
  at: "2026-12-20T11:16:00Z",
  agent_group: "hunters",
  kind: "switched",
  from_model_id: "a",
  from_model_name: "claude-sonnet-4",
  from_role: "primary",
  to_model_id: "b",
  to_model_name: "gpt-4.1",
  to_role: "backup_1",
  error_class: "insufficient_credit",
  http_status: 402,
  cause: "connector",
  out_until: null,
  ...over,
});
const scan = (switches: ModelSwitch[]) => ({ model_switches: switches }) as unknown as Scan;

describe("model switches of a scan", () => {
  it("shows nothing when no model was switched", () => {
    const { container } = render(
      <Providers>
        <ModelSwitchesNotice scan={scan([])} />
      </Providers>,
    );
    expect(container.textContent).toBe("");
  });
  it("words a switch with the models, the role and the reason class", () => {
    render(
      <Providers>
        <ModelSwitchesNotice scan={scan([sw({})])} />
      </Providers>,
    );
    const n = screen.getByTestId("model-switches");
    expect(n.textContent).toContain("claude-sonnet-4");
    expect(n.textContent).toContain("gpt-4.1");
    expect(n.textContent).toContain("Backup 1");
    expect(n.textContent).toContain("no credit left");
    expect(n.textContent).toContain("HTTP 402");
  });
  it("an exhausted group and the fixed decision rule are said plainly", () => {
    render(
      <Providers>
        <ModelSwitchesNotice
          scan={scan([
            sw({ kind: "group_exhausted", to_model_name: null, to_role: null }),
            sw({ kind: "decision_fixed_rule", agent_group: "decision" }),
          ])}
        />
      </Providers>,
    );
    expect(screen.getByTestId("model-switches").textContent).toMatch(/fixed rule/i);
  });
  it("only an administrator gets the link to the settings", () => {
    session.role = "admin";
    const { unmount } = render(
      <Providers>
        <ModelSwitchesNotice scan={scan([sw({})])} />
      </Providers>,
    );
    expect(screen.getByRole("link").getAttribute("href")).toBe("/admin/llm");
    unmount();
    session.role = "user";
    render(
      <Providers>
        <ModelSwitchesNotice scan={scan([sw({})])} />
      </Providers>,
    );
    expect(screen.queryByRole("link")).toBeNull();
  });
  it("reads in Czech", () => {
    render(
      <Providers locale="cs">
        <ModelSwitchesNotice scan={scan([sw({})])} />
      </Providers>,
    );
    expect(screen.getByTestId("model-switches").textContent).toContain("gpt-4.1");
  });
});
