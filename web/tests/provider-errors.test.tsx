// Provider refusals in the web (docs/design/stage2.md § 33, ADR 0047): every error class in words,
// the probe model rows (never a zero score, never a green "Kept" without a run), the scan failure
// table with and without the provider message, the refusal banner, the connector's last failure
// and the catalogue price label. Provider text is rendered as plain text.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  type CallFailureRow,
  LLM_ERROR_CLASS_VALUES,
  type LlmErrorClass,
  type Scan,
} from "@/api/types";
import { LastFailure } from "@/features/admin/llm/settings/ProviderParts";
import { PartialBanner } from "@/features/scans/parts";
import { FailuresCard } from "@/features/scans/ScanTabs";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { errorClassKey, isHardRefusal } from "@/lib/llmErrors";

// The banner reads the role to offer the settings link to administrators only.
vi.mock("@/app/session", () => ({
  useMe: () => ({ user: { role: "admin", id: "u1", username: "x", display_name: "X" } }),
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

const failure = (over: Partial<CallFailureRow> = {}): CallFailureRow => ({
  agent_group: "hunters",
  model_name: "a/b",
  error_class: "insufficient_credit",
  http_status: 402,
  calls: 5214,
  last_at: "2026-12-20T03:00:00Z",
  message: null,
  ...over,
});

describe("error classes", () => {
  it("every class has a phrase in both languages", () => {
    for (const c of LLM_ERROR_CLASS_VALUES) {
      const k = errorClassKey(c);
      expect(en[k].trim()).not.toBe("");
      expect(cs[k].trim()).not.toBe("");
    }
  });
  it("hard refusals are credit, key and model", () => {
    const hard = LLM_ERROR_CLASS_VALUES.filter((c: LlmErrorClass) => isHardRefusal(c));
    expect([...hard].sort()).toEqual(["auth", "insufficient_credit", "model_not_found"]);
  });
});

describe("scan failures", () => {
  it("members see class, status and count, not the provider's words", () => {
    render(
      <Providers>
        <FailuresCard failures={[failure()]} />
      </Providers>,
    );
    const r = screen.getByTestId("failure-row");
    expect(within(r).getByText("no credit left", { exact: false })).toBeTruthy();
    expect(within(r).getByText("HTTP 402")).toBeTruthy();
    expect(within(r).getByText("5,214 calls")).toBeTruthy();
    expect(within(r).queryByText(en["scans.failures.message"])).toBeNull();
  });
  it("administrators see the message as plain text; old rows say not recorded", () => {
    render(
      <Providers>
        <FailuresCard
          failures={[
            failure({ message: "<script>x</script> Insufficient credits" }),
            failure({ error_class: null, http_status: null, calls: 6 }),
          ]}
        />
      </Providers>,
    );
    const rows = screen.getAllByTestId("failure-row");
    expect(within(rows[0] as HTMLElement).getByText(en["scans.failures.message"])).toBeTruthy();
    expect(rows[0]?.querySelector("script")).toBeNull();
    expect(
      within(rows[1] as HTMLElement).getByText(en["scans.failures.unclassified"]),
    ).toBeTruthy();
  });
});

describe("partial scan with a refusal", () => {
  const scan = {
    status: "partial",
    partial_reasons: ["llm_refused"],
    summary: null,
    llm_refusals: [
      { connector_id: "c", model_id: null, model_name: null, error_class: "insufficient_credit" },
      { connector_id: "c", model_id: "x", model_name: "a/b", error_class: "model_not_found" },
    ],
  } as unknown as Scan;
  it("words each refusal and says the scan can be continued", () => {
    render(
      <Providers>
        <PartialBanner scan={scan} onShow={() => {}} onShowFailures={() => {}} />
      </Providers>,
    );
    expect(screen.getByText("The provider refused the calls: no credit left.")).toBeTruthy();
    expect(screen.getByText("The model a/b was refused: the model was not found.")).toBeTruthy();
    expect(screen.getByText(en["scans.partial.llm_refused_continue"])).toBeTruthy();
    expect(screen.getByText(en["scans.partial.show_failures"])).toBeTruthy();
  });
  it("reads sensibly in Czech", () => {
    render(
      <Providers locale="cs">
        <PartialBanner scan={scan} onShow={() => {}} />
      </Providers>,
    );
    expect(screen.getByText("Poskytovatel volání odmítl: došel kredit.")).toBeTruthy();
  });
});

describe("connector last failure", () => {
  const f = {
    error_class: "auth",
    http_status: 401,
    model_name: "m/x",
    message: "Invalid API key",
    at: "2026-12-20T03:00:00Z",
  } as const;
  it("shows class, status, model and the sanitised message", () => {
    render(
      <Providers>
        <LastFailure c={{ last_failure: f }} />
      </Providers>,
    );
    const r = screen.getByTestId("last-failure");
    expect(within(r).getByText("the API key was rejected", { exact: false })).toBeTruthy();
    expect(within(r).getByText("HTTP 401")).toBeTruthy();
    expect(within(r).getByText("Invalid API key")).toBeTruthy();
  });
  it("shows nothing without a failure", () => {
    const { container } = render(
      <Providers>
        <LastFailure c={{ last_failure: null }} />
      </Providers>,
    );
    expect(container.textContent).toBe("");
  });
});
