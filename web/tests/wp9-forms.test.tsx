// WP9 markup and i18n checks: write-only secret fields, label wiring, key parity of the new
// message namespaces and that every dynamically built message key exists.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { LlmConnector, Project, ProjectRegistry } from "@/api/types";
import { ToastProvider } from "@/components/feedback/Toaster";
import { ConnectorDialog } from "@/features/admin/llm/ConnectorDialog";
import { RegistryDialog } from "@/features/projects/scanning/RegistriesCard";
import { I18nProvider } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { llm as csLlm } from "@/i18n/messages/cs/llm";
import { scanSettings as csScan } from "@/i18n/messages/cs/scanSettings";
import { threatModel as csTm } from "@/i18n/messages/cs/threatModel";
import { llm as enLlm } from "@/i18n/messages/en/llm";
import { scanSettings as enScan } from "@/i18n/messages/en/scanSettings";
import { threatModel as enTm } from "@/i18n/messages/en/threatModel";

beforeAll(() => {
  // Radix Select measures its trigger; jsdom has no ResizeObserver.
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

function field(id: string): HTMLInputElement {
  const el = document.getElementById(id) as HTMLInputElement | null;
  if (!el) throw new Error(`missing #${id}`);
  return el;
}

const connector: LlmConnector = {
  id: "c1",
  name: "or",
  kind: "openai_compat",
  base_url: "https://openrouter.ai/api/v1",
  key_hint: "WXYZ",
  allow_private_network: false,
  systemone_path: null,
  anthropic_version: null,
  timeout_secs: 600,
  max_concurrency: 4,
  max_models: null,
  last_test_status: "ok",
  last_test_details: null,
  last_tested_at: null,
  enabled: true,
  model_count: 1,
  last_failure: null,
  failure_cleared_at: null,
  health: {
    state: "healthy",
    out_count: 0,
    reason_class: null,
    reason_http_status: null,
    reason_message: null,
    out_since: null,
    out_until: null,
    back_via: null,
    back_at: null,
    back_by: null,
  },
  created_by: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};

const project = { id: "p1", name: "Payments", default_branch: "main" } as unknown as Project;
const registry: ProjectRegistry = {
  id: "r1",
  project_id: "p1",
  kind: "npm",
  url: "https://npm.acme.example/",
  scope: "@acme",
  token_hint: "9876",
  updated_by: null,
  updated_at: "2026-12-01T00:00:00Z",
};

describe("write-only secret fields", () => {
  it("LLM key: password input, autocomplete off, empty, only the hint is shown", () => {
    render(
      <Providers>
        <ConnectorDialog open connector={connector} onClose={() => undefined} />
      </Providers>,
    );
    const key = field("lc-key");
    expect([key.type, key.getAttribute("autocomplete"), key.value]).toEqual([
      "password",
      "off",
      "",
    ]);
    expect(document.querySelector('label[for="lc-key"]')).not.toBeNull();
    expect(document.querySelector("form")).not.toBeNull();
    expect(document.body.textContent).toContain("WXYZ");
  });

  it("LLM create dialog: the name and URL fields do not take part in autofill", () => {
    render(
      <Providers>
        <ConnectorDialog open connector={null} onClose={() => undefined} />
      </Providers>,
    );
    for (const id of ["lc-name", "lc-url", "lc-key"]) {
      expect(field(id).getAttribute("autocomplete"), id).toBe("off");
      expect(document.querySelector(`label[for="${id}"]`), id).not.toBeNull();
    }
  });

  it("registry token: password input, autocomplete off, empty, only the hint is shown", () => {
    render(
      <Providers>
        <RegistryDialog project={project} open registry={registry} onClose={() => undefined} />
      </Providers>,
    );
    const tok = field("reg-token");
    expect([tok.type, tok.getAttribute("autocomplete"), tok.value]).toEqual([
      "password",
      "off",
      "",
    ]);
    expect(document.querySelector('label[for="reg-token"]')).not.toBeNull();
    expect(document.body.textContent).toContain("9876");
    expect(document.body.textContent).not.toContain("npm_mock_token");
  });
});

const NAMESPACES = [
  ["llm", enLlm, csLlm],
  ["scanSettings", enScan, csScan],
  ["threatModel", enTm, csTm],
] as const;

describe("WP9 messages", () => {
  for (const [name, a, b] of NAMESPACES) {
    it(`${name}: en and cs have the same keys, no empty text`, () => {
      expect(Object.keys(b).sort()).toEqual(Object.keys(a).sort());
      for (const v of Object.values(b)) expect(String(v).trim()).not.toBe("");
    });
  }

  it("has no key shared between namespaces (a duplicate would silently win)", () => {
    const seen = new Map<string, string>();
    for (const [name, a] of NAMESPACES)
      for (const k of Object.keys(a)) {
        expect(seen.get(k), `${k} in ${name} and ${seen.get(k)}`).toBeUndefined();
        seen.set(k, name);
      }
  });

  it("defines every dynamically built key in en and cs", () => {
    const keys: string[] = [];
    const add = (prefix: string, values: string[], suffix = "") => {
      for (const v of values) keys.push(`${prefix}${v}${suffix}`);
    };
    const kinds = ["openai_compat", "anthropic", "ollama", "systemone"];
    add("llm.kind_", kinds);
    add("llm.kind_help_", kinds);
    add("llm.test_status_", ["untested", "ok", "failed"]);
    add("llm.price_source_", ["manual", "openrouter"]);
    const groups = [
      "mapping",
      "planner",
      "first_pass",
      "hunters",
      "critic",
      "reporter",
      "test_writer",
      "decision",
    ];
    add("llm.group_", groups);
    add("llm.group_", groups, "_text");
    add("scan_settings.decision_", ["off", "shadow", "active"]);
    add("scan_settings.decision_", ["off", "shadow", "active"], "_help");
    for (const m of ["install", "build"])
      add(`scan_settings.${m}_mode_`, ["auto", "skip", "custom"], "_help");
    add("scan_settings.registry_", ["npm", "go_proxy"]);
    add("threat_model.status_", ["proposed", "approved", "rejected", "superseded"]);
    add("threat_model.cr_status_", ["pending", "approved", "rejected", "stale"]);
    add("threat_model.op_", ["add", "update", "remove"]);
    add("threat_model.change_", ["added", "removed", "changed"]);
    add("threat_model.section_", [
      "application",
      "assets",
      "trust_boundaries",
      "entry_surfaces",
      "roles",
      "attacker_profiles",
      "security_controls",
      "not_a_vulnerability",
      "assumptions",
    ]);
    add("scan_settings.problem_", ["not_configured", "no_usable_model", "missing_model"]);
    const missing = keys.filter((k) => !(k in en) || !(k in cs));
    expect(missing).toEqual([]);
  });
});
