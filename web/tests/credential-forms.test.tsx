// Password managers (1Password, Bitwarden, browser keychains) only save and fill credentials
// reliably when the markup follows the HTML conventions below. This is an acceptance criterion:
// every credential form is rendered through the real app and checked attribute by attribute.

import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MeResponse, SessionState } from "@/api/types";
import { App } from "@/app/App";

type Route = { status: number; body: unknown };

function me(state: SessionState, extra: Partial<MeResponse["user"]> = {}): MeResponse {
  return {
    user: {
      id: "u1",
      username: "admin",
      display_name: "Main Admin",
      email: null,
      role: "admin",
      locale: "en",
      auth_source: "local",
      is_bootstrap_admin: true,
      totp_enabled: state !== "pending_totp_enrolment",
      passkey_count: 0,
      recovery_codes_remaining: 10,
      password_change_required: state === "pending_password_change",
      ...extra,
    },
    session: {
      id: "s1",
      state,
      auth_methods: ["password"],
      created_at: "2026-12-19T10:00:00Z",
      expires_at: "2026-12-20T10:00:00Z",
    },
  };
}

const unauthenticated: Route = {
  status: 401,
  body: { code: "unauthenticated", message: "unauthenticated", request_id: "r1" },
};

function serve(routes: Record<string, Route>) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "https://scan.test");
    const key = `${(init?.method ?? "GET").toUpperCase()} ${url.pathname.replace(/^\/api\/v1/, "")}`;
    const route = routes[key] ?? {
      status: 404,
      body: { code: "not_found", message: "not found", request_id: "r0" },
    };
    return new Response(JSON.stringify(route.body), {
      status: route.status,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function base(initialized: boolean, meRoute: Route): Record<string, Route> {
  return {
    "GET /config": {
      status: 200,
      body: {
        insecure_transport_allowed: false,
        supported_locales: ["en", "cs"],
        ws_path: "/api/v1/ws",
        ws_protocol: "css.v1",
        reauth_window_secs: 300,
      },
    },
    "GET /setup/status": { status: 200, body: { initialized, supported_locales: ["en", "cs"] } },
    "GET /me": meRoute,
  };
}

async function renderAt(
  path: string,
  routes: Record<string, Route>,
  formId: string,
): Promise<HTMLFormElement> {
  serve(routes);
  window.history.replaceState(null, "", path);
  render(<App />);
  await waitFor(() => expect(document.getElementById(formId)).not.toBeNull(), { timeout: 3000 });
  return document.getElementById(formId) as HTMLFormElement;
}

function input(form: HTMLFormElement, id: string): HTMLInputElement {
  const el = form.querySelector<HTMLInputElement>(`#${id}`);
  if (!el) throw new Error(`#${id} missing in #${form.id}`);
  return el;
}

/** The rules every credential form shares. */
function expectCredentialForm(form: HTMLFormElement) {
  expect(form.tagName).toBe("FORM");
  expect(form.getAttribute("name")).toBeTruthy();
  expect(form.querySelector('button[type="submit"]')).not.toBeNull();
  for (const el of form.querySelectorAll<HTMLInputElement>(
    "input:not([type=hidden]):not([type=checkbox]):not([type=radio])",
  )) {
    expect(el.id, "every input has a stable id").toBeTruthy();
    expect(el.name, `#${el.id} has a name`).toBeTruthy();
    expect(
      form.querySelector(`label[for="${el.id}"]`),
      `#${el.id} has a <label for>`,
    ).not.toBeNull();
    expect(el.getAttribute("autocomplete"), `#${el.id} declares autocomplete`).toBeTruthy();
    // No paste blocking: React would attach it as a property, so check the inline handlers too.
    expect(el.getAttribute("onpaste")).toBeNull();
  }
}

function expectAttrs(el: HTMLInputElement, attrs: Record<string, string>) {
  for (const [k, v] of Object.entries(attrs)) expect(el.getAttribute(k), `#${el.id} ${k}`).toBe(v);
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("credential forms work with password managers", () => {
  it("sign-in: username + current-password, passkey autofill on the username", async () => {
    const form = await renderAt("/sign-in", base(true, unauthenticated), "sign-in-form");
    expectCredentialForm(form);
    expectAttrs(input(form, "username"), {
      type: "text",
      name: "username",
      autocomplete: "username webauthn",
    });
    expectAttrs(input(form, "password"), {
      type: "password",
      name: "password",
      autocomplete: "current-password",
    });
  });

  it("setup: token is plain text without autocomplete, username and new-password present", async () => {
    const form = await renderAt("/setup", base(false, unauthenticated), "setup-form");
    expectCredentialForm(form);
    expectAttrs(input(form, "setup-token"), { type: "text", autocomplete: "off" });
    expectAttrs(input(form, "username"), {
      type: "text",
      name: "username",
      autocomplete: "username",
    });
    expectAttrs(input(form, "new-password"), { type: "password", autocomplete: "new-password" });
    expectAttrs(input(form, "new-password-confirm"), {
      type: "password",
      autocomplete: "new-password",
    });
  });

  it("forced password change: username, current-password and new-password", async () => {
    const form = await renderAt(
      "/sign-in/password",
      base(true, { status: 200, body: me("pending_password_change") }),
      "password-change-form",
    );
    expectCredentialForm(form);
    const username = input(form, "username");
    expectAttrs(username, { autocomplete: "username" });
    expect(username.value).toBe("admin");
    expectAttrs(input(form, "current-password"), {
      type: "password",
      autocomplete: "current-password",
    });
    expectAttrs(input(form, "new-password"), { type: "password", autocomplete: "new-password" });
    expectAttrs(input(form, "new-password-confirm"), {
      type: "password",
      autocomplete: "new-password",
    });
  });

  it("second factor: one-time-code with a numeric keypad; both inputs stay mounted", async () => {
    const form = await renderAt(
      "/sign-in/second-factor",
      base(true, { status: 200, body: me("pending_second_factor") }),
      "second-factor-form",
    );
    expectCredentialForm(form);
    expectAttrs(input(form, "totp"), { autocomplete: "one-time-code", inputmode: "numeric" });
    expectAttrs(input(form, "recovery_code"), { autocomplete: "one-time-code" });
  });

  it("TOTP enrolment: one-time-code with a numeric keypad and a hidden username for the vault entry", async () => {
    const routes = base(true, { status: 200, body: me("pending_totp_enrolment") });
    routes["POST /me/totp/enrol"] = {
      status: 200,
      body: {
        secret_base32: "JBSWY3DPEHPK3PXP",
        otpauth_uri:
          "otpauth://totp/Code%20Security%20Scan:admin?secret=JBSWY3DPEHPK3PXP&issuer=Code%20Security%20Scan",
        issuer: "Code Security Scan",
        account_name: "admin",
        digits: 6,
        period_seconds: 30,
      },
    };
    const form = await renderAt("/sign-in/totp", routes, "totp-enrol-form");
    await screen.findByRole("img", { name: /qr/i });
    expectCredentialForm(form);
    expectAttrs(input(form, "totp"), { autocomplete: "one-time-code", inputmode: "numeric" });
    const username = input(form, "totp-username");
    expectAttrs(username, { autocomplete: "username", name: "username" });
    expect(username.value).toBe("admin");
  });
});
