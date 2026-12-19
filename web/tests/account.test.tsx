// Account screens: the pure logic, and the rendered pages with the WebSocket client stubbed.

import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getWsClient } from "@/api/connection";
import { ApiError } from "@/api/errors";
import type { CurrentUser, MeResponse, SessionSummary } from "@/api/types";
import { App } from "@/app/App";
import {
  canOfferTotpDisable,
  describeUserAgent,
  distinctMethods,
  passkeySupport,
  profilePatch,
  sortSessions,
  withReauth,
} from "@/features/account/logic";
import { isChunkLoadError } from "@/features/system/chunkError";

function user(extra: Partial<CurrentUser> = {}): CurrentUser {
  return {
    id: "u1",
    username: "alice",
    display_name: "Alice",
    email: "alice@example.test",
    role: "user",
    locale: "en",
    auth_source: "local",
    is_bootstrap_admin: false,
    totp_enabled: false,
    passkey_count: 1,
    recovery_codes_remaining: 0,
    password_change_required: false,
    ...extra,
  };
}

function session(id: string, extra: Partial<SessionSummary> = {}): SessionSummary {
  return {
    id,
    current: false,
    state: "full",
    auth_methods: ["password"],
    created_at: "2026-12-18T10:00:00Z",
    last_seen_at: "2026-12-18T10:00:00Z",
    expires_at: "2026-12-20T10:00:00Z",
    ip: "192.0.2.1",
    user_agent: null,
    ...extra,
  };
}

describe("account logic", () => {
  it("profilePatch sends only changed, trimmed fields", () => {
    const u = user();
    expect(profilePatch(u, { display_name: " Alice ", locale: "en" })).toEqual({});
    expect(profilePatch(u, { display_name: "Alice N. ", locale: "cs" })).toEqual({
      display_name: "Alice N.",
      locale: "cs",
    });
  });

  it("offers turning TOTP off only to users who have it (admins never)", () => {
    expect(canOfferTotpDisable(user({ totp_enabled: true }))).toBe(true);
    expect(canOfferTotpDisable(user({ totp_enabled: false }))).toBe(false);
    expect(canOfferTotpDisable(user({ totp_enabled: true, role: "admin" }))).toBe(false);
  });

  it("explains why passkeys cannot be created", () => {
    expect(passkeySupport({ isSecureContext: false, PublicKeyCredential: () => undefined })).toBe(
      "insecure",
    );
    expect(passkeySupport({ isSecureContext: true })).toBe("unsupported");
    expect(passkeySupport({ isSecureContext: true, PublicKeyCredential: () => undefined })).toBe(
      "ok",
    );
  });

  it("describes common user agents", () => {
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
      ),
    ).toEqual({ browser: "Chrome", os: "macOS", mobile: false });
    expect(
      describeUserAgent(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
      ),
    ).toEqual({ browser: "Safari", os: "iOS", mobile: true });
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
      ),
    ).toEqual({ browser: "Firefox", os: "Windows", mobile: false });
    expect(
      describeUserAgent(
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0",
      ).browser,
    ).toBe("Edge");
    expect(describeUserAgent(null)).toEqual({ browser: null, os: null, mobile: false });
  });

  it("sorts the current session first, then by last activity", () => {
    const list = [
      session("a", { last_seen_at: "2026-12-18T09:00:00Z" }),
      session("b", { last_seen_at: "2026-12-18T11:00:00Z" }),
      session("c", { current: true, last_seen_at: "2026-12-17T00:00:00Z" }),
    ];
    expect(sortSessions(list).map((s) => s.id)).toEqual(["c", "b", "a"]);
  });

  it("lists each sign-in method once", () => {
    expect(distinctMethods(["password", "totp", "totp"])).toEqual(["password", "totp"]);
  });

  it("withReauth retries once after a confirmed step-up and rethrows otherwise", async () => {
    const reauth = new ApiError("reauthentication_required");
    const call = vi.fn().mockRejectedValueOnce(reauth).mockResolvedValueOnce("ok");
    await expect(withReauth(call, async () => true)).resolves.toBe("ok");
    expect(call).toHaveBeenCalledTimes(2);

    const call2 = vi.fn().mockRejectedValue(reauth);
    await expect(withReauth(call2, async () => false)).rejects.toBe(reauth);
    expect(call2).toHaveBeenCalledTimes(1);

    const other = new ApiError("forbidden");
    const ask = vi.fn(async () => true);
    await expect(withReauth(() => Promise.reject(other), ask)).rejects.toBe(other);
    expect(ask).not.toHaveBeenCalled();
  });

  it("recognises a stale lazy chunk", () => {
    expect(
      isChunkLoadError(new TypeError("Failed to fetch dynamically imported module: /assets/x.js")),
    ).toBe(true);
    expect(isChunkLoadError(new Error("boom"))).toBe(false);
  });
});

// --- rendered pages -------------------------------------------------------------------------

type Route = { status: number; body: unknown };

function me(u: CurrentUser): MeResponse {
  return {
    user: u,
    session: {
      id: "s1",
      state: "full",
      auth_methods: ["password"],
      created_at: "2026-12-19T10:00:00Z",
      expires_at: "2026-12-20T10:00:00Z",
    },
  };
}

function serve(meBody: MeResponse) {
  const routes: Record<string, Route> = {
    "GET /config": {
      status: 200,
      body: {
        insecure_transport_allowed: false,
        supported_locales: ["en", "cs"],
        ws_path: "/api/v1/ws",
        ws_protocol: "css.v1",
        reauth_window_secs: 600,
      },
    },
    "GET /setup/status": { status: 200, body: { initialized: true, supported_locales: ["en"] } },
    "GET /me": { status: 200, body: meBody },
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "https://scan.test");
      const key = `${(init?.method ?? "GET").toUpperCase()} ${url.pathname.replace(/^\/api\/v1/, "")}`;
      const r = routes[key] ?? { status: 404, body: { error: { code: "not_found" } } };
      return new Response(JSON.stringify(r.body), {
        status: r.status,
        headers: { "content-type": "application/json" },
      });
    }),
  );
}

function stubWs(results: Record<string, unknown>) {
  const ws = getWsClient();
  vi.spyOn(ws, "connect").mockImplementation(() => undefined);
  vi.spyOn(ws, "subscribe").mockImplementation(() => () => undefined);
  const rpc = vi.spyOn(ws, "rpc").mockImplementation((async (method: string) => {
    if (method in results) {
      const r = results[method];
      if (r instanceof Error) throw r;
      return r;
    }
    throw new ApiError("not_found");
  }) as never);
  return rpc;
}

async function renderAt(path: string) {
  window.history.replaceState(null, "", path);
  render(<App />);
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("account pages", () => {
  it("profile: the password form follows the password-manager conventions", async () => {
    serve(me(user()));
    stubWs({});
    await renderAt("/account");
    const form = (
      await screen.findByRole("button", { name: "Change password" }, { timeout: 8000 })
    ).closest("form");
    if (!form) throw new Error("no form");
    expect(form.getAttribute("name")).toBe("account-password");
    const attr = (id: string, a: string) => form?.querySelector(`#${id}`)?.getAttribute(a);
    expect(attr("pw-username", "autocomplete")).toBe("username");
    expect(form.querySelector<HTMLInputElement>("#pw-username")?.value).toBe("alice");
    expect(attr("current-password", "autocomplete")).toBe("current-password");
    expect(attr("new-password", "autocomplete")).toBe("new-password");
    expect(attr("new-password-confirm", "autocomplete")).toBe("new-password");
    for (const id of ["pw-username", "current-password", "new-password", "new-password-confirm"])
      expect(form?.querySelector(`label[for="${id}"]`)).not.toBeNull();
  });

  it("profile: single sign-on accounts get no password form", async () => {
    serve(me(user({ auth_source: "oidc" })));
    stubWs({});
    await renderAt("/account");
    await screen.findByText(/single sign-on, so it has no password here/);
    expect(document.getElementById("account-password-form")).toBeNull();
  });

  it("security (user without TOTP): set-up offered, sessions with the current one marked", async () => {
    serve(me(user()));
    stubWs({
      "me.passkeys.list": [
        {
          id: "p1",
          name: "MacBook Touch ID",
          backed_up: true,
          created_at: "2026-12-01T10:00:00Z",
          last_used_at: null,
        },
      ],
      "me.sessions.list": [
        session("s1", {
          current: true,
          user_agent:
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
        }),
        session("s2"),
      ],
    });
    await renderAt("/account/security");
    await screen.findByText("MacBook Touch ID");
    expect(screen.getByRole("button", { name: /Set up/ })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Turn off" })).toBeNull();
    await screen.findByText("This device");
    expect(screen.getByText("Chrome on macOS")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign out other sessions" })).toBeTruthy();
    // jsdom has no WebAuthn: adding is disabled and explained.
    expect(screen.getByText(/cannot create passkeys|secure \(HTTPS\)/)).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: /Add passkey/ }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("security (admin): TOTP is required, no turn-off button", async () => {
    serve(me(user({ role: "admin", totp_enabled: true, recovery_codes_remaining: 2 })));
    stubWs({
      "me.recovery_codes.status": { remaining: 2, generated_at: "2026-12-01T10:00:00Z" },
      "me.passkeys.list": [],
      "me.sessions.list": [session("s1", { current: true })],
    });
    await renderAt("/account/security");
    await screen.findByText(/Required for administrators/);
    expect(screen.queryByRole("button", { name: "Turn off" })).toBeNull();
    await screen.findByText("2 left");
    expect(screen.getByText(/running out of codes/)).toBeTruthy();
    await screen.findByText("No passkeys yet");
    await screen.findByText("No other active sessions.");
  });

  it("security: a failed list shows the error state with retry", async () => {
    serve(me(user()));
    stubWs({ "me.passkeys.list": [], "me.sessions.list": new ApiError("internal") });
    await renderAt("/account/security");
    await screen.findByText("Sessions could not be loaded.", undefined, { timeout: 4000 });
    expect(screen.getAllByRole("button", { name: /Try again/ }).length).toBeGreaterThan(0);
  });

  it("unknown paths inside the app show the not-found page", async () => {
    serve(me(user()));
    stubWs({});
    await renderAt("/definitely/not/here");
    await screen.findByText("Page not found");
    await waitFor(() => expect(screen.getByText("/definitely/not/here")).toBeTruthy());
  });
});
