import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { METHOD_NAMES } from "@/api/methods";
import type { MeResponse, Project } from "@/api/types";
import { defaultWsUrl } from "@/api/ws/client";
import { arcPath } from "@/components/viz/Donut";
import { sparklinePoints } from "@/components/viz/Sparkline";
import { secondFactorMethodsFor } from "@/features/auth/SecondFactorPage";
import { readinessSteps } from "@/features/projects/readiness";
import { buildPatch } from "@/features/projects/SettingsTab";
import { translate } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";
import { hueFor, initials, repoShortName } from "@/lib/utils";

describe("method catalogue", () => {
  // Tests run with web/ as the working directory.
  const doc = resolve(process.cwd(), "../docs/api/ws-protocol.md");

  it.skipIf(!existsSync(doc))("matches docs/api/ws-protocol.md § 8 exactly", () => {
    const text = readFileSync(doc, "utf8");
    const section = text.slice(text.indexOf("## 8. Method catalogue"), text.indexOf("## 9."));
    const documented = [...section.matchAll(/^\| `([a-z_]+(?:\.[a-z_]+)+)`/gm)].map((m) => m[1]);
    expect(documented.length).toBeGreaterThan(30);
    expect([...METHOD_NAMES].sort()).toEqual([...documented].sort());
  });
});

describe("i18n", () => {
  const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

  it("cs uses the same placeholders as en for every key", () => {
    for (const key of Object.keys(en) as (keyof typeof en)[]) {
      expect(placeholders(cs[key]), key).toEqual(placeholders(en[key]));
    }
  });

  it("has no empty or untranslated-looking texts in cs", () => {
    for (const [key, value] of Object.entries(cs)) expect(value.trim(), key).not.toBe("");
  });

  it("interpolates variables", () => {
    expect(translate("en", "reasons.unknown", { reason: "too_long" })).toBe(
      "Not valid (too_long).",
    );
  });
});

describe("viz geometry", () => {
  it("arcPath draws from 12 o'clock clockwise", () => {
    expect(arcPath(10, 10, 8, 0, 0.25)).toBe("M 10.000 2.000 A 8 8 0 0 1 18.000 10.000");
  });

  it("arcPath uses the large-arc flag past half a turn", () => {
    expect(arcPath(10, 10, 8, 0, 0.75)).toContain(" 0 1 1 ");
    expect(arcPath(10, 10, 8, 0, 0.5)).toContain(" 0 0 1 ");
  });

  it("sparklinePoints scales values into the box (y grows downwards)", () => {
    expect(sparklinePoints([0, 5, 10], 12, 12, 1)).toBe("1.00,11.00 6.00,6.00 11.00,1.00");
    expect(sparklinePoints([], 10, 10)).toBe("");
    expect(sparklinePoints([3, 3], 10, 10, 0)).toBe("0.00,10.00 10.00,10.00");
  });
});

const project: Project = {
  id: "p1",
  slug: "payments-api",
  name: "Payments API",
  description: "Card payments",
  repo_url: "https://github.com/acme/payments-api",
  default_branch: "main",
  stage_url: "https://stage.example.test",
  output_language: "en",
  github_credential: {
    id: "c1",
    name: "acme",
    token_hint: "x9Qz",
    expiry_warning: false,
  } as Project["github_credential"],
  repo_visibility: "private_or_missing",
  repo_visibility_checked_at: "2026-12-01T00:00:00Z",
  scan_ready: true,
  repo_access: null,
  my_access: "admin",
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};

describe("project readiness (ADR 0039)", () => {
  const keys = (steps: ReturnType<typeof readinessSteps>) =>
    steps.map((s) => `${s.key}:${s.done ? "done" : "todo"}`);

  it("a verified public repository needs no token, for everyone", () => {
    const pub = { ...project, repo_visibility: "public" as const, github_credential: null };
    for (const isAdmin of [true, false]) {
      expect(keys(readinessSteps(pub, isAdmin, 1))).toEqual([
        "project.ready.repo:done",
        "project.ready.public:done",
        "project.ready.stage:done",
        "project.ready.members:done",
      ]);
    }
    expect(en["project.ready.public"]).toBe("Public repository, no token needed");
    expect(cs["project.ready.public"]).toBe("Veřejný repozitář, token není potřeba");
  });

  it("otherwise admins see the credential step and others see no access step", () => {
    for (const repo_visibility of ["unknown", "private_or_missing"] as const) {
      const p = { ...project, repo_visibility, github_credential: null };
      expect(keys(readinessSteps(p, true, 0))).toContain("project.ready.credential:todo");
      expect(keys(readinessSteps(p, false, 0))).toEqual([
        "project.ready.repo:done",
        "project.ready.stage:done",
        "project.ready.members:todo",
      ]);
    }
    expect(keys(readinessSteps(project, true, 0))).toContain("project.ready.credential:done");
  });
});

const form = {
  name: "Payments API",
  description: "Card payments",
  repo_url: "https://github.com/acme/payments-api",
  default_branch: "main",
  stage_url: "https://stage.example.test",
  output_language: "en",
  github_credential_id: "c1",
};

describe("project settings patch", () => {
  it("is empty when nothing changed", () => {
    expect(buildPatch(project, form)).toEqual({});
  });

  it("contains only changed fields, trimmed", () => {
    expect(buildPatch(project, { ...form, name: "  Payments  ", default_branch: "trunk" })).toEqual(
      { name: "Payments", default_branch: "trunk" },
    );
  });

  it("clears nullable fields with null", () => {
    expect(buildPatch(project, { ...form, stage_url: "  ", github_credential_id: "" })).toEqual({
      stage_url: null,
      github_credential_id: null,
    });
  });
});

function me(user: Partial<MeResponse["user"]>): MeResponse {
  return {
    user: {
      id: "u",
      username: "u",
      display_name: "U",
      email: null,
      role: "user",
      locale: "en",
      auth_source: "local",
      is_bootstrap_admin: false,
      totp_enabled: false,
      passkey_count: 0,
      recovery_codes_remaining: 0,
      password_change_required: false,
      ...user,
    },
    session: {
      id: "s",
      state: "pending_second_factor",
      auth_methods: ["password"],
      created_at: "",
      expires_at: "",
    },
  };
}

describe("second factor methods", () => {
  it("offers TOTP, recovery codes while some remain, and passkeys to users only", () => {
    expect(
      secondFactorMethodsFor(
        me({ totp_enabled: true, recovery_codes_remaining: 3, passkey_count: 1 }),
      ),
    ).toEqual(["totp", "recovery_code", "passkey"]);
    expect(secondFactorMethodsFor(me({ totp_enabled: true, recovery_codes_remaining: 0 }))).toEqual(
      ["totp"],
    );
    expect(
      secondFactorMethodsFor(
        me({ role: "admin", totp_enabled: true, recovery_codes_remaining: 2, passkey_count: 2 }),
      ),
    ).toEqual(["totp", "recovery_code"]);
    expect(secondFactorMethodsFor(me({ passkey_count: 1 }))).toEqual(["passkey"]);
  });
});

describe("utils", () => {
  it("repoShortName keeps owner/repo", () => {
    expect(repoShortName("https://github.com/acme/web-shop/")).toBe("acme/web-shop");
    expect(repoShortName("not a url")).toBe("not a url");
  });

  it("initials", () => {
    expect(initials("Alice Nováková")).toBe("AN");
    expect(initials("admin")).toBe("AD");
    expect(initials("  ")).toBe("?");
  });

  it("hueFor is stable and in range", () => {
    expect(hueFor("alice")).toBe(hueFor("alice"));
    expect(hueFor("alice")).toBeGreaterThanOrEqual(0);
    expect(hueFor("alice")).toBeLessThan(360);
  });

  it("defaultWsUrl uses wss unless the page itself is plain http", () => {
    // jsdom serves the test page from http://localhost.
    expect(defaultWsUrl()).toBe(`ws://${window.location.host}/api/v1/ws`);
  });
});
