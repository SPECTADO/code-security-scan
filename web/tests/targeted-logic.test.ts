// Targeted scan screens: plural texts, small costs, the progress of a targeted scan, the ceiling
// field of the admin settings and the Czech/English text sets.

import { describe, expect, it } from "vitest";
import type { Scan, ScanSettings } from "@/api/types";
import {
  buildSettingsPatch,
  settingsForm,
  validateSettings,
} from "@/features/admin/scan-settings/logic";
import { stepperPhases } from "@/features/scans/logic";
import { formatCost, pluralText } from "@/features/scans/targeted/ladderLogic";
import { type MessageKey, translate, type Vars } from "@/i18n";
import { cs } from "@/i18n/cs";
import { en } from "@/i18n/en";

const tFor = (locale: "en" | "cs") => (k: MessageKey, v?: Vars) => translate(locale, k, v);

describe("plural texts", () => {
  const units = (locale: "en" | "cs", total: number, done = 0) =>
    pluralText(tFor(locale), locale, "targeted.checks.units", total, { done, total });
  it("English: one place, many places", () => {
    expect(units("en", 1)).toBe("0 of 1 place checked");
    expect(units("en", 3, 2)).toBe("2 of 3 places checked");
    expect(units("en", 0)).toBe("0 of 0 places checked");
  });
  it("Czech: 1, 2 to 4, and 5 or more", () => {
    expect(units("cs", 1)).toBe("Zkontrolováno 0 z 1 místa");
    expect(units("cs", 3, 1)).toBe("Zkontrolováno 1 z 3 míst");
    expect(units("cs", 40, 40)).toBe("Zkontrolováno 40 z 40 míst");
  });
  it("counts of checks", () => {
    expect(pluralText(tFor("en"), "en", "targeted.preview.checks", 1)).toBe("1 check");
    expect(pluralText(tFor("cs"), "cs", "targeted.preview.checks", 1)).toBe("1 kontrola");
    expect(pluralText(tFor("cs"), "cs", "targeted.preview.checks", 3)).toBe("3 kontroly");
    expect(pluralText(tFor("cs"), "cs", "targeted.preview.checks", 19)).toBe("19 kontrol");
  });
});

describe("cost of a check", () => {
  it("nothing, under a cent, normal", () => {
    expect(formatCost(0, "en")).toBe("$0.00");
    expect(formatCost(2_500, "en")).toBe("< $0.01");
    expect(formatCost(9_999, "en")).toBe("< $0.01");
    expect(formatCost(10_000, "en")).toBe("$0.01");
    expect(formatCost(1_620_000, "en")).toBe("$1.62");
  });
});

describe("progress of a targeted scan", () => {
  const base = { status: "running", phase: "hunt", phases: [] } as unknown as Scan;
  it("does not list the phases a targeted scan never runs", () => {
    const phases = stepperPhases({ ...base, kind: "targeted" }).map((p) => p.phase);
    expect(phases).not.toContain("prepare");
    expect(phases).not.toContain("mapping");
    expect(phases).not.toContain("isotest");
    expect(phases).toContain("hunt");
    expect(phases).toHaveLength(9);
  });
  it("keeps a phase the server listed (as skipped)", () => {
    const listed = {
      ...base,
      kind: "targeted",
      phases: [
        { phase: "mapping", status: "skipped", detail: null, started_at: null, finished_at: null },
      ],
    } as unknown as Scan;
    expect(stepperPhases(listed).map((p) => p.phase)).toContain("mapping");
  });
  it("hides them while the server lists them as waiting", () => {
    const waiting = {
      ...base,
      kind: "targeted",
      phases: ["prepare", "mapping", "isotest"].map((phase) => ({
        phase,
        status: "pending",
        detail: null,
        started_at: null,
        finished_at: null,
      })),
    } as unknown as Scan;
    expect(stepperPhases(waiting)).toHaveLength(9);
  });
  it("a full scan still lists all twelve", () => {
    expect(stepperPhases({ ...base, kind: "full" })).toHaveLength(12);
  });
});

describe("targeted ceiling in the admin settings", () => {
  const settings = (extra: Partial<ScanSettings> = {}) =>
    ({
      cost_ceiling_micros: 20_000_000,
      token_ceiling: null,
      wall_clock_limit_secs: 21600,
      critic_reserve_pct: 25,
      reverify_ceiling_micros: 2_000_000,
      isolated_tests_default: false,
      egress_hosts: [],
      llm_debug_log_days: 0,
      carry_over_first: true,
      decision_mode_default: "off",
      manual_scans_per_day: 4,
      reverify_per_day: 20,
      tools_only_scans_per_day: 24,
      profile_ceiling_micros: 0,
      targeted_cost_ceiling_micros: null,
      auto_first_scan: true,
      updated_by: null,
      updated_at: "2026-12-01T00:00:00Z",
      ...extra,
    }) as ScanSettings;
  it("empty means the default and is not a change", () => {
    const s = settings();
    const f = settingsForm(s);
    expect(f.targeted_cost_ceiling).toBe("");
    expect(validateSettings(f)).toEqual({});
    expect(buildSettingsPatch(s, f)).toEqual({});
  });
  it("sets a value, and clears it back to the default with null", () => {
    const s = settings();
    expect(buildSettingsPatch(s, { ...settingsForm(s), targeted_cost_ceiling: "7.5" })).toEqual({
      targeted_cost_ceiling_micros: 7_500_000,
    });
    const set = settings({ targeted_cost_ceiling_micros: 7_500_000 });
    expect(settingsForm(set).targeted_cost_ceiling).toBe("7.5");
    expect(buildSettingsPatch(set, { ...settingsForm(set), targeted_cost_ceiling: "" })).toEqual({
      targeted_cost_ceiling_micros: null,
    });
  });
  it("rejects text that is not money", () => {
    const f = { ...settingsForm(settings()), targeted_cost_ceiling: "abc" };
    expect(validateSettings(f).targeted_cost_ceiling).toBe("invalid_format");
  });
});

describe("text sets", () => {
  it("every targeted text exists in both languages and no sample note is left", () => {
    const keys = Object.keys(en).filter((k) => k.includes("targeted"));
    for (const k of keys) expect(cs).toHaveProperty(k);
    expect(keys).not.toContain("targeted.checks.sample_note");
    expect(en["targeted.checks.not_found"]).toBe("Not found");
    expect(cs["targeted.checks.not_found"]).toBe("Nenalezeno");
  });
  it("the result statement is translated, not the server's English sentence", () => {
    expect(en["targeted.statement.body"]).toContain("does not prove the code is safe");
    expect(cs["targeted.statement.body"]).toContain("Nenalezeno");
  });
});
