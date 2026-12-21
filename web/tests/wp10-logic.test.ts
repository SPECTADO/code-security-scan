// WP10 pure logic: finding filters and queries, severity presentation, role actions, exploit path
// evidence, the code tokenizer, scan budget and stepper, the tolerant readers of worker JSON.

import { describe, expect, it } from "vitest";
import type { Finding, FindingEvidence, Scan, ScanBudget } from "@/api/types";
import { languageOf, tokenize, tokenLines } from "@/features/findings/highlight";
import {
  actionsFor,
  buildQuery,
  EMPTY_FILTERS,
  evidenceForStep,
  filtersFromParams,
  filtersToParams,
  hasActiveFilters,
  protectedSeverity,
  severityView,
} from "@/features/findings/logic";
import {
  budgetShare,
  countRecent,
  crumbs,
  durationMs,
  flattenJson,
  formatDuration,
  formatUsd,
  nodeLabel,
  openTrend,
  readDelta,
  readEstimate,
  readProgress,
  readSummary,
  stepperPhases,
  submoduleNotScanned,
  unitFile,
} from "@/features/scans/logic";

const budget = (spent: number, reserved: number, ceiling: number): ScanBudget =>
  ({
    cost_ceiling_micros: ceiling,
    cost_spent_micros: spent,
    cost_reserved_micros: reserved,
  }) as ScanBudget;

describe("finding filters", () => {
  it("round-trips through the URL and drops unknown values", () => {
    const f = {
      ...EMPTY_FILTERS,
      tab: "protected" as const,
      severities: ["critical", "high"] as const,
      regression: true,
      q: "cookie",
      page: 3,
    };
    const params = filtersToParams({ ...f, severities: [...f.severities] });
    const back = filtersFromParams(new URLSearchParams(params.toString()));
    expect(back.tab).toBe("protected");
    expect(back.severities).toEqual(["critical", "high"]);
    expect(back.regression).toBe(true);
    expect(back.q).toBe("cookie");
    expect(back.page).toBe(3);
    const hostile = filtersFromParams(
      new URLSearchParams("sev=critical,<script>,low&tab=zzz&page=-4"),
    );
    expect(hostile.severities).toEqual(["critical", "low"]);
    expect(hostile.tab).toBe("open");
    expect(hostile.page).toBe(1);
  });

  it("keeps the default state out of the URL", () => {
    expect(filtersToParams(EMPTY_FILTERS).toString()).toBe("");
    expect(hasActiveFilters(EMPTY_FILTERS)).toBe(false);
    expect(hasActiveFilters({ ...EMPTY_FILTERS, q: " x " })).toBe(true);
  });

  it("lets the tab decide states and outcomes", () => {
    const open = buildQuery("p1", EMPTY_FILTERS);
    expect(open.outcomes).toEqual(["exploitable", "needs_review", "unverified"]);
    expect(open.states).toEqual(["new", "confirmed"]);
    const prot = buildQuery("p1", { ...EMPTY_FILTERS, tab: "protected" });
    expect(prot.outcomes).toEqual(["protected"]);
    const closed = buildQuery("p1", { ...EMPTY_FILTERS, tab: "closed" });
    expect(closed.outcomes).toBeUndefined();
    expect(closed.states).toEqual(["fixed", "false_positive", "accepted_risk"]);
    const q = buildQuery("p1", { ...EMPTY_FILTERS, severities: ["low"], path: " src/ ", q: " a " });
    expect(q).toMatchObject({ severities: ["low"], path_prefix: "src/", q: "a", project_id: "p1" });
  });
});

describe("severity presentation (D11)", () => {
  it("takes two levels off a protected finding, never below low", () => {
    expect(protectedSeverity("critical")).toBe("medium");
    expect(protectedSeverity("high")).toBe("low");
    expect(protectedSeverity("medium")).toBe("low");
    expect(protectedSeverity("low")).toBe("low");
    expect(protectedSeverity("info")).toBe("info");
  });

  it("shows the original next to a reduced or overridden severity", () => {
    expect(
      severityView({
        severity: "medium",
        computed_severity: "critical",
        outcome: "protected",
        override_active: false,
      }),
    ).toEqual({ source: "rule", severity: "medium", original: "critical", reason: "protected" });
    expect(
      severityView({
        severity: "low",
        computed_severity: "medium",
        outcome: "exploitable",
        override_active: true,
      }),
    ).toEqual({ source: "rule", severity: "low", original: "medium", reason: "override" });
    expect(
      severityView({
        severity: "high",
        computed_severity: "high",
        outcome: "exploitable",
        override_active: false,
      }).original,
    ).toBeNull();
  });
});

describe("role actions (UI convenience, the API decides)", () => {
  const f = (state: Finding["state"], outcome: Finding["outcome"], pending: unknown = null) =>
    ({ state, outcome, pending_override: pending }) as Pick<
      Finding,
      "state" | "outcome" | "pending_override"
    >;

  it("offers a reader nothing that changes data", () => {
    const a = actionsFor(f("new", "exploitable"), "reader");
    expect(Object.values(a).some(Boolean)).toBe(false);
  });

  it("offers a resolver the review actions only for needs_review", () => {
    const a = actionsFor(f("new", "needs_review"), "resolver");
    expect(a.resolveReview).toBe(true);
    expect(a.confirm).toBe(false);
    expect(a.decideSeverity).toBe(false);
    expect(actionsFor(f("new", "exploitable"), "resolver").confirm).toBe(true);
  });

  it("lets only an admin decide a pending override, and reopens only decided findings", () => {
    const pending = { id: "x" } as unknown as Finding["pending_override"];
    expect(actionsFor(f("new", "exploitable", pending), "resolver").decideSeverity).toBe(false);
    expect(actionsFor(f("new", "exploitable", pending), "admin").decideSeverity).toBe(true);
    expect(actionsFor(f("new", "exploitable", pending), "admin").proposeSeverity).toBe(false);
    expect(actionsFor(f("accepted_risk", "exploitable"), "resolver").reopen).toBe(true);
    expect(actionsFor(f("fixed", "exploitable"), "admin").reopen).toBe(false);
  });
});

describe("exploit path evidence", () => {
  const ev = (file: string, start: number, end: number, excerpt: string | null) =>
    ({ file_path: file, start_line: start, end_line: end, excerpt }) as FindingEvidence;
  const list = [ev("a.ts", 1, 5, "x"), ev("a.ts", 20, 30, "y"), ev("b.ts", 1, 2, null)];

  it("prefers the excerpt that contains the line, falls back to the file", () => {
    expect(evidenceForStep({ file: "a.ts", line: 25 }, list)?.excerpt).toBe("y");
    expect(evidenceForStep({ file: "a.ts", line: 99 }, list)?.excerpt).toBe("x");
    expect(evidenceForStep({ file: "b.ts", line: 1 }, list)).toBeNull();
    expect(evidenceForStep({ file: "c.ts", line: 1 }, list)).toBeNull();
  });
});

describe("tokenizer (text tokens only, no HTML)", () => {
  it("marks keywords, strings, numbers and comments", () => {
    const toks = tokenize('const a = "x" + 12; // hi', "js");
    const kinds = Object.fromEntries(
      toks.filter((t) => t.kind !== "plain").map((t) => [t.text, t.kind]),
    );
    expect(kinds).toEqual({
      const: "keyword",
      '"x"': "string",
      "12": "number",
      "// hi": "comment",
    });
  });

  it("returns the input text unchanged when joined and never interprets markup", () => {
    const code = '<img src=x onerror="alert(1)">\n# not a comment in js\n';
    expect(
      tokenize(code, "js")
        .map((t) => t.text)
        .join(""),
    ).toBe(code);
    expect(tokenLines(code, "js").length).toBe(3);
    expect(tokenize(code, "text")).toEqual([{ kind: "plain", text: code }]);
  });

  it("treats # as a comment only for python and cuts block comments at newlines", () => {
    expect(tokenize("# a", "python")[0]?.kind).toBe("comment");
    expect(tokenize("# a", "js")[0]?.kind).toBe("plain");
    const lines = tokenLines("/* a\nb */ x", "js");
    expect(lines[0]?.[0]).toEqual({ kind: "comment", text: "/* a" });
    expect(lines[1]?.[0]).toEqual({ kind: "comment", text: "b */" });
  });

  it("guesses the language from the extension", () => {
    expect(languageOf("src/a.tsx")).toBe("js");
    expect(languageOf("x.go")).toBe("go");
    expect(languageOf("Makefile")).toBe("text");
    expect(languageOf(null)).toBe("text");
  });
});

describe("scan budget and stepper", () => {
  it("clamps spent plus reserved to the ceiling and flags exhaustion", () => {
    const s = budgetShare(budget(8_000_000, 4_000_000, 10_000_000));
    expect(s.spentPct).toBe(80);
    expect(s.reservedPct).toBe(20);
    expect(s.exhausted).toBe(true);
    expect(budgetShare(budget(1_000_000, 0, 10_000_000)).exhausted).toBe(false);
    expect(budgetShare(budget(1, 1, 0)).spentPct).toBe(0);
  });

  it("formats money and durations", () => {
    expect(formatUsd(19_200_000, "en")).toBe("$19.20");
    expect(formatUsd(4_200, "en")).toBe("$0.0042");
    expect(formatDuration(65 * 60_000)).toBe("1 h 05 min");
    expect(formatDuration(252_000)).toBe("4 min 12 s");
    expect(formatDuration(38_000)).toBe("38 s");
    expect(durationMs(null, null)).toBeNull();
    expect(durationMs("2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z")).toBe(60_000);
  });

  it("lists every pipeline phase and never leaves a finished scan running", () => {
    const scan = {
      status: "cancelled",
      phase: "hunt",
      phases: [
        { phase: "source", status: "done", detail: null, started_at: null, finished_at: null },
        {
          phase: "hunt",
          status: "running",
          detail: { done: 5, total: 10 },
          started_at: null,
          finished_at: null,
        },
      ],
    } as unknown as Scan;
    const p = stepperPhases(scan);
    expect(p).toHaveLength(12);
    expect(p.find((x) => x.phase === "hunt")?.status).toBe("skipped");
    expect(p.find((x) => x.phase === "cleanup")?.status).toBe("pending");
    const live = stepperPhases({ ...scan, status: "running" } as Scan);
    expect(live.find((x) => x.phase === "hunt")?.progress).toEqual({ done: 5, total: 10 });
    expect(
      stepperPhases({ ...scan, status: "failed" } as Scan).find((x) => x.phase === "hunt")?.status,
    ).toBe("failed");
  });
});

describe("tolerant readers of worker JSON", () => {
  it("reads summary, delta and estimate, and ignores wrong shapes", () => {
    expect(readSummary(null)).toBeNull();
    expect(readSummary("x")).toBeNull();
    const s = readSummary({
      new: 3,
      needs_review: 1,
      by_severity: { critical: 1, bogus: 9 },
      library_mode: true,
    });
    expect(s).toMatchObject({ new: 3, needsReview: 1, fixed: null, libraryMode: true });
    expect(s?.bySeverity).toEqual({ critical: 1 });
    expect(readDelta({ new: 1 })).toEqual({ new: 1, fixed: 0, regressions: 0, open: null });
    expect(readDelta({})).toBeNull();
    expect(readEstimate({ cost_micros: 5, tiers_fit: ["full", 3, null] })).toMatchObject({
      costMicros: 5,
      tiersFit: ["full", "3"],
    });
    expect(readEstimate({})).toBeNull();
    expect(readProgress({ done: 12, total: 10 })).toEqual({ done: 10, total: 10 });
    expect(readProgress({ done: 1, total: 0 })).toBeNull();
  });

  it("builds the open trend oldest first from the scans that recorded it", () => {
    const items = [
      { created_at: "2026-01-03T00:00:00Z", findings_delta: { new: 1, open: 9 } },
      { created_at: "2026-01-01T00:00:00Z", findings_delta: { new: 4, open: 4 } },
      { created_at: "2026-01-02T00:00:00Z", findings_delta: null },
    ];
    expect(openTrend(items)).toEqual([4, 9]);
  });

  it("flattens a configuration snapshot to text rows", () => {
    const rows = flattenJson({ a: { b: 1, c: [1, 2] }, d: null, e: [{ x: "y" }] });
    expect(rows).toEqual([
      { path: "a.b", value: "1" },
      { path: "a.c", value: "1, 2" },
      { path: "d", value: "—" },
      { path: "e[0].x", value: "y" },
    ]);
  });
});

describe("daily cap hint (D10) and coverage helpers", () => {
  it("counts the scans of the last 24 hours by trigger", () => {
    const now = Date.parse("2026-01-10T12:00:00Z");
    const scans = [
      { trigger: "manual", created_at: "2026-01-10T01:00:00Z" },
      { trigger: "manual", created_at: "2026-01-09T11:00:00Z" },
      { trigger: "reverify", created_at: "2026-01-10T11:00:00Z" },
      { trigger: "schedule", created_at: "2026-01-10T11:00:00Z" },
    ] as Parameters<typeof countRecent>[0];
    expect(countRecent(scans, "manual", now)).toBe(1);
    expect(countRecent(scans, "reverify", now)).toBe(1);
  });

  it("splits paths for the breadcrumb and labels nodes", () => {
    expect(crumbs("a/b/c")).toEqual([
      { label: "a", path: "a" },
      { label: "b", path: "a/b" },
      { label: "c", path: "a/b/c" },
    ]);
    expect(crumbs("")).toEqual([]);
    expect(unitFile("src/a.ts#Foo.bar")).toBe("src/a.ts");
    const node = (path: string, kind: "dir" | "file" | "unit") =>
      ({ path, kind }) as Parameters<typeof nodeLabel>[0];
    expect(nodeLabel(node("src/a.ts#Foo.bar", "unit"), "src/a.ts")).toBe("Foo.bar");
    expect(nodeLabel(node("src/lib", "dir"), "src")).toBe("lib");
    expect(submoduleNotScanned("fetched")).toBe(false);
    expect(submoduleNotScanned("not_fetched")).toBe(true);
  });
});
