// Mock of the targeted scan (docs/design/stage2.md section 36), serving the shapes of the real
// methods for the e2e walks. NOT PART OF THE PRODUCT: never imported by `src/`, never in `dist/`.
//
//   scans.targeted_preview {project_id}  what a targeted scan would check (resolvers)
//   scans.checks {scan_id}               the checks of a scan, per pack
//   scans.availability                   wrapped: adds nothing, but honours the "no model" switch
//   scans.start {kind: "targeted"}       wrapped: starts a quick scan and marks it targeted
//
// Seed: the invented project "Orders Service" (Express and Prisma) with one finished targeted scan
// (31 checks in three packs, six findings), and the invented project "Docs Site" (a static site, no
// pack applies; Vue is not covered). `POST /api/v1/mock/targeted {no_models: true}` switches the language models off.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const USD = 1_000_000;

// --- the real packs -------------------------------------------------------------------------
// Ids, titles, kinds, first CWE, hints and "supersedes" come from the real `packs/*/pack.toml`,
// so the mock cannot show a check that does not exist. A row below names the check (without the
// pack id) and gives only what is invented for the design: its state and numbers. The reader
// knows just the shapes of the manifest (one-line `title = { en, cs }`, `[[check]]` blocks).
const PACKS_DIR = fileURLToPath(new URL("../../packs/", import.meta.url));
const tomlString = (v) => JSON.parse(v.replace(/\\(?!["\\/bfnrtu])/g, "\\\\"));
const localText = (line) => {
  const m = /\{\s*en = ("(?:[^"\\]|\\.)*"),\s*cs = ("(?:[^"\\]|\\.)*")\s*\}/.exec(line ?? "");
  if (!m) throw new Error(`pack manifest: no { en, cs } in ${line}`);
  return { en: tomlString(m[1]), cs: tomlString(m[2]) };
};
function readPack(id) {
  const text = readFileSync(`${PACKS_DIR}${id}/pack.toml`, "utf8");
  const [head, ...blocks] = text.split(/^\[\[check\]\]\s*$/m);
  const field = (src, k) => new RegExp(`^${k} = (.*)$`, "m").exec(src)?.[1];
  const checks = new Map();
  for (const b of blocks) {
    const cid = tomlString(field(b, "id"));
    checks.set(cid, {
      kind: tomlString(field(b, "kind")),
      cwe: /"([^"]+)"/.exec(field(b, "cwe"))[1],
      hint: tomlString(field(b, "severity_hint")),
      title: localText(field(b, "title")),
      supersedes: [...(field(b, "supersedes") ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]),
    });
  }
  return {
    version: Number(field(head, "version")),
    title: localText(field(head, "title")),
    summary: localText(field(head, "summary")),
    checks,
  };
}
const REAL = Object.fromEntries(["web-api", "express", "node-sql"].map((id) => [id, readPack(id)]));
// check id -> the check of another pack that replaces it
const SUPERSEDED_BY = new Map();
for (const pk of Object.values(REAL))
  for (const [cid, c] of pk.checks) for (const t of c.supersedes) SUPERSEDED_BY.set(t, cid);

// Rows: [name, state, extras] -> [name, kind, cwe, hint, title en, title cs, state, extras].
function realRows(packId, rows) {
  return rows.map(([name, state, extras]) => {
    const id = `${packId}.${name}`;
    const c = REAL[packId].checks.get(id);
    if (!c) throw new Error(`mock names a check that is not in packs/${packId}/pack.toml: ${id}`);
    const x = { ...extras };
    if (x.reason === "superseded") {
      x.by = SUPERSEDED_BY.get(id);
      if (!x.by) throw new Error(`mock marks ${id} superseded, but no real check replaces it`);
    }
    const hasHits = x.hits !== undefined;
    const hasUnits = x.units !== undefined;
    if ((c.kind === "rule" && hasUnits) || (c.kind === "question" && hasHits))
      throw new Error(`mock row ${id} has numbers that a ${c.kind} check does not have`);
    if (c.kind === "both" && x.reason === undefined && !(hasHits && hasUnits))
      throw new Error(`mock row ${id} is a "both" check and needs hits and units`);
    return {
      pack: packId,
      r: [name, c.kind, c.cwe, c.hint, c.title.en, c.title.cs, state, x],
    };
  });
}

// [name, state, extras] per pack; `realRows` fills in the rest from the real manifest.
const EXPRESS = [
  ["security-headers", "passed", { units: 2, done: 2, cost: 31_000 }],
  ["helmet-protections-off", "passed", { hits: 0 }],
  ["trust-proxy-any", "passed", { hits: 0 }],
  ["trust-proxy-missing", "passed", { units: 1, done: 1, cost: 2_500 }],
  [
    "cors-credentials-any-origin",
    "finding",
    {
      hits: 1,
      f: ["CORS reflects any origin and allows cookies", "medium", "src/app.ts", 31, "exploitable"],
    },
  ],
  ["cors-origin-check", "not_run", { reason: "budget", units: 1, done: 0 }],
  ["middleware-order", "passed", { units: 3, done: 3, cost: 41_000 }],
  [
    "rate-limit",
    "finding",
    {
      units: 9,
      done: 6,
      incomplete: true,
      cost: 118_000,
      threat: true,
      f: ["No limit on sign-in attempts", "medium", "src/routes/auth.ts", 18, "exploitable"],
    },
  ],
  ["query-type-confusion", "passed", { units: 14, done: 14, refuted: 1, cost: 96_000 }],
  ["nosql-operator-injection", "not_applicable", { reason: "condition_not_met" }],
  ["hpp-duplicate-params", "not_run", { reason: "time", units: 14, done: 0 }],
  ["body-parser-limits", "passed", { hits: 0 }],
  ["multer-without-limits", "passed", { hits: 0 }],
  [
    "error-handler-leak",
    "finding",
    {
      units: 3,
      done: 3,
      cost: 44_000,
      f: [
        "Stack trace returned in error responses",
        "low",
        "src/middleware/errors.ts",
        12,
        "exploitable",
      ],
    },
  ],
  [
    "async-error-propagation",
    "not_run",
    { reason: "task_failed", units: 14, done: 8, cost: 9_000 },
  ],
  ["static-root", "passed", { hits: 0 }],
  [
    "send-file-path",
    "finding",
    {
      hits: 2,
      units: 3,
      done: 3,
      cost: 58_000,
      threat: true,
      f: [
        "Path traversal in invoice download",
        "high",
        "src/routes/invoices.ts",
        42,
        "exploitable",
      ],
    },
  ],
  ["regex-from-request", "passed", { hits: 0 }],
  ["session-secret-in-code", "passed", { hits: 0 }],
];

const WEB_API = [
  ["security-headers", "not_applicable", { reason: "superseded", by: "express.security-headers" }],
  [
    "cors-origin-check",
    "not_applicable",
    { reason: "superseded", by: "express.cors-origin-check" },
  ],
  ["rate-limit", "not_applicable", { reason: "superseded", by: "express.rate-limit" }],
  ["input-validation", "passed", { units: 14, done: 14, cost: 171_000, threat: true }],
  [
    "owner-check",
    "finding",
    {
      units: 14,
      done: 14,
      cost: 183_000,
      threat: true,
      f: [
        "Order lookup does not check the owner",
        "high",
        "src/routes/orders.ts",
        27,
        "exploitable",
      ],
    },
  ],
  ["mass-assignment", "passed", { units: 6, done: 6, cost: 74_000 }],
  ["open-redirect", "passed", { hits: 0, units: 1, done: 1, cost: 12_000 }],
];

const NODE_SQL = [
  [
    "prisma-raw-query",
    "finding",
    {
      hits: 1,
      f: ["Unsafe raw query in order search", "high", "src/orders/search.ts", 55, "exploitable"],
    },
  ],
  ["orm-filter-from-request", "passed", { hits: 0 }],
  ["dynamic-identifier", "passed", { units: 3, done: 3, cost: 39_000 }],
  ["row-overexposure", "not_run", { reason: "models_out_of_rotation", units: 2, done: 0 }],
  ["mass-assignment", "passed", { hits: 0, units: 4, done: 4, cost: 52_000 }],
];

const PACKS = [
  {
    id: "web-api",
    version: REAL["web-api"].version,
    title: REAL["web-api"].title,
    summary: REAL["web-api"].summary,
    units: 31,
    checks: realRows("web-api", WEB_API),
    because: (cs) => [
      {
        signal: "category:web_framework",
        kind: "category",
        label: cs ? "Webový framework: Express" : "Web framework: Express",
        evidence: "package.json",
      },
      {
        signal: "entry:http_route",
        kind: "entry",
        label: cs ? "14 HTTP tras" : "14 HTTP routes",
        evidence: "src/routes/",
      },
    ],
  },
  {
    id: "express",
    version: REAL["express"].version,
    title: REAL["express"].title,
    summary: REAL["express"].summary,
    units: 40,
    checks: realRows("express", EXPRESS),
    because: (cs) => [
      {
        signal: "tech:express",
        kind: "tech",
        label: cs ? "Express 4.19" : "Express 4.19",
        evidence: "package.json",
      },
    ],
  },
  {
    id: "node-sql",
    version: REAL["node-sql"].version,
    title: REAL["node-sql"].title,
    summary: REAL["node-sql"].summary,
    units: 9,
    checks: realRows("node-sql", NODE_SQL),
    because: (cs) => [
      {
        signal: "tech:prisma",
        kind: "tech",
        label: "Prisma 5",
        evidence: "prisma/schema.prisma",
      },
      {
        signal: "tech:typescript",
        kind: "tech",
        label: cs ? "TypeScript (kód)" : "TypeScript (code)",
        evidence: "tsconfig.json",
      },
    ],
  },
];

// Only the categories of section 36.3 are listed as not covered.
const NOT_COVERED = [
  { id: "graphql", name: "GraphQL", category: "api_style" },
  { id: "ejs", name: "EJS", category: "templating" },
];

export function createTargetedMock(ctx, kit, original) {
  const { projects, members, projectFor, access, ago, err, modelState } = ctx;
  const { mkScan, mkFinding, budget, phaseList, ref, availabilityOf, scans, byName } = kit;
  const state = { noModels: false };
  let seededScan = null;
  const byScan = new Map(); // scan id -> pack data

  // --- seed ----------------------------------------------------------------------------------

  function mkProject(slug, name, repo, description) {
    const p = {
      id: ctx.randomUUID(),
      slug,
      name,
      description,
      repo_url: `https://github.com/${repo}`,
      default_branch: "main",
      stage_url: null,
      output_language: "en",
      credential_id: null,
      archived: false,
      created_at: ago(60),
      updated_at: ago(2),
    };
    projects.push(p);
    members.set(p.id, []);
    const add = (u, level) =>
      u &&
      members.get(p.id).push({
        user_id: u.id,
        level,
        added_by: null,
        created_at: ago(9),
        updated_at: ago(9),
      });
    add(byName("alice"), "resolver");
    add(byName("carol"), "reader");
    return p;
  }

  const orders = mkProject(
    "orders-service",
    "Orders Service",
    "acme/orders-service",
    "Order API for the web shop: Express, Prisma and PostgreSQL.",
  );
  const docs = mkProject(
    "docs-site",
    "Docs Site",
    "acme/docs-site",
    "Documentation site built with Vue.",
  );
  const packsOf = (p) => (p.id === orders.id ? PACKS : []);

  const flat = () => PACKS.flatMap((pk) => pk.checks.map((c) => ({ pk, ...c })));

  function seed() {
    const alice = byName("alice");
    const s = mkScan(orders, {
      kind: "targeted",
      created_at: ago(0.3),
      started_at: ago(0.3),
      finished_at: ago(0.28),
      status: "partial",
      partial_reasons: ["budget_exhausted", "time_limit"],
      budget: budget(1.62, 0, 10 * USD),
      phases: phaseList("cleanup", "all", 30).map((x) =>
        ["prepare", "mapping", "isotest"].includes(x.phase)
          ? { ...x, status: "skipped", detail: { reason: "targeted" } }
          : x,
      ),
      estimate: {
        cost_micros: 2_000_000,
        units: 80,
        tasks: 23,
        tiers_fit: ["full", "basic"],
      },
      requested_by: ref(alice?.id),
      gaps: false,
      summary: {
        new: 6,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 0,
        open: 6,
        by_severity: { high: 3, medium: 2, low: 1 },
      },
      delta: { new: 6, fixed: 0, regressions: 0, open: 6 },
    });
    orders.firstScan = s.id;
    orders.lastScan = s.id;
    const refs = new Map();
    for (const c of flat()) {
      const f = c.r[7].f;
      if (!f) continue;
      const [title, severity, file, line, outcome] = f;
      const fnd = mkFinding(orders, {
        title,
        severity,
        computed_severity: severity,
        file_path: file,
        start_line: line,
        end_line: line + 2,
        cwe: c.r[2],
        outcome,
        agent_class: c.r[1] === "rule" ? "config" : "injection",
        description: `The check ${c.pk.id}.${c.r[0]} found this in ${file}. Sample data for the design.`,
      });
      refs.set(`${c.pk.id}.${c.r[0]}`, {
        finding_id: fnd.id,
        number: fnd.number,
        title,
        severity,
        outcome,
        file,
        line,
      });
    }
    seededScan = s;
    byScan.set(s.id, refs);
    // An older quick scan, so the list shows the kinds next to each other.
    mkScan(orders, {
      kind: "quick",
      created_at: ago(4),
      started_at: ago(4),
      finished_at: ago(3.99),
      budget: budget(0.31, 0, 10 * USD),
      estimate: null,
      requested_by: null,
      trigger: "schedule",
      summary: {
        new: 2,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 0,
        open: 2,
        by_severity: { medium: 2 },
      },
      delta: { new: 2, fixed: 0, regressions: 0, open: 2 },
    });
  }
  seed();

  // --- views ---------------------------------------------------------------------------------

  const totalsOf = (checks) => {
    const t = {
      passed: 0,
      finding: 0,
      not_applicable: 0,
      not_run: 0,
      pending: 0,
    };
    for (const c of checks) {
      if (c.state === "running") t.pending += 1;
      else t[c.state] += 1;
    }
    return t;
  };
  const sumTotals = (list) =>
    list.reduce((a, t) => Object.fromEntries(Object.keys(a).map((k) => [k, a[k] + t[k]])), {
      passed: 0,
      finding: 0,
      not_applicable: 0,
      not_run: 0,
      pending: 0,
    });

  function checkView(pk, c, refs, live) {
    const [name, kind, cwe, sev, en, cs, st, x] = c.r;
    const id = `${pk.id}.${name}`;
    const state = live ? (st === "not_applicable" ? st : "pending") : st;
    const f = !live && refs?.get(id);
    const hasUnits = x.units !== undefined;
    return {
      id,
      title: { en, cs },
      kind,
      cwe: [cwe],
      severity_hint: sev,
      state,
      reason: live ? (st === "not_applicable" ? (x.reason ?? null) : null) : (x.reason ?? null),
      superseded_by: x.by ?? null,
      incomplete: !live && x.incomplete === true,
      units_selected: hasUnits ? x.units : null,
      units_checked: hasUnits && !live ? x.done : null,
      units_over_cap: 0,
      rule_hits: !live && x.hits !== undefined ? x.hits : null,
      refuted: live ? 0 : (x.refuted ?? 0),
      findings: f ? [f] : [],
      threat_ids: x.threat ? [`t-${name}`] : [],
      cost_micros: live ? 0 : (x.cost ?? 0),
    };
  }

  function checksOf(u, s) {
    const refs = byScan.get(s.id) ?? byScan.get(seededScan.id);
    const live = s.status === "queued" || s.status === "running";
    const cs = u.locale === "cs";
    const packs = PACKS.map((pk) => {
      const checks = pk.checks.map((c) => checkView(pk, c, refs, live));
      return {
        id: pk.id,
        version: pk.version,
        title: pk.title,
        because: pk.because(cs),
        totals: totalsOf(checks),
        checks,
      };
    });
    return {
      scan_id: s.id,
      packs,
      not_covered: NOT_COVERED,
      totals: sumTotals(packs.map((p) => p.totals)),
      threat_model: "preliminary",
      statement: live
        ? "The targeted scan is running. A check shows its result when its tasks are done."
        : "Targeted scan: only the checks of the packs above were made. A check that did not run is not a pass. Everything else in the project was not examined.",
    };
  }

  // --- availability --------------------------------------------------------------------------

  function targetedAvailability(u, project) {
    const none = {
      available: true,
      reason: null,
      group: null,
      retry_after_seconds: null,
    };
    const base = availabilityOf(u, project, "quick");
    if (!base.available)
      return {
        available: false,
        reason: base.reason,
        group: base.group,
        retry_after_seconds: base.retry_after_seconds,
      };
    if (state.noModels)
      return {
        available: false,
        reason: "no_connector",
        group: null,
        retry_after_seconds: null,
      };
    const m = modelState(project.id, ["hunters"]);
    if (!m.hasConnector) return { ...none, available: false, reason: "no_connector" };
    if (m.missing)
      return {
        ...none,
        available: false,
        reason: "no_usable_models",
        group: m.missing,
      };
    if (m.outOfRotation)
      return {
        ...none,
        available: false,
        reason: "models_out_of_rotation",
        group: m.outOfRotation,
      };
    if (packsOf(project).length === 0)
      return { ...none, available: false, reason: "no_pack_applies" };
    return none;
  }

  function previewOf(u, project) {
    const packs = packsOf(project);
    const cs = u.locale === "cs";
    const a = targetedAvailability(u, project);
    const checksTotal = packs.reduce((n, p) => n + p.checks.length, 0);
    const kinds = packs.flatMap((p) => p.checks.map((c) => c.r[1]));
    return {
      project_id: project.id,
      ...a,
      profile: {
        state: "ready",
        version_id: ctx.randomUUID(),
        computed_at: ago(1.5),
      },
      packs: packs.map((p) => ({
        id: p.id,
        version: p.version,
        title: p.title,
        summary: p.summary,
        because: p.because(cs),
        checks: p.checks.length,
        question_checks: p.checks.filter((c) => c.r[1] !== "rule").length,
        not_applicable: p.checks.filter((c) => c.r[6] === "not_applicable").length,
        units_selected: p.units,
      })),
      not_covered: packs.length
        ? NOT_COVERED
        : [{ id: "vue", name: "Vue", category: "frontend_framework" }],
      checks_total: checksTotal,
      rule_checks: kinds.filter((k) => k !== "question").length, // "both" counts in each
      question_checks: kinds.filter((k) => k !== "rule").length,
      question_tasks: packs.length ? 23 : 0,
      estimate: packs.length ? { low_micros: 1_100_000, high_micros: 2_600_000 } : null,
      ceiling_micros: 10 * USD,
      threat_model: packs.length ? "preliminary" : "none",
    };
  }

  // --- methods -------------------------------------------------------------------------------

  const resolverOnly = (u, project) => {
    if (access(u, project) === "reader") throw err(403, "forbidden");
  };
  const methods = {
    "scans.targeted_preview": ({ u, p }) => {
      const project = projectFor(u, p.project_id);
      resolverOnly(u, project);
      return previewOf(u, project);
    },
    "scans.checks": ({ u, p }) => {
      const s = scans.find((x) => x.id === p.scan_id);
      if (!s) throw err(404, "not_found");
      projectFor(u, s.project_id);
      // Like the server: a scan of another kind has no packs (empty answer, not an error).
      if (s.kind !== "targeted")
        return {
          scan_id: s.id,
          packs: [],
          not_covered: [],
          totals: {
            passed: 0,
            finding: 0,
            not_applicable: 0,
            not_run: 0,
            pending: 0,
          },
          threat_model: "none",
          statement: "",
        };
      return checksOf(u, s);
    },
    "scans.availability": (args) => {
      const out = original["scans.availability"](args);
      if (!state.noModels) return out;
      return {
        ...out,
        kinds: out.kinds.map((k) =>
          k.needs_model && k.available ? { ...k, available: false, reason: "no_connector" } : k,
        ),
      };
    },
    "scans.start": (args) => {
      const { u, p } = args;
      if (p.kind !== "targeted") return original["scans.start"](args);
      const project = projectFor(u, p.project_id);
      resolverOnly(u, project);
      const a = targetedAvailability(u, project);
      if (!a.available) {
        if (a.reason === "no_connector" || a.reason === "no_usable_models")
          throw err(400, "validation_failed", {
            fields: [{ field: "models", reason: a.reason }],
          });
        if (a.reason === "no_pack_applies")
          throw err(400, "validation_failed", {
            fields: [{ field: "kind", reason: "no_pack_applies" }],
          });
        throw err(409, "conflict");
      }
      const out = original["scans.start"]({
        ...args,
        p: { ...p, kind: "quick" },
      });
      const s = scans.find((x) => x.id === out.id);
      s.kind = "targeted";
      return { ...out, kind: "targeted" };
    },
  };
  void docs;
  return {
    methods,
    /** MOCK ONLY control: `{ no_models: boolean }`. */
    control: (b) => {
      if (typeof b.no_models === "boolean") state.noModels = b.no_models;
      return { ok: true };
    },
  };
}
