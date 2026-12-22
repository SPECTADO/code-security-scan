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

const USD = 1_000_000;

// [name, kind, cwe, severity_hint, title en, title cs, state, extras]
// The Express rows copy the real pack (packs/express/pack.toml: ids, kinds, first CWE, hints,
// titles). The other two packs are not written yet; their rows are invented for the design.
const EXPRESS = [
  [
    "security-headers",
    "question",
    "CWE-693",
    "low",
    "Security headers are not set",
    "Bezpečnostní hlavičky nejsou nastaveny",
    "passed",
    { units: 2, done: 2, cost: 31_000 },
  ],
  [
    "helmet-protections-off",
    "rule",
    "CWE-693",
    "low",
    "A helmet protection is switched off",
    "Ochrana v helmetu je vypnutá",
    "passed",
    { hits: 0 },
  ],
  [
    "trust-proxy-any",
    "rule",
    "CWE-348",
    "medium",
    "Any client can fake its IP address",
    "Libovolný klient může podvrhnout svou IP adresu",
    "passed",
    { hits: 0 },
  ],
  [
    "trust-proxy-missing",
    "question",
    "CWE-348",
    "low",
    "Behind a proxy, but every client has the proxy's address",
    "Za proxy, ale každý klient má adresu proxy",
    "passed",
    { units: 1, done: 1, cost: 2_500 },
  ],
  [
    "cors-credentials-any-origin",
    "rule",
    "CWE-942",
    "high",
    "CORS allows any origin together with credentials",
    "CORS povoluje libovolný původ spolu s přihlašovacími údaji",
    "finding",
    {
      hits: 1,
      f: ["CORS reflects any origin and allows cookies", "medium", "src/app.ts", 31, "exploitable"],
    },
  ],
  [
    "cors-origin-check",
    "question",
    "CWE-346",
    "medium",
    "The origin allow list can be bypassed",
    "Seznam povolených původů jde obejít",
    "not_run",
    { reason: "budget", units: 1, done: 0 },
  ],
  [
    "middleware-order",
    "question",
    "CWE-696",
    "high",
    "Protection is mounted after the routes it should cover",
    "Ochrana je připojena až za trasy, které má krýt",
    "passed",
    { units: 3, done: 3, cost: 41_000 },
  ],
  [
    "rate-limit",
    "question",
    "CWE-307",
    "medium",
    "Sign-in routes have no usable rate limit",
    "Přihlašovací trasy nemají použitelný limit počtu pokusů",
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
  [
    "query-type-confusion",
    "question",
    "CWE-843",
    "medium",
    "A query value may be an array or object, not a string",
    "Hodnota z dotazu může být pole nebo objekt, ne řetězec",
    "passed",
    { units: 14, done: 14, refuted: 1, cost: 96_000 },
  ],
  [
    "nosql-operator-injection",
    "question",
    "CWE-943",
    "high",
    "A request object goes straight into a MongoDB filter",
    "Objekt z požadavku jde přímo do filtru MongoDB",
    "not_applicable",
    { reason: "condition_not_met" },
  ],
  [
    "hpp-duplicate-params",
    "question",
    "CWE-235",
    "low",
    "A repeated parameter changes a security decision",
    "Opakovaný parametr mění bezpečnostní rozhodnutí",
    "not_run",
    { reason: "time", units: 14, done: 0 },
  ],
  [
    "body-parser-limits",
    "rule",
    "CWE-770",
    "low",
    "Request body limit is huge or accepts every type",
    "Limit těla požadavku je obrovský nebo přijímá každý typ",
    "passed",
    { hits: 0 },
  ],
  [
    "multer-without-limits",
    "rule",
    "CWE-770",
    "medium",
    "File upload middleware has no size limits",
    "Middleware pro nahrávání souborů nemá limity velikosti",
    "passed",
    { hits: 0 },
  ],
  [
    "error-handler-leak",
    "question",
    "CWE-209",
    "medium",
    "Error responses show internal details",
    "Chybové odpovědi ukazují interní podrobnosti",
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
    "question",
    "CWE-755",
    "low",
    "A failed async handler hangs or crashes the process",
    "Selhání asynchronního handleru zasekne požadavek nebo shodí proces",
    "not_run",
    { reason: "task_failed", units: 14, done: 8, cost: 9_000 },
  ],
  [
    "static-root",
    "rule",
    "CWE-538",
    "high",
    "express.static serves the project folder or dotfiles",
    "express.static zveřejňuje složku projektu nebo dotfiles",
    "passed",
    { hits: 0 },
  ],
  [
    "send-file-path",
    "both",
    "CWE-22",
    "high",
    "A request value chooses the file to send",
    "Hodnota z požadavku určuje odesílaný soubor",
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
  [
    "regex-from-request",
    "rule",
    "CWE-1333",
    "medium",
    "A request value is compiled into a regular expression",
    "Hodnota z požadavku se překládá na regulární výraz",
    "passed",
    { hits: 0 },
  ],
  [
    "session-secret-in-code",
    "rule",
    "CWE-798",
    "medium",
    "Session secret is written in the code",
    "Tajný klíč relace je zapsaný v kódu",
    "passed",
    { hits: 0 },
  ],
].map((r) => ({ pack: "express", r }));

const WEB_API = [
  [
    "security-headers",
    "question",
    "CWE-693",
    "low",
    "Security headers are not set",
    "Bezpečnostní hlavičky nejsou nastaveny",
    "not_applicable",
    { reason: "superseded", by: "express.security-headers" },
  ],
  [
    "cors-origin-check",
    "question",
    "CWE-346",
    "medium",
    "The origin allow list can be bypassed",
    "Seznam povolených původů jde obejít",
    "not_applicable",
    { reason: "superseded", by: "express.cors-origin-check" },
  ],
  [
    "rate-limit",
    "question",
    "CWE-307",
    "medium",
    "Sign-in routes have no usable rate limit",
    "Přihlašovací trasy nemají použitelný limit počtu pokusů",
    "not_applicable",
    { reason: "superseded", by: "express.rate-limit" },
  ],
  [
    "missing-authz-on-routes",
    "question",
    "CWE-862",
    "high",
    "A route that changes data does not check who is asking",
    "Trasa měnící data nekontroluje, kdo se ptá",
    "passed",
    { units: 14, done: 14, cost: 171_000, threat: true },
  ],
  [
    "object-ownership",
    "question",
    "CWE-639",
    "high",
    "An object is returned without checking its owner",
    "Objekt se vrací bez kontroly vlastníka",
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
  [
    "mass-assignment",
    "question",
    "CWE-915",
    "medium",
    "A request can set fields the client must not set",
    "Požadavek může nastavit pole, která klient nesmí měnit",
    "passed",
    { units: 6, done: 6, cost: 74_000 },
  ],
  [
    "open-redirect",
    "both",
    "CWE-601",
    "medium",
    "A redirect target comes from the request",
    "Cíl přesměrování pochází z požadavku",
    "passed",
    { hits: 0, units: 1, done: 1, cost: 12_000 },
  ],
].map((r) => ({ pack: "web-api", r }));

const NODE_SQL = [
  [
    "prisma-queryraw-unsafe",
    "rule",
    "CWE-89",
    "high",
    "A raw Prisma query is built from strings",
    "Surový dotaz Prisma se skládá z řetězců",
    "finding",
    {
      hits: 1,
      f: ["Unsafe raw query in order search", "high", "src/orders/search.ts", 55, "exploitable"],
    },
  ],
  [
    "knex-where-raw",
    "rule",
    "CWE-89",
    "high",
    "A raw Knex condition is built from strings",
    "Surová podmínka Knex se skládá z řetězců",
    "passed",
    { hits: 0 },
  ],
  [
    "dynamic-order-by",
    "question",
    "CWE-89",
    "medium",
    "A sort or column name comes from the request",
    "Řazení nebo název sloupce pochází z požadavku",
    "passed",
    { units: 3, done: 3, cost: 39_000 },
  ],
  [
    "sql-error-leak",
    "question",
    "CWE-209",
    "low",
    "Database errors are shown to the client",
    "Chyby databáze se zobrazují klientovi",
    "not_run",
    { reason: "models_out_of_rotation", units: 2, done: 0 },
  ],
  [
    "prisma-data-from-body",
    "question",
    "CWE-915",
    "medium",
    "A Prisma write takes the request body as it is",
    "Zápis přes Prisma přebírá tělo požadavku beze změny",
    "passed",
    { units: 4, done: 4, cost: 52_000 },
  ],
].map((r) => ({ pack: "node-sql", r }));

const PACKS = [
  {
    id: "web-api",
    version: 2,
    title: { en: "Web API basics", cs: "Základy webového API" },
    summary: {
      en: "Access control, object ownership and input handling of HTTP routes.",
      cs: "Řízení přístupu, vlastnictví objektů a zpracování vstupu v HTTP trasách.",
    },
    units: 31,
    checks: WEB_API,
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
    version: 1,
    title: { en: "Express", cs: "Express" },
    summary: {
      en: "Common security mistakes in Node.js apps built with Express.",
      cs: "Časté bezpečnostní chyby v aplikacích v Node.js postavených na Expressu.",
    },
    units: 40,
    checks: EXPRESS,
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
    version: 1,
    title: { en: "SQL from Node.js", cs: "SQL z Node.js" },
    summary: {
      en: "Raw queries, dynamic column names and writes through Prisma.",
      cs: "Surové dotazy, dynamické názvy sloupců a zápisy přes Prisma.",
    },
    units: 9,
    checks: NODE_SQL,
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
          totals: { passed: 0, finding: 0, not_applicable: 0, not_run: 0, pending: 0 },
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
