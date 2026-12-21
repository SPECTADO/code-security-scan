// Development mock of the provider model lists and the project profile (docs/design/stage2.md
// § 30.3, § 31; package B3). `server.mjs` mounts it (`...createOnboardingMock(ctx)`); the LLM
// settings (health, evaluation, assignment) are in `llm-settings.mjs`.
//
// NOT PART OF THE PRODUCT. It answers the wire contract with believable data: the provider
// model lists, imports and the profile of a medium-sized project (a Node API with Express and Prisma, a Next.js front end, a Go worker).
// The real backend stays the authority; nothing here talks to a provider.

const CATALOGUE_VERSION = "2026-12-20";
const PRICE_AS_OF = "2026-12-01";

const ROLES = [
  [
    "mapping",
    ["Mapping", "Mapování"],
    [
      "Reads the whole repository with tools and drafts the application map and threat model. Needs strong reasoning, reliable tool use and a large context.",
      "Prochází celý repozitář pomocí nástrojů a navrhuje mapu aplikace a model hrozeb. Potřebuje silné uvažování, spolehlivé používání nástrojů a velký kontext.",
    ],
    [true, 128_000, 8_000, ["strong", "frontier"], false, false],
  ],
  [
    "planner",
    ["Planner", "Plánovač"],
    [
      "Orders data flows and units by risk from compact facts. Needs solid reasoning and structured output; no tools.",
      "Seřazuje datové toky a části kódu podle rizika z kompaktních údajů. Potřebuje solidní uvažování a strukturovaný výstup, nástroje ne.",
    ],
    [false, 64_000, 8_000, ["strong", "efficient"], false, false],
  ],
  [
    "first_pass",
    ["First pass", "První průchod"],
    [
      "Quickly sorts many code units by relevance to each vulnerability class. Called very often: should be cheap and fast. Also describes the project profile.",
      "Rychle třídí mnoho částí kódu podle souvislosti s jednotlivými třídami zranitelností. Volá se velmi často: má být levný a rychlý. Popisuje také profil projektu.",
    ],
    [false, 32_000, 2_000, ["efficient", "small"], false, false],
  ],
  [
    "hunters",
    ["Hunters", "Lovci"],
    [
      "Search code for vulnerabilities of one class with read-only tools and propose candidates with an exploit path. Needs the strongest reasoning, tool use and a large context.",
      "Hledají v kódu zranitelnosti jedné třídy pomocí nástrojů jen pro čtení a navrhují kandidáty s cestou zneužití. Potřebují nejsilnější uvažování, nástroje a velký kontext.",
    ],
    [true, 128_000, 8_000, ["frontier", "strong"], false, false],
  ],
  [
    "critic",
    ["Critic", "Kritik"],
    [
      "Independently verifies or rejects every candidate. Needs the strongest reasoning and tool use; a different model family than the hunters catches more mistakes.",
      "Nezávisle ověřuje nebo zamítá každého kandidáta. Potřebuje nejsilnější uvažování a nástroje; jiná rodina modelů než u lovců odhalí víc chyb.",
    ],
    [true, 128_000, 8_000, ["frontier", "strong"], false, false],
  ],
  [
    "reporter",
    ["Reporter", "Reportér"],
    [
      "Writes the description, impact and fix of each finding in the output language. Needs good writing; cheap is fine.",
      "Píše popis, dopad a opravu každého nálezu ve výstupním jazyce. Potřebuje dobré psaní; může být levný.",
    ],
    [false, 32_000, 4_000, ["efficient", "strong"], false, false],
  ],
  [
    "test_writer",
    ["Test writer", "Autor testů"],
    [
      "Writes an isolated test that demonstrates a finding and reviews its run. Needs good coding and tool use. Only used when isolated tests are on.",
      "Píše izolovaný test, který nález prokáže, a hodnotí jeho běh. Potřebuje dobré programování a nástroje. Používá se jen se zapnutými izolovanými testy.",
    ],
    [true, 64_000, 8_000, ["strong", "frontier"], false, true],
  ],
  [
    "decision",
    ["Decision layer", "Rozhodovací vrstva"],
    [
      "Answers short yes/no questions with a probability to reorder work. A small decision engine or a cheap model with structured output; optional.",
      "Odpovídá na krátké otázky ano/ne s pravděpodobností a podle toho přeřazuje práci. Malý rozhodovací model nebo levný model se strukturovaným výstupem; volitelná.",
    ],
    [false, 8_000, 256, ["decision", "small"], true, true],
  ],
].map(([agent_group, title, summary, n]) => ({
  agent_group,
  title: { en: title[0], cs: title[1] },
  summary: { en: summary[0], cs: summary[1] },
  needs: {
    tools: n[0],
    min_context_tokens: n[1],
    min_output_tokens: n[2],
    preferred_tiers: n[3],
    decision_engine_allowed: n[4],
    optional: n[5],
  },
}));

// name, display, context, max out, tools, schema, [in, out] micro-USD per Mtok or null,
// catalogue [entry, family, tier, open weights] or null, suggested groups
const OPENROUTER_LIST = [
  [
    "anthropic/claude-opus-4.1",
    "Claude Opus 4.1",
    200_000,
    32_000,
    true,
    true,
    [15_000_000, 75_000_000],
    ["claude-opus", "claude", "frontier", false],
  ],
  [
    "anthropic/claude-sonnet-4",
    "Claude Sonnet 4",
    200_000,
    16_384,
    true,
    true,
    [3_000_000, 15_000_000],
    ["claude-sonnet", "claude", "strong", false],
  ],
  [
    "anthropic/claude-haiku-4.5",
    "Claude Haiku 4.5",
    200_000,
    16_000,
    true,
    true,
    [1_000_000, 5_000_000],
    ["claude-haiku", "claude", "efficient", false],
  ],
  [
    "openai/gpt-5",
    "GPT-5",
    400_000,
    128_000,
    true,
    true,
    [1_250_000, 10_000_000],
    ["gpt-5", "gpt", "frontier", false],
  ],
  [
    "openai/gpt-5-mini",
    "GPT-5 mini",
    400_000,
    128_000,
    true,
    true,
    [250_000, 2_000_000],
    ["gpt-5-mini", "gpt", "efficient", false],
  ],
  [
    "openai/gpt-5-nano",
    "GPT-5 nano",
    400_000,
    128_000,
    true,
    true,
    [50_000, 400_000],
    ["gpt-5-nano", "gpt", "small", false],
  ],
  [
    "google/gemini-2.5-pro",
    "Gemini 2.5 Pro",
    1_048_576,
    65_536,
    true,
    true,
    [1_250_000, 10_000_000],
    ["gemini-pro", "gemini", "frontier", false],
  ],
  [
    "google/gemini-2.5-flash",
    "Gemini 2.5 Flash",
    1_048_576,
    65_536,
    true,
    true,
    null,
    ["gemini-flash", "gemini", "efficient", false],
  ],
  [
    "deepseek/deepseek-chat-v3.1",
    "DeepSeek V3.1",
    163_840,
    32_768,
    true,
    true,
    [270_000, 1_000_000],
    ["deepseek-v3", "deepseek", "strong", true],
  ],
  [
    "qwen/qwen3-coder",
    "Qwen3 Coder 480B",
    262_144,
    65_536,
    true,
    true,
    [220_000, 950_000],
    ["qwen3-coder", "qwen", "strong", true],
  ],
  [
    "google/gemma-3-27b-it",
    "Gemma 3 27B",
    131_072,
    16_384,
    false,
    true,
    [90_000, 160_000],
    ["gemma-3", "gemma", "efficient", true],
  ],
  [
    "meta-llama/llama-3.3-70b-instruct",
    "Llama 3.3 70B Instruct",
    131_072,
    16_384,
    true,
    true,
    [130_000, 380_000],
    ["llama-3.3", "llama", "efficient", true],
  ],
  [
    "mistralai/devstral-small",
    "Devstral Small",
    128_000,
    16_384,
    true,
    false,
    [70_000, 280_000],
    null,
  ],
  ["acme-labs/nimbus-7b-preview", "Nimbus 7B (preview)", 32_768, null, null, null, null, null],
];
const OLLAMA_LIST = [
  ["qwen3:14b", "qwen3:14b", 32_768, null, false, null, null, ["qwen3", "qwen", "efficient", true]],
  [
    "gemma3:12b",
    "gemma3:12b",
    131_072,
    null,
    false,
    null,
    null,
    ["gemma-3", "gemma", "efficient", true],
  ],
  [
    "llama3.1:8b",
    "llama3.1:8b",
    131_072,
    null,
    true,
    null,
    null,
    ["llama-3.1", "llama", "small", true],
  ],
  ["deepseek-r1:14b", "deepseek-r1:14b", 131_072, null, false, null, null, null],
  ["granite-code:8b", "granite-code:8b", 8_192, null, null, null, null, null],
];

const tierFromPrice = (out) =>
  out === null
    ? "small"
    : out >= 30_000_000
      ? "frontier"
      : out >= 8_000_000
        ? "strong"
        : out >= 1_000_000
          ? "efficient"
          : "small";

export function createOnboardingMock(ctx) {
  const {
    err,
    requireAdmin,
    projectFor,
    publishAdmin,
    publishProject,
    projects,
    recordAudit,
    now,
    ago,
    randomUUID,
    internals,
  } = ctx;
  const audit = (u, action, target, summary) => recordAudit?.(u, action, target, summary);
  const fieldError = (field, reason) =>
    err(400, "validation_failed", { fields: [{ field, reason }] });

  const lists = new Map(); // connector id -> { status, fetched_at }
  const listFor = (c) => (c.kind === "ollama" ? OLLAMA_LIST : OPENROUTER_LIST);

  // --- provider lists --------------------------------------------------------------------------
  function suggestions(c) {
    // Per group: the best three listed models by a simple fit (tier first, then price).
    const out = new Map();
    for (const role of ROLES) {
      const fits = listFor(c)
        .map((m) => ({ m, cat: m[7] }))
        .filter(({ m, cat }) => {
          if (!cat) return false;
          if (role.needs.tools && m[4] !== true) return false;
          if (m[2] < role.needs.min_context_tokens) return false;
          return role.needs.preferred_tiers.includes(cat[2]);
        })
        .sort(
          (a, b) =>
            role.needs.preferred_tiers.indexOf(a.cat[2]) -
              role.needs.preferred_tiers.indexOf(b.cat[2]) ||
            (a.m[6]?.[1] ?? 0) - (b.m[6]?.[1] ?? 0),
        )
        .slice(0, 3);
      for (const { m } of fits) {
        const list = out.get(m[0]) ?? [];
        list.push(role.agent_group);
        out.set(m[0], list);
      }
    }
    return out;
  }
  function providerModels(c, q) {
    const { models } = internals();
    const sug = suggestions(c);
    let rows = listFor(c).map((m) => {
      const cat = m[7];
      // What an import would set, resolved like the server (§ 33.10): the provider's price wins,
      // else a dated catalogue price; self-hosted lists have neither.
      const cataloguePrice = cat && !m[6] && c.kind !== "ollama" ? catalogueEstimate(m[0]) : null;
      const effective = m[6] ?? cataloguePrice;
      const imported = models.find((x) => x.connector_id === c.id && x.model_name === m[0]);
      return {
        model_name: m[0],
        display_name: m[1],
        context_tokens: m[2],
        max_output_tokens: m[3],
        supports_tools: m[4],
        supports_json_schema: m[5],
        prices: m[6]
          ? { input: m[6][0], output: m[6][1], cache_read: null, cache_write: null }
          : null,
        catalogue: cat
          ? {
              entry: cat[0],
              family: cat[1],
              tier: cat[2],
              open_weights: cat[3],
              price_as_of: cataloguePrice ? PRICE_AS_OF : null,
            }
          : null,
        effective_prices: effective
          ? { input: effective[0], output: effective[1], cache_read: null, cache_write: null }
          : null,
        price_source: m[6] ? "openrouter" : cataloguePrice ? "catalogue" : null,
        price_as_of: cataloguePrice ? PRICE_AS_OF : null,
        imported_model_id: imported?.id ?? null,
        suggested_for: sug.get(m[0]) ?? [],
      };
    });
    if (q.suggested_only) rows = rows.filter((r) => r.suggested_for.length > 0);
    const s = String(q.search ?? "")
      .trim()
      .toLowerCase();
    if (s)
      rows = rows.filter((r) =>
        `${r.model_name} ${r.display_name ?? ""}`.toLowerCase().includes(s),
      );
    const total = rows.length;
    const offset = Math.max(0, Number(q.offset ?? 0));
    const limit = Math.min(500, Math.max(1, Number(q.limit ?? 200)));
    // The API lists a new provider's models by itself (§ 34.11): the seeded providers are listed,
    // a new one after a moment, one named like `broken` fails.
    let l = lists.get(c.id);
    if (!l) {
      l = { status: "never", error: null, fetched_at: null, seen: Date.now() };
      lists.set(c.id, l);
    }
    if (l.status === "never") {
      const seeded = ["openrouter", "local-ollama", "openrouter-spare", "gateway-revoked"].includes(
        c.name,
      );
      if (seeded || Date.now() - l.seen > 1500) {
        if (/broken/i.test(c.name)) Object.assign(l, { status: "failed", error: "unauthorised" });
        else Object.assign(l, { status: "ok", fetched_at: now() });
      }
    }
    return {
      connector_id: c.id,
      status: l?.status ?? "never",
      error: l?.error ?? null,
      fetched_at: l?.fetched_at ?? null,
      total,
      truncated: false,
      models: rows.slice(offset, offset + limit),
    };
  }

  function importModels(c, items, zero) {
    const { models, mkModel } = internals();
    const imported = [];
    const skipped = [];
    for (const it of items) {
      const m = listFor(c).find((x) => x[0] === it.model_name);
      if (!m) {
        skipped.push({ model_name: it.model_name, reason: "not_listed" });
        continue;
      }
      if (models.some((x) => x.connector_id === c.id && x.model_name === m[0])) {
        skipped.push({ model_name: m[0], reason: "already_imported" });
        continue;
      }
      const cat = m[7];
      const catPrices = cat && !m[6] && c.kind !== "ollama" ? catalogueEstimate(m[0]) : null;
      const prices = m[6] ?? catPrices;
      const selfHosted = c.kind === "ollama" && zero !== false;
      const tierSource = cat ? "catalogue" : "estimate";
      const row = mkModel(c, m[0], m[1], {
        context_tokens: m[2],
        max_output_tokens: m[3] ?? Math.min(4096, Math.floor(m[2] / 4)),
        supports_tools: m[4] === true,
        supports_json_schema: m[5] === true,
        supports_seed: false,
        price_input: selfHosted ? 0 : (prices?.[0] ?? null),
        price_output: selfHosted ? 0 : (prices?.[1] ?? null),
        price_cache_read: null,
        price_cache_write: null,
        price_source: selfHosted
          ? "self_hosted"
          : m[6]
            ? "openrouter"
            : catPrices
              ? "catalogue"
              : "manual",
        price_updated_at: prices || selfHosted ? now() : null,
        price_as_of: catPrices ? PRICE_AS_OF : null,
        enabled: it.enabled !== false,
        param_sources: {
          context_tokens: "provider",
          max_output_tokens: m[3] ? "provider" : "default",
          supports_tools: m[4] === null ? "default" : "provider",
          supports_json_schema: m[5] === null ? "default" : "provider",
          supports_sampling_params: "default",
          supports_seed: "default",
          prices: selfHosted ? "default" : m[6] ? "provider" : catPrices ? "catalogue" : "default",
        },
        catalogue_entry: cat?.[0] ?? null,
        catalogue_version: cat ? CATALOGUE_VERSION : null,
        family: cat?.[1] ?? null,
        tier: cat ? cat[2] : tierFromPrice(prices?.[1] ?? null),
        tier_source: tierSource,
      });
      internals().ext.onModelAdded(row);
      imported.push(internals().modelView(row));
    }
    const evaluation_queued = imported.filter((m) => m.evaluation.status === "queued").length;
    return { imported, skipped, evaluation_queued };
  }
  function catalogueEstimate(name) {
    if (/gemini-2.5-flash/.test(name)) return [300_000, 2_500_000];
    return null;
  }

  // --- profile -------------------------------------------------------------------------------
  const profiles = new Map(); // project id -> { versions: [], run: null }
  const variant = (p) => {
    const i = projects.indexOf(p);
    return i === 1
      ? "partial"
      : i === 2
        ? "off"
        : i === 3
          ? "first_scan"
          : i === 4
            ? "not_ready"
            : "complete";
  };
  function profileState(p) {
    let s = profiles.get(p.id);
    if (!s) {
      s = { versions: [], run: null };
      const v = variant(p);
      if (v === "complete" || v === "partial" || v === "off") {
        s.versions.push(makeProfile(p, v, 3, 29));
        if (v === "complete") s.versions.unshift(makeProfile(p, "complete", 4, 1.3));
        if (v === "complete") s.versions.splice(1, 1, makeProfile(p, "complete", 3, 12));
      }
      profiles.set(p.id, s);
    }
    return s;
  }
  function makeProfile(p, v, no, daysAgo) {
    const full = v !== "off";
    const partial = v === "partial";
    const ceiling = 2_000_000;
    const spent = partial ? 1_986_000 : full ? 412_000 : 0;
    const created = ago(daysAgo);
    return {
      id: randomUUID(),
      project_id: p.id,
      version_no: no,
      commit_sha: randomUUID().replaceAll("-", "").slice(0, 40),
      source_scan_id: null,
      detector_version: 1,
      technologies: TECHS,
      stats: STATS,
      architecture_map: MAP,
      model_status: v === "off" ? "skipped_no_model" : partial ? "partial" : "complete",
      model_layer: full ? modelLayer(partial, created, no) : null,
      last_run: full
        ? {
            id: randomUUID(),
            status: partial ? "partial" : "completed",
            trigger: no === 3 ? "auto" : "manual",
            model_name: "openai/gpt-5-mini",
            cost_ceiling_micros: ceiling,
            cost_spent_micros: spent,
            tokens_in: partial ? 3_650_000 : 812_400,
            tokens_out: partial ? 410_000 : 96_300,
            cost_incomplete: false,
            partial_reasons: partial ? ["budget_exhausted"] : [],
            created_at: ago(partial ? 0.15 : daysAgo + 0.01),
            finished_at: ago(partial ? 0.14 : daysAgo),
          }
        : null,
      next_model_run_after: partial ? new Date(Date.now() + 21 * 3600_000).toISOString() : null,
      effective_ceiling_micros: ceiling,
      created_at: created,
    };
  }
  const profileFor = (s) => s.versions[0] ?? null;
  const publishProfile = (u, p) =>
    publishProject("project.profile.updated", p, { project_id: p.id });

  const methods = {
    // --- provider lists ---
    "llm_connectors.list_models": ({ u, p }) => {
      requireAdmin(u);
      internals().seed();
      const c = internals().connectors.find((x) => x.id === p.id);
      if (!c) throw err(404, "not_found");
      if (c.kind === "systemone") throw fieldError("kind", "not_supported");
      audit(u, "llm_connector.list_models", ["llm_connector", c.id], c.name);
      lists.set(c.id, { status: "never", error: null, fetched_at: null, seen: Date.now() });
      setTimeout(() => {
        lists.set(c.id, { status: "ok", error: null, fetched_at: now() });
        publishAdmin("llm_connector.models_listed", { connector_id: c.id });
      }, 900);
      return { job_id: randomUUID() };
    },
    "llm_connectors.provider_models": ({ u, p }) => {
      requireAdmin(u);
      internals().seed();
      const c = internals().connectors.find((x) => x.id === p.connector_id);
      if (!c) throw err(404, "not_found");
      return providerModels(c, p);
    },
    "llm_models.import": ({ u, p }) => {
      requireAdmin(u);
      internals().seed();
      const c = internals().connectors.find((x) => x.id === p.connector_id);
      if (!c) throw err(404, "not_found");
      if (p.self_hosted_zero_price && c.kind !== "ollama")
        throw fieldError("self_hosted_zero_price", "not_allowed");
      if (!Array.isArray(p.models) || p.models.length > 100) throw fieldError("models", "too_many");
      const res = importModels(c, p.models, p.self_hosted_zero_price);
      audit(u, "llm_model.import", ["llm_connector", c.id], `${res.imported.length}`);
      publishAdmin("llm_model.updated", { connector_id: c.id });
      return res;
    },
    // --- project profile ---
    "projects.profile.get": ({ u, p }) => {
      const x = projectFor(u, p.project_id);
      const s = profileState(x);
      const v = variant(x);
      if (p.version_id) {
        const found = s.versions.find((y) => y.id === p.version_id);
        if (!found) throw err(404, "not_found");
        return { profile: found, waiting_for: null };
      }
      const cur = profileFor(s);
      if (!cur)
        return {
          profile: null,
          waiting_for: v === "not_ready" ? "project_not_ready" : "first_scan",
        };
      return { profile: s.run ? { ...cur, ...s.run.patch } : cur, waiting_for: null };
    },
    "projects.profile.versions": ({ u, p }) => {
      const x = projectFor(u, p.project_id);
      return profileState(x).versions.map((y) => ({
        id: y.id,
        version_no: y.version_no,
        commit_sha: y.commit_sha,
        model_status: y.model_status,
        technologies: y.technologies.length,
        created_at: y.created_at,
      }));
    },
    "projects.profile.refresh": ({ u, p }) => {
      const x = projectFor(u, p.project_id, "admin");
      const s = profileState(x);
      const cur = profileFor(s);
      if (!cur) throw err(409, "conflict");
      if (s.run) throw err(409, "conflict");
      const withModel = p.model_layer !== false;
      audit(u, "project.profile.refresh", ["project", x.id], null);
      const next = {
        ...cur,
        id: randomUUID(),
        version_no: cur.version_no + 1,
        created_at: now(),
        model_status: withModel ? "queued" : "none",
        model_layer: cur.model_layer ? { ...cur.model_layer, stale: true } : null,
      };
      s.versions.unshift(next);
      publishProfile(u, x);
      if (withModel) {
        const lastStart = cur.last_run ? Date.parse(cur.last_run.created_at) : 0;
        if (Date.now() - lastStart < 24 * 3600_000) {
          next.model_status = "deferred_daily_limit";
          next.next_model_run_after = new Date(lastStart + 24 * 3600_000).toISOString();
          return { job_id: randomUUID() };
        }
        s.run = { patch: {} };
        const set = (status, spent) => {
          next.model_status = status;
          next.last_run = {
            ...(cur.last_run ?? {}),
            id: next.last_run?.id ?? randomUUID(),
            status: status === "running" ? "running" : "completed",
            trigger: "manual",
            cost_spent_micros: spent,
            cost_ceiling_micros: 2_000_000,
            created_at: next.last_run?.created_at ?? now(),
            finished_at: status === "running" ? null : now(),
          };
          publishProfile(u, x);
        };
        setTimeout(() => set("running", 90_000), 400);
        setTimeout(() => set("running", 240_000), 1500);
        setTimeout(() => {
          next.model_layer = modelLayer(false, now(), next.version_no);
          set("complete", 431_000);
          s.run = null;
        }, 2800);
      }
      return { job_id: randomUUID() };
    },
    "projects.profile.cancel": ({ u, p }) => {
      const x = projectFor(u, p.project_id, "admin");
      const s = profileState(x);
      s.run = null;
      const cur = profileFor(s);
      if (cur && (cur.model_status === "running" || cur.model_status === "queued"))
        cur.model_status = "cancelled";
      publishProfile(u, x);
      return { ok: true };
    },
  };

  return methods;
}

// --- sample data: a medium-sized project -----------------------------------------------------

const ev = (kind, path, detail = null) => ({ kind, path, detail });
const tech = (id, name, category, confidence, version, evidence) => ({
  id,
  name,
  category,
  confidence,
  version,
  evidence,
});
const TECHS = [
  tech("typescript", "TypeScript", "language", "strong", "5.7", [
    ev("language", null, "312 files"),
    ev("config_file", "api/tsconfig.json"),
  ]),
  tech("go", "Go", "language", "strong", "1.23", [
    ev("language", null, "96 files"),
    ev("manifest_dependency", "worker/go.mod"),
  ]),
  tech("sql", "SQL", "language", "used", null, [ev("file_present", "api/prisma/migrations")]),
  tech("nodejs", "Node.js", "runtime", "declared", "22", [
    ev("manifest_dependency", "api/package.json", "engines.node >=22"),
    ev("file_present", "api/.nvmrc"),
  ]),
  tech("express", "Express", "web_framework", "strong", "4.21", [
    ev("manifest_dependency", "api/package.json", "express ^4.21.2"),
    ev("import", "api/src/server.ts"),
    ev("entry_point", "api/src/routes/index.ts", "14 routes"),
  ]),
  tech("nextjs", "Next.js", "frontend_framework", "strong", "15.1", [
    ev("manifest_dependency", "web/package.json", "next 15.1.3"),
    ev("config_file", "web/next.config.mjs"),
    ev("file_present", "web/app/layout.tsx"),
  ]),
  tech("react", "React", "frontend_framework", "declared", "19", [
    ev("manifest_dependency", "web/package.json"),
  ]),
  tech("prisma", "Prisma", "orm", "strong", "6.2", [
    ev("manifest_dependency", "api/package.json", "@prisma/client 6.2.1"),
    ev("config_file", "api/prisma/schema.prisma"),
    ev("import", "api/src/db/client.ts"),
  ]),
  tech("pgx", "pgx", "database_driver", "declared", "5.7", [
    ev("manifest_dependency", "worker/go.mod"),
  ]),
  tech("postgres", "PostgreSQL", "datastore", "strong", "16", [
    ev("config_file", "api/prisma/schema.prisma", "provider = postgresql"),
    ev("file_present", "docker-compose.yml", "image postgres:16"),
  ]),
  tech("redis", "Redis", "datastore", "declared", "7", [
    ev("file_present", "docker-compose.yml", "image redis:7"),
    ev("manifest_dependency", "worker/go.mod", "asynq"),
  ]),
  tech("jsonwebtoken", "jsonwebtoken", "auth", "used", "9", [
    ev("import", "api/src/auth/session.ts"),
    ev("manifest_dependency", "api/package.json"),
  ]),
  tech("express-session", "express-session", "auth", "declared", "1.18", [
    ev("manifest_dependency", "api/package.json"),
  ]),
  tech("zod", "Zod", "validation", "used", "3.24", [
    ev("import", "api/src/routes/invoices.ts"),
    ev("manifest_dependency", "api/package.json"),
  ]),
  tech("asynq", "Asynq", "queue", "declared", "0.25", [
    ev("manifest_dependency", "worker/go.mod"),
    ev("import", "worker/internal/queue/consumer.go"),
  ]),
  tech("aws-s3", "AWS SDK (S3)", "cloud_sdk", "used", "3", [
    ev("import", "api/src/services/receipts.ts"),
  ]),
  tech("docker", "Docker", "container", "strong", null, [
    ev("file_present", "api/Dockerfile"),
    ev("file_present", "web/Dockerfile"),
    ev("file_present", "worker/Dockerfile"),
  ]),
  tech("compose", "Docker Compose", "orchestration", "strong", null, [
    ev("file_present", "docker-compose.yml"),
  ]),
  tech("github-actions", "GitHub Actions", "ci", "strong", null, [
    ev("file_present", ".github/workflows/ci.yml"),
    ev("file_present", ".github/workflows/release.yml"),
  ]),
  tech("vitest", "Vitest", "test_framework", "declared", "2", [
    ev("manifest_dependency", "api/package.json"),
  ]),
  tech("go-test", "Go testing", "test_framework", "used", null, [
    ev("file_present", "worker/internal/payouts/payouts_test.go"),
  ]),
  tech("pnpm", "pnpm", "package_manager", "strong", "9", [ev("lockfile", "pnpm-lock.yaml")]),
  tech("gomod", "Go modules", "package_manager", "strong", null, [ev("lockfile", "worker/go.sum")]),
  tech("turbo", "Turborepo", "build_tool", "declared", "2", [ev("config_file", "turbo.json")]),
];

const STATS = {
  files: 612,
  units: 1480,
  lines: 74_310,
  languages: [
    { language: "TypeScript", files: 312, lines: 41_820 },
    { language: "TSX", files: 148, lines: 17_240 },
    { language: "Go", files: 96, lines: 11_980 },
    { language: "SQL", files: 14, lines: 1_870 },
    { language: "Other", files: 42, lines: 1_400 },
  ],
  entry_points: 38,
  entry_points_by_kind: [
    { kind: "http_route", count: 24 },
    { kind: "page", count: 9 },
    { kind: "queue_consumer", count: 3 },
    { kind: "cli_command", count: 2 },
  ],
  sinks_by_kind: [
    { kind: "sql_query", count: 41 },
    { kind: "http_request", count: 17 },
    { kind: "file_access", count: 9 },
    { kind: "exec", count: 2 },
    { kind: "html_output", count: 11 },
  ],
  test_files: 118,
  vendored_files: 0,
  generated_files: 23,
  library_mode: false,
  manifests_missing: false,
};

const n = (id, kind, label, extra = {}) => ({
  id,
  kind,
  label,
  path: null,
  parent: null,
  language: null,
  files: 0,
  units: 0,
  entry_points: 0,
  sinks: 0,
  tech: [],
  ...extra,
});
const MAP = {
  version: 1,
  collapsed: false,
  nodes: [
    n("c-browser", "client", "Browser"),
    n("c-mobile", "client", "Mobile app"),
    n("g-web", "group", "Next.js front end", {
      path: "web",
      language: "TypeScript",
      files: 148,
      tech: ["nextjs", "react"],
    }),
    n("g-api", "group", "Node API", {
      path: "api",
      language: "TypeScript",
      files: 214,
      tech: ["express", "prisma"],
    }),
    n("g-worker", "group", "Go worker", {
      path: "worker",
      language: "Go",
      files: 96,
      tech: ["asynq"],
    }),
    n("m-web-app", "module", "App router pages", {
      parent: "g-web",
      path: "web/app",
      language: "TSX",
      files: 62,
      units: 140,
      entry_points: 9,
      sinks: 5,
      tech: ["nextjs"],
    }),
    n("m-web-api", "module", "API client", {
      parent: "g-web",
      path: "web/lib/api",
      language: "TypeScript",
      files: 11,
      units: 38,
      sinks: 2,
      tech: ["nextjs"],
    }),
    n("m-web-mw", "module", "Auth middleware", {
      parent: "g-web",
      path: "web/middleware.ts",
      language: "TypeScript",
      files: 1,
      units: 4,
      entry_points: 1,
      tech: ["nextjs"],
    }),
    n("m-api-routes", "module", "HTTP routes", {
      parent: "g-api",
      path: "api/src/routes",
      language: "TypeScript",
      files: 28,
      units: 164,
      entry_points: 24,
      sinks: 9,
      tech: ["express", "zod"],
    }),
    n("m-api-auth", "module", "Authentication", {
      parent: "g-api",
      path: "api/src/auth",
      language: "TypeScript",
      files: 9,
      units: 41,
      entry_points: 3,
      sinks: 1,
      tech: ["jsonwebtoken", "express-session"],
    }),
    n("m-api-pay", "module", "Payments service", {
      parent: "g-api",
      path: "api/src/services/payments",
      language: "TypeScript",
      files: 17,
      units: 96,
      sinks: 12,
      tech: ["prisma"],
    }),
    n("m-api-ref", "module", "Refunds service", {
      parent: "g-api",
      path: "api/src/services/refunds",
      language: "TypeScript",
      files: 8,
      units: 44,
      sinks: 6,
      tech: ["prisma"],
    }),
    n("m-api-db", "module", "Data access", {
      parent: "g-api",
      path: "api/src/db",
      language: "TypeScript",
      files: 21,
      units: 120,
      sinks: 18,
      tech: ["prisma"],
    }),
    n("m-wrk-cmd", "module", "Entry point", {
      parent: "g-worker",
      path: "worker/cmd/worker",
      language: "Go",
      files: 3,
      units: 9,
      entry_points: 2,
    }),
    n("m-wrk-queue", "module", "Queue consumer", {
      parent: "g-worker",
      path: "worker/internal/queue",
      language: "Go",
      files: 12,
      units: 61,
      entry_points: 3,
      tech: ["asynq"],
    }),
    n("m-wrk-pay", "module", "Payout runner", {
      parent: "g-worker",
      path: "worker/internal/payouts",
      language: "Go",
      files: 18,
      units: 88,
      sinks: 7,
      tech: ["pgx"],
    }),
    n("m-wrk-stripe", "module", "Stripe client", {
      parent: "g-worker",
      path: "worker/internal/stripeclient",
      language: "Go",
      files: 7,
      units: 33,
      sinks: 4,
    }),
    n("d-pg", "datastore", "PostgreSQL", { tech: ["postgres"] }),
    n("d-redis", "datastore", "Redis", { tech: ["redis"] }),
    n("x-stripe", "external_service", "Stripe API"),
    n("x-mail", "external_service", "SendGrid"),
    n("x-s3", "external_service", "Amazon S3"),
  ],
  edges: [
    { from: "c-browser", to: "m-web-app", kind: "serves", weight: 1 },
    { from: "c-mobile", to: "m-api-routes", kind: "serves", weight: 1 },
    { from: "m-web-app", to: "m-web-api", kind: "import", weight: 14 },
    { from: "m-web-app", to: "m-web-mw", kind: "import", weight: 2 },
    { from: "m-web-api", to: "m-api-routes", kind: "call", weight: 24 },
    { from: "m-api-routes", to: "m-api-auth", kind: "import", weight: 18 },
    { from: "m-api-routes", to: "m-api-pay", kind: "import", weight: 9 },
    { from: "m-api-routes", to: "m-api-ref", kind: "import", weight: 6 },
    { from: "m-api-pay", to: "m-api-db", kind: "import", weight: 21 },
    { from: "m-api-ref", to: "m-api-db", kind: "import", weight: 11 },
    { from: "m-api-auth", to: "m-api-db", kind: "import", weight: 5 },
    { from: "m-api-db", to: "d-pg", kind: "uses_datastore", weight: 1 },
    { from: "m-api-auth", to: "d-redis", kind: "uses_datastore", weight: 1 },
    { from: "m-api-pay", to: "x-stripe", kind: "uses_service", weight: 1 },
    { from: "m-api-ref", to: "x-stripe", kind: "uses_service", weight: 1 },
    { from: "m-api-ref", to: "x-mail", kind: "uses_service", weight: 1 },
    { from: "m-api-pay", to: "x-s3", kind: "uses_service", weight: 1 },
    { from: "m-api-pay", to: "m-wrk-queue", kind: "call", weight: 3 },
    { from: "m-wrk-cmd", to: "m-wrk-queue", kind: "import", weight: 2 },
    { from: "m-wrk-queue", to: "m-wrk-pay", kind: "import", weight: 4 },
    { from: "m-wrk-pay", to: "m-wrk-stripe", kind: "import", weight: 6 },
    { from: "m-wrk-pay", to: "d-pg", kind: "uses_datastore", weight: 1 },
    { from: "m-wrk-queue", to: "d-redis", kind: "uses_datastore", weight: 1 },
    { from: "m-wrk-stripe", to: "x-stripe", kind: "uses_service", weight: 1 },
  ],
  routes: [
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "GET",
      route: "/api/invoices",
      framework: "express",
    },
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "GET",
      route: "/api/invoices/:id",
      framework: "express",
    },
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "POST",
      route: "/api/payments",
      framework: "express",
    },
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "POST",
      route: "/api/refunds",
      framework: "express",
    },
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "GET",
      route: "/api/orders/search",
      framework: "express",
    },
    {
      node: "m-api-routes",
      kind: "http_route",
      method: "POST",
      route: "/api/webhooks/stripe",
      framework: "express",
    },
    {
      node: "m-api-auth",
      kind: "http_route",
      method: "POST",
      route: "/api/auth/login",
      framework: "express",
    },
    {
      node: "m-api-auth",
      kind: "http_route",
      method: "POST",
      route: "/api/auth/logout",
      framework: "express",
    },
    { node: "m-web-app", kind: "page", method: null, route: "/invoices", framework: "nextjs" },
    { node: "m-web-app", kind: "page", method: null, route: "/checkout", framework: "nextjs" },
    {
      node: "m-wrk-queue",
      kind: "queue_consumer",
      method: null,
      route: "payout:run",
      framework: "asynq",
    },
    {
      node: "m-wrk-cmd",
      kind: "cli_command",
      method: null,
      route: "worker serve",
      framework: null,
    },
  ],
  omitted: { nodes: 0, edges: 0, routes: 12 },
};

function modelLayer(partial, at, no) {
  const mod = (node_id, name, description) => ({ node_id, name, description });
  return {
    summary: partial
      ? "A shop back end: a Next.js storefront calls an Express API that stores invoices and payments in PostgreSQL through Prisma. A Go worker settles payouts through Stripe. Only part of the modules could be described within the budget."
      : "A shop back end: a Next.js storefront calls an Express API that stores invoices and payments in PostgreSQL through Prisma. A Go worker consumes payout jobs from Redis and settles them through Stripe. Customer sessions are issued by the API as signed tokens; Stripe sends payment events to a public webhook.",
    modules: [
      mod(
        "m-api-routes",
        "HTTP routes",
        "The public REST surface of the shop: invoices, payments, refunds, order search and the Stripe webhook. Input is validated with Zod before it reaches the services.",
      ),
      mod(
        "m-api-auth",
        "Authentication",
        "Issues and checks signed session tokens and keeps session state in Redis. Every route handler relies on it for the caller identity.",
      ),
      mod(
        "m-api-pay",
        "Payments service",
        "Creates charges at Stripe, records them with Prisma and stores receipts in S3.",
      ),
      ...(partial
        ? []
        : [
            mod(
              "m-api-ref",
              "Refunds service",
              "Refunds a payment at Stripe and notifies the customer by e-mail.",
            ),
            mod(
              "m-api-db",
              "Data access",
              "Prisma client and the few hand-written SQL queries (order search, reports).",
            ),
            mod(
              "m-wrk-pay",
              "Payout runner",
              "Runs the nightly payout batches and writes their results to PostgreSQL.",
            ),
          ]),
    ],
    focus_areas: [
      {
        title: "Order search builds SQL by hand",
        reason:
          "api/src/db contains raw queries that take the search text from the request; check parameterisation.",
        node_ids: ["m-api-db", "m-api-routes"],
        classes: ["injection"],
        priority: 1,
      },
      {
        title: "Stripe webhook accepts events from the internet",
        reason:
          "The webhook route is public; the signature check decides whether anyone can fake a payment.",
        node_ids: ["m-api-routes", "m-api-pay"],
        classes: ["authentication", "business_logic"],
        priority: 1,
      },
      {
        title: "Ownership of invoices and refunds",
        reason:
          "Handlers take ids from the URL; every query must be filtered by the customer of the session.",
        node_ids: ["m-api-routes", "m-api-ref"],
        classes: ["authorization"],
        priority: 2,
      },
      {
        title: "Session tokens",
        reason:
          "Signing key handling and token lifetime live in one module and protect every route.",
        node_ids: ["m-api-auth"],
        classes: ["authentication", "cryptography"],
        priority: 2,
      },
      ...(partial
        ? []
        : [
            {
              title: "Payout worker credentials",
              reason: "The Go worker holds the Stripe secret key and database access.",
              node_ids: ["m-wrk-stripe"],
              classes: ["secrets"],
              priority: 3,
            },
          ]),
    ],
    model_name: "openai/gpt-5-mini",
    generated_at: at,
    stale: false,
    partial,
  };
}
