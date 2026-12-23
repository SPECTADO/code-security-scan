// Development mock of the stage-2 administration methods (docs/design/stage2.md § 21.1): LLM
// connectors and models, agent groups, scan settings, project scan configuration, private
// registries, schedules, threat models and the verdict cache. WP9 owns this file; `server.mjs`
// only mounts it (`...createStage2AdminMock(ctx)` in METHODS).
//
// NOT PART OF THE PRODUCT. It checks a subset of the real rules (roles, step-up, validation,
// conflicts) so the screens can be driven without a backend; the real API stays the authority.
// Secrets are write-only here too: only hints (last characters) are ever returned.

const GROUPS = [
  "mapping",
  "planner",
  "first_pass",
  "hunters",
  "critic",
  "reporter",
  "test_writer",
  "decision",
];
const NEEDS_TOOLS = new Set(["mapping", "hunters", "critic", "test_writer"]);
const WITH_ENSEMBLE = new Set(["hunters", "critic"]);

export function createStage2AdminMock(ctx) {
  const {
    err,
    requireAdmin,
    requireReauth,
    projectFor,
    publishAdmin,
    publishProject,
    projects,
    userRef,
    recordAudit,
    now,
    ago,
    randomUUID,
  } = ctx;

  const fieldError = (field, reason) =>
    err(400, "validation_failed", { fields: [{ field, reason }] });
  const overrideConflict = () =>
    err(409, "conflict", { fields: [{ field: "id", reason: "used_by_project_override" }] });
  const hint = (secret) => (secret ? String(secret).slice(-4) : null);
  const ok = () => ({ ok: true });

  // --- state -----------------------------------------------------------------------------------
  const connectors = [];
  const models = [];
  const groupConfigs = []; // { id, project_id, agent_group, fallback, ensemble, max_iterations, ... }
  const scanConfigs = new Map(); // project id -> row
  const registries = [];
  const schedules = [];
  const versions = []; // threat model versions
  const changeRequests = [];
  let settings = {
    cost_ceiling_micros: 20_000_000,
    targeted_cost_ceiling_micros: null, // null = half of the full-scan ceiling (§ 36.9)
    token_ceiling: null,
    wall_clock_limit_secs: 21600,
    critic_reserve_pct: 25,
    reverify_ceiling_micros: 2_000_000,
    isolated_tests_default: false,
    egress_hosts: ["registry.npmjs.org", "proxy.golang.org", "sum.golang.org"],
    llm_debug_log_days: 0,
    carry_over_first: true,
    decision_mode_default: "off",
    manual_scans_per_day: 4,
    tools_only_scans_per_day: 24,
    reverify_per_day: 20,
    updated_by: null,
    updated_at: ago(3),
  };
  const GATE_PASSED = false;
  let seeded = false;
  // Hooks of mock/llm-settings.mjs: health, evaluation and decision marks live there (§ 34).
  const ext = {
    model: () => ({}),
    connector: () => ({}),
    onModelAdded: () => {},
    onModelUpdated: () => {},
    onModelDeleted: () => {},
    /** A connector was disabled or deleted: its models leave the places of the assignment. */
    onConnectorRemoved: () => {},
    /** A model out for good (provider refuses it): global writes do not take it (§ 34.29.5). */
    outForGood: () => false,
    /** A person wrote a global group: its open removals are dealt with (§ 34.29.2). */
    onGlobalGroupWritten: () => {},
    /** `{ hasConnector, missing, outOfRotation }` additions for `scans.availability`. */
    outOfRotation: () => null,
    afterSeed: () => {},
  };

  function mkModel(connector, name, display, extra = {}) {
    const m = {
      id: randomUUID(),
      connector_id: connector.id,
      model_name: name,
      display_name: display,
      context_tokens: 200000,
      max_output_tokens: 16384,
      supports_tools: true,
      supports_json_schema: true,
      supports_sampling_params: true,
      supports_seed: false,
      price_input: 3_000_000,
      price_output: 15_000_000,
      price_cache_read: 300_000,
      price_cache_write: 3_750_000,
      price_source: "manual",
      price_updated_at: ago(5),
      enabled: true,
      weights_digest: null,
      created_at: ago(10),
      updated_at: ago(5),
      ...extra,
    };
    models.push(m);
    return m;
  }

  function _item(prefix, fields) {
    return { id: `${prefix}-${randomUUID().slice(0, 8)}`, ...fields };
  }

  function baseContent() {
    return {
      application: {
        type: "Web application (REST API and single-page frontend)",
        purpose: "Lets customers view invoices and pay them online.",
      },
      assets: [
        {
          id: "asset-invoices",
          name: "Customer invoices",
          data_classes: ["names", "addresses", "amounts"],
          sensitivity: "sensitive",
        },
        {
          id: "asset-cards",
          name: "Payment tokens",
          data_classes: ["payment tokens"],
          sensitivity: "highly_sensitive",
        },
      ],
      trust_boundaries: [
        { id: "tb-edge", description: "Between the public internet and the API gateway." },
        {
          id: "tb-db",
          description: "Between the API and the database; only the API holds credentials.",
        },
      ],
      entry_surfaces: [
        {
          id: "entry-rest",
          kind: "REST API",
          description: "JSON endpoints under /api/v1, authenticated with session cookies.",
          exposure: "internet",
        },
        {
          id: "entry-admin",
          kind: "Admin console",
          description: "Internal tools under /admin, reachable only through the VPN.",
          exposure: "internal",
        },
      ],
      roles: [
        { id: "role-customer", name: "Customer", privileged: false },
        { id: "role-admin", name: "Support agent", privileged: true },
      ],
      attacker_profiles: [
        {
          id: "attacker-anon",
          position: "Anonymous internet user",
          capabilities: ["Send arbitrary HTTP requests", "Register an account"],
          cannot: ["Reach the admin console", "Read server files"],
          entry_via: ["entry-rest"],
        },
      ],
      security_controls: [
        {
          id: "control-authz",
          kind: "Authorisation",
          description: "Every invoice query is filtered by the owner id of the session.",
          where: "src/invoices/repository.ts",
        },
      ],
      not_a_vulnerability: [
        {
          id: "nav-csrf",
          statement: "CSRF on JSON endpoints is not a risk: they require a custom header.",
          scope: "src/api/**",
        },
      ],
      assumptions: [{ id: "assume-tls", statement: "TLS is terminated by the load balancer." }],
    };
  }

  function seed() {
    if (seeded) return;
    seeded = true;
    const or = {
      id: randomUUID(),
      name: "openrouter",
      kind: "openai_compat",
      base_url: "https://openrouter.ai/api/v1",
      key_secret: "sk-or-v1-0000000000000000mock",
      allow_private_network: false,
      systemone_path: null,
      anthropic_version: null,
      timeout_secs: 600,
      max_concurrency: 4,
      max_models: null,
      last_test_status: "ok",
      last_test_details: {
        latency_ms: 412,
        http_status: 200,
        models: ["anthropic/claude-sonnet-4", "openai/gpt-5-mini", "google/gemini-2.5-flash"],
      },
      last_tested_at: ago(0.2),
      enabled: true,
      created_by: null,
      created_at: ago(12),
      updated_at: ago(3),
    };
    const ol = {
      id: randomUUID(),
      name: "local-ollama",
      kind: "ollama",
      base_url: "http://ollama.internal:11434",
      key_secret: null,
      allow_private_network: true,
      systemone_path: null,
      anthropic_version: null,
      timeout_secs: 300,
      max_concurrency: 2,
      max_models: 1,
      last_test_status: "untested",
      last_test_details: null,
      last_tested_at: null,
      enabled: true,
      created_by: null,
      created_at: ago(6),
      updated_at: ago(6),
    };
    // Two connectors whose provider refuses every call (§ 33): the credit ran out, and a key was
    // revoked. The probe and the scans of the mock read this from `refusalOf` (onboarding mock).
    const spare = {
      ...or,
      id: randomUUID(),
      name: "openrouter-spare",
      key_secret: "sk-or-v1-0000000000000000spar",
      last_test_status: "ok",
      last_tested_at: ago(0.3),
      created_at: ago(8),
      updated_at: ago(1),
      last_failure: {
        error_class: "insufficient_credit",
        http_status: 402,
        model_name: "openai/gpt-5",
        message:
          "Insufficient credits. This account never purchased credits. Make sure your key is on the correct account or org, and if so, purchase more at https://openrouter.ai/settings/credits",
        at: ago(0.12),
      },
    };
    const revoked = {
      ...or,
      id: randomUUID(),
      name: "gateway-revoked",
      kind: "openai_compat",
      base_url: "https://llm-gateway.acme.example/v1",
      key_secret: "sk-gw-0000000000000000rev1",
      last_test_status: "ok",
      last_tested_at: ago(4),
      created_at: ago(7),
      updated_at: ago(4),
      last_failure: {
        error_class: "auth",
        http_status: 401,
        model_name: "meta-llama/llama-3.3-70b-instruct",
        message: "Invalid API key: the key was revoked or has expired.",
        at: ago(1.4),
      },
    };
    connectors.push(or, ol, spare, revoked);
    const sonnet = mkModel(or, "anthropic/claude-sonnet-4", "Claude Sonnet 4", {
      price_source: "openrouter",
    });
    const mini = mkModel(or, "openai/gpt-5-mini", "GPT-5 mini", {
      price_input: 250_000,
      price_output: 2_000_000,
      price_cache_read: 25_000,
      price_cache_write: null,
      price_source: "openrouter",
    });
    const flash = mkModel(or, "google/gemini-2.5-flash", "Gemini 2.5 flash", {
      price_input: null,
      price_output: null,
      price_cache_read: null,
      price_cache_write: null,
    });
    const qwen = mkModel(ol, "qwen3:14b", "Qwen3 14B (local)", {
      context_tokens: 32768,
      max_output_tokens: 8192,
      supports_tools: false,
      price_input: 0,
      price_output: 0,
      price_cache_read: null,
      price_cache_write: null,
    });
    const cfg = (group, fallback, ensemble = [], extra = {}) =>
      groupConfigs.push({
        id: randomUUID(),
        project_id: null,
        agent_group: group,
        fallback,
        ensemble,
        max_iterations: 20,
        max_output_tokens: null,
        decision_engine: null,
        updated_by: null,
        updated_at: ago(3),
        ...extra,
      });
    const meta = (m, entry, family, tier) =>
      Object.assign(m, {
        catalogue_entry: entry,
        catalogue_version: "2026-12-20",
        family,
        tier,
        tier_source: "catalogue",
        param_sources: {
          ...manualSources,
          context_tokens: "provider",
          max_output_tokens: "provider",
          supports_tools: "provider",
          supports_json_schema: "provider",
          prices: "provider",
        },
      });
    meta(sonnet, "claude-sonnet", "claude", "strong");
    meta(mini, "gpt-5-mini", "gpt", "efficient");
    meta(flash, "gemini-flash", "gemini", "efficient");
    meta(qwen, "qwen3", "qwen", "efficient");
    qwen.price_source = "self_hosted";
    qwen.param_sources = {
      ...manualSources,
      context_tokens: "provider",
      supports_tools: "provider",
      prices: "default",
    };
    const gpt5 = mkModel(spare, "openai/gpt-5", "GPT-5 (spare account)", {
      price_input: 1_250_000,
      price_output: 10_000_000,
      price_cache_read: 125_000,
      price_cache_write: null,
      price_source: "openrouter",
    });
    const haiku = mkModel(spare, "anthropic/claude-haiku-4", "Claude Haiku 4 (spare account)", {
      price_input: 800_000,
      price_output: 4_000_000,
      price_cache_read: 80_000,
      price_cache_write: 1_000_000,
      price_source: "openrouter",
    });
    const llama = mkModel(revoked, "meta-llama/llama-3.3-70b-instruct", "Llama 3.3 70B (gateway)", {
      supports_json_schema: false,
      price_input: 130_000,
      price_output: 380_000,
      price_cache_read: null,
      price_cache_write: null,
      price_source: "manual",
    });
    meta(gpt5, "gpt-5", "gpt", "frontier");
    meta(haiku, "claude-haiku", "claude", "efficient");
    meta(llama, "llama-3.3", "llama", "efficient");
    cfg("mapping", [sonnet.id, mini.id]);
    cfg("planner", [mini.id]);
    cfg("first_pass", [mini.id]);
    cfg("hunters", [sonnet.id], [sonnet.id, mini.id]);
    cfg("critic", [sonnet.id, mini.id]);
    cfg("reporter", [mini.id], [], { max_iterations: 5 });
    cfg("test_writer", [sonnet.id]);
    void flash;
    void qwen;

    const seedUser = { id: randomUUID(), username: "carol", display_name: "Carol Svobodová" };
    const [p0, p1] = projects.filter((p) => !p.archived);
    if (p0) {
      registries.push({
        id: randomUUID(),
        project_id: p0.id,
        kind: "npm",
        url: "https://npm.acme.example/",
        scope: "@acme",
        token_secret: "npm_mock_token_1234567890wxyz",
        updated_by: null,
        updated_at: ago(2),
      });
      schedules.push({
        id: randomUUID(),
        project_id: p0.id,
        cron: "0 2 * * *",
        time_zone: "Europe/Prague",
        branch: null,
        kind: "full",
        enabled: true,
        last_run_at: ago(0.4),
        last_scan_id: null,
        created_by: null,
        created_at: ago(9),
        updated_at: ago(9),
      });
      const v1 = {
        id: randomUUID(),
        project_id: p0.id,
        version_no: 1,
        status: "superseded",
        origin: "mapping",
        content: baseContent(),
        base_version_id: null,
        generated_by_scan_id: null,
        decided_by: seedUser,
        decided_at: ago(8),
        decision_note: null,
        created_at: ago(9),
      };
      const c2 = baseContent();
      c2.assumptions.push({
        id: "assume-queue",
        statement: "The job queue is not reachable from outside the cluster.",
      });
      const v2 = {
        ...v1,
        id: randomUUID(),
        version_no: 2,
        status: "approved",
        origin: "admin_edit",
        content: c2,
        base_version_id: v1.id,
        decided_at: ago(5),
        created_at: ago(5),
      };
      const c3 = structuredClone(c2);
      c3.entry_surfaces.push({
        id: "entry-webhook",
        kind: "Webhook",
        description:
          "POST /hooks/payments from the payment provider, verified by an HMAC signature.",
        exposure: "internet",
      });
      c3.security_controls[0].description =
        "Every invoice query is filtered by the owner id of the session and by tenant id.";
      c3.not_a_vulnerability = [];
      const v3 = {
        ...v1,
        id: randomUUID(),
        version_no: 3,
        status: "proposed",
        origin: "mapping",
        content: c3,
        base_version_id: v2.id,
        decided_by: null,
        decided_at: null,
        created_at: ago(0.3),
      };
      versions.push(v1, v2, v3);
      changeRequests.push(
        {
          id: randomUUID(),
          project_id: p0.id,
          finding_id: null,
          base_version_id: v2.id,
          patch: [
            {
              op: "add",
              section: "not_a_vulnerability",
              item_id: null,
              item: {
                id: "nav-health",
                statement: "The unauthenticated /healthz endpoint is intentional.",
                scope: "src/health.ts",
              },
            },
          ],
          reason: "The health endpoint is used by the load balancer and returns no data.",
          requested_by: seedUser,
          status: "pending",
          decided_by: null,
          decided_at: null,
          decision_note: null,
          result_version_id: null,
          created_at: ago(1),
        },
        {
          id: randomUUID(),
          project_id: p0.id,
          finding_id: null,
          base_version_id: v1.id,
          patch: [{ op: "remove", section: "assumptions", item_id: "assume-tls", item: null }],
          reason: "TLS is end to end in the new setup.",
          requested_by: seedUser,
          status: "stale",
          decided_by: null,
          decided_at: null,
          decision_note: null,
          result_version_id: null,
          created_at: ago(6),
        },
      );
    }
    if (p1) {
      // First scan drafted a model, nothing approved yet.
      versions.push({
        id: randomUUID(),
        project_id: p1.id,
        version_no: 1,
        status: "proposed",
        origin: "mapping",
        content: baseContent(),
        base_version_id: null,
        generated_by_scan_id: null,
        decided_by: null,
        decided_at: null,
        decision_note: null,
        created_at: ago(0.2),
      });
    }
    ext.afterSeed();
  }

  // --- views -----------------------------------------------------------------------------------
  const connectorView = (c) => ({
    id: c.id,
    name: c.name,
    kind: c.kind,
    base_url: c.base_url,
    key_hint: hint(c.key_secret),
    allow_private_network: c.allow_private_network,
    systemone_path: c.systemone_path,
    anthropic_version: c.anthropic_version,
    timeout_secs: c.timeout_secs,
    max_concurrency: c.max_concurrency,
    max_models: c.max_models,
    last_test_status: c.last_test_status,
    last_test_details: c.last_test_details,
    last_tested_at: c.last_tested_at,
    enabled: c.enabled,
    model_count: models.filter((m) => m.connector_id === c.id).length,
    last_failure: c.last_failure ?? null,
    failure_cleared_at: c.failure_cleared_at ?? null,
    ...ext.connector(c),
    created_by: c.created_by,
    created_at: c.created_at,
    updated_at: c.updated_at,
  });
  const manualSources = {
    context_tokens: "manual",
    max_output_tokens: "manual",
    supports_tools: "manual",
    supports_json_schema: "manual",
    supports_sampling_params: "manual",
    supports_seed: "manual",
    prices: "manual",
  };
  const modelView = (m) => ({
    price_as_of: null,
    param_sources: manualSources,
    catalogue_entry: null,
    catalogue_version: null,
    family: null,
    tier: null,
    tier_source: null,
    ...m,
    ...ext.model(m),
  });
  const modelRef = (id) => {
    const m = models.find((x) => x.id === id);
    const c = m && connectors.find((x) => x.id === m.connector_id);
    if (!m || !c) return null;
    return {
      id: m.id,
      connector_id: c.id,
      connector_name: c.name,
      model_name: m.model_name,
      display_name: m.display_name,
      usable: m.enabled && c.enabled,
    };
  };
  const groupView = (g) => ({
    id: g.id,
    project_id: g.project_id,
    agent_group: g.agent_group,
    primary: modelRef(g.fallback[0]) ?? null,
    backups: g.fallback.slice(1, 3).map(modelRef).filter(Boolean),
    ensemble_models: g.ensemble.map(modelRef).filter(Boolean),
    max_iterations: g.max_iterations,
    max_output_tokens: g.max_output_tokens,
    decision_engine: g.decision_engine,
    updated_by: g.updated_by,
    updated_at: g.updated_at,
  });
  const registryView = (r) => ({
    id: r.id,
    project_id: r.project_id,
    kind: r.kind,
    url: r.url,
    scope: r.scope,
    token_hint: hint(r.token_secret),
    updated_by: r.updated_by,
    updated_at: r.updated_at,
  });

  function configRow(projectId) {
    let row = scanConfigs.get(projectId);
    if (!row) {
      row = {
        branch: null,
        cost_ceiling_micros: null,
        targeted_cost_ceiling_micros: null,
        token_ceiling: null,
        wall_clock_limit_secs: null,
        isolated_tests: null,
        decision_mode: "inherit",
        install_mode: "auto",
        install_command: null,
        build_mode: "auto",
        build_command: null,
        ignore_install_scripts: false,
        extra_egress_hosts: [],
        deprioritised_paths: [],
        manual_scans_per_day: null,
        tools_only_scans_per_day: null,
        reverify_per_day: null,
        submodules: "list",
        updated_by: null,
        updated_at: null,
      };
      scanConfigs.set(projectId, row);
    }
    return row;
  }
  function scanConfigView(u, p) {
    const r = configRow(p.id);
    const isAdmin = u.role === "admin";
    const mode = r.decision_mode === "inherit" ? settings.decision_mode_default : r.decision_mode;
    return {
      project_id: p.id,
      branch: r.branch,
      cost_ceiling_micros: r.cost_ceiling_micros,
      targeted_cost_ceiling_micros: r.targeted_cost_ceiling_micros,
      token_ceiling: r.token_ceiling,
      wall_clock_limit_secs: r.wall_clock_limit_secs,
      isolated_tests: r.isolated_tests,
      decision_mode: r.decision_mode,
      install_mode: r.install_mode,
      build_mode: r.build_mode,
      ignore_install_scripts: r.ignore_install_scripts,
      deprioritised_paths: r.deprioritised_paths,
      manual_scans_per_day: r.manual_scans_per_day,
      tools_only_scans_per_day: r.tools_only_scans_per_day,
      reverify_per_day: r.reverify_per_day,
      submodules: r.submodules,
      admin: isAdmin
        ? {
            install_command: r.install_command,
            build_command: r.build_command,
            extra_egress_hosts: r.extra_egress_hosts,
          }
        : null,
      effective: {
        branch: r.branch ?? p.default_branch,
        cost_ceiling_micros: r.cost_ceiling_micros ?? settings.cost_ceiling_micros,
        targeted_cost_ceiling_micros:
          r.targeted_cost_ceiling_micros ??
          settings.targeted_cost_ceiling_micros ??
          Math.floor((r.cost_ceiling_micros ?? settings.cost_ceiling_micros) / 2),
        token_ceiling: r.token_ceiling ?? settings.token_ceiling,
        wall_clock_limit_secs: r.wall_clock_limit_secs ?? settings.wall_clock_limit_secs,
        isolated_tests: r.isolated_tests ?? settings.isolated_tests_default,
        decision_mode: mode,
        manual_scans_per_day: r.manual_scans_per_day ?? settings.manual_scans_per_day,
        tools_only_scans_per_day: r.tools_only_scans_per_day ?? settings.tools_only_scans_per_day,
        reverify_per_day: r.reverify_per_day ?? settings.reverify_per_day,
      },
      decision_gate_passed: GATE_PASSED,
      updated_by: r.updated_by,
      updated_at: r.updated_at,
    };
  }

  // --- cron (UTC only, minute stepping: good enough for a preview in the mock) ------------------
  function fieldSet(text, min, max) {
    const out = new Set();
    for (const part of text.split(",")) {
      const [range, step] = part.split("/");
      const st = step === undefined ? 1 : Number(step);
      if (!Number.isInteger(st) || st < 1) return null;
      let lo;
      let hi;
      if (range === "*") [lo, hi] = [min, max];
      else if (range.includes("-")) [lo, hi] = range.split("-").map(Number);
      else {
        lo = Number(range);
        hi = step === undefined ? lo : max;
      }
      if (![lo, hi].every(Number.isInteger) || lo < min || hi > max || lo > hi) return null;
      for (let v = lo; v <= hi; v += st) out.add(v);
    }
    return out;
  }
  function parseCron(expr) {
    const f = String(expr).trim().split(/\s+/);
    if (f.length !== 5) return null;
    const sets = [
      fieldSet(f[0], 0, 59),
      fieldSet(f[1], 0, 23),
      fieldSet(f[2], 1, 31),
      fieldSet(f[3], 1, 12),
      fieldSet(f[4], 0, 7),
    ];
    return sets.some((s) => !s) ? null : { sets, f };
  }
  function nextRuns(expr, count = 3) {
    const c = parseCron(expr);
    if (!c) return [];
    const [mi, h, dom, mon, dow] = c.sets;
    const out = [];
    const t = new Date();
    t.setUTCSeconds(0, 0);
    for (let i = 0; i < 60 * 24 * 60 && out.length < count; i++) {
      t.setUTCMinutes(t.getUTCMinutes() + 1);
      const wd = t.getUTCDay();
      const dayOk =
        c.f[2] !== "*" && c.f[4] !== "*"
          ? dom.has(t.getUTCDate()) || dow.has(wd) || (wd === 0 && dow.has(7))
          : dom.has(t.getUTCDate()) && (dow.has(wd) || (wd === 0 && dow.has(7)));
      if (
        mi.has(t.getUTCMinutes()) &&
        h.has(t.getUTCHours()) &&
        mon.has(t.getUTCMonth() + 1) &&
        dayOk
      )
        out.push(t.toISOString());
    }
    return out;
  }
  function minGap(expr) {
    const r = nextRuns(expr, 8).map(Date.parse);
    let g = Infinity;
    for (let i = 1; i < r.length; i++) g = Math.min(g, (r[i] - r[i - 1]) / 60000);
    return g;
  }
  const scheduleView = (s) => ({
    id: s.id,
    project_id: s.project_id,
    cron: s.cron,
    time_zone: s.time_zone,
    branch: s.branch,
    kind: s.kind ?? "full",
    enabled: s.enabled,
    next_run_at: s.enabled ? (nextRuns(s.cron, 1)[0] ?? null) : null,
    last_run_at: s.last_run_at,
    last_scan_id: s.last_scan_id,
    next_runs: s.enabled ? nextRuns(s.cron, 3) : [],
    created_by: s.created_by,
    created_at: s.created_at,
    updated_at: s.updated_at,
  });

  // --- threat model helpers --------------------------------------------------------------------
  const TM_LISTS = [
    "assets",
    "trust_boundaries",
    "entry_surfaces",
    "roles",
    "attacker_profiles",
    "security_controls",
    "not_a_vulnerability",
    "assumptions",
  ];
  function versionView(v) {
    return {
      id: v.id,
      project_id: v.project_id,
      version_no: v.version_no,
      status: v.status,
      origin: v.origin,
      content: v.content,
      content_hash: `sha256:${v.id.slice(0, 8)}`,
      base_version_id: v.base_version_id,
      generated_by_scan_id: v.generated_by_scan_id,
      decided_by: v.decided_by,
      decided_at: v.decided_at,
      decision_note: v.decision_note,
      created_at: v.created_at,
    };
  }
  const versionSummary = (v) => ({
    id: v.id,
    version_no: v.version_no,
    status: v.status,
    origin: v.origin,
    generated_by_scan_id: v.generated_by_scan_id,
    decided_by: v.decided_by,
    decided_at: v.decided_at,
    created_at: v.created_at,
  });
  function diff(from, to) {
    const changes = [];
    const a = from.content;
    const b = to.content;
    if (JSON.stringify(a.application) !== JSON.stringify(b.application))
      changes.push({
        section: "application",
        item_id: "application",
        change: "changed",
        before: a.application,
        after: b.application,
      });
    for (const section of TM_LISTS) {
      const before = new Map(a[section].map((i) => [i.id, i]));
      const after = new Map(b[section].map((i) => [i.id, i]));
      for (const [id, item] of after) {
        if (!before.has(id))
          changes.push({ section, item_id: id, change: "added", before: null, after: item });
        else if (JSON.stringify(before.get(id)) !== JSON.stringify(item))
          changes.push({
            section,
            item_id: id,
            change: "changed",
            before: before.get(id),
            after: item,
          });
      }
      for (const [id, item] of before)
        if (!after.has(id))
          changes.push({ section, item_id: id, change: "removed", before: item, after: null });
    }
    return changes;
  }
  const isString = (v, max = 4000) => typeof v === "string" && v.length <= max;
  function validateContent(c) {
    const bad = (reason = "invalid_format") => fieldError("content", reason);
    if (!c || typeof c !== "object" || !c.application) throw bad("required");
    if (!isString(c.application.type) || !isString(c.application.purpose)) throw bad();
    for (const s of TM_LISTS) {
      if (!Array.isArray(c[s])) throw bad();
      const ids = new Set();
      for (const it of c[s]) {
        if (!it || typeof it.id !== "string" || !it.id || ids.has(it.id)) throw bad();
        ids.add(it.id);
      }
    }
  }
  const approvedOf = (pid) => versions.find((v) => v.project_id === pid && v.status === "approved");
  const nextNo = (pid) =>
    Math.max(0, ...versions.filter((v) => v.project_id === pid).map((v) => v.version_no)) + 1;
  function staleRequests(pid, exceptId) {
    for (const cr of changeRequests)
      if (cr.project_id === pid && cr.status === "pending" && cr.id !== exceptId)
        cr.status = "stale";
  }
  function approveVersion(u, pid, content, origin, baseId, note, exceptId = null) {
    for (const v of versions)
      if (v.project_id === pid && v.status === "approved") v.status = "superseded";
    const nv = {
      id: randomUUID(),
      project_id: pid,
      version_no: nextNo(pid),
      status: "approved",
      origin,
      content,
      base_version_id: baseId,
      generated_by_scan_id: null,
      decided_by: userRef(u),
      decided_at: now(),
      decision_note: note ?? null,
      created_at: now(),
    };
    versions.push(nv);
    staleRequests(pid, exceptId);
    return nv;
  }
  function applyPatch(content, patch) {
    const next = structuredClone(content);
    for (const op of patch) {
      const list = next[op.section];
      if (!Array.isArray(list)) throw fieldError("patch", "invalid_format");
      if (op.op === "add") list.push(op.item);
      else {
        const i = list.findIndex((x) => x.id === op.item_id);
        if (i < 0) throw fieldError("patch", "not_found");
        if (op.op === "remove") list.splice(i, 1);
        else list[i] = op.item;
      }
    }
    return next;
  }

  // --- validation helpers ----------------------------------------------------------------------
  const PRIVATE_HOST =
    /^(localhost$|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|\[?::1|.*\.internal$)/i;
  function checkBaseUrl(url, allowPrivate) {
    let u;
    try {
      u = new URL(url);
    } catch {
      throw fieldError("base_url", "invalid_format");
    }
    if (u.username || u.password || u.search || u.hash)
      throw fieldError("base_url", "invalid_format");
    if (u.protocol !== "https:" && !(u.protocol === "http:" && allowPrivate))
      throw fieldError("base_url", "https_required");
    if (PRIVATE_HOST.test(u.hostname) && !allowPrivate)
      throw fieldError("base_url", "private_address");
    return u.toString().replace(/\/$/, u.pathname === "/" ? "" : "/");
  }
  const intIn = (v, min, max, field) => {
    if (!Number.isInteger(v) || v < min || v > max) throw fieldError(field, "out_of_range");
    return v;
  };
  const checkRegistryUrl = (url, field = "url") => {
    let u;
    try {
      u = new URL(url);
    } catch {
      throw fieldError(field, "invalid_format");
    }
    if (u.protocol !== "https:") throw fieldError(field, "https_required");
    if (u.username || u.password || u.search || u.hash) throw fieldError(field, "invalid_format");
    if (PRIVATE_HOST.test(u.hostname)) throw fieldError(field, "private_address");
  };
  const connectorOr404 = (id) => {
    const c = connectors.find((x) => x.id === id);
    if (!c) throw err(404, "not_found");
    return c;
  };
  const audit = (u, action, target, summary) => recordAudit(u, action, target, summary);

  function resolveGroups(pid) {
    const global = groupConfigs.filter((g) => g.project_id === null).map(groupView);
    const overrides = pid ? groupConfigs.filter((g) => g.project_id === pid).map(groupView) : [];
    return GROUPS.map((group) => {
      const own = overrides.find((g) => g.agent_group === group);
      const glob = global.find((g) => g.agent_group === group);
      const cfg = own ?? glob ?? null;
      const problems = [];
      const chain = cfg?.primary ? [cfg.primary, ...cfg.backups] : [];
      if (chain.length === 0) {
        if (group !== "decision") problems.push("no_usable_model");
      } else if (!chain.some((m) => m.usable)) problems.push("no_usable_model");
      return {
        agent_group: group,
        source: own ? "project" : glob ? "global" : "none",
        config: cfg,
        problems,
      };
    });
  }

  /** What `scans.availability` needs: enabled connectors, and the first group a type lacks. */
  function modelState(pid, groups) {
    seed();
    const hasConnector = connectors.some((c) => c.enabled);
    const resolved = resolveGroups(pid);
    const missing = groups.find((g) =>
      resolved.find((r) => r.agent_group === g)?.problems.includes("no_usable_model"),
    );
    return {
      hasConnector,
      missing: missing ?? null,
      outOfRotation: missing ? null : ext.outOfRotation(resolved, groups),
    };
  }

  const methods = {
    // --- connectors ---
    "llm_connectors.list": ({ u }) => {
      requireAdmin(u);
      seed();
      return connectors.map(connectorView);
    },
    "llm_connectors.get": ({ u, p }) => {
      requireAdmin(u);
      seed();
      return connectorView(connectorOr404(p.id));
    },
    "llm_connectors.create": ({ s, u, p }) => {
      requireAdmin(u);
      requireReauth(s);
      seed();
      const name = String(p.name ?? "").trim();
      if (!name) throw fieldError("name", "required");
      if (connectors.some((c) => c.name.toLowerCase() === name.toLowerCase()))
        throw fieldError("name", "taken");
      if (!["openai_compat", "anthropic", "ollama", "systemone"].includes(p.kind))
        throw fieldError("kind", "invalid_format");
      const base_url = checkBaseUrl(String(p.base_url ?? ""), p.allow_private_network === true);
      const c = {
        id: randomUUID(),
        name,
        kind: p.kind,
        base_url,
        key_secret: p.key ? String(p.key) : null,
        allow_private_network: p.allow_private_network === true,
        systemone_path: p.kind === "systemone" ? (p.systemone_path ?? "/v1/systemone") : null,
        anthropic_version: p.kind === "anthropic" ? (p.anthropic_version ?? null) : null,
        timeout_secs: intIn(p.timeout_secs ?? 600, 10, 3600, "timeout_secs"),
        max_concurrency: intIn(p.max_concurrency ?? 4, 1, 64, "max_concurrency"),
        max_models:
          p.max_models === undefined
            ? p.kind === "ollama"
              ? 1
              : null
            : p.max_models === null
              ? null
              : intIn(p.max_models, 1, 64, "max_models"),
        last_test_status: "untested",
        last_test_details: null,
        last_tested_at: null,
        enabled: p.enabled !== false,
        created_by: userRef(u),
        created_at: now(),
        updated_at: now(),
      };
      connectors.push(c);
      audit(u, "llm_connector.create", ["llm_connector", c.id], c.name);
      publishAdmin("llm_connector.created", { connector_id: c.id });
      return connectorView(c);
    },
    "llm_connectors.update": ({ s, u, p }) => {
      requireAdmin(u);
      seed();
      const c = connectorOr404(p.id);
      const patch = p.patch ?? {};
      const keySent = "key" in patch;
      const addressChanged =
        ("base_url" in patch && patch.base_url !== c.base_url) ||
        ("kind" in patch && patch.kind !== c.kind);
      // Switching a provider off empties places of the assignment: step-up like a delete (§ 34.29).
      if (
        keySent ||
        addressChanged ||
        (patch.allow_private_network === true && !c.allow_private_network) ||
        patch.enabled === false
      )
        requireReauth(s);
      const allowPrivate = patch.allow_private_network ?? c.allow_private_network;
      if ("name" in patch) {
        const name = String(patch.name).trim();
        if (!name) throw fieldError("name", "required");
        if (connectors.some((x) => x.id !== c.id && x.name.toLowerCase() === name.toLowerCase()))
          throw fieldError("name", "taken");
        c.name = name;
      }
      if ("kind" in patch) c.kind = patch.kind;
      if ("base_url" in patch || "allow_private_network" in patch)
        c.base_url = checkBaseUrl(patch.base_url ?? c.base_url, allowPrivate);
      if (addressChanged) c.key_secret = null; // § 4.8: a key never follows a changed address
      if (keySent) c.key_secret = patch.key ? String(patch.key) : null;
      if ("allow_private_network" in patch)
        c.allow_private_network = patch.allow_private_network === true;
      c.systemone_path =
        c.kind === "systemone"
          ? "systemone_path" in patch
            ? patch.systemone_path
            : (c.systemone_path ?? "/v1/systemone")
          : null;
      c.anthropic_version =
        c.kind === "anthropic"
          ? "anthropic_version" in patch
            ? patch.anthropic_version
            : c.anthropic_version
          : null;
      if ("timeout_secs" in patch)
        c.timeout_secs = intIn(patch.timeout_secs, 10, 3600, "timeout_secs");
      if ("max_concurrency" in patch)
        c.max_concurrency = intIn(patch.max_concurrency, 1, 64, "max_concurrency");
      if ("max_models" in patch)
        c.max_models =
          patch.max_models === null ? null : intIn(patch.max_models, 1, 64, "max_models");
      if ("enabled" in patch) {
        const was = c.enabled;
        c.enabled = patch.enabled === true;
        if (was && !c.enabled)
          ext.onConnectorRemoved(
            c,
            models.filter((m) => m.connector_id === c.id),
            "provider_disabled",
            u,
          );
      }
      c.updated_at = now();
      audit(u, "llm_connector.update", ["llm_connector", c.id], c.name);
      publishAdmin("llm_connector.updated", { connector_id: c.id });
      return connectorView(c);
    },
    "llm_connectors.delete": ({ s, u, p }) => {
      requireAdmin(u);
      requireReauth(s);
      seed();
      const c = connectorOr404(p.id);
      const ids = new Set(models.filter((m) => m.connector_id === c.id).map((m) => m.id));
      // Only a project override still blocks; the global places are emptied (§ 34.29.4).
      if (
        groupConfigs.some(
          (g) => g.project_id !== null && [...g.fallback, ...g.ensemble].some((id) => ids.has(id)),
        )
      )
        throw overrideConflict();
      ext.onConnectorRemoved(
        c,
        models.filter((m) => ids.has(m.id)),
        "provider_deleted",
        u,
      );
      for (let i = models.length - 1; i >= 0; i--) if (ids.has(models[i].id)) models.splice(i, 1);
      connectors.splice(connectors.indexOf(c), 1);
      audit(u, "llm_connector.delete", ["llm_connector", c.id], c.name);
      publishAdmin("llm_connector.deleted", { connector_id: c.id });
      return ok();
    },
    "llm_connectors.test": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const c = connectorOr404(p.id);
      audit(u, "llm_connector.test", ["llm_connector", c.id], c.name);
      setTimeout(() => {
        const fail = /fail/i.test(c.base_url) || c.kind === "ollama";
        c.last_tested_at = now();
        c.last_test_status = fail ? "failed" : "ok";
        c.last_test_details = fail
          ? { latency_ms: 3010, error_class: "connect_timeout" }
          : {
              latency_ms: 180 + Math.floor(Math.random() * 300),
              http_status: 200,
              models: models.filter((m) => m.connector_id === c.id).map((m) => m.model_name),
            };
        publishAdmin("llm_connector.tested", { connector_id: c.id });
      }, 900);
      return { job_id: randomUUID() };
    },

    // --- models ---
    "llm_models.list": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const owner = connectorOr404(p.connector_id);
      // A disabled provider's models are not in play: none are returned (§ 34.29.7).
      if (!owner.enabled) return [];
      return models.filter((m) => m.connector_id === p.connector_id).map(modelView);
    },
    "llm_models.create": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const c = connectorOr404(p.connector_id);
      const name = String(p.model_name ?? "").trim();
      if (!name) throw fieldError("model_name", "required");
      if (models.some((m) => m.connector_id === c.id && m.model_name === name))
        throw fieldError("model_name", "taken");
      const m = {
        id: randomUUID(),
        connector_id: c.id,
        model_name: name,
        display_name: String(p.display_name ?? "").trim() || name,
        context_tokens: intIn(p.context_tokens, 1, 100_000_000, "context_tokens"),
        max_output_tokens: intIn(p.max_output_tokens, 1, 100_000_000, "max_output_tokens"),
        supports_tools: p.supports_tools === true,
        supports_json_schema: p.supports_json_schema === true,
        supports_sampling_params: p.supports_sampling_params === true,
        supports_seed: p.supports_seed === true,
        price_input: p.price_input ?? null,
        price_output: p.price_output ?? null,
        price_cache_read: p.price_cache_read ?? null,
        price_cache_write: p.price_cache_write ?? null,
        price_source: "manual",
        price_updated_at: p.price_input != null ? now() : null,
        enabled: p.enabled !== false,
        weights_digest: p.weights_digest ?? null,
        created_at: now(),
        updated_at: now(),
      };
      models.push(m);
      ext.onModelAdded(m);
      audit(u, "llm_model.create", ["llm_model", m.id], m.model_name);
      publishAdmin("llm_model.updated", { connector_id: c.id });
      publishAdmin("llm_connector.updated", { connector_id: c.id });
      return modelView(m);
    },
    "llm_models.update": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const m = models.find((x) => x.id === p.id);
      if (!m) throw err(404, "not_found");
      const patch = p.patch ?? {};
      ext.onModelUpdated(m, patch);
      for (const k of [
        "display_name",
        "supports_tools",
        "supports_json_schema",
        "supports_sampling_params",
        "supports_seed",
        "enabled",
        "weights_digest",
        "price_input",
        "price_output",
        "price_cache_read",
        "price_cache_write",
      ])
        if (k in patch) m[k] = patch[k];
      if ("context_tokens" in patch)
        m.context_tokens = intIn(patch.context_tokens, 1, 100_000_000, "context_tokens");
      if ("max_output_tokens" in patch)
        m.max_output_tokens = intIn(patch.max_output_tokens, 1, 100_000_000, "max_output_tokens");
      if (
        ["price_input", "price_output", "price_cache_read", "price_cache_write"].some(
          (k) => k in patch,
        )
      ) {
        m.price_source = "manual";
        m.price_updated_at = now();
      }
      m.updated_at = now();
      audit(u, "llm_model.update", ["llm_model", m.id], m.model_name);
      publishAdmin("llm_model.updated", { connector_id: m.connector_id });
      return modelView(m);
    },
    "llm_models.delete": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const m = models.find((x) => x.id === p.id);
      if (!m) throw err(404, "not_found");
      // Only a project override still blocks; the global places are emptied (§ 34.29.4).
      if (
        groupConfigs.some(
          (g) => g.project_id !== null && (g.fallback.includes(m.id) || g.ensemble.includes(m.id)),
        )
      )
        throw overrideConflict();
      ext.onModelDeleted(m, u);
      models.splice(models.indexOf(m), 1);
      audit(u, "llm_model.delete", ["llm_model", m.id], m.model_name);
      publishAdmin("llm_model.updated", { connector_id: m.connector_id });
      publishAdmin("llm_connector.updated", { connector_id: m.connector_id });
      return ok();
    },
    "llm_models.import_prices": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const c = connectorOr404(p.connector_id);
      if (!/(^|\.)openrouter\.ai$/i.test(new URL(c.base_url).hostname))
        throw fieldError("connector_id", "not_openrouter");
      audit(u, "llm_model.import_prices", ["llm_connector", c.id], c.name);
      setTimeout(() => {
        for (const m of models.filter((x) => x.connector_id === c.id)) {
          if (m.price_input === null) {
            m.price_input = 100_000;
            m.price_output = 400_000;
            m.price_source = "openrouter";
            m.price_updated_at = now();
          }
        }
        publishAdmin("llm_model.updated", { connector_id: c.id });
      }, 700);
      return { job_id: randomUUID() };
    },

    // --- agent groups ---
    "agent_configs.get": ({ u, p }) => {
      requireAdmin(u);
      seed();
      const pid = p.project_id ?? null;
      if (pid) projectFor(u, pid, "admin");
      const global = groupConfigs.filter((g) => g.project_id === null).map(groupView);
      const overrides = pid ? groupConfigs.filter((g) => g.project_id === pid).map(groupView) : [];
      return { global, project_overrides: overrides, resolved: resolveGroups(pid) };
    },
    "agent_configs.put": ({ u, p }) => {
      requireAdmin(u);
      seed();
      if (!GROUPS.includes(p.agent_group)) throw fieldError("agent_group", "invalid_format");
      if (p.project_id) projectFor(u, p.project_id, "admin");
      if (p.agent_group === "decision") throw fieldError("agent_group", "not_allowed_for_group");
      const backups = Array.isArray(p.backup_model_ids) ? p.backup_model_ids : [];
      if (typeof p.primary_model_id !== "string" || p.primary_model_id === "")
        throw fieldError("primary_model_id", "required");
      if (backups.length > 2) throw fieldError("backup_model_ids", "too_many");
      const fallback = [p.primary_model_id, ...backups];
      if (new Set(fallback).size !== fallback.length)
        throw fieldError("backup_model_ids", "duplicate_id");
      const ensemble =
        WITH_ENSEMBLE.has(p.agent_group) && Array.isArray(p.ensemble_models)
          ? p.ensemble_models
          : [];
      for (const [field, list] of [
        ["primary_model_id", fallback],
        ["ensemble_models", ensemble],
      ]) {
        for (const id of list) {
          const m = models.find((x) => x.id === id);
          if (!m?.enabled) throw fieldError(field, m ? "model_disabled" : "unknown_model");
          if (NEEDS_TOOLS.has(p.agent_group) && !m.supports_tools)
            throw fieldError(field, "needs_tools");
          // A global write refuses a model the provider refuses for good (§ 34.29.5); a project's
          // own configuration is the project admin's choice.
          if (!p.project_id && ext.outForGood(m)) throw fieldError(field, "out_of_rotation");
        }
      }
      const max_iterations = p.max_iterations ?? 20;
      intIn(max_iterations, 1, 60, "max_iterations");
      const pid = p.project_id ?? null;
      let g = groupConfigs.find((x) => x.project_id === pid && x.agent_group === p.agent_group);
      if (!g) {
        g = { id: randomUUID(), project_id: pid, agent_group: p.agent_group };
        groupConfigs.push(g);
      }
      Object.assign(g, {
        fallback,
        ensemble,
        max_iterations,
        max_output_tokens: p.max_output_tokens ?? null,
        decision_engine: p.agent_group === "decision" ? (p.decision_engine ?? null) : null,
        updated_by: userRef(u),
        updated_at: now(),
      });
      if (!pid) ext.onGlobalGroupWritten(p.agent_group);
      audit(u, "agent_config.update", ["agent_config", g.id], p.agent_group);
      publishAdmin("agent_config.updated", {
        agent_group: p.agent_group,
        ...(pid ? { scope_project_id: pid } : {}),
      });
      return groupView(g);
    },
    "agent_configs.delete_override": ({ u, p }) => {
      requireAdmin(u);
      seed();
      projectFor(u, p.project_id, "admin");
      const i = groupConfigs.findIndex(
        (x) => x.project_id === p.project_id && x.agent_group === p.agent_group,
      );
      if (i < 0) throw err(404, "not_found");
      const [g] = groupConfigs.splice(i, 1);
      audit(u, "agent_config.delete", ["agent_config", g.id], p.agent_group);
      publishAdmin("agent_config.updated", {
        agent_group: p.agent_group,
        scope_project_id: p.project_id,
      });
      return ok();
    },

    // --- scan settings ---
    "scan_settings.get": ({ u }) => {
      requireAdmin(u);
      return { ...settings };
    },
    "scan_settings.put": ({ u, p }) => {
      requireAdmin(u);
      const next = { ...settings };
      const int = (k, min, max) => {
        if (k in p) next[k] = intIn(p[k], min, max, k);
      };
      int("cost_ceiling_micros", 0, 1_000_000_000_000);
      int("reverify_ceiling_micros", 0, 1_000_000_000_000);
      if ("targeted_cost_ceiling_micros" in p)
        next.targeted_cost_ceiling_micros =
          p.targeted_cost_ceiling_micros === null
            ? null
            : intIn(
                p.targeted_cost_ceiling_micros,
                0,
                1_000_000_000_000,
                "targeted_cost_ceiling_micros",
              );
      if ("token_ceiling" in p)
        next.token_ceiling =
          p.token_ceiling === null ? null : intIn(p.token_ceiling, 1, 1e13, "token_ceiling");
      int("wall_clock_limit_secs", 60, 604800);
      int("critic_reserve_pct", 0, 100);
      int("llm_debug_log_days", 0, 90);
      int("manual_scans_per_day", 0, 1000);
      int("tools_only_scans_per_day", 0, 1000);
      int("reverify_per_day", 0, 1000);
      for (const k of ["isolated_tests_default", "carry_over_first"])
        if (k in p) next[k] = p[k] === true;
      if ("egress_hosts" in p) {
        if (
          !Array.isArray(p.egress_hosts) ||
          p.egress_hosts.some((h) => !/^[a-z0-9.-]{1,253}$/i.test(h))
        )
          throw fieldError("egress_hosts", "invalid_format");
        next.egress_hosts = p.egress_hosts;
      }
      if ("decision_mode_default" in p) {
        if (!["off", "shadow", "active"].includes(p.decision_mode_default))
          throw fieldError("decision_mode_default", "invalid_format");
        if (p.decision_mode_default === "active" && !GATE_PASSED)
          throw fieldError("decision_mode_default", "benchmark_gate");
        next.decision_mode_default = p.decision_mode_default;
      }
      settings = { ...next, updated_by: userRef(u), updated_at: now() };
      audit(u, "scan_settings.update", ["scan_settings", "1"], null);
      publishAdmin("scan_settings.updated", {});
      return { ...settings };
    },

    // --- project scan config ---
    "projects.scan_config.get": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      return scanConfigView(u, x);
    },
    "projects.scan_config.put": ({ s, u, p }) => {
      seed();
      const x = projectFor(u, p.project_id, "admin");
      const patch = p.patch ?? {};
      const r = configRow(x.id);
      if ((patch.install_command ?? null) !== null || (patch.build_command ?? null) !== null)
        requireReauth(s);
      const next = { ...r };
      if ("branch" in patch) {
        if (
          patch.branch !== null &&
          (typeof patch.branch !== "string" || /\s/.test(patch.branch) || patch.branch.length > 255)
        )
          throw fieldError("branch", "invalid_format");
        next.branch = patch.branch;
      }
      if ("cost_ceiling_micros" in patch)
        next.cost_ceiling_micros =
          patch.cost_ceiling_micros === null
            ? null
            : intIn(patch.cost_ceiling_micros, 0, 1e12, "cost_ceiling_micros");
      if ("targeted_cost_ceiling_micros" in patch)
        next.targeted_cost_ceiling_micros =
          patch.targeted_cost_ceiling_micros === null
            ? null
            : intIn(patch.targeted_cost_ceiling_micros, 0, 1e12, "targeted_cost_ceiling_micros");
      if ("token_ceiling" in patch)
        next.token_ceiling =
          patch.token_ceiling === null
            ? null
            : intIn(patch.token_ceiling, 1, 1e13, "token_ceiling");
      if ("wall_clock_limit_secs" in patch)
        next.wall_clock_limit_secs =
          patch.wall_clock_limit_secs === null
            ? null
            : intIn(patch.wall_clock_limit_secs, 60, 604800, "wall_clock_limit_secs");
      if ("manual_scans_per_day" in patch)
        next.manual_scans_per_day =
          patch.manual_scans_per_day === null
            ? null
            : intIn(patch.manual_scans_per_day, 0, 1000, "manual_scans_per_day");
      if ("tools_only_scans_per_day" in patch)
        next.tools_only_scans_per_day =
          patch.tools_only_scans_per_day === null
            ? null
            : intIn(patch.tools_only_scans_per_day, 0, 1000, "tools_only_scans_per_day");
      if ("reverify_per_day" in patch)
        next.reverify_per_day =
          patch.reverify_per_day === null
            ? null
            : intIn(patch.reverify_per_day, 0, 1000, "reverify_per_day");
      if ("isolated_tests" in patch) next.isolated_tests = patch.isolated_tests;
      if ("decision_mode" in patch) {
        if (!["inherit", "off", "shadow", "active"].includes(patch.decision_mode))
          throw fieldError("decision_mode", "invalid_format");
        if (patch.decision_mode === "active" && !GATE_PASSED)
          throw fieldError("decision_mode", "benchmark_gate");
        next.decision_mode = patch.decision_mode;
      }
      for (const k of ["install_mode", "build_mode"])
        if (k in patch) {
          if (!["auto", "skip", "custom"].includes(patch[k])) throw fieldError(k, "invalid_format");
          next[k] = patch[k];
        }
      if ("install_command" in patch) next.install_command = patch.install_command;
      if ("build_command" in patch) next.build_command = patch.build_command;
      if (next.install_mode === "custom" && !next.install_command)
        throw fieldError("install_command", "required");
      if (next.build_mode === "custom" && !next.build_command)
        throw fieldError("build_command", "required");
      if ("ignore_install_scripts" in patch)
        next.ignore_install_scripts = patch.ignore_install_scripts === true;
      if ("extra_egress_hosts" in patch) {
        if (
          !Array.isArray(patch.extra_egress_hosts) ||
          patch.extra_egress_hosts.some((h) => !/^[a-z0-9.-]{1,253}$/i.test(h))
        )
          throw fieldError("extra_egress_hosts", "invalid_format");
        next.extra_egress_hosts = patch.extra_egress_hosts;
      }
      if ("deprioritised_paths" in patch) next.deprioritised_paths = patch.deprioritised_paths;
      if ("submodules" in patch) {
        if (!["list", "fetch_github"].includes(patch.submodules))
          throw fieldError("submodules", "invalid_format");
        next.submodules = patch.submodules;
      }
      scanConfigs.set(x.id, { ...next, updated_by: userRef(u), updated_at: now() });
      audit(u, "project.scan_config.update", ["project", x.id], x.name);
      publishProject("project.scan_config.updated", x, { project_id: x.id });
      return scanConfigView(u, x);
    },

    // --- registries ---
    "projects.registries.list": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id, "admin");
      return registries.filter((r) => r.project_id === x.id).map(registryView);
    },
    "projects.registries.put": ({ s, u, p }) => {
      seed();
      const x = projectFor(u, p.project_id, "admin");
      requireReauth(s);
      if (!["npm", "go_proxy"].includes(p.kind)) throw fieldError("kind", "invalid_format");
      checkRegistryUrl(String(p.url ?? ""));
      const scope = p.scope ? String(p.scope).trim() : null;
      if (p.kind === "go_proxy" && !scope) throw fieldError("scope", "required");
      let r = p.id ? registries.find((y) => y.id === p.id && y.project_id === x.id) : null;
      if (p.id && !r) throw err(404, "not_found");
      if (!r) {
        if (registries.filter((y) => y.project_id === x.id).length >= 10)
          throw fieldError("id", "too_many");
        r = { id: randomUUID(), project_id: x.id, token_secret: null };
        registries.push(r);
      } else if (r.url !== p.url || r.kind !== p.kind || r.scope !== scope) r.token_secret = null;
      Object.assign(r, {
        kind: p.kind,
        url: String(p.url).trim(),
        scope,
        updated_by: userRef(u),
        updated_at: now(),
      });
      if ("token" in p) r.token_secret = p.token ? String(p.token) : null;
      audit(
        u,
        p.id ? "project.registry.update" : "project.registry.create",
        ["project", x.id],
        r.url,
      );
      publishProject("project.scan_config.updated", x, { project_id: x.id });
      return registryView(r);
    },
    "projects.registries.delete": ({ u, p }) => {
      seed();
      const r = registries.find((y) => y.id === p.id);
      if (!r) throw err(404, "not_found");
      const x = projectFor(u, r.project_id, "admin");
      registries.splice(registries.indexOf(r), 1);
      audit(u, "project.registry.delete", ["project", x.id], r.url);
      publishProject("project.scan_config.updated", x, { project_id: x.id });
      return ok();
    },

    // --- schedules ---
    "projects.schedules.list": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      return schedules.filter((r) => r.project_id === x.id).map(scheduleView);
    },
    "projects.schedules.put": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id, "admin");
      if (!parseCron(p.cron)) throw fieldError("cron", "invalid_cron");
      if (minGap(p.cron) < 15) throw fieldError("cron", "too_frequent");
      const time_zone = p.time_zone || "UTC";
      try {
        new Intl.DateTimeFormat("en", { timeZone: time_zone });
      } catch {
        throw fieldError("time_zone", "invalid_time_zone");
      }
      if (p.kind != null && !["full", "quick", "tools_only"].includes(p.kind))
        throw fieldError("kind", "not_allowed");
      let r = p.id ? schedules.find((y) => y.id === p.id && y.project_id === x.id) : null;
      if (p.id && !r) throw err(404, "not_found");
      if (!r) {
        r = {
          id: randomUUID(),
          project_id: x.id,
          last_run_at: null,
          last_scan_id: null,
          created_by: userRef(u),
          created_at: now(),
        };
        schedules.push(r);
      }
      Object.assign(r, {
        cron: String(p.cron).trim(),
        time_zone,
        branch: p.branch || null,
        kind: p.kind ?? r.kind ?? "full",
        enabled: p.enabled !== false,
        updated_at: now(),
      });
      publishProject("project.schedule.updated", x, { project_id: x.id });
      return scheduleView(r);
    },
    "projects.schedules.delete": ({ u, p }) => {
      seed();
      const r = schedules.find((y) => y.id === p.id);
      if (!r) throw err(404, "not_found");
      const x = projectFor(u, r.project_id, "admin");
      schedules.splice(schedules.indexOf(r), 1);
      publishProject("project.schedule.updated", x, { project_id: x.id });
      return ok();
    },

    // --- threat models ---
    "threat_models.get": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      const v = p.version_id
        ? versions.find((y) => y.id === p.version_id && y.project_id === x.id)
        : approvedOf(x.id);
      if (!v) throw err(404, "not_found");
      return versionView(v);
    },
    "threat_models.versions": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      return versions.filter((v) => v.project_id === x.id).map(versionSummary);
    },
    "threat_models.diff": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      const a = versions.find((v) => v.id === p.from && v.project_id === x.id);
      const b = versions.find((v) => v.id === p.to && v.project_id === x.id);
      if (!a || !b) throw err(404, "not_found");
      return { from: a.id, to: b.id, changes: diff(a, b) };
    },
    "threat_models.approve": ({ u, p }) => {
      seed();
      const v = versions.find((y) => y.id === p.id);
      if (!v) throw err(404, "not_found");
      const x = projectFor(u, v.project_id, "admin");
      if (v.status !== "proposed") throw err(409, "conflict");
      const edited = p.content ?? null;
      if (edited) validateContent(edited);
      let result = v;
      if (edited) {
        v.status = "superseded";
        result = approveVersion(u, x.id, edited, "admin_edit", v.id, p.note);
      } else {
        for (const o of versions)
          if (o.project_id === x.id && o.status === "approved") o.status = "superseded";
        Object.assign(v, {
          status: "approved",
          decided_by: userRef(u),
          decided_at: now(),
          decision_note: p.note ?? null,
        });
        staleRequests(x.id, null);
      }
      audit(u, "threat_model.approve", ["project", x.id], `v${result.version_no}`);
      publishProject("threat_model.updated", x, { project_id: x.id });
      publishAdmin("threat_model.updated", { project_id: x.id });
      return versionView(result);
    },
    "threat_models.reject": ({ u, p }) => {
      seed();
      const v = versions.find((y) => y.id === p.id);
      if (!v) throw err(404, "not_found");
      const x = projectFor(u, v.project_id, "admin");
      if (v.status !== "proposed") throw err(409, "conflict");
      if (!String(p.note ?? "").trim()) throw fieldError("note", "required");
      Object.assign(v, {
        status: "rejected",
        decided_by: userRef(u),
        decided_at: now(),
        decision_note: String(p.note).trim(),
      });
      audit(u, "threat_model.reject", ["project", x.id], `v${v.version_no}`);
      publishProject("threat_model.updated", x, { project_id: x.id });
      return versionView(v);
    },
    "threat_models.edit": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id, "admin");
      validateContent(p.content);
      const cur = approvedOf(x.id);
      if (p.base_version_id && cur && p.base_version_id !== cur.id) throw err(409, "conflict");
      const nv = approveVersion(u, x.id, p.content, "admin_edit", cur?.id ?? null, p.note);
      audit(u, "threat_model.edit", ["project", x.id], `v${nv.version_no}`);
      publishProject("threat_model.updated", x, { project_id: x.id });
      return versionView(nv);
    },
    "threat_models.change_requests.list": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      return changeRequests.filter(
        (c) => c.project_id === x.id && (!p.status || c.status === p.status),
      );
    },
    "threat_models.change_requests.create": ({ u, p }) => {
      seed();
      const x = projectFor(u, p.project_id);
      if (ctx.access(u, x) === "reader") throw err(403, "forbidden");
      const cur = approvedOf(x.id);
      if (!cur) throw err(409, "conflict");
      if (!Array.isArray(p.patch) || p.patch.length === 0) throw fieldError("patch", "required");
      if (!String(p.reason ?? "").trim()) throw fieldError("reason", "required");
      const allowed = [
        "not_a_vulnerability",
        "security_controls",
        "assets",
        "attacker_profiles",
        "assumptions",
      ];
      for (const op of p.patch)
        if (!allowed.includes(op.section)) throw fieldError("patch", "section_not_allowed");
      const cr = {
        id: randomUUID(),
        project_id: x.id,
        finding_id: p.finding_id ?? null,
        base_version_id: cur.id,
        patch: p.patch,
        reason: String(p.reason).trim(),
        requested_by: userRef(u),
        status: "pending",
        decided_by: null,
        decided_at: null,
        decision_note: null,
        result_version_id: null,
        created_at: now(),
      };
      changeRequests.push(cr);
      audit(u, "threat_model.change_request.create", ["project", x.id], null);
      publishProject("threat_model.change_request.updated", x, { project_id: x.id });
      return cr;
    },
    "threat_models.change_requests.decide": ({ u, p }) => {
      seed();
      const cr = changeRequests.find((c) => c.id === p.id);
      if (!cr) throw err(404, "not_found");
      const x = projectFor(u, cr.project_id, "admin");
      if (cr.status !== "pending" && cr.status !== "stale") throw err(409, "conflict");
      Object.assign(cr, {
        decided_by: userRef(u),
        decided_at: now(),
        decision_note: p.note ?? null,
      });
      if (p.approve) {
        const cur = approvedOf(x.id);
        const nv = approveVersion(
          u,
          x.id,
          applyPatch(cur.content, cr.patch),
          "change_request",
          cur.id,
          p.note,
          cr.id,
        );
        cr.status = "approved";
        cr.result_version_id = nv.id;
      } else cr.status = "rejected";
      audit(u, "threat_model.change_request.decide", ["project", x.id], cr.status);
      publishProject("threat_model.change_request.updated", x, { project_id: x.id });
      publishProject("threat_model.updated", x, { project_id: x.id });
      return cr;
    },
    "verdict_cache.invalidate": ({ s, u, p }) => {
      const x = projectFor(u, p.project_id, "admin");
      requireReauth(s);
      audit(u, "verdict_cache.invalidate", ["project", x.id], null);
      return { deleted: 42 };
    },
  };
  Object.defineProperty(methods, "modelState", { value: modelState, enumerable: false });
  // Shared state for mock/onboarding.mjs (the setup wizard works on the same connectors, models
  // and group configurations).
  Object.defineProperty(methods, "internals", {
    value: {
      seed,
      connectors,
      models,
      groupConfigs,
      groupView,
      mkModel,
      modelView,
      modelRef,
      connectorView,
      resolveGroups,
      ext,
      GROUPS,
    },
    enumerable: false,
  });
  return methods;
}
