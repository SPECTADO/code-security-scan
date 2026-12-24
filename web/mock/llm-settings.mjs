// Development mock of the LLM settings (docs/design/stage2.md § 34, ADR 0049): model and connector
// health, the self-running evaluation, the assignment proposal and the decision model.
// `server.mjs` mounts it (`...createLlmSettingsMock(ctx)`) and hooks it into the stage-2 mock
// (`internals().ext`), which owns the connectors, models and agent group configurations.
//
// NOT PART OF THE PRODUCT. It answers the wire contract with believable data; nothing here talks
// to a provider. Evaluation advances on a timer: `MOCK_EVAL_TICK_MS` (default 2500, `0` freezes
// it, which keeps a screenshot of a running evaluation stable).

const PROBE_VERSION = 2;
const DECISION_PROBE_VERSION = 1;
const CATALOGUE_VERSION = "2026-12-20";
const CEILING_MIN = 50_000;
const CEILING_MAX = 5_000_000;
const TICK_MS = Number(process.env.MOCK_EVAL_TICK_MS ?? 2500);
const STEPS = 3; // ticks one evaluation takes
const CHAT_GROUPS = [
  ["mapping", true, 128_000],
  ["planner", false, 64_000],
  ["first_pass", false, 32_000],
  ["hunters", true, 128_000],
  ["critic", true, 128_000],
  ["reporter", false, 32_000],
  ["test_writer", true, 64_000],
];

// How well a model does the evaluation (0..1): drives the scores of the mock.
function quality(name) {
  if (/opus|gpt-5$|gemini-2.5-pro|claude-sonnet/.test(name)) return 0.9;
  if (/haiku|deepseek|qwen3-coder|llama-3.3|gpt-5-mini/.test(name)) return 0.8;
  if (/mini|flash|gemma|devstral/.test(name)) return 0.66;
  if (/judge/.test(name)) return 0.93;
  if (/guard/.test(name)) return 0.81;
  return 0.55;
}

export function createLlmSettingsMock(ctx) {
  const {
    projects,
    err,
    requireAdmin,
    publishAdmin,
    userRef,
    recordAudit,
    now,
    ago,
    randomUUID,
    internals,
  } = ctx;
  const audit = (u, action, target, summary) => recordAudit?.(u, action, target, summary);
  const fieldError = (field, reason) =>
    err(400, "validation_failed", { fields: [{ field, reason }] });
  const core = () => internals();

  const settings = {
    auto_evaluate: true,
    ceiling: 500_000,
    spent: 612_000,
    updated_by: null,
    updated_at: ago(2),
  };
  const evals = new Map(); // model id -> evaluation state
  const health = new Map(); // model id -> own health
  const connHealth = new Map(); // connector id -> health
  const marked = new Set(); // models marked as decision models by an admin
  const runs = new Map(); // run id -> { model_id, step }
  const proposals = [];
  /** Open and resolved removals from the global assignment (`llm_assignment.removals`, § 34.29). */
  const removals = [];
  const PLACES = ["primary", "backup_1", "backup_2"];
  const PERMANENT = new Set(["insufficient_credit", "auth", "model_not_found"]);
  let decisionModelId = null;
  let seeded = false;
  let timer = null;

  // --- views -----------------------------------------------------------------------------------
  const healthy = () => ({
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
  });
  const connectorHealthOf = (c) => ({ ...healthy(), ...(connHealth.get(c.id) ?? {}) });
  const modelHealthOf = (m) => {
    const own = { ...healthy(), soft_failures: 0, cause: null, ...(health.get(m.id) ?? {}) };
    const conn = connHealth.get(m.connector_id);
    if (own.state === "healthy" && conn && conn.state !== "healthy")
      return { ...own, ...conn, cause: "connector", soft_failures: 0 };
    return own;
  };
  // Mirrors app_core::llm_setup::plan::decision_source (§ 34.14, corrected 2026-12-21): a
  // decision model is a property of the model, on any connector. The catalogue's decision
  // entries are matched by name, as the server does at read time.
  const CATALOGUE_DECISION = [
    /^typesafe\/jev-/,
    /typesafe\/jev-latest$/,
    /^jev-/,
    /^liquid\/d1\.2/,
    /^(cloudflare\/)?clef-flash/,
    /^inception\/mercury-decide/,
    /^nimble(:|$)/,
    /^tev1(:|$)/,
  ];
  const isTierDecision = (m) =>
    m.tier === "decision" ||
    CATALOGUE_DECISION.some((re) => re.test(m.model_name.trim().toLowerCase()));
  const decisionSourceOf = (m) => {
    const c = core().connectors.find((x) => x.id === m.connector_id);
    if (c?.kind === "systemone") return "connector";
    if (isTierDecision(m)) return "catalogue";
    if (m.extra?.decision === true) return "provider";
    return marked.has(m.id) ? "manual" : null;
  };
  const unpriced = (m) => m.price_input === null || m.price_output === null;
  const blank = () => ({
    status: "none",
    reason: null,
    error_class: null,
    run_id: null,
    score: null,
    groups: [],
    version: null,
    decision_version: null,
    evaluated_at: null,
    requested_at: null,
    ceiling_micros: null,
  });
  const evalOf = (m) => {
    let e = evals.get(m.id);
    if (!e) {
      e = blank();
      evals.set(m.id, e);
    }
    return e;
  };
  const evaluationView = (m) => {
    const e = evalOf(m);
    const conn = connHealth.get(m.connector_id);
    const outdated =
      e.status === "evaluated" &&
      ((e.version ?? 0) < PROBE_VERSION ||
        (decisionSourceOf(m) !== null &&
          e.decision_version !== null &&
          e.decision_version < DECISION_PROBE_VERSION));
    return {
      status: outdated ? "outdated" : e.status,
      reason: e.reason,
      error_class: e.error_class,
      waiting_for_provider: e.status === "queued" && conn?.state === "out_hard",
      waiting_for_scan: null,
      suitability: e.suitability ?? null,
      depth: e.status === "queued" || e.status === "running" ? (e.depth ?? "quick") : null,
      score: e.score,
      groups: e.groups,
      run_id: e.run_id,
      version: e.version,
      decision_version: e.decision_version,
      evaluated_at: e.evaluated_at,
      requested_at: e.requested_at,
      ceiling_micros: e.ceiling_micros,
    };
  };
  const hooks = {
    model: (m) => ({
      marked_decision: marked.has(m.id),
      decision_source: decisionSourceOf(m),
      health: modelHealthOf(m),
      evaluation: evaluationView(m),
    }),
    connector: (c) => ({ health: connectorHealthOf(c) }),
  };

  function eligibleGroups(m) {
    return CHAT_GROUPS.filter(([, tools, ctxMin]) => {
      if (tools && !m.supports_tools) return false;
      return m.context_tokens >= ctxMin;
    }).map(([g]) => g);
  }
  // The thorough evaluation (§ 38): scores spread wider than the quick ones.
  function suitabilityFor(m) {
    const q = quality(m.model_name);
    const cases = { hunters: 8, critic: 10, reporter: 2, test_writer: 2 };
    const outMin = { mapping: 8192, planner: 8192, hunters: 8192, critic: 8192 };
    return {
      run_id: randomUUID(),
      measured_at: now(),
      outdated: false,
      groups: CHAT_GROUPS.map(([g, tools, ctxMin], i) => {
        const n = cases[g] ?? 1;
        const blocked = tools && !m.supports_tools;
        const score = Math.max(
          0,
          Math.min(100, Math.round(q * 200 - 115 + ((i * 17 + m.model_name.length * 5) % 23))),
        );
        const wrong = g === "hunters" || g === "critic" ? Math.round(((100 - score) / 100) * 5) : 0;
        return {
          agent_group: g,
          score: blocked ? null : score,
          gap: blocked ? "no_tools" : null,
          warnings: [
            ...(m.context_tokens < ctxMin ? ["context_too_small"] : []),
            ...(m.max_output_tokens !== null && m.max_output_tokens < (outMin[g] ?? 0)
              ? ["output_too_small"]
              : []),
          ],
          cases: n,
          answered: blocked ? 0 : n,
          missed: blocked ? 0 : wrong,
          false_alarms: blocked ? 0 : Math.floor(wrong / 2),
          median_latency_ms: blocked ? null : 4200 + i * 2600,
        };
      }),
    };
  }
  function scoreFor(m) {
    const groups = eligibleGroups(m);
    const q = quality(m.model_name);
    return groups.map((g) => ({
      agent_group: g,
      aptitude: Math.max(5, Math.min(100, Math.round(q * 100 + ((g.length * 7) % 9) - 4))),
      median_latency_ms: 900 + ((g.length * 311) % 1700),
    }));
  }
  const mean = (xs) => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length) : null);

  // --- seed ------------------------------------------------------------------------------------
  function ensureSeed() {
    core().seed();
    if (seeded) return;
    seeded = true;
    const { models, connectors, mkModel } = core();
    const by = (name) => models.find((m) => m.model_name === name);
    const ol = connectors.find((c) => c.kind === "ollama");
    const or = connectors.find((c) => c.name === "openrouter");
    const spare = connectors.find((c) => c.name === "openrouter-spare");
    const revoked = connectors.find((c) => c.name === "gateway-revoked");
    const done = (m, score, extra = {}) => {
      Object.assign(evalOf(m), {
        status: "evaluated",
        score,
        groups: scoreFor(m),
        version: PROBE_VERSION,
        evaluated_at: ago(0.5),
        requested_at: ago(0.52),
        ceiling_micros: settings.ceiling,
        ...extra,
      });
    };
    // Connectors the provider refuses (§ 34.6): the whole provider is out until it is put back.
    connHealth.set(spare.id, {
      state: "out_hard",
      out_count: 1,
      reason_class: "insufficient_credit",
      reason_http_status: 402,
      reason_message:
        "Insufficient credits. This account never purchased credits. Make sure your key is on the correct account or org.",
      out_since: ago(0.12),
      out_until: null,
    });
    connHealth.set(revoked.id, {
      state: "out_hard",
      out_count: 1,
      reason_class: "auth",
      reason_http_status: 401,
      reason_message: "Invalid API key: the key was revoked or has expired.",
      out_since: ago(1.4),
      out_until: null,
    });
    const sonnet = by("anthropic/claude-sonnet-4");
    const mini = by("openai/gpt-5-mini");
    const flash = by("google/gemini-2.5-flash");
    const qwen = by("qwen3:14b");
    const gpt5 = by("openai/gpt-5");
    const haiku = by("anthropic/claude-haiku-4");
    const llama = by("meta-llama/llama-3.3-70b-instruct");
    done(sonnet, 91);
    done(mini, 84);
    // Existing models that came before the self-evaluation stay `none`, also the unpriced one.
    qwen.price_source = "self_hosted";
    done(qwen, 64, { version: 1 }); // task set outdated
    health.set(qwen.id, {
      state: "out_soft",
      soft_failures: 3,
      out_count: 1,
      reason_class: "timeout",
      reason_http_status: null,
      reason_message: null,
      out_since: ago(0.01),
      out_until: new Date(Date.now() + 9 * 60_000).toISOString(),
    });
    Object.assign(evalOf(flash), { status: "waiting_for_price", requested_at: ago(0.3) });
    Object.assign(evalOf(gpt5), {
      status: "queued",
      requested_at: ago(0.1),
      ceiling_micros: settings.ceiling,
    });
    Object.assign(evalOf(haiku), {
      status: "not_evaluated",
      reason: "provider_refused",
      error_class: "insufficient_credit",
      requested_at: ago(0.15),
      evaluated_at: null,
    });
    done(llama, 80);
    // Two models have a thorough evaluation (§ 38).
    evalOf(sonnet).suitability = { ...suitabilityFor(sonnet), measured_at: ago(0.4) };
    evalOf(llama).suitability = { ...suitabilityFor(llama), measured_at: ago(0.45) };
    seedSampleProviders({ or, ol, spare, revoked, sonnet, mini, qwen, llama, gpt5, done });
    // Models that arrived with this change: two decision models and one that is being evaluated.
    const judge = mkModel(ol, "verdict-judge-7b", "Verdict judge 7B", {
      context_tokens: 32_000,
      max_output_tokens: 2_000,
      supports_tools: false,
      supports_json_schema: true,
      price_input: 0,
      price_output: 0,
      price_cache_read: null,
      price_cache_write: null,
      price_source: "self_hosted",
      tier: "decision",
      tier_source: "catalogue",
      catalogue_entry: "verdict-judge",
      catalogue_version: CATALOGUE_VERSION,
    });
    const guard = mkModel(ol, "tiny-guard-3b", "Tiny guard 3B", {
      context_tokens: 8_000,
      max_output_tokens: 1_000,
      supports_tools: false,
      supports_json_schema: true,
      price_input: 0,
      price_output: 0,
      price_cache_read: null,
      price_cache_write: null,
      price_source: "self_hosted",
    });
    const ds = mkModel(or, "deepseek/deepseek-chat-v3.1", "DeepSeek V3.1", {
      context_tokens: 163_840,
      max_output_tokens: 32_768,
      price_input: 270_000,
      price_output: 1_000_000,
      price_cache_read: null,
      price_cache_write: null,
      price_source: "openrouter",
    });
    marked.add(guard.id);
    done(judge, 93, { decision_version: DECISION_PROBE_VERSION, groups: [] });
    done(guard, 81, { decision_version: DECISION_PROBE_VERSION, groups: [] });
    const run = randomUUID();
    runs.set(run, { model_id: ds.id, step: 1 });
    Object.assign(evalOf(ds), {
      status: "running",
      run_id: run,
      requested_at: ago(0.01),
      ceiling_micros: settings.ceiling,
    });
    decisionModelId = judge.id;
    // A project whose Hunters point only at a model of a dead provider: its full scan cannot start
    // (`models_out_of_rotation`, § 34.8) until an administrator puts the provider back. It is a
    // project whose repository is reachable and that is ready to scan ("Data Pipeline"): the
    // access check comes first, so a project with an unreachable repository would show that
    // reason instead. Not "Infrastructure": the continuation walk (e2e-continue.mjs) needs its
    // Hunters in rotation.
    const stuck = projects.find((x) => x.slug === "data-pipeline" && !x.archived);
    if (stuck)
      core().groupConfigs.push({
        id: randomUUID(),
        project_id: stuck.id,
        agent_group: "hunters",
        fallback: [llama.id],
        ensemble: [],
        max_iterations: 20,
        decision_engine: null,
        updated_by: null,
        updated_at: ago(1),
      });
    // The worker found a better assignment after the latest evaluations (§ 34.13).
    const auto = buildProposal({ origin: "auto", referee: false });
    auto.status = "ready";
    auto.finished_at = ago(0.05);
    auto.created_at = ago(0.05);
    proposals.push(auto);
    startTimer();
  }

  // --- sample data of the tabbed page ------------------------------------------------------------
  function seedSampleProviders({ or, ol, spare, revoked, qwen, llama, gpt5, done }) {
    const { connectors, models, mkModel, groupConfigs } = core();
    // A local Ollama on localhost: with LLM_LOCALHOST_IS_DOCKER_HOST it reaches the host machine.
    ol.base_url = "http://localhost:11434";
    ol.last_test_status = "ok";
    ol.last_tested_at = ago(0.4);
    ol.last_test_details = { latency_ms: 38, http_status: 200, models: ["qwen3:14b"] };
    // A provider that had an error and recovered by itself (a trial call went through).
    const lab = {
      ...or,
      id: randomUUID(),
      name: "lab-gateway",
      base_url: "https://llm.lab.example/v1",
      key_secret: "sk-lab-0000000000000000lab1",
      last_tested_at: ago(0.5),
      created_at: ago(9),
      updated_at: ago(0.2),
      last_failure: {
        error_class: "timeout",
        http_status: null,
        model_name: "lab/forge-mid",
        message: "Request timed out after 600 s waiting for the first token.",
        at: ago(0.18),
      },
    };
    connHealth.set(lab.id, {
      state: "healthy",
      out_count: 2,
      reason_class: "timeout",
      reason_http_status: null,
      reason_message: null,
      out_since: ago(0.18),
      out_until: null,
      back_via: "trial",
      back_at: ago(0.16),
      back_by: null,
    });
    // A provider an administrator switched off: its models are not listed.
    const archive = {
      ...or,
      id: randomUUID(),
      name: "archive-gateway",
      base_url: "https://archive.llm.example/v1",
      key_secret: "sk-arc-0000000000000000arc1",
      enabled: false,
      last_test_status: "untested",
      last_test_details: null,
      last_tested_at: null,
      created_at: ago(20),
      updated_at: ago(2),
      last_failure: null,
    };
    connectors.push(lab, archive);
    const priced = {
      price_input: 400_000,
      price_output: 1_600_000,
      price_cache_read: null,
      price_cache_write: null,
      price_source: "manual",
    };
    const mid = mkModel(lab, "lab/forge-mid", "Forge mid", { context_tokens: 128_000, ...priced });
    mkModel(lab, "lab/forge-lite", "Forge lite", {
      context_tokens: 64_000,
      ...priced,
      price_input: 120_000,
      price_output: 480_000,
    });
    mkModel(lab, "lab/forge-tiny", "Forge tiny", {
      context_tokens: 32_000,
      supports_tools: false,
      ...priced,
      price_input: 40_000,
      price_output: 160_000,
    });
    const rel1 = mkModel(archive, "archive/relic-large", "Relic large", { ...priced });
    const rel2 = mkModel(archive, "archive/relic-small", "Relic small", {
      ...priced,
      price_input: 90_000,
      price_output: 300_000,
    });
    done(mid, 72);
    done(rel1, 66);
    done(rel2, 51);
    // The assignment: Planner has a model that is out for a time (it stays, greyed), and two
    // places were emptied earlier by the system (credit used up, key refused); nobody wrote those
    // groups since, so the removals are open.
    const planner = groupConfigs.find((g) => g.project_id === null && g.agent_group === "planner");
    planner.fallback = [qwen.id, planner.fallback[0]];
    const seedRow = (group, place, m, c, reason, at) =>
      removals.push({
        id: randomUUID(),
        agent_group: group,
        place,
        model_id: m.id,
        model_name: m.model_name,
        connector_id: c.id,
        connector_name: c.name,
        reason,
        removed_at: at,
        removed_by: null,
        resolved: false,
      });
    seedRow("hunters", "backup_1", gpt5, spare, "insufficient_credit", ago(0.12));
    seedRow("planner", "backup_2", llama, revoked, "auth", ago(1.4));
    void models;
  }

  // --- removals from the global assignment (§ 34.29.3) ------------------------------------------
  const proposalNames = (prop, ids) =>
    prop.groups.some((g) =>
      [g.primary, ...(g.backups ?? [])].some((seat) => seat && ids.has(seat.model.id)),
    );

  /**
   * Takes models out of every global place and the decision model, records each place, supersedes
   * the ready proposals that name them and tells the admins' pages. `actor` null = the system.
   * `gone` = { model: true } (model deleted) or { connector: true } (provider deleted): the ids
   * in the rows become null like the foreign keys do.
   */
  function removeModels(ids, reason, actor, gone = {}) {
    const { groupConfigs, models, connectors } = core();
    const set = new Set(ids);
    if (set.size === 0) return 0;
    const info = (id) => {
      const m = models.find((x) => x.id === id);
      const c = connectors.find((x) => x.id === m?.connector_id);
      return { m, c };
    };
    const rows = [];
    const row = (group, place, id) => {
      const { m, c } = info(id);
      rows.push({
        id: randomUUID(),
        agent_group: group,
        place,
        model_id: gone.model || gone.connector ? null : (m?.id ?? null),
        model_name: m?.model_name ?? "?",
        connector_id: gone.connector ? null : (c?.id ?? null),
        connector_name: c?.name ?? "?",
        reason,
        removed_at: now(),
        removed_by: actor ? userRef(actor) : null,
        resolved: false,
      });
    };
    let global = false;
    for (const cfg of [...groupConfigs.filter((g) => g.project_id === null)]) {
      const chainHit = cfg.fallback.some((id) => set.has(id));
      const ensHit = cfg.ensemble.some((id) => set.has(id));
      if (!chainHit && !ensHit) continue;
      global = true;
      cfg.fallback.forEach((id, i) => {
        if (set.has(id) && i < 3) row(cfg.agent_group, PLACES[i], id);
      });
      const left = cfg.fallback.filter((id) => !set.has(id));
      const ensembleGone =
        left.length === 0 ? cfg.ensemble : cfg.ensemble.filter((id) => set.has(id));
      for (const id of ensembleGone) row(cfg.agent_group, "ensemble", id);
      cfg.fallback = left;
      cfg.ensemble = cfg.ensemble.filter((id) => !set.has(id));
      // No primary left: the row goes (the database needs a primary), the ensemble with it.
      if (left.length === 0) groupConfigs.splice(groupConfigs.indexOf(cfg), 1);
    }
    let decision = false;
    if (decisionModelId && set.has(decisionModelId)) {
      row("decision", "primary", decisionModelId);
      decisionModelId = null;
      decision = true;
    }
    for (const prop of proposals)
      if (prop.status === "ready" && proposalNames(prop, set)) prop.status = "superseded";
    if (rows.length === 0) return 0;
    removals.push(...rows);
    audit(actor, "llm_assignment.remove", ["llm_assignment", "global"], `${rows.length}`);
    publishAdmin("llm_assignment.updated", {});
    if (global) publishAdmin("agent_config.updated", { scope_project_id: null });
    if (decision) publishAdmin("llm_settings.updated", {});
    return rows.length;
  }
  /** A person wrote that group again: its open removals are dealt with (§ 34.29.2). */
  function resolveRemovals(group) {
    let n = 0;
    for (const r of removals)
      if (!r.resolved && r.agent_group === group) {
        r.resolved = true;
        n += 1;
      }
    return n;
  }
  const removalView = ({ resolved: _r, ...r }) => r;
  /** Models the provider refuses for good (§ 34.29.5): global writes do not take them. */
  const outForGood = (m) => {
    const h = modelHealthOf(m);
    if (h.state === "out_hard") return true;
    return h.state === "trial" && PERMANENT.has(h.reason_class);
  };

  // --- evaluation worker -----------------------------------------------------------------------
  function startTimer() {
    clearInterval(timer);
    if (TICK_MS > 0) timer = setInterval(tick, TICK_MS);
    timer?.unref?.();
  }
  const queueLeft = () => [...evals.values()].some((e) => e.status === "queued");
  function finishRun(m) {
    const e = evalOf(m);
    const refusal = refusalOf(m);
    if (!refusal && e.depth === "deep") {
      Object.assign(e, { status: "evaluated", reason: null, error_class: null, depth: "quick" });
      e.suitability = suitabilityFor(m);
      // As on the server, the quick evaluation comes first when it is missing.
      if (e.score === null) {
        const groups = scoreFor(m);
        Object.assign(e, {
          groups,
          score: mean(groups.map((x) => x.aptitude)),
          version: PROBE_VERSION,
          evaluated_at: now(),
        });
      }
    } else if (refusal) {
      Object.assign(e, {
        status: "not_evaluated",
        reason: "provider_refused",
        error_class: refusal,
        score: null,
        groups: [],
        evaluated_at: null,
      });
    } else {
      const groups = scoreFor(m);
      const dec = decisionSourceOf(m) !== null;
      Object.assign(e, {
        status: "evaluated",
        reason: null,
        error_class: null,
        groups: dec ? [] : groups,
        score: dec ? Math.round(quality(m.model_name) * 100) : mean(groups.map((x) => x.aptitude)),
        version: PROBE_VERSION,
        decision_version: dec ? DECISION_PROBE_VERSION : null,
        evaluated_at: now(),
      });
      settings.spent += m.price_output === 0 ? 0 : 38_000;
    }
    publishAdmin("llm_model.updated", { connector_id: m.connector_id, model_id: m.id });
    publishAdmin("llm_probe.updated", { run_id: e.run_id });
  }
  function refusalOf(m) {
    const h = connHealth.get(m.connector_id);
    return h?.state === "out_hard" ? h.reason_class : null;
  }
  function tick() {
    const { models } = core();
    const running = models.find((m) => evalOf(m).status === "running");
    if (running) {
      const run = runs.get(evalOf(running).run_id);
      if (run) run.step += 1;
      publishAdmin("llm_probe.updated", { run_id: evalOf(running).run_id });
      if (!run || run.step >= STEPS) {
        finishRun(running);
        if (!queueLeft()) autoProposal();
      }
      return;
    }
    const next = models
      .filter(
        (m) =>
          evalOf(m).status === "queued" && connHealth.get(m.connector_id)?.state !== "out_hard",
      )
      .sort((a, b) => Date.parse(evalOf(a).requested_at) - Date.parse(evalOf(b).requested_at))[0];
    if (!next) return;
    const run = randomUUID();
    runs.set(run, { model_id: next.id, step: 0 });
    Object.assign(evalOf(next), { status: "running", run_id: run });
    publishAdmin("llm_model.updated", { connector_id: next.connector_id, model_id: next.id });
  }
  function queue(m, ceiling, depth = "quick") {
    Object.assign(evalOf(m), {
      depth,
      status: "queued",
      reason: null,
      error_class: null,
      requested_at: now(),
      ceiling_micros: ceiling,
    });
  }
  /** After a model is added: price and evaluation start by themselves (§ 34.11). */
  function afterAdd(m) {
    const e = evalOf(m);
    if (!settings.auto_evaluate) return;
    if (unpriced(m)) {
      e.status = "waiting_for_price";
      e.requested_at = now();
      return;
    }
    queue(m, settings.ceiling);
    startTimer();
  }
  function autoProposal() {
    if (proposals.some((p) => p.status === "queued" || p.status === "running")) return;
    const p = buildProposal({ origin: "auto", referee: false });
    if (p.better_groups.length === 0) return;
    p.status = "ready";
    p.finished_at = now();
    for (const x of proposals) if (x.status === "ready") x.status = "superseded";
    proposals.push(p);
    publishAdmin("llm_assignment.updated", { proposal_id: p.id });
  }

  // --- proposal --------------------------------------------------------------------------------
  function currentChain(group) {
    const g = core().groupConfigs.find((x) => x.project_id === null && x.agent_group === group);
    return g ? g.fallback.slice(0, 3) : [];
  }
  function candidatesFor(group) {
    const tools = CHAT_GROUPS.find(([g]) => g === group)?.[1];
    return core()
      .models.filter((m) => m.enabled && !unpriced(m) && decisionSourceOf(m) === null)
      .filter((m) => !tools || m.supports_tools)
      .filter((m) => core().connectors.find((c) => c.id === m.connector_id)?.enabled)
      .filter((m) => connHealth.get(m.connector_id)?.state !== "out_hard")
      .filter((m) => modelHealthOf(m).state !== "out_hard")
      .map((m) => {
        const g = evalOf(m).groups.find((x) => x.agent_group === group);
        return { m, score: g?.aptitude ?? evalOf(m).score ?? 0 };
      })
      .sort((a, b) => b.score - a.score || a.m.model_name.localeCompare(b.m.model_name));
  }
  function buildProposal({ origin, referee }) {
    const groups = [];
    const better = [];
    for (const [group] of CHAT_GROUPS) {
      const E = candidatesFor(group);
      const warnings = [];
      if (E.length === 0) {
        groups.push({
          agent_group: group,
          primary: null,
          backups: [],
          candidates: [],
          warnings: ["no_candidate"],
          better: false,
        });
        continue;
      }
      const chosen = [E[0]];
      const seat = (x, role, headline) => ({
        role,
        model: core().modelRef(x.m.id),
        headline,
        reasons: x.score >= 80 ? ["probe_score_high"] : [],
        score: x.score,
      });
      const seats = [seat(E[0], "primary", "best_score")];
      for (const role of ["backup_1", "backup_2"]) {
        const R = E.filter((x) => !chosen.includes(x));
        const best = R[0];
        if (!best) break;
        const alt = R.find((x) => x.m.connector_id !== E[0].m.connector_id);
        const pick = alt && alt.score >= best.score - 20 ? alt : best;
        chosen.push(pick);
        seats.push(seat(pick, role, pick === best ? "next_best" : "other_provider"));
      }
      if (E.length === 2) warnings.push("one_backup");
      if (E.length === 1) warnings.push("no_backup");
      if (chosen.length > 1 && chosen.every((x) => x.m.connector_id === E[0].m.connector_id))
        warnings.push("backups_same_provider");
      if (referee && E.length > 3) warnings.push("referee_failed_rule_used");
      const cur = currentChain(group);
      const mine = chosen.map((x) => x.m.id);
      const differs = mine.some((id, i) => id !== cur[i]);
      const isBetter =
        differs &&
        ((E[0].score ?? 0) >=
          (candidatesFor(group).find((x) => x.m.id === cur[0])?.score ?? 0) + 5 ||
          mine.length > cur.length ||
          cur.some((id) => !mine.includes(id) && !candidatesFor(group).some((x) => x.m.id === id)));
      if (isBetter) better.push(group);
      groups.push({
        agent_group: group,
        primary: seats[0],
        backups: seats.slice(1),
        candidates: [],
        warnings,
        better: isBetter,
      });
    }
    return {
      id: randomUUID(),
      status: "queued",
      origin,
      method: referee ? "referee" : "rule",
      method_applied: null,
      referee_model: referee && decisionModelId ? core().modelRef(decisionModelId) : null,
      rank_rule_version: 3,
      catalogue_version: CATALOGUE_VERSION,
      cost_ceiling_micros: referee ? 200_000 : 0,
      cost_spent_micros: 0,
      error: null,
      legacy: false,
      groups,
      better_groups: origin === "auto" ? better : [],
      requested_by: null,
      created_at: now(),
      finished_at: null,
      applied_by: null,
      applied_at: null,
    };
  }
  const betterProposal = () => {
    const ready = [...proposals].reverse().find((p) => p.status === "ready");
    return ready && ready.better_groups.length > 0 ? ready : null;
  };

  // --- settings view ---------------------------------------------------------------------------
  const counts = () => {
    const c = {
      none: 0,
      waiting_for_price: 0,
      queued: 0,
      running: 0,
      evaluated: 0,
      not_evaluated: 0,
      outdated: 0,
      missing: 0,
    };
    for (const m of core().models) {
      const v = evaluationView(m);
      c[v.status] += 1;
      if (m.enabled && !unpriced(m) && evalOf(m).status === "none") c.missing += 1;
    }
    return c;
  };
  const decisionSummary = () => {
    const m = core().models.find((x) => x.id === decisionModelId);
    if (!m)
      return { model: null, decision_source: null, health: null, evaluation: null, warning: null };
    return {
      model: core().modelRef(m.id),
      decision_source: decisionSourceOf(m),
      health: modelHealthOf(m),
      evaluation: evaluationView(m),
      warning: decisionSourceOf(m) === null ? "not_a_decision_model" : null,
    };
  };
  const settingsView = () => ({
    auto_evaluate: settings.auto_evaluate,
    evaluation_ceiling_micros: settings.ceiling,
    deep_evaluation_ceiling_micros: 2_000_000,
    deep_evaluation_cases: 25,
    ceiling_min_micros: CEILING_MIN,
    ceiling_max_micros: CEILING_MAX,
    roles: [],
    catalogue_version: CATALOGUE_VERSION,
    probe_version: PROBE_VERSION,
    decision_probe_version: DECISION_PROBE_VERSION,
    rank_rule_version: 3,
    counts: counts(),
    evaluation_spent_30d_micros: settings.spent,
    better_proposal_id: betterProposal()?.id ?? null,
    decision_model: decisionSummary(),
    configured_groups: core()
      .groupConfigs.filter((g) => g.project_id === null)
      .map((g) => g.agent_group),
    updated_by: settings.updated_by,
    updated_at: settings.updated_at,
  });

  // --- hooks into the stage-2 mock ---------------------------------------------------------------
  const wire = () => {
    const { ext } = core();
    ext.afterSeed = ensureSeed;
    ext.model = hooks.model;
    ext.connector = hooks.connector;
    ext.onModelAdded = (m) => {
      ensureSeed();
      afterAdd(m);
    };
    // A provider was disabled or is being deleted: its models leave the global places and the
    // decision model (`gone` = the provider row is deleted too).
    ext.onConnectorRemoved = (_c, ms, reason, actor) =>
      removeModels(
        ms.map((m) => m.id),
        reason,
        actor,
        reason === "provider_deleted" ? { connector: true } : {},
      );
    // Called before the model row is spliced out.
    ext.onModelDeleted = (m, actor) => {
      removeModels([m.id], "model_deleted", actor, { model: true });
      evals.delete(m.id);
      health.delete(m.id);
      marked.delete(m.id);
    };
    ext.outForGood = outForGood;
    ext.onGlobalGroupWritten = (group) => resolveRemovals(group);
    ext.onModelUpdated = (m, patch) => {
      ensureSeed();
      if ("marked_decision" in patch) {
        const conn = core().connectors.find((x) => x.id === m.connector_id);
        if (patch.marked_decision && conn?.kind === "anthropic")
          throw fieldError("marked_decision", "no_decision_endpoint");
        if (
          patch.marked_decision === false &&
          decisionModelId === m.id &&
          decisionSourceOf(m) === "manual"
        )
          throw err(409, "conflict", {
            fields: [{ field: "marked_decision", reason: "in_use_as_decision_model" }],
          });
        const wasDecision = decisionSourceOf(m) !== null;
        if (patch.marked_decision) marked.add(m.id);
        else marked.delete(m.id);
        // A change of the decision status redoes the evaluation under the usual rules.
        if (wasDecision !== (decisionSourceOf(m) !== null)) {
          const e = evalOf(m);
          Object.assign(e, {
            score: null,
            groups: [],
            version: null,
            decision_version: null,
            evaluated_at: null,
          });
          if (!settings.auto_evaluate || !m.enabled) {
            Object.assign(e, { status: "none", reason: null, error_class: null });
          } else if (unpriced(m)) {
            Object.assign(e, { status: "waiting_for_price", reason: null, error_class: null });
          } else {
            queue(m, settings.ceiling);
            startTimer();
          }
        }
        publishAdmin("llm_settings.updated", {});
      }
      const nowPriced =
        (patch.price_input ?? m.price_input) !== null &&
        (patch.price_output ?? m.price_output) !== null;
      const e = evalOf(m);
      if (
        e.status === "waiting_for_price" &&
        nowPriced &&
        ("price_input" in patch || "price_output" in patch)
      ) {
        if (settings.auto_evaluate) {
          queue(m, settings.ceiling);
          startTimer();
        } else e.status = "none";
      }
    };
    ext.outOfRotation = (resolved, groups) => {
      for (const g of groups) {
        const r = resolved.find((x) => x.agent_group === g);
        const chain = r?.config?.primary ? [r.config.primary, ...r.config.backups] : [];
        if (chain.length === 0) continue;
        const allOut = chain.every((ref) => {
          const m = core().models.find((x) => x.id === ref.id);
          return m && modelHealthOf(m).state === "out_hard";
        });
        if (allOut) return g;
      }
      return null;
    };
  };
  wire();

  function putBackModel(m, u) {
    const h = modelHealthOf(m);
    if (h.state === "healthy") throw err(409, "conflict");
    if (h.cause === "connector")
      throw err(409, "conflict", { fields: [{ field: "id", reason: "connector_out" }] });
    health.delete(m.id);
    audit(u, "llm_model.put_back", ["llm_model", m.id], m.model_name);
    publishAdmin("llm_health.changed", { connector_id: m.connector_id, model_id: m.id });
    return {
      ...modelHealthOf(m),
      back_via: "admin",
      back_at: now(),
      back_by: userRef(u),
    };
  }

  const modelOr404 = (id) => {
    const m = core().models.find((x) => x.id === id);
    if (!m) throw err(404, "not_found");
    return m;
  };

  return {
    /** One local model works on a scan and an evaluation waits for it (§ 37). */
    "llm_activity.get": () => {
      ensureSeed();
      return {
        models: [
          {
            model_id: "00000000-0000-4000-8000-000000000037",
            model_name: "qwen3:14b",
            provider_name: "local-ollama",
            provider_max_models: 1,
            work: "scan",
            agent_group: "critic",
            scan_id: null,
            scan_kind: null,
            project_id: null,
            project_name: null,
            since: new Date(Date.now() - 6 * 60_000).toISOString(),
            active_calls: 2,
            waiting_calls: 1,
            done: 8,
            total: 17,
          },
        ],
        queue: [
          {
            work: "evaluation",
            model_name: "mimo-v2.6",
            scan_id: null,
            scan_kind: null,
            project_id: null,
            project_name: null,
            waits_for: "scan",
            since: new Date(Date.now() - 60_000).toISOString(),
          },
        ],
      };
    },
    "llm_settings.get": ({ u }) => {
      requireAdmin(u);
      ensureSeed();
      return settingsView();
    },
    "llm_settings.update": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      if (p.evaluation_ceiling_micros !== undefined && p.evaluation_ceiling_micros !== null) {
        const v = p.evaluation_ceiling_micros;
        if (!Number.isInteger(v) || v < CEILING_MIN || v > CEILING_MAX)
          throw fieldError("evaluation_ceiling_micros", "out_of_range");
        settings.ceiling = v;
      }
      if (typeof p.auto_evaluate === "boolean") settings.auto_evaluate = p.auto_evaluate;
      settings.updated_by = userRef(u);
      settings.updated_at = now();
      audit(u, "llm_settings.update", ["llm_settings", "1"], null);
      publishAdmin("llm_settings.updated", {});
      return settingsView();
    },
    "llm_connectors.put_back": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const c = core().connectors.find((x) => x.id === p.id);
      if (!c) throw err(404, "not_found");
      if (connectorHealthOf(c).state === "healthy") throw err(409, "conflict");
      connHealth.delete(c.id);
      // Putting it back also clears the label of the last failure (§ 34.29.7).
      c.last_failure = null;
      c.failure_cleared_at = now();
      audit(u, "llm_connector.put_back", ["llm_connector", c.id], c.name);
      publishAdmin("llm_health.changed", { connector_id: c.id });
      publishAdmin("llm_connector.updated", { connector_id: c.id });
      startTimer();
      return { ...connectorHealthOf(c), back_via: "admin", back_at: now(), back_by: userRef(u) };
    },
    /** Accepts a past error: the provider is already back, only the label goes. */
    "llm_connectors.clear_failure": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const c = core().connectors.find((x) => x.id === p.id);
      if (!c) throw err(404, "not_found");
      if (connectorHealthOf(c).state !== "healthy")
        throw err(409, "conflict", { fields: [{ field: "id", reason: "connector_out" }] });
      const testOpen =
        c.last_test_status === "failed" &&
        !(c.failure_cleared_at && Date.parse(c.last_tested_at) <= Date.parse(c.failure_cleared_at));
      // Nothing to clear: the connector comes back unchanged, no audit entry, no event.
      if (!c.last_failure && !testOpen) return core().connectorView(c);
      c.last_failure = null;
      c.failure_cleared_at = now();
      audit(u, "llm_connector.clear_failure", ["llm_connector", c.id], c.name);
      publishAdmin("llm_connector.updated", { connector_id: c.id });
      return core().connectorView(c);
    },
    /** The open removals from the global assignment, newest first. */
    "llm_assignment.removals": ({ u }) => {
      requireAdmin(u);
      ensureSeed();
      return {
        removals: removals
          .filter((r) => !r.resolved)
          .sort((a, b) => Date.parse(b.removed_at) - Date.parse(a.removed_at))
          .slice(0, 200)
          .map(removalView),
      };
    },
    "llm_models.put_back": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      return putBackModel(modelOr404(p.id), u);
    },
    "llm_models.evaluate": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const ids = Array.isArray(p.model_ids) ? p.model_ids : [];
      if (ids.length < 1 || ids.length > 50) throw fieldError("model_ids", "too_many");
      const deep = p.depth === "deep";
      const ceiling = p.ceiling_micros ?? (deep ? 2_000_000 : settings.ceiling);
      if (ceiling < CEILING_MIN || ceiling > CEILING_MAX)
        throw fieldError("ceiling_micros", "out_of_range");
      const queued = [];
      const refused = [];
      for (const id of ids) {
        const m = modelOr404(id);
        const e = evalOf(m);
        if (!m.enabled) refused.push({ model_id: id, reason: "disabled" });
        else if (unpriced(m)) refused.push({ model_id: id, reason: "unpriced" });
        else if (deep && decisionSourceOf(m) !== null)
          refused.push({ model_id: id, reason: "decision_model" });
        else if (e.status === "running") refused.push({ model_id: id, reason: "running" });
        else if (e.status === "queued") refused.push({ model_id: id, reason: "already_queued" });
        else {
          queue(m, ceiling, deep ? "deep" : "quick");
          queued.push(id);
          publishAdmin("llm_model.updated", { connector_id: m.connector_id, model_id: m.id });
        }
      }
      if (queued.length) {
        audit(u, "llm_model.evaluate", ["llm_model", queued[0]], `${queued.length}`);
        startTimer();
      }
      return { queued, refused };
    },
    "llm_models.evaluate_missing": ({ u }) => {
      requireAdmin(u);
      ensureSeed();
      const todo = core().models.filter(
        (m) => m.enabled && !unpriced(m) && evalOf(m).status === "none",
      );
      for (const m of todo) {
        queue(m, settings.ceiling);
        publishAdmin("llm_model.updated", { connector_id: m.connector_id, model_id: m.id });
      }
      if (todo.length) startTimer();
      audit(u, "llm_model.evaluate_missing", ["llm_model", "*"], `${todo.length}`);
      return { queued: todo.length, ceiling_total_micros: todo.length * settings.ceiling };
    },
    "llm_models.evaluation_cancel": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const m = modelOr404(p.model_id);
      const e = evalOf(m);
      if (e.status !== "queued" && e.status !== "running") throw err(409, "conflict");
      if (e.status === "queued")
        Object.assign(e, e.evaluated_at ? { status: "evaluated" } : { status: "none" });
      else Object.assign(e, { status: "not_evaluated", reason: "cancelled", score: null });
      audit(u, "llm_model.evaluation_cancel", ["llm_model", m.id], m.model_name);
      publishAdmin("llm_model.updated", { connector_id: m.connector_id, model_id: m.id });
      return evaluationView(m);
    },
    "llm_probe.get": ({ u, p }) => {
      requireAdmin(u);
      const run = runs.get(p.id);
      if (!run) throw err(404, "not_found");
      const m = core().models.find((x) => x.id === run.model_id);
      const planned = 10;
      const ran = Math.min(planned, Math.round((run.step / STEPS) * planned));
      return {
        id: p.id,
        status: run.step >= STEPS ? "completed" : "running",
        origin: "auto",
        depth: (m && evalOf(m).depth) ?? "quick",
        model_ids: [run.model_id],
        groups: m ? eligibleGroups(m) : [],
        probe_version: PROBE_VERSION,
        decision_version: null,
        cost_ceiling_micros: settings.ceiling,
        cost_spent_micros: 0,
        cost_reserved_micros: 0,
        tokens_in: 0,
        tokens_out: 0,
        cost_incomplete: false,
        partial_reasons: [],
        error: null,
        cancel_requested: false,
        requested_by: null,
        created_at: now(),
        started_at: now(),
        finished_at: null,
        results: [],
        aptitude: [],
        models: [
          {
            model_id: run.model_id,
            state: "in_progress",
            planned_tasks: planned,
            ran_tasks: ran,
            not_run_tasks: 0,
            skipped_tasks: 0,
            error_class: null,
            http_status: null,
            error_message: null,
          },
        ],
      };
    },
    "llm_assignment.propose": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      if (proposals.some((x) => x.status === "queued" || x.status === "running"))
        throw err(409, "conflict");
      if (p.use_referee === true) {
        const dm = core().models.find((x) => x.id === decisionModelId);
        if (!dm || modelHealthOf(dm).state !== "healthy")
          throw fieldError("use_referee", "no_decision_model");
      }
      const prop = buildProposal({ origin: "admin", referee: p.use_referee === true });
      prop.requested_by = userRef(u);
      prop.status = "running";
      for (const x of proposals) if (x.status === "ready") x.status = "superseded";
      proposals.push(prop);
      audit(u, "llm_assignment.propose", ["llm_assignment", prop.id], prop.method);
      setTimeout(() => {
        prop.status = "ready";
        prop.method_applied = prop.method;
        prop.cost_spent_micros = prop.method === "referee" ? 38_000 : 0;
        prop.finished_at = now();
        publishAdmin("llm_assignment.updated", { proposal_id: prop.id });
      }, 1500);
      publishAdmin("llm_assignment.updated", { proposal_id: prop.id });
      return { ...prop, groups: [] };
    },
    "llm_assignment.get": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const found = p?.proposal_id
        ? proposals.find((x) => x.id === p.proposal_id)
        : proposals[proposals.length - 1];
      if (p?.proposal_id && !found) throw err(404, "not_found");
      if (!found) return { proposal: null };
      const open = found.status === "queued" || found.status === "running";
      return { proposal: open ? { ...found, groups: [] } : found };
    },
    "llm_assignment.discard": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const prop = proposals.find((x) => x.id === p.proposal_id);
      if (!prop) throw err(404, "not_found");
      if (prop.status === "ready") {
        prop.status = "cancelled";
        audit(u, "llm_assignment.discard", ["llm_assignment", prop.id], "");
        publishAdmin("llm_assignment.updated", { proposal_id: prop.id });
      } else if (prop.status !== "cancelled") throw err(409, "conflict");
      return prop;
    },
    "llm_assignment.apply": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const prop = proposals.find((x) => x.id === p.proposal_id);
      if (!prop) throw err(404, "not_found");
      if (prop.status !== "ready") throw err(409, "conflict");
      const { groupConfigs, models, groupView, resolveGroups } = core();
      for (const g of p.groups ?? []) {
        const ids = [g.primary_model_id, ...(g.backup_model_ids ?? [])];
        if (new Set(ids).size !== ids.length) throw fieldError("groups", "duplicate_id");
        for (const id of ids) {
          const m = models.find((x) => x.id === id);
          if (!m) throw fieldError("groups", "unknown_model");
          if (!m.enabled) throw fieldError("groups", "model_disabled");
          if (outForGood(m)) throw fieldError("groups", "out_of_rotation");
          if (CHAT_GROUPS.find(([x]) => x === g.agent_group)?.[1] && !m.supports_tools)
            throw fieldError("groups", "needs_tools");
        }
        let cfg = groupConfigs.find(
          (x) => x.project_id === null && x.agent_group === g.agent_group,
        );
        if (!cfg) {
          cfg = {
            id: randomUUID(),
            project_id: null,
            agent_group: g.agent_group,
            ensemble: [],
            max_iterations: 20,
            decision_engine: null,
          };
          groupConfigs.push(cfg);
        }
        Object.assign(cfg, { fallback: ids, updated_by: userRef(u), updated_at: now() });
      }
      for (const g of p.groups ?? []) resolveRemovals(g.agent_group);
      prop.status = "applied";
      prop.applied_at = now();
      prop.applied_by = userRef(u);
      audit(u, "llm_assignment.apply", ["llm_assignment", prop.id], `${(p.groups ?? []).length}`);
      publishAdmin("agent_config.updated", {});
      publishAdmin("llm_assignment.updated", { proposal_id: prop.id });
      return {
        global: groupConfigs.filter((g) => g.project_id === null).map(groupView),
        project_overrides: [],
        resolved: resolveGroups(null),
      };
    },
    "llm_decision_model.set": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      if (p.model_id === undefined || p.model_id === null) {
        decisionModelId = null;
      } else {
        const m = modelOr404(p.model_id);
        if (decisionSourceOf(m) === null) throw fieldError("model_id", "not_a_decision_model");
        if (outForGood(m)) throw fieldError("model_id", "out_of_rotation");
        decisionModelId = m.id;
      }
      resolveRemovals("decision");
      audit(u, "llm_decision_model.set", ["llm_decision_model", "1"], decisionModelId);
      publishAdmin("agent_config.updated", {});
      publishAdmin("llm_settings.updated", {});
      return decisionSummary();
    },
    /** Dev helper of the e2e walk (not a protocol method): take a connector out of rotation. */
    "mock.llm_health.break": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const c = core().connectors.find((x) => x.id === p.connector_id);
      if (!c) throw err(404, "not_found");
      connHealth.set(c.id, {
        state: "out_hard",
        out_count: 1,
        reason_class: "insufficient_credit",
        reason_http_status: 402,
        reason_message: "Insufficient credits.",
        out_since: now(),
        out_until: null,
      });
      // A hard refusal takes the provider's models out of the global places at once (the worker
      // does it in the health transition's transaction, § 34.29.4).
      removeModels(
        core()
          .models.filter((m) => m.connector_id === c.id)
          .map((m) => m.id),
        "insufficient_credit",
        null,
      );
      publishAdmin("llm_health.changed", { connector_id: c.id });
      publishAdmin("llm_connector.updated", { connector_id: c.id });
      return { ok: true };
    },
    /** Dev helper of the e2e walk: the provider says "no such model" (hard, model only). */
    "mock.llm_health.break_model": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const m = modelOr404(p.model_id);
      health.set(m.id, {
        state: "out_hard",
        soft_failures: 0,
        out_count: 1,
        reason_class: "model_not_found",
        reason_http_status: 404,
        reason_message: "The model does not exist.",
        out_since: now(),
        out_until: null,
      });
      removeModels([m.id], "model_not_found", null);
      publishAdmin("llm_health.changed", { connector_id: m.connector_id, model_id: m.id });
      return { ok: true };
    },
    /** Dev helper of the e2e walk: a model out for a time (stays in its place). */
    "mock.llm_health.break_soft": ({ u, p }) => {
      requireAdmin(u);
      ensureSeed();
      const m = modelOr404(p.model_id);
      health.set(m.id, {
        state: "out_soft",
        soft_failures: 3,
        out_count: 1,
        reason_class: "timeout",
        reason_http_status: null,
        reason_message: null,
        out_since: now(),
        out_until: new Date(Date.now() + 20 * 60_000).toISOString(),
      });
      publishAdmin("llm_health.changed", { connector_id: m.connector_id, model_id: m.id });
      return { ok: true };
    },
  };
}
