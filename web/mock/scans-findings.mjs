// Mock of the stage-2 scan and finding methods (docs/design/stage2.md § 21), for driving the WP10
// screens without a backend. NOT PART OF THE PRODUCT: never imported by `src/`, never in `dist/`.
//
// `createScanMock(ctx)` returns `{ methods, fallbackMethods }`:
//   - `methods`: scans.* and findings.* (spread into METHODS in server.mjs)
//   - `fallbackMethods`: threat_models.get / .versions / .change_requests.create, only so the
//     overview, the finding detail and the change-request dialog work; the threat model package
//     owns the real mock handlers and its block must come after this one in METHODS.
//
// Seed: project 1 ("Payments API") has finished scans (partial, completed, failed, cancelled,
// re-verification) and 13 findings covering every state, outcome and level; project 2 ("Web Shop")
// has a running scan. Starting a scan simulates phases with `scan.*` events (about 6 s).

const STEPPER = [
  "source",
  "sandbox",
  "prepare",
  "index",
  "analysers",
  "mapping",
  "plan",
  "hunt",
  "isotest",
  "report",
  "finalise",
  "cleanup",
];
const USD = 1_000_000;
const SEV = ["info", "low", "medium", "high", "critical"];

const SKIPPED_IN_TOOLS_ONLY = ["prepare", "mapping", "hunt", "isotest", "report"];

export function createScanMock(ctx) {
  const {
    err,
    projects,
    members,
    findUser,
    access,
    projectFor,
    projectView,
    publishProject,
    page,
    randomUUID,
    now,
    ago,
    modelState,
  } = ctx;

  const scans = []; // all projects, newest first by created_at
  const findings = [];
  const events = new Map(); // finding id -> [{id, ...}] (oldest first)
  const comments = new Map();
  const tests = new Map();
  const candidates = [];
  const hits = [];
  const overrides = [];
  let eventSeq = 0;
  const numberSeq = new Map();

  const ref = (id) => {
    const u = id ? findUser(id) : null;
    return u ? { id: u.id, username: u.username, display_name: u.display_name } : null;
  };
  const byName = (name) => ctx.users().find((u) => u.username === name);

  // --- seed helpers -------------------------------------------------------------------------

  const budget = (spent, reserved = 0, ceiling = 20 * USD, extra = {}) => ({
    cost_ceiling_micros: ceiling,
    token_ceiling: null,
    cost_spent_micros: Math.round(spent * USD),
    cost_reserved_micros: Math.round(reserved * USD),
    tokens_in: Math.round(spent * 180_000),
    tokens_out: Math.round(spent * 24_000),
    cost_incomplete: false,
    ...extra,
  });

  const phaseList = (activePhase, finished, startMinutes) =>
    STEPPER.map((phase, i) => {
      const idx = STEPPER.indexOf(activePhase);
      let status = "pending";
      if (finished === "all" || finished === "partial") status = "done";
      else if (i < idx) status = "done";
      else if (i === idx) status = finished === "stop" ? "failed" : "running";
      if (finished === "partial" && phase === "isotest") status = "skipped";
      return {
        phase,
        status,
        started_at: status === "pending" ? null : ago(startMinutes / 1440 - i / 2880),
        finished_at:
          status === "done" || status === "skipped"
            ? ago(startMinutes / 1440 - (i + 1) / 2880)
            : null,
        detail:
          status === "running" && phase === "hunt"
            ? { done: 37, total: 120 }
            : status === "done" && phase === "hunt"
              ? { done: 90, total: 120 }
              : null,
      };
    });

  const snapshot = {
    models: [
      { group: "hunters", model: "gpt-4.1-mini", connector: "OpenAI" },
      { group: "critic", model: "claude-sonnet-4", connector: "Anthropic" },
    ],
    prompt_versions: { "hunter.injection": "3", critic: "5", planner: "2" },
    settings: {
      cost_ceiling_micros: 20_000_000,
      wall_clock_limit_secs: 7200,
      isolated_tests: true,
    },
    image_digests: { indexer: "sha256:3f1c...a9", semgrep: "sha256:90be...12" },
  };

  function mkScan(p, o) {
    const s = {
      id: randomUUID(),
      project_id: p.id,
      kind: "full",
      continues_scan_id: null,
      chain_root_id: null,
      target_finding_id: null,
      trigger: "manual",
      requested_by: null,
      schedule_id: null,
      branch: p.default_branch,
      commit_sha: randomUUID().replaceAll("-", "").slice(0, 40),
      status: "completed",
      phase: "done",
      partial_reasons: [],
      llm_refusals: [],
      llm_wait: null,
      model_switches: [],
      failures: [],
      error: null,
      error_code: null,
      cancel_requested_at: null,
      cancel_requested_by: null,
      budget: budget(6.4),
      phases: phaseList("cleanup", "all", 60),
      submodules: [],
      threat_model_version_id: randomUUID(),
      threat_model_unapproved: false,
      config_snapshot: snapshot,
      estimate: { cost_micros: 7_200_000, units: 412, tasks: 880, tiers_fit: ["full", "basic"] },
      summary: null,
      created_at: ago(1),
      started_at: null,
      finished_at: null,
      gaps: false,
      ...o,
    };
    s.started_at ??= s.created_at;
    scans.push(s);
    scans.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    return s;
  }

  // --- continuation (§ 32): one function decides, as on the server -----------------------------

  const DAY = 86400000;
  const continuedBy = (s) => scans.find((x) => x.continues_scan_id === s.id) ?? null;
  const rootOf = (s) => {
    let r = s;
    while (r.continues_scan_id) r = scans.find((x) => x.id === r.continues_scan_id) ?? r;
    return r;
  };
  const chainLinks = (s) => {
    const links = [];
    for (let c = rootOf(s); c; c = continuedBy(c)) links.push(c);
    return links;
  };
  function chainOf(s) {
    if (!s.continues_scan_id && !continuedBy(s)) return null;
    const links = chainLinks(s);
    const sum = (f) => links.reduce((n, x) => n + f(x), 0);
    return {
      root_scan_id: links[0].id,
      links: links.map((x) => ({
        id: x.id,
        status: x.status,
        partial_reasons: x.partial_reasons,
        created_at: x.created_at,
        finished_at: x.finished_at,
      })),
      totals: {
        cost_spent_micros: sum((x) => x.budget.cost_spent_micros),
        cost_incomplete: links.some((x) => x.budget.cost_incomplete),
        tokens_in: sum((x) => x.budget.tokens_in),
        tokens_out: sum((x) => x.budget.tokens_out),
        llm_calls: sum((x) => Math.round(x.budget.cost_spent_micros / 25_000)),
        duration_seconds: sum((x) =>
          x.finished_at
            ? Math.round((Date.parse(x.finished_at) - Date.parse(x.started_at)) / 1000)
            : 0,
        ),
        findings_new: sum((x) => x.delta?.new ?? 0),
      },
    };
  }
  /** § 32.4 in the server's order; `null` for kinds that are never continued. */
  function continuationOf(u, s) {
    if (!["full", "quick"].includes(s.kind)) return null;
    const project = projects.find((p) => p.id === s.project_id);
    const base = availabilityOf(u, project, s.kind);
    const out = {
      scan_id: s.id,
      kind: s.kind,
      available: false,
      reason: null,
      group: null,
      retry_after_seconds: null,
      used_today: base.used_today,
      daily_cap: base.daily_cap,
      continuable_until: s.finished_at
        ? new Date(Date.parse(s.finished_at) + 14 * DAY).toISOString()
        : null,
    };
    const no = (reason, extra = {}) => ({ ...out, reason, ...extra });
    if (access(u, project) === "reader") return no("not_allowed");
    if (!["partial", "failed"].includes(s.status)) return no("not_unfinished");
    if (s.status === "failed" && s.phases.find((x) => x.phase === "plan")?.status !== "done")
      return no("no_usable_work");
    if (continuedBy(s)) return no("already_continued");
    const chain = new Set(chainLinks(s).map((x) => x.id));
    // "Later" counts from the chain's first scan: every link scans that scan's commit.
    const since = Date.parse(rootOf(s).created_at);
    if (
      scans.some(
        (x) =>
          x.project_id === s.project_id &&
          x.branch === s.branch &&
          !chain.has(x.id) &&
          Date.parse(x.created_at) > since &&
          ["completed", "partial"].includes(x.status),
      )
    )
      return no("superseded");
    if (s.finished_at && Date.now() > Date.parse(s.finished_at) + 14 * DAY) return no("too_old");
    if (s.pruned) return no("data_pruned");
    if (!base.available) {
      return no(base.reason, { group: base.group, retry_after_seconds: base.retry_after_seconds });
    }
    return { ...out, available: true };
  }
  /** The newest scan of the project that could be continued apart from momentary reasons. */
  function continuableOf(u, project) {
    const momentary = [
      "not_allowed",
      "project_not_ready",
      "cap_reached",
      "no_connector",
      "no_usable_models",
      "scan_active",
    ];
    for (const s of scans.filter((x) => x.project_id === project.id)) {
      const c = continuationOf(u, s);
      if (c && (c.available || momentary.includes(c.reason))) return c;
    }
    return null;
  }

  const listItem = (s, u) => ({
    id: s.id,
    project_id: s.project_id,
    kind: s.kind,
    trigger: s.trigger,
    requested_by: s.requested_by,
    branch: s.branch,
    commit_sha: s.commit_sha,
    status: s.status,
    phase: s.phase,
    partial_reasons: s.partial_reasons,
    budget: s.budget,
    findings_delta: s.delta ?? null,
    threat_model_unapproved: s.threat_model_unapproved,
    continues_scan_id: s.continues_scan_id,
    continued_by_scan_id: continuedBy(s)?.id ?? null,
    continuation: u ? continuationOf(u, s) : null,
    created_at: s.created_at,
    started_at: s.started_at,
    finished_at: s.finished_at,
  });
  const scanView = (s, u) => {
    const { gaps: _g, delta: _d, timer: _t, pruned: _p, failures: _f, usage_rows: _u, ...rest } = s;
    return {
      ...rest,
      continued_by_scan_id: continuedBy(s)?.id ?? null,
      chain: chainOf(s),
      continuation: u ? continuationOf(u, s) : null,
    };
  };

  // --- findings ---------------------------------------------------------------------------

  const TS_SQL = `export async function findOrders(req, res) {
  const customer = req.query.customer;
  const rows = await db.query(
    "SELECT * FROM orders WHERE customer = '" + customer + "'",
  );
  res.json(rows);
}`;
  const TS_ROUTE = `router.get("/orders", requireSession, findOrders);
router.get("/orders/:id", requireSession, getOrder);`;
  const GO_ADMIN = `func (h *Handler) ExportUsers(w http.ResponseWriter, r *http.Request) {
	// requireAdmin is applied by the router group
	users, err := h.store.AllUsers(r.Context())
	if err != nil {
		http.Error(w, "internal", 500)
		return
	}
	json.NewEncoder(w).Encode(users)
}`;
  const TS_SECRET = `const stripe = new Stripe("sk_live_[REDACTED]", {
  apiVersion: "2024-06-20",
});`;
  const TEST_CODE = `import { test, expect } from "vitest";
import { findOrders } from "../src/orders";

test("quote in customer breaks out of the string", async () => {
  const sql = [];
  await findOrders({ query: { customer: "x' OR '1'='1" } }, { json() {} }, { query: (q) => sql.push(q) });
  expect(sql[0]).toContain("OR '1'='1");
});`;

  const fact = (value, reason) => ({ value, reason });
  const facts = (over = {}) => ({
    reachability: fact("network", "The handler is registered on a public route."),
    attack_complexity: fact("low", "No special conditions are needed."),
    attack_requirements: fact("none", "Works against the default configuration."),
    privileges_required: fact("none", "The route only needs a session; self-registration is open."),
    user_interaction: fact("none", "No victim action is needed."),
    confidentiality: fact("high", "All order rows can be read."),
    integrity: fact("low", "Stacked statements are not enabled by the driver."),
    availability: fact("none", "No effect."),
    subsequent_confidentiality: fact("none", "No other system is reached."),
    subsequent_integrity: fact("none", "No other system is reached."),
    subsequent_availability: fact("none", "No other system is reached."),
    sensitive_data: { value: "sensitive", reason: "Orders contain addresses.", asset_id: null },
    ...over,
  });

  function mkFinding(p, o) {
    const n = (numberSeq.get(p.id) ?? 0) + 1;
    numberSeq.set(p.id, n);
    const f = {
      id: randomUUID(),
      project_id: p.id,
      number: n,
      fingerprint: randomUUID().replaceAll("-", ""),
      agent_class: "injection",
      cwe: "CWE-89",
      cwe_class: "sql_injection",
      title: "Finding",
      file_path: "src/orders.ts",
      submodule_path: null,
      symbol: null,
      start_line: 3,
      end_line: 5,
      entry_points: [],
      state: "new",
      is_regression: false,
      outcome: "exploitable",
      needs_review_reason: null,
      needs_review_note: null,
      level: "critic",
      severity: "high",
      computed_severity: "high",
      severity_rule_version: 1,
      severity_source: "rule",
      severity_estimate: null,
      counted: true,
      active_override: null,
      pending_override: null,
      facts: facts(),
      cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
      cvss_score: 8.7,
      exploit_path: null,
      description: null,
      impact: null,
      fix_proposal: null,
      report_language: "en",
      accepted_risk_reason: null,
      review_date: null,
      false_positive_reason: null,
      assignee: null,
      changed_since_decision: false,
      evidence: [],
      controls: [],
      test: null,
      first_seen_scan_id: p.firstScan,
      last_seen_scan_id: p.lastScan,
      last_verified_scan_id: p.lastScan,
      threat_model_unapproved: false,
      state_changed_by: null,
      state_changed_at: ago(3),
      created_at: ago(9),
      updated_at: ago(2),
      ...o,
    };
    findings.push(f);
    events.set(f.id, [
      {
        id: ++eventSeq,
        kind: "created",
        scan_id: f.first_seen_scan_id,
        actor_kind: "system",
        actor: null,
        data: {},
        occurred_at: f.created_at,
      },
    ]);
    comments.set(f.id, []);
    return f;
  }

  const ev = (f, kind, actor, data = {}) => {
    const e = {
      id: ++eventSeq,
      kind,
      scan_id: null,
      actor_kind: actor ? "user" : "system",
      actor: actor ? ref(actor.id) : null,
      data,
      occurred_at: now(),
    };
    events.get(f.id).push(e);
    return e;
  };

  const evidence = (file, start, code, role, commit, note = null) => ({
    id: randomUUID(),
    role,
    file_path: file,
    start_line: start,
    end_line: start + code.split("\n").length - 1,
    commit_sha: commit,
    excerpt: code,
    note,
    position: 0,
  });

  function seed() {
    const [p0, p1] = projects;
    if (!p0) return;
    const alice = byName("alice");
    const dave = byName("dave");
    p0.firstScan = null;

    // project 1: history of scans
    const sPartial = mkScan(p0, {
      created_at: ago(2),
      status: "partial",
      partial_reasons: ["budget_exhausted", "tasks_failed"],
      budget: budget(19.2, 0.8),
      phases: phaseList("report", "partial", 180),
      requested_by: ref(alice?.id),
      gaps: true,
      threat_model_unapproved: true,
      submodules: [
        {
          path: "vendor/payments-sdk",
          url_host: "github.com",
          repo: "acme/payments-sdk",
          commit_sha: "9f3c2a1",
          status: "not_fetched",
        },
        {
          path: "third_party/forks/lib",
          url_host: "gitlab.example.test",
          repo: null,
          commit_sha: "b71d0e4",
          status: "other_host",
        },
        {
          path: "docs/theme",
          url_host: "github.com",
          repo: "acme/docs-theme",
          commit_sha: "01ab34c",
          status: "fetched",
        },
      ],
      summary: {
        new: 3,
        fixed: 1,
        regressions: 1,
        protected: 1,
        needs_review: 1,
        open: 9,
        by_severity: { critical: 1, high: 3, medium: 3, low: 1, info: 1 },
      },
      delta: { new: 3, fixed: 1, regressions: 1, open: 9 },
      finished_at: ago(1.9),
    });
    const sDone = mkScan(p0, {
      created_at: ago(5),
      status: "completed",
      budget: budget(8.1),
      requested_by: null,
      trigger: "schedule",
      summary: {
        new: 4,
        fixed: 0,
        regressions: 0,
        protected: 1,
        needs_review: 1,
        open: 7,
        by_severity: { critical: 1, high: 2, medium: 3, low: 1 },
        library_mode: false,
      },
      delta: { new: 4, fixed: 0, regressions: 0, open: 7 },
      finished_at: ago(4.9),
    });
    mkScan(p0, {
      created_at: ago(7),
      status: "failed",
      phase: "source",
      phases: phaseList("source", "stop", 60 * 24 * 7),
      error_code: "repository_not_accessible",
      error: "git ls-remote exited with status 128",
      budget: budget(0),
      requested_by: ref(alice?.id),
      delta: null,
      finished_at: ago(6.99),
    });
    mkScan(p0, {
      created_at: ago(10),
      status: "completed",
      budget: budget(5.7),
      trigger: "schedule",
      summary: {
        new: 6,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 0,
        open: 6,
        by_severity: { high: 2, medium: 3, low: 1 },
      },
      delta: { new: 6, fixed: 0, regressions: 0, open: 6 },
      finished_at: ago(9.9),
    });
    mkScan(p0, {
      created_at: ago(12),
      status: "cancelled",
      phase: "hunt",
      phases: phaseList("hunt", "stop", 60 * 24 * 12),
      budget: budget(1.2),
      requested_by: ref(dave?.id),
      cancel_requested_at: ago(11.99),
      cancel_requested_by: ref(dave?.id),
      finished_at: ago(11.98),
    });

    const toolsOnlyPhases = () =>
      phaseList("cleanup", "all", 12).map((x) =>
        SKIPPED_IN_TOOLS_ONLY.includes(x.phase)
          ? { ...x, status: "skipped", detail: { reason: "tools_only" } }
          : x,
      );
    const toolsOnlySummary = (o = {}) => ({
      new: 2,
      fixed: 0,
      regressions: 0,
      protected: 0,
      needs_review: 0,
      open: 11,
      by_severity: { critical: 1, high: 2, medium: 4, low: 3, info: 1 },
      unverified_new: 5,
      unverified_open: 9,
      unverified_dismissed: 1,
      tools_only: {
        tools: {
          semgrep: "done",
          gitleaks: "done",
          trivy: "done",
          gosec: "failed",
          osv_scanner: "done",
        },
        hits: 31,
        unverified_created: 3,
        counted_created: 2,
        seen_existing: 21,
        fixed_not_reopened: 1,
        reused_verdicts: 2,
        known_rejected: 4,
        hits_without_class: 0,
        over_cap: 0,
        not_looked_for: ["authz", "business_logic"],
        statement:
          "Tools-only scan: the static analysers' reports were stored as unverified findings without any model verification.",
      },
      ...o,
    });

    // project 1: a finished quick scan and a partial one whose model connector was unreachable
    const quickPhases = (partial) =>
      phaseList("cleanup", "all", 30).map((x) =>
        ["prepare", "mapping", "isotest"].includes(x.phase)
          ? { ...x, status: "skipped", detail: { reason: "quick" } }
          : x.phase === "plan"
            ? {
                ...x,
                detail: { quick: true, hits: partial ? 9 : 14, critic_tasks: partial ? 6 : 9 },
              }
            : x,
      );
    const quickSummary = (o = {}) => ({
      new: 2,
      fixed: 0,
      regressions: 0,
      protected: 0,
      needs_review: 0,
      open: 9,
      by_severity: { high: 1, medium: 1, low: 0 },
      quick: {
        tools: {
          semgrep: "done",
          gitleaks: "done",
          trivy: "done",
          gosec: "skipped",
          osv_scanner: "done",
        },
        hits: 14,
        candidates: 9,
        merged_hits: 4,
        hits_without_class: 1,
        over_cap: 0,
        not_looked_for: ["authz", "business_logic"],
        statement:
          "Only what the static analysers reported was verified; authorisation and business-logic flaws were not looked for.",
      },
      ...o,
    });
    const sQuick = mkScan(p0, {
      kind: "quick",
      created_at: ago(1),
      status: "completed",
      budget: budget(0.9),
      requested_by: ref(alice?.id),
      phases: quickPhases(false),
      estimate: null,
      threat_model_unapproved: true,
      summary: quickSummary(),
      delta: { new: 2, fixed: 0, regressions: 0, open: 9 },
      finished_at: ago(0.98),
    });
    mkScan(p0, {
      kind: "quick",
      created_at: ago(3),
      status: "partial",
      partial_reasons: ["llm_unreachable"],
      budget: budget(0.3),
      trigger: "schedule",
      phases: quickPhases(true),
      estimate: null,
      summary: quickSummary({
        needs_review: 4,
        llm_unreachable_connectors: [randomUUID()],
        quick: {
          ...quickSummary().quick,
          over_cap: 12,
          tools: { ...quickSummary().quick.tools, trivy: "failed" },
        },
      }),
      delta: { new: 0, fixed: 0, regressions: 0, open: 7 },
      finished_at: ago(2.98),
    });
    // project 1: a finished scan during which a model was taken out of rotation and a backup took
    // over (ADR 0049, § 34.17): the switches as the server sends them, and the usage by role.
    const sw = (at, agent_group, kind, f) => ({
      at,
      agent_group,
      kind,
      from_model_id: null,
      from_model_name: null,
      from_role: null,
      to_model_id: null,
      to_model_name: null,
      to_role: null,
      error_class: null,
      http_status: null,
      cause: null,
      out_until: null,
      ...f,
    });
    mkScan(p0, {
      branch: "release/3.1-failover",
      created_at: ago(0.4),
      started_at: ago(0.4),
      finished_at: ago(0.3),
      status: "completed",
      budget: budget(4.8),
      phases: phaseList("cleanup", "all", 140),
      requested_by: ref(alice?.id),
      llm_wait: null,
      model_switches: [
        sw(ago(0.37), "hunters", "switched", {
          from_model_id: randomUUID(),
          from_model_name: "claude-sonnet-4",
          from_role: "primary",
          to_model_id: randomUUID(),
          to_model_name: "gpt-4.1",
          to_role: "backup_1",
          error_class: "insufficient_credit",
          http_status: 402,
          cause: "connector",
        }),
        sw(ago(0.33), "critic", "switched", {
          from_model_id: randomUUID(),
          from_model_name: "claude-sonnet-4",
          from_role: "primary",
          to_model_id: randomUUID(),
          to_model_name: "gpt-4.1",
          to_role: "backup_1",
          error_class: "timeout",
          cause: "model",
          out_until: ago(0.32),
        }),
        sw(ago(0.31), "hunters", "restored", {
          from_model_name: "gpt-4.1",
          from_role: "backup_1",
          to_model_name: "claude-sonnet-4",
          to_role: "primary",
        }),
        sw(ago(0.305), "decision", "decision_fixed_rule", {}),
      ],
      usage_rows: [
        ["hunters", "claude-sonnet-4", "primary", 164, 61, 6, 0.4],
        ["hunters", "gpt-4.1", "backup_1", 97, 38, 0, 0.2],
        ["critic", "claude-sonnet-4", "primary", 41, 22, 1, 0.12],
        ["critic", "gpt-4.1", "backup_1", 18, 9, 0, 0.06],
        ["mapping", "claude-sonnet-4", "primary", 6, 3, 0, 0.08],
        ["planner", "gpt-4.1-mini", "primary", 14, 7, 0, 0.04],
        ["reporter", "claude-haiku-4.5", "primary", 9, 4, 0, 0.03],
      ],
    });
    // project 1: the model provider ran out of credit during the night (ADR 0047): the scan ended
    // partial with `llm_refused`, nothing was verified after that, and it can be continued
    const spareConnectorId = randomUUID();
    const refusedScan = mkScan(p0, {
      branch: "release/3.0",
      created_at: ago(0.9),
      started_at: ago(0.9),
      finished_at: ago(0.62),
      status: "partial",
      partial_reasons: ["llm_refused"],
      budget: budget(2.1, 0.2),
      phases: phaseList("report", "partial", 1300),
      requested_by: ref(alice?.id),
      gaps: true,
      llm_wait: null,
      model_switches: [
        sw(ago(0.64), "hunters", "group_exhausted", {
          from_model_id: randomUUID(),
          from_model_name: "openai/gpt-5",
          from_role: "primary",
          error_class: "insufficient_credit",
          http_status: 402,
          cause: "connector",
        }),
      ],
      llm_refusals: [
        {
          connector_id: spareConnectorId,
          model_id: null,
          model_name: null,
          error_class: "insufficient_credit",
        },
        {
          connector_id: spareConnectorId,
          model_id: randomUUID(),
          model_name: "anthropic/claude-haiku-4",
          error_class: "model_not_found",
        },
      ],
      failures: [
        {
          agent_group: "hunters",
          model_name: "openai/gpt-5",
          error_class: "insufficient_credit",
          http_status: 402,
          calls: 5214,
          last_at: ago(0.62),
          message:
            "Insufficient credits. This account never purchased credits. Make sure your key is on the correct account or org, and if so, purchase more at https://openrouter.ai/settings/credits",
        },
        {
          agent_group: "critic",
          model_name: "openai/gpt-5",
          error_class: "insufficient_credit",
          http_status: 402,
          calls: 38,
          last_at: ago(0.63),
          message:
            "Insufficient credits. This account never purchased credits. Make sure your key is on the correct account or org, and if so, purchase more at https://openrouter.ai/settings/credits",
        },
        {
          agent_group: "planner",
          model_name: "anthropic/claude-haiku-4",
          error_class: "model_not_found",
          http_status: 404,
          calls: 3,
          last_at: ago(0.85),
          message: "No endpoints found for anthropic/claude-haiku-4.",
        },
        {
          agent_group: "first_pass",
          model_name: "openai/gpt-5",
          error_class: "rate_limited",
          http_status: 429,
          calls: 12,
          last_at: ago(0.8),
          message: "Rate limit exceeded: too many requests per minute.",
        },
        {
          agent_group: "hunters",
          model_name: "openai/gpt-5",
          error_class: null,
          http_status: null,
          calls: 6,
          last_at: ago(0.88),
          message: null,
        },
      ],
      summary: {
        new: 1,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 14,
        open: 3,
        by_severity: { medium: 1 },
      },
      delta: { new: 1, fixed: 0, regressions: 0, open: 3 },
    });
    void refusedScan;
    // project 1: a tools-only scan (ADR 0042): no model was called, nothing was verified
    mkScan(p0, {
      kind: "tools_only",
      created_at: ago(0.5),
      status: "completed",
      budget: budget(0, 0, 0),
      requested_by: ref(alice?.id),
      phases: toolsOnlyPhases(),
      estimate: null,
      summary: toolsOnlySummary(),
      delta: { new: 5, fixed: 0, regressions: 0, open: 11 },
      finished_at: ago(0.49),
    });
    // ADR 0045: the system starts a tools-only scan as soon as a project is ready
    mkScan(p0, {
      kind: "tools_only",
      trigger: "auto",
      created_at: ago(30),
      status: "completed",
      budget: budget(0, 0, 0),
      requested_by: null,
      phases: toolsOnlyPhases(),
      estimate: null,
      summary: toolsOnlySummary(),
      delta: { new: 4, fixed: 0, regressions: 0, open: 4 },
      finished_at: ago(29.99),
    });
    p0.firstScan = sDone.id;
    p0.lastScan = sPartial.id;

    // project 1: findings
    const commit = sPartial.commit_sha;
    mkFinding(p0, {
      title: "SQL injection in order search",
      severity: "critical",
      computed_severity: "critical",
      level: "isolated_test",
      file_path: "src/orders.ts",
      symbol: "findOrders",
      cvss_score: 9.3,
      description:
        "The customer query parameter is concatenated into an SQL string, so a quote ends the string literal and the rest of the input becomes SQL.",
      impact:
        "An unauthenticated attacker can read every row of the orders table, including delivery addresses.",
      fix_proposal:
        "Use a parameterised query: db.query('SELECT * FROM orders WHERE customer = $1', [customer]).",
      entry_points: ["GET /orders"],
      exploit_path: {
        entry_point: "GET /orders?customer=...",
        steps: [
          {
            file: "src/routes.ts",
            line: 1,
            note: "The route hands the request to findOrders after a session check only.",
          },
          {
            file: "src/orders.ts",
            line: 2,
            note: "The query parameter is read without validation.",
          },
        ],
        sink: {
          file: "src/orders.ts",
          line: 5,
          note: "The value is concatenated into the SQL string.",
        },
        attacker_control: "full",
        path_broken_at: null,
      },
      evidence: [
        evidence("src/routes.ts", 1, TS_ROUTE, "step", commit),
        evidence("src/orders.ts", 1, TS_SQL, "sink", commit),
      ],
      test: { framework: "vitest", last_result: "demonstrated", runs: 2 },
      assignee: ref(alice?.id),
    });
    const f2 = mkFinding(p0, {
      title: "Broken access control on user export",
      agent_class: "authz",
      cwe: "CWE-862",
      cwe_class: "missing_authorization",
      severity: "high",
      computed_severity: "high",
      file_path: "internal/users/export.go",
      symbol: "ExportUsers",
      start_line: 1,
      end_line: 9,
      state: "confirmed",
      description: "Any signed-in user can download the full user list.",
      impact: "Personal data of all users leaks to every account.",
      fix_proposal: "Check the admin role in the handler instead of relying on the router group.",
      is_regression: true,
      exploit_path: {
        entry_point: "GET /admin/users/export",
        steps: [
          {
            file: "internal/users/export.go",
            line: 2,
            note: "The comment says the router applies requireAdmin, but the route was moved out of that group.",
          },
        ],
        sink: {
          file: "internal/users/export.go",
          line: 3,
          note: "All users are loaded and returned.",
        },
        attacker_control: "none",
        path_broken_at: null,
      },
      evidence: [evidence("internal/users/export.go", 1, GO_ADMIN, "sink", commit)],
      assignee: ref(dave?.id),
    });
    ev(f2, "regression", null, { reason: "Found again after it was fixed in an earlier scan." });
    ev(f2, "state_changed", alice, { from: "new", to: "confirmed" });
    mkFinding(p0, {
      title: "Hard-coded payment provider key",
      agent_class: "secrets_crypto",
      cwe: "CWE-798",
      cwe_class: "hardcoded_credentials",
      severity: "high",
      computed_severity: "high",
      file_path: "src/billing/stripe.ts",
      start_line: 1,
      end_line: 3,
      state: "confirmed",
      level: "code_only",
      description: "A live API key is committed in the source. The value is redacted here.",
      impact: "Anyone with read access to the repository can charge and refund payments.",
      fix_proposal: "Revoke the key, load it from the environment and add a secret scanning hook.",
      evidence: [evidence("src/billing/stripe.ts", 1, TS_SECRET, "source", commit)],
    });
    mkFinding(p0, {
      title: "Admin API reachable without authentication",
      agent_class: "authz",
      cwe: "CWE-306",
      severity: "medium",
      computed_severity: "critical",
      outcome: "protected",
      file_path: "src/admin/router.ts",
      start_line: 10,
      end_line: 22,
      description: "The admin router exposes a user management route.",
      impact: "Would allow account takeover if the middleware were missing.",
      controls: [
        {
          id: randomUUID(),
          kind: "authentication",
          file_path: "src/middleware/session.ts",
          symbol: "requireSession",
          description:
            "The gateway rejects requests without a valid session before they reach the admin router.",
          status: "present",
        },
        {
          id: randomUUID(),
          kind: "network",
          file_path: "deploy/ingress.yaml",
          symbol: null,
          description: "The admin path is only routed on the internal ingress.",
          status: "present",
        },
      ],
      exploit_path: {
        entry_point: "POST /admin/users",
        steps: [],
        sink: null,
        attacker_control: "full",
        path_broken_at: {
          file: "src/middleware/session.ts",
          line: 31,
          why: "Unauthenticated requests are answered with 401 before the router.",
        },
      },
    });
    mkFinding(p0, {
      title: "Possible server-side request forgery in webhook test",
      agent_class: "injection",
      cwe: "CWE-918",
      severity: "medium",
      computed_severity: "medium",
      outcome: "needs_review",
      needs_review_reason: "critic_undecided",
      needs_review_note:
        "The URL allow-list is built from a database value the scanner could not see.",
      level: "code_only",
      file_path: "src/webhooks/test.ts",
      start_line: 12,
      end_line: 20,
      description: "The webhook test endpoint fetches a user-supplied URL.",
    });
    const f6 = mkFinding(p0, {
      title: "Session cookie without Secure attribute",
      agent_class: "configuration",
      cwe: "CWE-614",
      severity: "high",
      computed_severity: "medium",
      file_path: "src/session.ts",
      start_line: 40,
      end_line: 44,
      description: "The session cookie is set without the Secure flag.",
      impact: "The cookie can be sent over plain HTTP.",
    });
    const ov = {
      id: randomUUID(),
      finding_id: f6.id,
      proposed_severity: "low",
      reason:
        "The service only listens behind the TLS-terminating proxy; plain HTTP is never reachable.",
      requested_by: ref(alice?.id),
      status: "pending",
      decided_by: null,
      decided_at: null,
      decision_note: null,
      created_at: ago(1),
    };
    overrides.push(ov);
    f6.pending_override = ov;
    ev(f6, "override_proposed", alice, { severity: "low", reason: ov.reason });
    const f7 = mkFinding(p0, {
      title: "Verbose error pages expose stack traces",
      agent_class: "configuration",
      cwe: "CWE-209",
      severity: "low",
      computed_severity: "medium",
      file_path: "src/errors.ts",
      start_line: 5,
      end_line: 9,
      description: "Unhandled errors render the stack trace to the client.",
    });
    f7.active_override = {
      id: randomUUID(),
      finding_id: f7.id,
      proposed_severity: "low",
      reason: "Stack traces contain no secrets in this deployment.",
      requested_by: ref(alice?.id),
      status: "approved",
      decided_by: ref(ctx.users().find((u) => u.role === "admin")?.id),
      decided_at: ago(2),
      decision_note: "Agreed.",
      created_at: ago(3),
    };
    mkFinding(p0, {
      title: "Dev-only debug route",
      agent_class: "configuration",
      cwe: "CWE-489",
      severity: "low",
      computed_severity: "low",
      state: "false_positive",
      state_changed_by: ref(alice?.id),
      false_positive_reason: "The route is compiled out of production builds (see build tags).",
      file_path: "src/debug.ts",
      start_line: 1,
      end_line: 4,
    });
    mkFinding(p0, {
      title: "Outdated TLS minimum version",
      agent_class: "configuration",
      cwe: "CWE-326",
      severity: "medium",
      computed_severity: "medium",
      state: "accepted_risk",
      accepted_risk_reason: "Required by a legacy partner; scheduled for retirement.",
      review_date: new Date(Date.now() + 20 * 86400000).toISOString().slice(0, 10),
      file_path: "deploy/nginx.conf",
      start_line: 22,
      end_line: 22,
    });
    mkFinding(p0, {
      title: "Open redirect after login",
      agent_class: "injection",
      cwe: "CWE-601",
      severity: "medium",
      computed_severity: "medium",
      state: "fixed",
      file_path: "src/auth/login.ts",
      start_line: 55,
      end_line: 60,
    });
    mkFinding(p0, {
      title: "Prototype pollution in vendored payments SDK",
      agent_class: "injection",
      cwe: "CWE-1321",
      severity: "high",
      computed_severity: "high",
      submodule_path: "docs/theme",
      file_path: "lib/merge.js",
      start_line: 8,
      end_line: 14,
      level: "critic",
      description: "The deep merge helper copies the __proto__ key.",
    });
    mkFinding(p0, {
      title: "Known vulnerable dependency: lodash 4.17.15",
      agent_class: "dependencies",
      cwe: "CWE-1321",
      severity: "low",
      computed_severity: "low",
      file_path: "package-lock.json",
      start_line: null,
      end_line: null,
      changed_since_decision: true,
      level: "code_only",
      description:
        "The lockfile pins a lodash version with a published prototype pollution advisory.",
    });
    mkFinding(p0, {
      title: "Missing rate limit on password reset",
      agent_class: "business_logic",
      cwe: "CWE-307",
      severity: "info",
      computed_severity: "info",
      file_path: "src/auth/reset.ts",
      start_line: 3,
      end_line: 30,
      level: "code_only",
    });
    // unverified findings (ADR 0043): reported by the analysers, no model has seen them
    const unverified = (o) =>
      mkFinding(p0, {
        outcome: "unverified",
        level: "code_only",
        severity_source: "tool",
        counted: false,
        facts: null,
        cvss_vector: null,
        cvss_score: null,
        ...o,
      });
    unverified({
      title: "Use of eval with a non-literal argument",
      agent_class: "injection",
      cwe: "CWE-95",
      cwe_class: "code_injection",
      severity: "high",
      computed_severity: "high",
      file_path: "src/reports/builder.ts",
      start_line: 41,
      end_line: 41,
      severity_estimate: {
        tool: "semgrep",
        rule_id: "javascript.lang.security.audit.eval-detected",
        label: "ERROR",
        cvss_score: null,
      },
    });
    unverified({
      title: "Weak random number generator used for a token",
      agent_class: "secrets_crypto",
      cwe: "CWE-338",
      cwe_class: "weak_randomness",
      severity: "medium",
      computed_severity: "medium",
      file_path: "internal/session/token.go",
      start_line: 18,
      end_line: 18,
      severity_estimate: { tool: "gosec", rule_id: "G404", label: "MEDIUM", cvss_score: null },
    });
    unverified({
      title: "Cookie set without the HttpOnly flag",
      agent_class: "configuration",
      cwe: "CWE-1004",
      cwe_class: "insecure_cookie",
      severity: "low",
      computed_severity: "low",
      file_path: "src/auth/session.ts",
      start_line: 12,
      end_line: 14,
      severity_estimate: {
        tool: "semgrep",
        rule_id: "javascript.express.security.audit.express-cookie-settings",
        label: "WARNING",
        cvss_score: null,
      },
    });
    // secrets and vulnerable dependencies always count, and say they are not model-verified
    unverified({
      title: "Hard-coded cloud access key",
      agent_class: "secrets_crypto",
      cwe: "CWE-798",
      cwe_class: "hardcoded_secret",
      severity: "high",
      computed_severity: "high",
      counted: true,
      file_path: "deploy/ci.env.example",
      start_line: 3,
      end_line: 3,
      severity_estimate: {
        tool: "gitleaks",
        rule_id: "aws-access-token",
        label: null,
        cvss_score: null,
      },
    });
    unverified({
      title: "Vulnerable dependency: minimist 1.2.5 (prototype pollution)",
      agent_class: "dependencies",
      cwe: "CWE-1321",
      cwe_class: "vulnerable_dependency",
      severity: "critical",
      computed_severity: "critical",
      counted: true,
      file_path: "package-lock.json",
      start_line: null,
      end_line: null,
      severity_estimate: {
        tool: "trivy",
        rule_id: "CVE-2021-44906",
        label: "CRITICAL",
        cvss_score: 9.8,
      },
    });
    unverified({
      title: "Possible SQL injection in report builder",
      agent_class: "injection",
      cwe: "CWE-89",
      cwe_class: "sql_injection",
      severity: "medium",
      computed_severity: "medium",
      state: "false_positive",
      state_changed_by: null,
      false_positive_reason:
        "The Critic traced the query: the value is an integer constant, not user input.",
      file_path: "src/reports/query.ts",
      start_line: 9,
      end_line: 9,
      severity_estimate: {
        tool: "semgrep",
        rule_id: "javascript.lang.security.audit.sqli.node-postgres-sqli",
        label: "ERROR",
        cvss_score: null,
      },
    });
    const f1 = findings.find((f) => f.number === 1);
    tests.set(f1.id, {
      test: {
        id: randomUUID(),
        framework: "vitest",
        file_path: "tests/orders.injection.test.ts",
        code: TEST_CODE,
        target_package: null,
        created_scan_id: sDone.id,
        review: null,
        created_at: ago(4.9),
      },
      runs: [
        {
          id: randomUUID(),
          scan_id: sDone.id,
          purpose: "confirm",
          result: "demonstrated",
          exit_code: 0,
          output_tail: "1 passed (1)\n",
          duration_ms: 1840,
          created_at: ago(4.9),
        },
        {
          id: randomUUID(),
          scan_id: sPartial.id,
          purpose: "confirm",
          result: "demonstrated",
          exit_code: 0,
          output_tail: "1 passed (1)\n",
          duration_ms: 1760,
          created_at: ago(1.9),
        },
      ],
    });
    ev(f1, "level_changed", null, { from: "critic", to: "isolated_test" });
    comments.get(f1.id).push({
      id: randomUUID(),
      finding_id: f1.id,
      author: ref(alice?.id),
      body: "Reproduced locally with the test. Fix is going into the next release.",
      created_at: ago(1),
      edited_at: null,
    });

    // candidates and hits of the partial scan
    const cand = (o) =>
      candidates.push({
        id: randomUUID(),
        scan_id: sPartial.id,
        agent_class: "injection",
        cwe: "CWE-79",
        title: "Candidate",
        file_path: "src/views/profile.ts",
        symbol: null,
        start_line: 10,
        end_line: 12,
        claim: "",
        status: "rejected",
        finding_id: null,
        created_at: ago(1.95),
        ...o,
      });
    cand({
      title: "Reflected XSS in profile page",
      claim: "The name is rendered without escaping.",
      status: "rejected",
    });
    cand({
      title: "Command injection in export job",
      agent_class: "injection",
      cwe: "CWE-78",
      file_path: "src/jobs/export.ts",
      claim: "The file name reaches a shell command.",
      status: "unverified_budget",
    });
    cand({
      title: "Insecure direct object reference on invoices",
      agent_class: "authz",
      cwe: "CWE-639",
      file_path: "src/invoices.ts",
      claim: "The invoice id is not checked against the owner.",
      status: "unverified_budget",
    });
    cand({
      title: "Weak password hashing",
      agent_class: "secrets_crypto",
      cwe: "CWE-916",
      file_path: "src/auth/hash.ts",
      claim: "MD5 is used for password hashes.",
      status: "unverified_time",
    });
    const hit = (i, o) =>
      hits.push({
        id: i,
        scan_id: sPartial.id,
        tool: "semgrep",
        rule_id: "css.ts.express.open-redirect",
        file_path: "src/auth/login.ts",
        start_line: 55,
        end_line: 55,
        tool_severity: "WARNING",
        message: "Redirect target comes from the request.",
        cwe: ["CWE-601"],
        package: null,
        package_version: null,
        advisory_id: null,
        disposition: "used_in_candidate",
        ...o,
      });
    hit(1, {});
    hit(2, {
      tool: "gitleaks",
      rule_id: "generic-api-key",
      file_path: "src/billing/stripe.ts",
      start_line: 1,
      message: "Possible API key (value redacted).",
      disposition: "used_in_candidate",
    });
    hit(3, {
      tool: "trivy",
      rule_id: "CVE-2021-23337",
      file_path: "package-lock.json",
      start_line: null,
      end_line: null,
      message: "lodash: command injection in template.",
      package: "lodash",
      package_version: "4.17.15",
      advisory_id: "GHSA-35jh-r3h4-6jhm",
      disposition: "not_reviewed",
    });
    hit(4, {
      rule_id: "css.go.http.cors-wildcard",
      file_path: "internal/server/cors.go",
      start_line: 18,
      message: "CORS allows every origin.",
      disposition: "not_reviewed",
    });
    hit(5, {
      rule_id: "css.ts.crypto.md5",
      file_path: "src/auth/hash.ts",
      start_line: 7,
      message: "MD5 is not suitable for passwords.",
      disposition: "dismissed_by_hunter",
    });

    const qhit = (i, o) =>
      hits.push({
        id: i,
        scan_id: sQuick.id,
        tool: "semgrep",
        rule_id: "css.ts.express.open-redirect",
        file_path: "src/auth/login.ts",
        start_line: 55,
        end_line: 55,
        tool_severity: "WARNING",
        message: "Redirect target comes from the request.",
        cwe: ["CWE-601"],
        package: null,
        package_version: null,
        advisory_id: null,
        disposition: "used_in_candidate",
        ...o,
      });
    qhit(101, {});
    qhit(102, {
      tool: "osv_scanner",
      rule_id: "GHSA-35jh-r3h4-6jhm",
      file_path: "package-lock.json",
      start_line: null,
      end_line: null,
      message: "lodash: command injection in template.",
      package: "lodash",
      package_version: "4.17.15",
      advisory_id: "GHSA-35jh-r3h4-6jhm",
      tool_severity: "HIGH",
    });
    qhit(103, {
      tool: "gosec",
      rule_id: "G304",
      file_path: "internal/users/export.go",
      start_line: 42,
      message: "Potential file inclusion via variable.",
      cwe: ["CWE-22"],
      tool_severity: "MEDIUM",
    });
    qhit(104, {
      rule_id: "css.ts.misc.todo-security",
      file_path: "src/util/misc.ts",
      start_line: 3,
      message: "A rule without a class.",
      cwe: [],
      disposition: "not_reviewed",
    });

    // project 2: a running scan
    if (p1) {
      p1.firstScan = null;
      mkScan(p1, {
        created_at: ago(0.01),
        started_at: ago(0.008),
        status: "running",
        phase: "hunt",
        finished_at: null,
        budget: budget(3.2, 1.1, 10 * USD),
        phases: phaseList("hunt", "running", 12),
        requested_by: ref(alice?.id),
        estimate: { cost_micros: 6_400_000, units: 230, tasks: 510, tiers_fit: ["full"] },
        summary: null,
        delta: null,
      });
      mkScan(p1, {
        created_at: ago(4),
        status: "completed",
        budget: budget(4.4, 0, 10 * USD),
        summary: {
          new: 2,
          fixed: 0,
          regressions: 0,
          protected: 0,
          needs_review: 0,
          open: 2,
          by_severity: { medium: 1, low: 1 },
          library_mode: true,
        },
        delta: { new: 2, fixed: 0, regressions: 0, open: 2 },
        finished_at: ago(3.9),
      });
      p1.lastScan = scans.find((s) => s.project_id === p1.id).id;
      p1.firstScan = p1.lastScan;
      mkFinding(p1, {
        title: "Missing CSRF token on cart update",
        agent_class: "authz",
        cwe: "CWE-352",
        severity: "medium",
        computed_severity: "medium",
        file_path: "app/cart/route.ts",
        start_line: 14,
        end_line: 22,
        level: "critic",
      });
      mkFinding(p1, {
        title: "Debug logging of card BIN",
        agent_class: "configuration",
        cwe: "CWE-532",
        severity: "low",
        computed_severity: "low",
        file_path: "lib/log.ts",
        start_line: 6,
        end_line: 8,
        level: "code_only",
      });
    }
  }

  // --- views ---------------------------------------------------------------------------------

  const listFinding = (f) => ({
    id: f.id,
    number: f.number,
    title: f.title,
    agent_class: f.agent_class,
    cwe: f.cwe,
    file_path: f.file_path,
    submodule_path: f.submodule_path,
    symbol: f.symbol,
    state: f.state,
    is_regression: f.is_regression,
    outcome: f.outcome,
    needs_review_reason: f.needs_review_reason,
    level: f.level,
    severity: f.severity,
    computed_severity: f.computed_severity,
    severity_source: f.severity_source,
    counted: f.counted,
    override_active: !!f.active_override,
    assignee: f.assignee,
    changed_since_decision: f.changed_since_decision,
    review_date: f.review_date,
    threat_model_unapproved: f.threat_model_unapproved,
    updated_at: f.updated_at,
  });
  const findingView = (f) => {
    const { override_active: _o, ...rest } = f;
    return rest;
  };

  function findFinding(u, p) {
    const f = p.id
      ? findings.find((x) => x.id === p.id)
      : findings.find((x) => x.project_id === p.project_id && x.number === p.number);
    if (!f) throw err(404, "not_found");
    const project = projectFor(u, f.project_id);
    return [f, project];
  }
  function requireResolver(u, project) {
    if (access(u, project) === "reader") throw err(403, "forbidden");
  }
  const touch = (f, project) => {
    f.updated_at = now();
    publishProject("finding.updated", project, {
      project_id: project.id,
      finding_id: f.id,
      changed: ["state"],
    });
  };
  const reasonOf = (p) => {
    const r = String(p.reason ?? "").trim();
    if (!r)
      throw err(400, "validation_failed", { fields: [{ field: "reason", reason: "required" }] });
    return r;
  };

  // --- scan simulation --------------------------------------------------------------------------

  const SKIPPED_IN_QUICK = ["prepare", "mapping", "isotest"];
  function simulate(s, project) {
    const quick = s.kind === "quick";
    const toolsOnly = s.kind === "tools_only";
    const skipped = toolsOnly ? SKIPPED_IN_TOOLS_ONLY : quick ? SKIPPED_IN_QUICK : [];
    let step = 0;
    s.timer = setInterval(() => {
      step += 1;
      const phase = STEPPER[Math.min(step, STEPPER.length) - 1];
      if (s.status === "cancelled" || step > STEPPER.length + 1) {
        clearInterval(s.timer);
        return;
      }
      if (step > STEPPER.length) {
        clearInterval(s.timer);
        s.status = "completed";
        s.phase = "done";
        s.finished_at = now();
        s.phases = s.phases.map((x) => ({
          ...x,
          status: skipped.includes(x.phase) ? "skipped" : "done",
          finished_at: now(),
          detail: null,
        }));
        s.budget = toolsOnly ? budget(0, 0, 0) : budget(quick ? 0.7 : 4.8);
        if (toolsOnly) newUnverified(project, s);
        s.summary = toolsOnly
          ? {
              new: 0,
              fixed: 0,
              regressions: 0,
              protected: 0,
              needs_review: 0,
              open: 8,
              by_severity: { high: 1, medium: 3, low: 3, info: 1 },
              unverified_new: 1,
              unverified_open: 10,
              unverified_dismissed: 0,
              tools_only: {
                tools: {
                  semgrep: "done",
                  gitleaks: "done",
                  trivy: "done",
                  gosec: "skipped",
                  osv_scanner: "done",
                },
                hits: 12,
                unverified_created: 1,
                counted_created: 0,
                seen_existing: 11,
                fixed_not_reopened: 0,
                reused_verdicts: 0,
                known_rejected: 0,
                hits_without_class: 0,
                over_cap: 0,
                not_looked_for: ["authz", "business_logic"],
                statement:
                  "Tools-only scan: the static analysers' reports were stored as unverified findings without any model verification.",
              },
            }
          : quick
            ? {
                new: 1,
                fixed: 0,
                regressions: 0,
                protected: 0,
                needs_review: 0,
                open: 8,
                by_severity: { high: 1 },
                quick: {
                  tools: {
                    semgrep: "done",
                    gitleaks: "done",
                    trivy: "done",
                    gosec: "skipped",
                    osv_scanner: "done",
                  },
                  hits: 6,
                  candidates: 4,
                  merged_hits: 2,
                  hits_without_class: 0,
                  over_cap: 0,
                  not_looked_for: ["authz", "business_logic"],
                  statement:
                    "Only what the static analysers reported was verified; authorisation and business-logic flaws were not looked for.",
                },
              }
            : {
                new: 1,
                fixed: 0,
                regressions: 0,
                protected: 0,
                needs_review: 0,
                open: 8,
                by_severity: { critical: 1, high: 3, medium: 3, low: 1 },
              };
        s.delta = { new: toolsOnly ? 0 : 1, fixed: 0, regressions: 0, open: 8 };
        publishProject("scan.finished", project, {
          project_id: project.id,
          scan_id: s.id,
          status: "completed",
        });
        return;
      }
      s.status = "running";
      s.phase = phase;
      s.phases = STEPPER.map((x, i) => ({
        phase: x,
        status:
          skipped.includes(x) && i < step
            ? "skipped"
            : i < step - 1
              ? "done"
              : i === step - 1
                ? "running"
                : "pending",
        started_at: i <= step - 1 ? now() : null,
        finished_at: i < step - 1 ? now() : null,
        detail: x === "hunt" && i === step - 1 ? { done: 40, total: 120 } : null,
      }));
      s.budget = budget(step * 0.4, 0.5);
      publishProject("scan.updated", project, {
        project_id: project.id,
        scan_id: s.id,
        status: s.status,
        phase,
      });
      publishProject("scan.progress", project, {
        project_id: project.id,
        scan_id: s.id,
        phase,
        done: step,
        total: STEPPER.length,
      });
    }, 600);
  }

  /** A tools-only scan stores one new unverified finding (the mock's stand-in for its hits). */
  function newUnverified(project, s) {
    const f = mkFinding(project, {
      title: "Insecure deserialisation of a session blob",
      agent_class: "injection",
      cwe: "CWE-502",
      cwe_class: "insecure_deserialisation",
      severity: "medium",
      computed_severity: "medium",
      outcome: "unverified",
      level: "code_only",
      severity_source: "tool",
      counted: false,
      file_path: "src/session/store.ts",
      start_line: 27,
      end_line: 27,
      first_seen_scan_id: s.id,
      last_seen_scan_id: s.id,
      severity_estimate: {
        tool: "semgrep",
        rule_id: "javascript.lang.security.audit.unsafe-deserialization",
        label: "WARNING",
        cvss_score: null,
      },
    });
    publishProject("finding.created", project, { project_id: project.id, finding_id: f.id });
  }

  // --- availability (ADR 0043) -------------------------------------------------------------------

  const GROUPS_NEEDED = {
    full: ["mapping", "planner", "hunters", "critic", "reporter"],
    quick: ["critic", "reporter"],
    tools_only: [],
  };
  const secondsToUtcMidnight = () => {
    const d = new Date();
    const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
    return Math.max(1, Math.round((next - d.getTime()) / 1000));
  };

  /** Mirrors the backend order: not_allowed, project_not_ready, cap_reached, models, scan_active. */
  function availabilityOf(u, project, kind) {
    const admin = u.role === "admin";
    const groups = GROUPS_NEEDED[kind];
    const poolKinds = kind === "tools_only" ? ["tools_only"] : ["full", "quick"];
    const used = scans.filter(
      (x) =>
        x.project_id === project.id &&
        x.trigger === "manual" &&
        poolKinds.includes(x.kind) &&
        Date.now() - Date.parse(x.created_at) < 86400000,
    ).length;
    const cap = admin ? null : kind === "tools_only" ? 24 : 4;
    const out = {
      kind,
      available: true,
      reason: null,
      group: null,
      retry_after_seconds: null,
      used_today: used,
      daily_cap: cap,
      needs_model: groups.length > 0,
    };
    const no = (reason, extra = {}) => ({ ...out, available: false, reason, ...extra });
    if (access(u, project) === "reader") return no("not_allowed");
    const view = projectView(u, project);
    if (["token_invalid", "repo_not_visible"].includes(view.repo_access?.state))
      return no("repository_not_accessible");
    if (!view.scan_ready) return no("project_not_ready");
    if (cap !== null && used >= cap)
      return no("cap_reached", { retry_after_seconds: secondsToUtcMidnight() });
    if (groups.length > 0) {
      const state = modelState(project.id, groups);
      if (!state.hasConnector) return no("no_connector");
      if (state.missing) return no("no_usable_models", { group: state.missing });
      if (state.outOfRotation) return no("models_out_of_rotation", { group: state.outOfRotation });
    }
    if (scans.some((x) => x.project_id === project.id && ["queued", "running"].includes(x.status)))
      return no("scan_active");
    return out;
  }

  // --- coverage -----------------------------------------------------------------------------------

  const FILES = {
    "src/orders.ts": [
      ["findOrders", 1, "budget"],
      ["getOrder", 1, null],
    ],
    "src/invoices.ts": [
      ["listInvoices", 1, "budget"],
      ["getInvoice", 1, "budget"],
      ["voidInvoice", 2, "task_failed"],
    ],
    "src/jobs/export.ts": [["runExport", 2, "budget"]],
    "src/auth/hash.ts": [["hashPassword", 1, "time_limit"]],
    "src/auth/login.ts": [["login", 1, null]],
    "src/views/profile.ts": [
      ["renderProfile", 2, "budget"],
      ["renderAvatar", 2, "budget"],
    ],
    "internal/users/export.go": [["ExportUsers", 1, null]],
    "internal/server/cors.go": [["WithCORS", 1, "budget"]],
    "internal/billing/refund.go": [["Refund", 1, "too_large"]],
    "vendor/legacy/merge.js": [["deepMerge", 3, "budget"]],
  };

  function coverageNodes(prefix, gapsOnly) {
    const out = new Map();
    const base = prefix ? `${prefix}/` : "";
    for (const [file, units] of Object.entries(FILES)) {
      if (prefix === file) {
        return units
          .map(([name, tier, reason]) => ({
            path: `${file}#${name}`,
            kind: "unit",
            units: 1,
            units_complete: reason ? 0 : 1,
            gaps: reason ? 1 : 0,
            reasons: reason ? [reason] : [],
            tier,
          }))
          .filter((n) => !gapsOnly || n.gaps > 0);
      }
      if (!file.startsWith(base)) continue;
      const rest = file.slice(base.length);
      const seg = rest.split("/")[0];
      const isFile = !rest.includes("/");
      const path = `${base}${seg}`;
      let n = out.get(path);
      if (!n) {
        n = {
          path,
          kind: isFile ? "file" : "dir",
          units: 0,
          units_complete: 0,
          gaps: 0,
          reasons: [],
          tier: null,
        };
        out.set(path, n);
      }
      for (const [, , reason] of units) {
        n.units += 1;
        if (reason) {
          n.gaps += 1;
          if (!n.reasons.includes(reason)) n.reasons.push(reason);
        } else n.units_complete += 1;
      }
    }
    return [...out.values()]
      .filter((n) => !gapsOnly || n.gaps > 0)
      .sort((a, b) => b.gaps - a.gaps || a.path.localeCompare(b.path));
  }

  // --- methods ----------------------------------------------------------------------------------------

  const scanFor = (u, id) => {
    const s = scans.find((x) => x.id === id);
    if (!s) throw err(404, "not_found");
    projectFor(u, s.project_id);
    return s;
  };

  const methods = {
    "scans.list": ({ u, p }) => {
      projectFor(u, p.project_id);
      const limit = Math.min(100, Math.max(1, Number(p.limit ?? 20)));
      let items = scans.filter((s) => s.project_id === p.project_id);
      if (p.status) items = items.filter((s) => s.status === p.status);
      if (p.before) items = items.filter((s) => Date.parse(s.created_at) < Date.parse(p.before));
      const slice = items.slice(0, limit);
      return {
        items: slice.map((x) => listItem(x, u)),
        next_before: items.length > limit ? (slice.at(-1)?.created_at ?? null) : null,
      };
    },
    "scans.get": ({ u, p }) => scanView(scanFor(u, p.id), u),
    "scans.availability": ({ u, p }) => {
      const project = projectFor(u, p.project_id);
      return {
        project_id: project.id,
        kinds: ["full", "quick", "tools_only"].map((k) => availabilityOf(u, project, k)),
        continuable: continuableOf(u, project),
      };
    },
    "scans.start": ({ u, p }) => {
      const project = projectFor(u, p.project_id);
      requireResolver(u, project);
      const kind = p.kind ?? "full";
      if (!["full", "quick", "tools_only"].includes(kind))
        throw err(400, "validation_failed", { fields: [{ field: "kind", reason: "not_allowed" }] });
      const a = availabilityOf(u, project, kind);
      if (!a.available) {
        if (a.reason === "repository_not_accessible")
          throw err(400, "validation_failed", {
            fields: [{ field: "repository", reason: "repository_not_accessible" }],
          });
        if (a.reason === "project_not_ready")
          throw err(400, "validation_failed", {
            fields: [{ field: "credential_required", reason: "required" }],
          });
        if (a.reason === "cap_reached")
          throw err(429, "too_many_requests", { retry_after_seconds: a.retry_after_seconds });
        if (a.reason === "no_connector" || a.reason === "no_usable_models")
          throw err(400, "validation_failed", { fields: [{ field: "models", reason: a.reason }] });
        if (a.reason === "scan_active") throw err(409, "conflict");
        throw err(403, "forbidden");
      }
      const s = mkScan(project, {
        kind,
        created_at: now(),
        started_at: now(),
        status: "queued",
        phase: "queued",
        phases: [],
        finished_at: null,
        budget: kind === "tools_only" ? budget(0, 0, 0) : budget(0, 0),
        requested_by: ref(u.id),
        summary: null,
        delta: null,
      });
      publishProject("scan.created", project, { project_id: project.id, scan_id: s.id });
      simulate(s, project);
      return scanView(s, u);
    },
    "scans.continue": ({ u, p }) => {
      const earlier = scanFor(u, p.scan_id);
      const project = projectFor(u, earlier.project_id);
      requireResolver(u, project);
      const c = continuationOf(u, earlier);
      if (!c?.available) {
        const r = c?.reason ?? "kind_not_continuable";
        if (r === "cap_reached")
          throw err(429, "too_many_requests", { retry_after_seconds: c.retry_after_seconds });
        if (r === "no_connector" || r === "no_usable_models")
          throw err(400, "validation_failed", { fields: [{ field: "models", reason: r }] });
        if (r === "scan_active") throw err(409, "conflict");
        if (r === "project_not_ready")
          throw err(400, "validation_failed", {
            fields: [{ field: "repository", reason: "credential_required" }],
          });
        throw err(400, "validation_failed", { fields: [{ field: "scan_id", reason: r }] });
      }
      const s = mkScan(project, {
        kind: earlier.kind,
        branch: earlier.branch,
        commit_sha: earlier.commit_sha,
        continues_scan_id: earlier.id,
        chain_root_id: rootOf(earlier).id,
        created_at: now(),
        started_at: now(),
        status: "queued",
        phase: "queued",
        phases: [],
        finished_at: null,
        budget: budget(0, 0),
        requested_by: ref(u.id),
        summary: null,
        delta: null,
      });
      publishProject("scan.created", project, {
        project_id: project.id,
        scan_id: s.id,
        continues_scan_id: earlier.id,
      });
      simulate(s, project);
      return scanView(s, u);
    },
    "scans.cancel": ({ u, p }) => {
      const s = scanFor(u, p.id);
      const project = projectFor(u, s.project_id);
      requireResolver(u, project);
      if (!["queued", "running"].includes(s.status)) throw err(409, "conflict");
      s.cancel_requested_at = now();
      s.cancel_requested_by = ref(u.id);
      s.status = "cancelled";
      s.finished_at = now();
      clearInterval(s.timer);
      publishProject("scan.updated", project, {
        project_id: project.id,
        scan_id: s.id,
        status: s.status,
        phase: s.phase,
      });
      return scanView(s, u);
    },
    "scans.coverage": ({ u, p }) => {
      const s = scanFor(u, p.scan_id);
      const per = Math.min(200, Math.max(1, Number(p.per_page ?? 50)));
      const pg = Math.max(1, Number(p.page ?? 1));
      const all = s.gaps ? coverageNodes(p.path_prefix ?? "", !!p.gaps_only) : [];
      return {
        items: all.slice((pg - 1) * per, pg * per),
        page: pg,
        per_page: per,
        total: all.length,
        submodules: s.submodules.filter((m) => m.status !== "fetched").map((m) => m.path),
        parse_failures: s.gaps ? ["src/legacy/templates.erb.ts", "internal/gen/schema_gen.go"] : [],
      };
    },
    "scans.candidates": ({ u, p }) => {
      const s = scanFor(u, p.scan_id);
      const shown = ["rejected", "unverified_budget", "unverified_time"];
      const wanted = p.statuses?.length ? shown.filter((x) => p.statuses.includes(x)) : shown;
      return page(
        candidates.filter((c) => c.scan_id === s.id && wanted.includes(c.status)),
        p,
      );
    },
    "scans.analyser_hits": ({ u, p }) => {
      const s = scanFor(u, p.scan_id);
      let items = hits.filter((h) => h.scan_id === s.id);
      if (p.tool) items = items.filter((h) => h.tool === p.tool);
      if (p.disposition) items = items.filter((h) => h.disposition === p.disposition);
      return page(
        items.map(({ scan_id: _s, ...h }) => h),
        p,
      );
    },
    "scans.usage": ({ u, p }) => {
      const s = scanFor(u, p.id);
      const spent = s.budget.cost_spent_micros;
      const row = (agent_group, model_name, calls, share, failed = 0, role = "primary") => ({
        agent_group,
        model_name,
        role,
        tasks: Math.max(1, Math.round(calls / 3)),
        calls,
        input_tokens: Math.round(s.budget.tokens_in * share),
        output_tokens: Math.round(s.budget.tokens_out * share),
        cost_micros: Math.round(spent * share),
        failed_calls: failed,
      });
      return {
        scan_id: s.id,
        rows:
          spent === 0
            ? []
            : s.usage_rows
              ? s.usage_rows.map(([g, m, role, calls, tasks, failed, share]) => ({
                  ...row(g, m, calls, share, failed, role),
                  tasks,
                }))
              : [
                  row("mapping", "claude-sonnet-4", 6, 0.08),
                  row("planner", "gpt-4.1-mini", 14, 0.04),
                  row("hunters", "gpt-4.1-mini", 212, 0.55, 3),
                  row("critic", "claude-sonnet-4", 41, 0.3, 1),
                  row("reporter", "claude-sonnet-4", 9, 0.03),
                ],
        budget: s.budget,
        // Failed calls by reason; the provider's message only for administrators (§ 33.7).
        failures: s.failures.map((f) => ({ ...f, message: u.role === "admin" ? f.message : null })),
      };
    },
    "scans.llm_calls": ({ u, p }) => {
      if (u.role !== "admin") throw err(403, "forbidden");
      scanFor(u, p.scan_id);
      const mk = (id, group, model, outcome) => ({
        id,
        task_id: null,
        agent_group: group,
        model_name: model,
        prompt_id: `${group}.v1`,
        prompt_version: "3",
        attempt: 1,
        outcome,
        input_tokens: 1800,
        output_tokens: 240,
        cost_micros: 4200,
        cost_source: "computed",
        temperature_applied: true,
        seed_applied: false,
        latency_ms: 2300,
        has_payload: false,
        error_class: null,
        http_status: null,
        error_message: null,
        created_at: ago(1.95 - id / 10000),
      });
      const failed = (id, cls, status, message) => ({
        ...mk(id, "hunters", "openai/gpt-5", "error"),
        input_tokens: null,
        output_tokens: null,
        cost_micros: 0,
        latency_ms: 96,
        error_class: cls,
        http_status: status,
        error_message: message,
      });
      return {
        items: [
          ...(s.failures.length > 0
            ? [
                failed(
                  6,
                  "insufficient_credit",
                  402,
                  "Insufficient credits. Purchase more at https://openrouter.ai/settings/credits",
                ),
                failed(5, "insufficient_credit", 402, null),
              ]
            : []),
          mk(3, "critic", "claude-sonnet-4", "ok"),
          mk(2, "hunters", "gpt-4.1-mini", "schema_invalid"),
          mk(1, "hunters", "gpt-4.1-mini", "ok"),
        ],
        next_before_id: null,
      };
    },

    "findings.list": ({ u, p }) => {
      projectFor(u, p.project_id);
      let items = findings.filter((f) => f.project_id === p.project_id);
      // ADR 0043: counted findings by default; unverified ones have their own scope.
      const scope = p.scope ?? "counted";
      if (scope === "counted") items = items.filter((f) => f.counted);
      else if (scope === "unverified") items = items.filter((f) => f.outcome === "unverified");
      const inList = (key, val) => (items = items.filter((f) => val.includes(f[key])));
      if (p.states?.length) inList("state", p.states);
      if (p.outcomes?.length) inList("outcome", p.outcomes);
      if (p.severities?.length) inList("severity", p.severities);
      if (p.levels?.length) inList("level", p.levels);
      if (p.classes?.length) inList("agent_class", p.classes);
      if (p.regression) items = items.filter((f) => f.is_regression);
      if (p.assignee_id) items = items.filter((f) => f.assignee?.id === p.assignee_id);
      if (p.changed_since_decision) items = items.filter((f) => f.changed_since_decision);
      if (p.review_due)
        items = items.filter(
          (f) =>
            f.review_date &&
            f.review_date <= new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10),
        );
      if (p.path_prefix) items = items.filter((f) => f.file_path.startsWith(p.path_prefix));
      if (p.q) {
        const q = String(p.q).toLowerCase();
        items = items.filter((f) =>
          `${f.title} ${f.file_path} ${f.description ?? ""}`.toLowerCase().includes(q),
        );
      }
      const sort = p.sort ?? "severity";
      items = [...items].sort((a, b) => {
        if (sort === "newest") return Date.parse(b.created_at) - Date.parse(a.created_at);
        if (sort === "oldest") return Date.parse(a.created_at) - Date.parse(b.created_at);
        if (sort === "path") return a.file_path.localeCompare(b.file_path);
        if (sort === "number") return a.number - b.number;
        return SEV.indexOf(b.severity) - SEV.indexOf(a.severity) || a.number - b.number;
      });
      return page(items.map(listFinding), p);
    },
    "findings.counts": ({ u, p }) => {
      projectFor(u, p.project_id);
      const zero = () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
      const out = {
        project_id: p.project_id,
        open: zero(),
        protected: 0,
        needs_review: 0,
        not_model_verified: 0,
        unverified: zero(),
      };
      const add = (c, sev) => {
        c[sev] += 1;
        c.total += 1;
      };
      for (const f of findings) {
        if (f.project_id !== p.project_id || !["new", "confirmed"].includes(f.state)) continue;
        const unverified = f.outcome === "unverified";
        if (unverified) add(out.unverified, f.severity);
        if (!f.counted) continue;
        if (f.outcome === "protected") out.protected += 1;
        else add(out.open, f.severity);
        if (f.outcome === "needs_review") out.needs_review += 1;
        if (unverified) out.not_model_verified += 1;
      }
      return out;
    },
    "findings.get": ({ u, p }) => {
      const [f] = findFinding(u, p);
      return findingView(f);
    },
    "findings.history": ({ u, p }) => {
      const [f] = findFinding(u, p);
      const limit = Math.min(200, Number(p.limit ?? 50));
      const all = [...(events.get(f.id) ?? [])].reverse();
      return {
        items: all.slice(0, limit),
        next_before_id: all.length > limit ? (all[limit - 1]?.id ?? null) : null,
      };
    },
    "findings.comments.list": ({ u, p }) => {
      const [f] = findFinding(u, p);
      return comments.get(f.id) ?? [];
    },
    "findings.comments.create": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      const body = String(p.body ?? "").trim();
      if (!body)
        throw err(400, "validation_failed", { fields: [{ field: "body", reason: "required" }] });
      const c = {
        id: randomUUID(),
        finding_id: f.id,
        author: ref(u.id),
        body,
        created_at: now(),
        edited_at: null,
      };
      comments.get(f.id).push(c);
      ev(f, "comment", u);
      publishProject("finding.commented", project, { project_id: project.id, finding_id: f.id });
      return c;
    },
    "findings.set_state": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      if (p.state === "fixed")
        throw err(400, "validation_failed", {
          fields: [{ field: "state", reason: "invalid_format" }],
        });
      const open = ["new", "confirmed"].includes(f.state);
      if (p.state === "confirmed") {
        if (f.state !== "new") throw err(409, "conflict");
      } else if (p.state === "new") {
        if (open) throw err(409, "conflict");
        reasonOf(p);
      } else {
        if (!open) throw err(409, "conflict");
        reasonOf(p);
      }
      const from = f.state;
      f.state = p.state;
      f.state_changed_by = ref(u.id);
      f.state_changed_at = now();
      f.false_positive_reason = p.state === "false_positive" ? String(p.reason).trim() : null;
      f.accepted_risk_reason = p.state === "accepted_risk" ? String(p.reason).trim() : null;
      f.review_date = p.state === "accepted_risk" ? (p.review_date ?? null) : null;
      ev(f, p.state === "new" ? "reopened" : "state_changed", u, {
        from,
        to: p.state,
        reason: p.reason ?? undefined,
      });
      touch(f, project);
      return findingView(f);
    },
    "findings.assign": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      if (p.assignee_id) {
        const target = findUser(p.assignee_id);
        const ok =
          target &&
          (target.role === "admin" ||
            (members.get(project.id) ?? []).some((m) => m.user_id === target.id));
        if (!ok)
          throw err(400, "validation_failed", {
            fields: [{ field: "assignee_id", reason: "not_found" }],
          });
      }
      f.assignee = ref(p.assignee_id);
      ev(f, "assigned", u, { to: f.assignee?.display_name ?? "—" });
      touch(f, project);
      return findingView(f);
    },
    "findings.resolve_review": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      if (f.outcome !== "needs_review") throw err(409, "conflict");
      if (p.action === "confirm") {
        f.outcome = "exploitable";
        f.state = "confirmed";
        f.needs_review_reason = null;
        f.needs_review_note = null;
        ev(f, "outcome_changed", u, {
          from: "needs_review",
          to: "exploitable",
          note: p.note ?? undefined,
        });
      } else if (p.action === "false_positive") {
        if (!String(p.note ?? "").trim())
          throw err(400, "validation_failed", { fields: [{ field: "note", reason: "required" }] });
        f.state = "false_positive";
        f.state_changed_by = ref(u.id);
        f.false_positive_reason = String(p.note).trim();
        ev(f, "state_changed", u, { from: "new", to: "false_positive", reason: p.note });
      }
      touch(f, project);
      return findingView(f);
    },
    "findings.reverify": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      if (
        scans.some((s) => s.target_finding_id === f.id && ["queued", "running"].includes(s.status))
      )
        throw err(409, "conflict");
      const recent = scans.filter(
        (s) =>
          s.project_id === project.id &&
          s.trigger === "reverify" &&
          Date.now() - Date.parse(s.created_at) < 86400000,
      ).length;
      if (u.role !== "admin" && recent >= 20) throw err(429, "too_many_requests");
      const s = mkScan(project, {
        kind: "reverify",
        trigger: "reverify",
        target_finding_id: f.id,
        created_at: now(),
        status: "queued",
        phase: "queued",
        phases: [],
        finished_at: null,
        budget: budget(0, 0, 2 * USD),
        requested_by: ref(u.id),
        summary: null,
        delta: null,
      });
      ev(f, "reverify_requested", u, { note: p.note ?? undefined });
      publishProject("scan.created", project, { project_id: project.id, scan_id: s.id });
      simulate(s, project);
      touch(f, project);
      return scanView(s, u);
    },
    "findings.severity.propose": ({ u, p }) => {
      const [f, project] = findFinding(u, p);
      requireResolver(u, project);
      const reason = String(p.reason ?? "").trim();
      if (reason.length < 10 || reason.length > 4000)
        throw err(400, "validation_failed", {
          fields: [{ field: "reason", reason: reason ? "too_short" : "required" }],
        });
      if (f.pending_override || f.outcome === "unverified") throw err(409, "conflict");
      const o = {
        id: randomUUID(),
        finding_id: f.id,
        proposed_severity: p.severity,
        reason,
        requested_by: ref(u.id),
        status: "pending",
        decided_by: null,
        decided_at: null,
        decision_note: null,
        created_at: now(),
      };
      overrides.push(o);
      f.pending_override = o;
      ev(f, "override_proposed", u, { severity: p.severity, reason });
      publishProject("severity_override.updated", project, {
        project_id: project.id,
        finding_id: f.id,
      });
      touch(f, project);
      return o;
    },
    "findings.severity.decide": ({ u, p }) => {
      const o = overrides.find((x) => x.id === p.request_id);
      const f = o && findings.find((x) => x.id === o.finding_id);
      if (!f) throw err(404, "not_found");
      const project = projectFor(u, f.project_id);
      if (u.role !== "admin") throw err(403, "forbidden");
      if (o.status !== "pending") throw err(409, "conflict");
      o.status = p.approve ? "approved" : "rejected";
      o.decided_by = ref(u.id);
      o.decided_at = now();
      o.decision_note = p.note ?? null;
      f.pending_override = null;
      if (p.approve) {
        f.active_override = o;
        f.severity = o.proposed_severity;
      }
      ev(f, p.approve ? "override_approved" : "override_rejected", u, {
        severity: o.proposed_severity,
        note: p.note ?? undefined,
      });
      publishProject("severity_override.updated", project, {
        project_id: project.id,
        finding_id: f.id,
      });
      touch(f, project);
      return o;
    },
    "findings.severity.withdraw": ({ u, p }) => {
      const o = overrides.find((x) => x.id === p.id);
      const f = o && findings.find((x) => x.id === o.finding_id);
      if (!f) throw err(404, "not_found");
      const project = projectFor(u, f.project_id);
      requireResolver(u, project);
      if (o.requested_by?.id !== u.id) throw err(403, "forbidden");
      if (o.status !== "pending") throw err(409, "conflict");
      o.status = "withdrawn";
      f.pending_override = null;
      ev(f, "override_withdrawn", u);
      publishProject("severity_override.updated", project, {
        project_id: project.id,
        finding_id: f.id,
      });
      touch(f, project);
      return o;
    },
    "findings.test.get": ({ u, p }) => {
      const [f] = findFinding(u, p);
      return tests.get(f.id) ?? { test: null, runs: [] };
    },
  };

  // Only what the WP10 screens call from the threat model; WP9's block overrides these.
  const fallbackMethods = {
    "threat_models.versions": ({ u, p }) => {
      projectFor(u, p.project_id);
      return [
        {
          id: "00000000-0000-4000-8000-0000000000a1",
          version_no: 2,
          status: "approved",
          origin: "mapping",
          generated_by_scan_id: null,
          decided_by: null,
          decided_at: ago(5),
          created_at: ago(6),
        },
      ];
    },
    "threat_models.get": ({ u, p }) => {
      projectFor(u, p.project_id);
      return {
        id: "00000000-0000-4000-8000-0000000000a1",
        project_id: p.project_id,
        version_no: 2,
        status: "approved",
        origin: "mapping",
        content: {
          application: { type: "web_api", purpose: "Payments API" },
          assets: [],
          trust_boundaries: [],
          entry_surfaces: [],
          roles: [],
          attacker_profiles: [],
          security_controls: [
            {
              id: "sc-1",
              kind: "authentication",
              description: "Session cookie required on every route.",
              where: "gateway",
            },
          ],
          not_a_vulnerability: [
            {
              id: "nv-1",
              statement: "Verbose errors in the staging environment.",
              scope: "staging",
            },
          ],
          assumptions: [{ id: "as-1", statement: "TLS is terminated by the reverse proxy." }],
        },
        created_at: ago(6),
      };
    },
    "threat_models.change_requests.create": ({ u, p }) => {
      const project = projectFor(u, p.project_id);
      requireResolver(u, project);
      if (!String(p.reason ?? "").trim())
        throw err(400, "validation_failed", { fields: [{ field: "reason", reason: "required" }] });
      return {
        id: randomUUID(),
        project_id: project.id,
        finding_id: p.finding_id ?? null,
        base_version_id: "00000000-0000-4000-8000-0000000000a1",
        patch: p.patch,
        reason: p.reason,
        requested_by: ref(u.id),
        status: "pending",
        decided_by: null,
        decided_at: null,
        decision_note: null,
        result_version_id: null,
        created_at: now(),
      };
    },
  };

  /**
   * Seed of § 32 on the project "Infrastructure" (one branch per state, because a newer finished
   * scan of the same branch supersedes an older one): the demo of every answer of `continuation`.
   */
  function seedContinuation() {
    const p = projects[5];
    if (!p) return;
    const alice = byName("alice");
    p.firstScan = null;
    const quickPhases = () =>
      phaseList("cleanup", "all", 30).map((x) =>
        ["prepare", "mapping", "isotest"].includes(x.phase)
          ? { ...x, status: "skipped", detail: { reason: "quick" } }
          : x,
      );
    const partial = (branch, days, o = {}) =>
      mkScan(p, {
        branch,
        created_at: ago(days),
        started_at: ago(days),
        finished_at: ago(days - 0.1),
        status: "partial",
        partial_reasons: ["budget_exhausted"],
        budget: budget(9.6, 0.4, 10 * USD),
        phases: phaseList("report", "partial", days * 1440),
        requested_by: ref(alice?.id),
        gaps: true,
        summary: {
          new: 2,
          fixed: 0,
          regressions: 0,
          protected: 0,
          needs_review: 0,
          open: 2,
          by_severity: { high: 1, medium: 1 },
        },
        delta: { new: 2, fixed: 0, regressions: 0, open: 2 },
        ...o,
      });
    // eligible: partial full scan with candidates waiting for the Critic
    const full = partial(p.default_branch, 0.2);
    for (const [title, status] of [
      ["Open redirect in login callback", "unverified_budget"],
      ["Path traversal in file download", "unverified_budget"],
      ["Weak token generation", "unverified_time"],
    ])
      candidates.push({
        id: randomUUID(),
        scan_id: full.id,
        agent_class: "injection",
        cwe: "CWE-22",
        title,
        file_path: "src/files/download.ts",
        symbol: null,
        start_line: 14,
        end_line: 18,
        claim: "Not reached by the Critic before the ceiling.",
        status,
        finding_id: null,
        created_at: ago(0.15),
      });
    // eligible: partial quick scan
    partial("release/2.1", 0.4, {
      kind: "quick",
      partial_reasons: ["llm_unreachable"],
      budget: budget(0.3, 0, 10 * USD),
      phases: quickPhases(),
      estimate: null,
      gaps: false,
      summary: {
        new: 1,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 3,
        open: 4,
        by_severity: { medium: 1 },
      },
      delta: { new: 1, fixed: 0, regressions: 0, open: 4 },
    });
    // already continued: a partial scan and its finished continuation (the chain of two)
    const root = partial("release/2.0", 3);
    const cont = partial("release/2.0", 2.5, {
      status: "completed",
      partial_reasons: [],
      budget: budget(5.2, 0, 10 * USD),
      phases: phaseList("cleanup", "all", 2.5 * 1440),
      commit_sha: root.commit_sha,
      continues_scan_id: root.id,
      chain_root_id: root.id,
      delta: { new: 3, fixed: 0, regressions: 0, open: 5 },
      finished_at: ago(2.45),
    });
    cont.gaps = false;
    // superseded: a newer completed scan of the same branch
    partial("release/1.8", 6);
    mkScan(p, {
      branch: "release/1.8",
      created_at: ago(4),
      finished_at: ago(3.9),
      status: "completed",
      budget: budget(6.1, 0, 10 * USD),
      requested_by: ref(alice?.id),
      summary: {
        new: 1,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 0,
        open: 1,
        by_severity: { low: 1 },
      },
      delta: { new: 1, fixed: 0, regressions: 0, open: 1 },
    });
    // too old: ended 20 days ago
    partial("release/1.7", 20);
    // failed before it made a plan: nothing to continue
    mkScan(p, {
      branch: "hotfix/auth",
      created_at: ago(1.2),
      finished_at: ago(1.19),
      status: "failed",
      phase: "index",
      phases: phaseList("index", "stop", 1.2 * 1440),
      error_code: "index_failed",
      error: "indexer exited with status 2",
      budget: budget(0, 0, 10 * USD),
      requested_by: ref(alice?.id),
      delta: null,
    });
    // failed after the plan: continuable, with the commit that is no longer reachable shown on a run
    mkScan(p, {
      branch: "feature/export",
      created_at: ago(1.4),
      finished_at: ago(1.3),
      status: "failed",
      phase: "hunt",
      phases: phaseList("hunt", "stop", 1.4 * 1440).map((x) =>
        x.phase === "plan" ? { ...x, status: "done" } : x,
      ),
      error_code: "internal",
      error: "worker restarted three times",
      budget: budget(3.1, 0, 10 * USD),
      requested_by: ref(alice?.id),
      delta: null,
    });
    // tools-only: never continued
    mkScan(p, {
      kind: "tools_only",
      branch: "tools/only",
      created_at: ago(0.95),
      finished_at: ago(0.94),
      status: "completed",
      budget: budget(0, 0, 0),
      phases: phaseList("cleanup", "all", 60).map((x) =>
        SKIPPED_IN_TOOLS_ONLY.includes(x.phase) ? { ...x, status: "skipped" } : x,
      ),
      estimate: null,
      requested_by: ref(alice?.id),
      summary: {
        new: 1,
        fixed: 0,
        regressions: 0,
        protected: 0,
        needs_review: 0,
        open: 1,
        by_severity: { low: 1 },
      },
      delta: { new: 1, fixed: 0, regressions: 0, open: 1 },
    });
    // cap reached for everyone but administrators: the project has used the daily cap of 4 manual
    // full/quick scans (the two above are two of them), so alice and carol see "cap reached"
    for (const [branch, days] of [
      ["ci/nightly-a", 0.9],
      ["ci/nightly-b", 0.85],
    ])
      mkScan(p, {
        kind: "quick",
        branch,
        created_at: ago(days),
        finished_at: ago(days - 0.01),
        status: "completed",
        budget: budget(0.4, 0, 10 * USD),
        phases: quickPhases(),
        estimate: null,
        requested_by: ref(alice?.id),
        summary: {
          new: 0,
          fixed: 0,
          regressions: 0,
          protected: 0,
          needs_review: 0,
          open: 0,
          by_severity: {},
        },
        delta: { new: 0, fixed: 0, regressions: 0, open: 0 },
      });
    p.firstScan = full.id;
    p.lastScan = full.id;
  }

  seed();
  seedContinuation();
  // Internals for the targeted-scan mock (mock/targeted.mjs); not a method.
  const kit = {
    mkScan,
    mkFinding,
    budget,
    phaseList,
    ref,
    availabilityOf,
    scans,
    findings,
    byName,
  };
  return { methods, fallbackMethods, kit };
}
