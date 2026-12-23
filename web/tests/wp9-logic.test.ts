// WP9 pure logic: money text, LLM connector/model/group forms, scan settings, project scan
// configuration, registries, cron preview and the threat model schema helpers.

import { describe, expect, it } from "vitest";
import type {
  AgentGroupConfig,
  LlmConnector,
  LlmModel,
  ProjectRegistry,
  ProjectScanConfig,
  ScanSettings,
  ThreatModelContent,
} from "@/api/types";
import {
  buildConnectorCreate,
  buildConnectorPatch,
  buildModelPatch,
  buildPutConfig,
  connectorForm,
  criticSharesFamily,
  defaultMaxModels,
  draftEqual,
  draftOf,
  groupWarnings,
  isOpenRouter,
  keyWillBeCleared,
  type ModelOption,
  modelFamily,
  modelForm,
  moveItem,
  parseTestDetails,
  validateConnector,
  validateDraft,
  validateModel,
} from "@/features/admin/llm/logic";
import {
  buildSettingsPatch,
  settingsForm,
  suspiciousHosts,
  validateSettings,
} from "@/features/admin/scan-settings/logic";
import {
  formatUsd,
  microsToText,
  parseInteger,
  parseLines,
  parseUsd,
} from "@/features/admin/scan-settings/money";
import {
  describeCron,
  isValidTimeZone,
  minGapMinutes,
  nextRuns,
  parseCron,
} from "@/features/projects/scanning/cron";
import {
  buildConfigPatch,
  buildRegistryPut,
  configForm,
  looksLikeCredential,
  registryForm,
  sendsCustomCommand,
  tokenWillBeCleared,
  validateConfig,
  validateRegistry,
} from "@/features/projects/scanning/logic";
import {
  changedFields,
  countChanges,
  describeOp,
  emptyItem,
  groupChanges,
  itemsOf,
  itemTitle,
  newId,
  pendingProposal,
  sameContent,
  toPatchOp,
  validateContent,
} from "@/features/threat-model/logic";

describe("money text", () => {
  it("parses decimal USD to micro-USD without floating point", () => {
    expect(parseUsd("20")).toBe(20_000_000);
    expect(parseUsd("0.5")).toBe(500_000);
    expect(parseUsd("3,25")).toBe(3_250_000);
    expect(parseUsd("0.000001")).toBe(1);
    expect(parseUsd("19.999999")).toBe(19_999_999);
    expect(parseUsd("  ")).toBeNull();
    for (const bad of ["-1", "1e3", "1.1234567", "abc", "1.2.3", "$5"])
      expect(parseUsd(bad), bad).toBe("invalid");
  });

  it("round-trips and formats", () => {
    for (const n of [0, 1, 250_000, 20_000_000, 1_234_567_890])
      expect(parseUsd(microsToText(n))).toBe(n);
    expect(microsToText(null)).toBe("");
    expect(formatUsd(20_000_000)).toBe("$20.00");
    expect(formatUsd(3_500)).toBe("$0.0035");
    expect(formatUsd(1_234_500_000, "cs")).toBe("$1\u202f234,50");
  });

  it("parses integers and lists", () => {
    expect(parseInteger("42")).toBe(42);
    expect(parseInteger("")).toBeNull();
    expect(parseInteger("4.2")).toBe("invalid");
    expect(parseInteger("99", 50)).toBe("invalid");
    expect(parseLines("a\n b \n\na")).toEqual(["a", "b"]);
    expect(parseLines("x.com, y.com z.com", true)).toEqual(["x.com", "y.com", "z.com"]);
    expect(parseLines("docs/{a,b}/**")).toEqual(["docs/{a,b}/**"]);
  });
});

function connector(extra: Partial<LlmConnector> = {}): LlmConnector {
  return {
    id: "c1",
    name: "or",
    kind: "openai_compat",
    base_url: "https://openrouter.ai/api/v1",
    key_hint: "abcd",
    allow_private_network: false,
    systemone_path: null,
    anthropic_version: null,
    timeout_secs: 600,
    max_concurrency: 4,
    max_models: null,
    last_test_status: "untested",
    last_test_details: null,
    last_tested_at: null,
    enabled: true,
    model_count: 0,
    last_failure: null,
    failure_cleared_at: null,
    health: {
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
    },
    created_by: null,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    ...extra,
  };
}

describe("LLM connector form", () => {
  it("creates with the key as write-only value and kind-specific fields only", () => {
    const f = {
      ...connectorForm(),
      name: " x ",
      base_url: " https://a.example/v1 ",
      key: " sk-1 ",
    };
    const req = buildConnectorCreate(f);
    expect(req).toMatchObject({
      name: "x",
      base_url: "https://a.example/v1",
      key: "sk-1",
      systemone_path: null,
      anthropic_version: null,
      timeout_secs: 600,
      max_concurrency: 4,
    });
    expect(buildConnectorCreate({ ...f, kind: "systemone" }).systemone_path).toBe("/v1/systemone");
    expect(
      buildConnectorCreate({ ...f, kind: "anthropic", anthropic_version: "2023-06-01" }),
    ).toMatchObject({
      anthropic_version: "2023-06-01",
      systemone_path: null,
    });
  });

  it("patches changed fields only and never sends the key unless typed or removed", () => {
    const c = connector();
    expect(buildConnectorPatch(c, connectorForm(c))).toEqual({});
    const f = { ...connectorForm(c), name: "or2", timeout_secs: "30", allow_private_network: true };
    expect(buildConnectorPatch(c, f)).toEqual({
      name: "or2",
      timeout_secs: 30,
      allow_private_network: true,
    });
    expect(buildConnectorPatch(c, { ...connectorForm(c), key: "new" }).key).toBe("new");
    expect(buildConnectorPatch(c, { ...connectorForm(c), remove_key: true }).key).toBeNull();
    expect(
      "key" in
        buildConnectorPatch(connector({ key_hint: null }), {
          ...connectorForm(connector({ key_hint: null })),
          remove_key: true,
        }),
    ).toBe(false);
  });

  it("warns that a changed address or kind drops the stored key unless a new one is typed", () => {
    const c = connector();
    const f = connectorForm(c);
    expect(keyWillBeCleared(c, f)).toBe(false);
    expect(keyWillBeCleared(c, { ...f, base_url: "https://evil.example/v1" })).toBe(true);
    expect(keyWillBeCleared(c, { ...f, kind: "ollama" })).toBe(true);
    expect(keyWillBeCleared(c, { ...f, base_url: "https://evil.example/v1", key: "k" })).toBe(
      false,
    );
    expect(
      keyWillBeCleared(connector({ key_hint: null }), { ...f, base_url: "https://x.example" }),
    ).toBe(false);
  });

  it("limits the models at the same time; empty means no limit", () => {
    // A new Ollama provider starts with one model, the others without a limit.
    expect(defaultMaxModels("ollama")).toBe("1");
    expect(defaultMaxModels("anthropic")).toBe("");
    expect(buildConnectorCreate({ ...connectorForm(), max_models: "" }).max_models).toBeNull();
    const c = connector({ max_models: 1 });
    expect(connectorForm(c).max_models).toBe("1");
    expect(buildConnectorPatch(c, connectorForm(c))).toEqual({});
    expect(buildConnectorPatch(c, { ...connectorForm(c), max_models: "" })).toEqual({
      max_models: null,
    });
    expect(buildConnectorPatch(c, { ...connectorForm(c), max_models: "2" })).toEqual({
      max_models: 2,
    });
  });

  it("validates ranges and recognises OpenRouter by host", () => {
    expect(validateConnector({ ...connectorForm(), timeout_secs: "5" })).toHaveProperty(
      "timeout_secs",
    );
    expect(validateConnector({ ...connectorForm(), max_concurrency: "65" })).toHaveProperty(
      "max_concurrency",
    );
    expect(validateConnector({ ...connectorForm(), max_models: "0" })).toHaveProperty("max_models");
    expect(validateConnector(connectorForm())).toEqual({});
    expect(isOpenRouter(connector())).toBe(true);
    expect(isOpenRouter(connector({ base_url: "https://openrouter.ai.evil.example/v1" }))).toBe(
      false,
    );
    expect(isOpenRouter(connector({ base_url: "https://evil.example/openrouter.ai" }))).toBe(false);
  });

  it("keeps only the known, bounded parts of test details", () => {
    const d = parseTestDetails({
      latency_ms: 12,
      http_status: 200,
      error_class: "x".repeat(200),
      models: ["a", 5, "b"],
      body: "secret",
    });
    expect(d).toEqual({
      latency_ms: 12,
      http_status: 200,
      error_class: "x".repeat(64),
      models: ["a", "b"],
    });
    expect(parseTestDetails(null)).toEqual({ models: [] });
  });
});

function model(extra: Partial<LlmModel> = {}): LlmModel {
  return {
    id: "m1",
    connector_id: "c1",
    model_name: "a/b",
    display_name: "B",
    context_tokens: 1000,
    max_output_tokens: 100,
    supports_tools: true,
    supports_json_schema: true,
    supports_sampling_params: true,
    supports_seed: false,
    price_input: 3_000_000,
    price_output: 15_000_000,
    price_cache_read: null,
    price_cache_write: null,
    price_source: "manual",
    price_updated_at: null,
    price_as_of: null,
    param_sources: {
      context_tokens: "manual",
      max_output_tokens: "manual",
      supports_tools: "manual",
      supports_json_schema: "manual",
      supports_sampling_params: "manual",
      supports_seed: "manual",
      prices: "manual",
    },
    catalogue_entry: null,
    catalogue_version: null,
    family: null,
    tier: null,
    tier_source: null,
    enabled: true,
    weights_digest: null,
    marked_decision: false,
    decision_source: null,
    health: {
      state: "healthy",
      cause: null,
      soft_failures: 0,
      out_count: 0,
      reason_class: null,
      reason_http_status: null,
      reason_message: null,
      out_since: null,
      out_until: null,
      back_via: null,
      back_at: null,
      back_by: null,
    },
    evaluation: {
      status: "none",
      reason: null,
      error_class: null,
      waiting_for_provider: false,
      waiting_for_scan: null,
      score: null,
      groups: [],
      run_id: null,
      version: null,
      decision_version: null,
      evaluated_at: null,
      requested_at: null,
      ceiling_micros: null,
    },
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    ...extra,
  };
}

describe("LLM model form", () => {
  it("shows prices as USD per million tokens and patches them back as micro-USD", () => {
    const m = model();
    const f = modelForm(m);
    expect(f.price_input).toBe("3");
    expect(buildModelPatch(m, f)).toEqual({});
    expect(buildModelPatch(m, { ...f, price_input: "2.5", price_cache_read: "0.3" })).toEqual({
      price_input: 2_500_000,
      price_cache_read: 300_000,
    });
    expect(buildModelPatch(m, { ...f, price_output: "" }).price_output).toBeNull();
  });

  it("validates required and numeric fields", () => {
    expect(validateModel({ ...modelForm(), model_name: "" }, true)).toHaveProperty("model_name");
    expect(validateModel({ ...modelForm(), model_name: "" }, false)).toEqual({});
    expect(
      validateModel({ ...modelForm(), model_name: "x", context_tokens: "0" }, true),
    ).toHaveProperty("context_tokens");
    expect(
      validateModel({ ...modelForm(), model_name: "x", price_input: "1e3" }, true),
    ).toHaveProperty("price_input");
  });
});

function option(id: string, extra: Partial<ModelOption> = {}): ModelOption {
  return {
    id,
    connector_id: "c1",
    connector_name: "or",
    display_name: id.toUpperCase(),
    model_name: `vendor/${id}`,
    enabled: true,
    connector_enabled: true,
    supports_tools: true,
    supports_json_schema: true,
    priced: true,
    ...extra,
  };
}

describe("agent groups", () => {
  const options = new Map<string, ModelOption>([
    ["claude-1", option("claude-1", { model_name: "anthropic/claude-4" })],
    ["claude-2", option("claude-2", { model_name: "claude-3-5" })],
    ["gpt", option("gpt", { model_name: "openai/gpt-5" })],
    ["notools", option("notools", { supports_tools: false, priced: false })],
    ["off", option("off", { enabled: false })],
  ]);
  const draft = (fallback: string[], ensemble: string[] = []) => ({
    ...draftOf(undefined),
    fallback,
    ensemble,
  });

  it("warns about missing tools only for groups that call tools", () => {
    expect(groupWarnings("hunters", draft(["notools"]), options).map((w) => w.code)).toEqual([
      "no_tools",
      "unpriced",
    ]);
    expect(groupWarnings("reporter", draft(["notools"]), options).map((w) => w.code)).toEqual([
      "unpriced",
    ]);
    expect(groupWarnings("planner", draft([]), options)).toEqual([{ code: "empty" }]);
    expect(groupWarnings("decision", draft([]), options)).toEqual([]);
    expect(groupWarnings("critic", draft(["off"]), options)).toEqual([
      { code: "disabled", model: "OFF" },
    ]);
  });

  it("detects a Critic from the same model family as the Hunters", () => {
    expect(modelFamily("anthropic/claude-sonnet-4")).toBe("claude");
    expect(modelFamily("GPT-5")).toBe("gpt");
    expect(modelFamily("qwen3:14b")).toBe("qwen");
    expect(criticSharesFamily(draft(["claude-1"]), draft(["claude-2"]), options)).toBe(true);
    expect(criticSharesFamily(draft(["claude-1"]), draft(["gpt"]), options)).toBe(false);
    expect(criticSharesFamily(draft(["gpt"], ["claude-1"]), draft(["claude-2"]), options)).toBe(
      true,
    );
  });

  it("reorders with bounds and builds the put request per group", () => {
    expect(moveItem(["a", "b", "c"], 1, -1)).toEqual(["b", "a", "c"]);
    expect(moveItem(["a", "b", "c"], 0, -1)).toEqual(["a", "b", "c"]);
    expect(moveItem(["a", "b", "c"], 2, 1)).toEqual(["a", "b", "c"]);
    const d = { ...draft(["a", "b"], ["c"]), max_iterations: "12", max_output_tokens: "" };
    expect(buildPutConfig("hunters", d)).toEqual({
      agent_group: "hunters",
      primary_model_id: "a",
      backup_model_ids: ["b"],
      ensemble_models: ["c"],
      max_iterations: 12,
      max_output_tokens: null,
    });
    const reporter = buildPutConfig("reporter", d, "p1");
    expect(reporter).toMatchObject({ project_id: "p1" });
    expect("ensemble_models" in reporter).toBe(false);
    expect(buildPutConfig("decision", { ...d, decision_engine: "systemone" }).decision_engine).toBe(
      "systemone",
    );
  });

  it("validates iterations and compares drafts", () => {
    expect(validateDraft({ ...draftOf(undefined), max_iterations: "61" })).toHaveProperty(
      "max_iterations",
    );
    expect(validateDraft({ ...draftOf(undefined), max_iterations: "0" })).toHaveProperty(
      "max_iterations",
    );
    expect(validateDraft(draftOf(undefined))).toEqual({});
    const cfg = {
      primary: { id: "a" },
      backups: [],
      ensemble_models: [],
      max_iterations: 9,
      max_output_tokens: 100,
      decision_engine: null,
    } as unknown as AgentGroupConfig;
    expect(draftEqual(draftOf(cfg), draftOf(cfg))).toBe(true);
    expect(draftEqual(draftOf(cfg), { ...draftOf(cfg), fallback: ["b"] })).toBe(false);
  });
});

function settings(extra: Partial<ScanSettings> = {}): ScanSettings {
  return {
    cost_ceiling_micros: 20_000_000,
    token_ceiling: null,
    wall_clock_limit_secs: 21600,
    critic_reserve_pct: 25,
    reverify_ceiling_micros: 2_000_000,
    isolated_tests_default: false,
    egress_hosts: ["registry.npmjs.org"],
    llm_debug_log_days: 0,
    carry_over_first: true,
    decision_mode_default: "off",
    manual_scans_per_day: 4,
    reverify_per_day: 20,
    tools_only_scans_per_day: 24,
    profile_ceiling_micros: 2_000_000,
    targeted_cost_ceiling_micros: null,
    auto_first_scan: true,
    updated_by: null,
    updated_at: "2026-12-01T00:00:00Z",
    ...extra,
  };
}

describe("global scan settings", () => {
  it("round-trips without changes and patches only edited fields", () => {
    const s = settings();
    const f = settingsForm(s);
    expect(f.wall_clock_minutes).toBe("360");
    expect(validateSettings(f)).toEqual({});
    expect(buildSettingsPatch(s, f)).toEqual({});
    expect(
      buildSettingsPatch(s, {
        ...f,
        cost_ceiling: "25.5",
        token_ceiling: "1000000",
        wall_clock_minutes: "60",
        egress_hosts: "registry.npmjs.org\nproxy.golang.org",
        llm_debug_log_days: "7",
      }),
    ).toEqual({
      cost_ceiling_micros: 25_500_000,
      token_ceiling: 1_000_000,
      wall_clock_limit_secs: 3600,
      egress_hosts: ["registry.npmjs.org", "proxy.golang.org"],
      llm_debug_log_days: 7,
    });
    expect(
      buildSettingsPatch(settings({ token_ceiling: 5 }), {
        ...settingsForm(settings({ token_ceiling: 5 })),
        token_ceiling: "",
      }).token_ceiling,
    ).toBeNull();
  });

  it("reports ranges and required fields", () => {
    const f = settingsForm(settings());
    const e = validateSettings({
      ...f,
      cost_ceiling: "",
      critic_reserve_pct: "101",
      llm_debug_log_days: "91",
      wall_clock_minutes: "x",
    });
    expect(e).toEqual({
      cost_ceiling: "required",
      critic_reserve_pct: "out_of_range",
      llm_debug_log_days: "out_of_range",
      wall_clock_minutes: "invalid_format",
    });
    expect(suspiciousHosts(["a.example", "https://b.example", "c.example:8080"])).toEqual([
      "https://b.example",
      "c.example:8080",
    ]);
  });
});

function scanConfig(extra: Partial<ProjectScanConfig> = {}): ProjectScanConfig {
  return {
    project_id: "p1",
    branch: null,
    cost_ceiling_micros: null,
    token_ceiling: null,
    wall_clock_limit_secs: null,
    isolated_tests: null,
    decision_mode: "inherit",
    install_mode: "auto",
    build_mode: "auto",
    ignore_install_scripts: false,
    deprioritised_paths: [],
    manual_scans_per_day: null,
    reverify_per_day: null,
    tools_only_scans_per_day: null,
    profile_ceiling_micros: null,
    targeted_cost_ceiling_micros: null,
    submodules: "list",
    admin: { install_command: null, build_command: null, extra_egress_hosts: [] },
    effective: {
      branch: "main",
      cost_ceiling_micros: 20_000_000,
      token_ceiling: null,
      wall_clock_limit_secs: 21600,
      isolated_tests: false,
      decision_mode: "off",
      manual_scans_per_day: 4,
      reverify_per_day: 20,
      tools_only_scans_per_day: 24,
      profile_ceiling_micros: 2_000_000,
      targeted_cost_ceiling_micros: 10_000_000,
    },
    decision_gate_passed: false,
    updated_by: null,
    updated_at: null,
    ...extra,
  };
}

describe("project scan configuration", () => {
  it("round-trips and sends nulls to clear overrides", () => {
    const c = scanConfig({ cost_ceiling_micros: 5_000_000, isolated_tests: true });
    const f = configForm(c);
    expect(f).toMatchObject({ cost_ceiling: "5", isolated_tests: "on" });
    expect(buildConfigPatch(c, f)).toEqual({});
    expect(buildConfigPatch(c, { ...f, cost_ceiling: "", isolated_tests: "inherit" })).toEqual({
      cost_ceiling_micros: null,
      isolated_tests: null,
    });
    expect(
      buildConfigPatch(c, { ...f, isolated_tests: "off", submodules: "fetch_github" }),
    ).toEqual({
      isolated_tests: false,
      submodules: "fetch_github",
    });
  });

  it("requires a command for the custom modes and detects the step-up case", () => {
    const c = scanConfig();
    const f = configForm(c);
    expect(validateConfig({ ...f, install_mode: "custom" })).toEqual({
      install_command: "required",
    });
    const custom = { ...f, install_mode: "custom" as const, install_command: " pnpm i " };
    expect(buildConfigPatch(c, custom)).toEqual({
      install_mode: "custom",
      install_command: "pnpm i",
    });
    expect(sendsCustomCommand(c, custom)).toBe(true);
    expect(sendsCustomCommand(c, { ...f, ignore_install_scripts: true })).toBe(false);
    // Switching back to auto clears the stored command.
    const had = scanConfig({
      install_mode: "custom",
      admin: { install_command: "make deps", build_command: null, extra_egress_hosts: [] },
    });
    expect(buildConfigPatch(had, { ...configForm(had), install_mode: "auto" })).toEqual({
      install_mode: "auto",
      install_command: null,
    });
  });

  it("never sends admin-only fields when the server did not return them", () => {
    const c = scanConfig({ admin: null });
    const f = { ...configForm(c), install_mode: "skip" as const, extra_egress_hosts: "a.example" };
    expect(buildConfigPatch(c, f)).toEqual({});
  });

  it("validates optional numbers and the branch", () => {
    const f = configForm(scanConfig());
    expect(validateConfig(f)).toEqual({});
    expect(
      validateConfig({ ...f, wall_clock_minutes: "0", cost_ceiling: "x", branch: "a b" }),
    ).toEqual({
      wall_clock_minutes: "out_of_range",
      cost_ceiling: "invalid_format",
      branch: "invalid_format",
    });
  });

  it("flags text that looks like a credential in a command", () => {
    expect(looksLikeCredential("npm ci")).toBe(false);
    expect(looksLikeCredential("echo //reg/:_authToken=abc >> .npmrc")).toBe(false);
    expect(looksLikeCredential("NPM_TOKEN=abcdef123 npm ci")).toBe(true);
    expect(looksLikeCredential("git clone https://user:pw1234@host/r.git")).toBe(true);
    expect(looksLikeCredential("curl -H 'x: ghp_aaaaaaaaaaaaaaaaaaaaaaaa'")).toBe(true);
  });
});

function registry(extra: Partial<ProjectRegistry> = {}): ProjectRegistry {
  return {
    id: "r1",
    project_id: "p1",
    kind: "npm",
    url: "https://npm.acme.example/",
    scope: "@acme",
    token_hint: "wxyz",
    updated_by: null,
    updated_at: "2026-12-01T00:00:00Z",
    ...extra,
  };
}

describe("private registries", () => {
  it("validates https and the required Go pattern", () => {
    expect(validateRegistry({ ...registryForm(), url: "" })).toEqual({ url: "required" });
    expect(validateRegistry({ ...registryForm(), url: "http://x.example" })).toEqual({
      url: "https_required",
    });
    expect(
      validateRegistry({ ...registryForm(), url: "https://x.example", kind: "go_proxy" }),
    ).toEqual({ scope: "required" });
    expect(validateRegistry({ ...registryForm(), url: "https://x.example" })).toEqual({});
  });

  it("sends a token only when typed or removed, and warns when an address change drops it", () => {
    const r = registry();
    const f = registryForm(r);
    expect(buildRegistryPut("p1", r, f)).toEqual({
      project_id: "p1",
      id: "r1",
      kind: "npm",
      url: "https://npm.acme.example/",
      scope: "@acme",
    });
    expect(buildRegistryPut("p1", r, { ...f, token: " t " }).token).toBe("t");
    expect(buildRegistryPut("p1", r, { ...f, remove_token: true }).token).toBeNull();
    expect(
      buildRegistryPut("p1", null, { ...registryForm(), url: "https://a.example" }).id,
    ).toBeNull();
    expect(tokenWillBeCleared(r, f)).toBe(false);
    expect(tokenWillBeCleared(r, { ...f, url: "https://other.example/" })).toBe(true);
    expect(tokenWillBeCleared(r, { ...f, scope: "" })).toBe(true);
    expect(tokenWillBeCleared(r, { ...f, scope: "@x", token: "new" })).toBe(false);
  });
});

describe("cron preview", () => {
  it("parses five fields with lists, ranges, steps and names", () => {
    expect(parseCron("0 2 * * *")?.hours).toEqual([2]);
    expect(parseCron("*/15 0-2 * jan,feb mon-fri")).toMatchObject({
      minutes: [0, 15, 30, 45],
      hours: [0, 1, 2],
      months: [1, 2],
      weekdays: [1, 2, 3, 4, 5],
    });
    expect(parseCron("0 0 * * 7")?.weekdays).toEqual([0]);
    for (const bad of [
      "",
      "* * * *",
      "60 * * * *",
      "* 24 * * *",
      "*/0 * * * *",
      "1-0 * * * *",
      "a * * * *",
      "* * 32 * *",
    ])
      expect(parseCron(bad), bad).toBeNull();
  });

  it("describes the common patterns", () => {
    expect(describeCron("0 2 * * *")).toEqual({ kind: "daily", time: "02:00" });
    expect(describeCron("30 6 * * 1-5")).toEqual({ kind: "weekdays", time: "06:30" });
    expect(describeCron("0 3 * * 1")).toEqual({ kind: "weekly", time: "03:00", weekday: 1 });
    expect(describeCron("0 4 1 * *")).toEqual({ kind: "monthly", time: "04:00", day: 1 });
    expect(describeCron("*/20 * * * *")).toEqual({ kind: "every_n_minutes", n: 20 });
    expect(describeCron("15 */6 * * *")).toEqual({ kind: "every_n_hours", n: 6, minute: 15 });
    expect(describeCron("5 * * * *")).toEqual({ kind: "hourly", minute: 5 });
    expect(describeCron("0 1,13 * * *").kind).toBe("custom");
    expect(describeCron("nope").kind).toBe("invalid");
  });

  it("computes the next runs in a time zone, including daylight saving time", () => {
    const from = Date.parse("2026-03-20T12:00:00Z");
    expect(nextRuns("0 2 * * *", "UTC", 3, from)).toEqual([
      "2026-03-21T02:00:00.000Z",
      "2026-03-22T02:00:00.000Z",
      "2026-03-23T02:00:00.000Z",
    ]);
    // Prague is UTC+1 until 29 March 2026, then UTC+2.
    expect(nextRuns("0 2 * * *", "Europe/Prague", 3, from)).toEqual([
      "2026-03-21T01:00:00.000Z",
      "2026-03-22T01:00:00.000Z",
      "2026-03-23T01:00:00.000Z",
    ]);
    // 02:00 does not exist on 29 March in Prague (clocks jump to 03:00): the preview skips that
    // day, the server has the final say.
    expect(nextRuns("0 2 * * *", "Europe/Prague", 2, Date.parse("2026-03-28T12:00:00Z"))).toEqual([
      "2026-03-30T00:00:00.000Z",
      "2026-03-31T00:00:00.000Z",
    ]);
    expect(nextRuns("0 0 1 * 1", "UTC", 2, Date.parse("2026-12-20T00:00:00Z"))).toEqual([
      "2026-12-21T00:00:00.000Z",
      "2026-12-28T00:00:00.000Z",
    ]);
    expect(nextRuns("bad", "UTC", 3)).toEqual([]);
    expect(nextRuns("0 2 * * *", "Mars/Base", 3)).toEqual([]);
  });

  it("finds schedules that run more often than every 15 minutes", () => {
    const from = Date.parse("2026-12-20T00:00:00Z");
    expect(minGapMinutes("*/5 * * * *", "UTC", from)).toBe(5);
    expect(minGapMinutes("*/15 * * * *", "UTC", from)).toBe(15);
    expect(minGapMinutes("0 2 * * *", "UTC", from)).toBe(1440);
    expect(isValidTimeZone("Europe/Prague")).toBe(true);
    expect(isValidTimeZone("Nope/Zone")).toBe(false);
  });
});

function content(): ThreatModelContent {
  return {
    application: { type: "Web app", purpose: "Pay invoices" },
    assets: [
      { id: "asset-1", name: "Invoices", data_classes: ["names"], sensitivity: "sensitive" },
    ],
    trust_boundaries: [],
    entry_surfaces: [],
    roles: [],
    attacker_profiles: [],
    security_controls: [],
    not_a_vulnerability: [{ id: "nav-1", statement: "Health is public", scope: "src/health.ts" }],
    assumptions: [],
  };
}

describe("threat model helpers", () => {
  it("generates ids with the section prefix from a CSPRNG and builds empty items", () => {
    expect(newId("assets")).toMatch(/^asset-[0-9a-f]{8}$/);
    expect(newId("assets")).not.toBe(newId("assets"));
    expect(emptyItem("roles")).toMatchObject({ name: "", privileged: false });
    expect(emptyItem("entry_surfaces")).toMatchObject({ exposure: "internet" });
    expect(emptyItem("attacker_profiles")).toMatchObject({
      capabilities: [],
      cannot: [],
      entry_via: [],
    });
  });

  it("titles items and lists the changed fields of a diff entry", () => {
    expect(itemTitle("assets", { id: "x", name: "Invoices" })).toBe("Invoices");
    expect(itemTitle("assets", { id: "x", name: "  " })).toBe("x");
    expect(itemTitle("assets", { id: "x", name: "y".repeat(200) })).toHaveLength(140);
    expect(
      changedFields(
        "assets",
        { id: "a", name: "A", data_classes: ["x"], sensitivity: "sensitive" },
        { id: "a", name: "A", data_classes: ["x", "y"], sensitivity: "highly_sensitive" },
      ),
    ).toEqual(["data_classes", "sensitivity"]);
    expect(changedFields("assets", null, { id: "a" })).toEqual([]);
  });

  it("groups diff entries in schema order and counts them", () => {
    const changes = [
      { section: "assumptions", item_id: "a", change: "added", before: null, after: {} },
      { section: "assets", item_id: "b", change: "changed", before: {}, after: {} },
      { section: "assets", item_id: "c", change: "removed", before: {}, after: null },
    ] as const;
    expect(groupChanges(changes).map((g) => [g.section, g.changes.length])).toEqual([
      ["assets", 2],
      ["assumptions", 1],
    ]);
    expect(countChanges(changes)).toEqual({ added: 1, removed: 1, changed: 1 });
  });

  it("validates content before it is sent", () => {
    const c = content();
    expect(validateContent(c)).toEqual([]);
    expect(validateContent({ ...c, application: { type: "", purpose: "x" } })).toEqual([
      "application",
    ]);
    expect(validateContent({ ...c, assets: [...c.assets, { ...c.assets[0]! }] })).toEqual([
      "assets:duplicate",
    ]);
    expect(validateContent({ ...c, assets: [{ ...c.assets[0]!, id: "z", name: " " }] })).toEqual([
      "assets:empty",
    ]);
    expect(sameContent(c, structuredClone(c))).toBe(true);
    expect(itemsOf(c, "application")).toHaveLength(1);
  });

  it("picks the newest pending proposal", () => {
    const v = (no: number, status: "proposed" | "approved") =>
      ({ id: `v${no}`, version_no: no, status }) as never;
    expect(
      pendingProposal([v(1, "approved"), v(2, "proposed"), v(3, "proposed")])?.version_no,
    ).toBe(3);
    expect(pendingProposal([v(1, "approved")])).toBeUndefined();
  });

  it("builds typed change request operations and describes them against the base", () => {
    const item = { id: "nav-2", statement: "New", scope: "" };
    expect(toPatchOp({ op: "add", section: "not_a_vulnerability", item })).toEqual({
      op: "add",
      section: "not_a_vulnerability",
      item_id: null,
      item,
    });
    expect(toPatchOp({ op: "update", section: "not_a_vulnerability", item })).toMatchObject({
      item_id: "nav-2",
    });
    const remove = toPatchOp({ op: "remove", section: "not_a_vulnerability", itemId: "nav-1" });
    expect(remove).toEqual({
      op: "remove",
      section: "not_a_vulnerability",
      item_id: "nav-1",
      item: null,
    });
    expect(describeOp(remove, content()).title).toBe("Health is public");
    expect(describeOp(remove, null).title).toBe("nav-1");
  });
});
