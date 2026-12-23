// Pure logic of the LLM connector and agent group screens (docs/design/stage2.md § 4, § 22).

import type {
  AgentGroup,
  AgentGroupConfig,
  CreateLlmConnectorRequest,
  CreateLlmModelRequest,
  LlmConnector,
  LlmConnectorKind,
  LlmModel,
  ModelRef,
  PutAgentConfigParams,
  UpdateLlmConnectorRequest,
  UpdateLlmModelRequest,
} from "@/api/types";
import { microsToText, parseInteger, parseUsd } from "../scan-settings/money";

/** Groups in pipeline order, as the cards are shown. */
export const GROUP_ORDER: readonly AgentGroup[] = [
  "mapping",
  "planner",
  "first_pass",
  "hunters",
  "critic",
  "reporter",
  "test_writer",
  "decision",
];

/** Groups whose agents call tools (§ 3.2: the API refuses a model without tools there). */
export const GROUPS_NEEDING_TOOLS: ReadonlySet<AgentGroup> = new Set([
  "mapping",
  "hunters",
  "critic",
  "test_writer",
]);
/** Groups that may run an ensemble next to the ordered fallback list (§ 4.5). */
export const GROUPS_WITH_ENSEMBLE: ReadonlySet<AgentGroup> = new Set(["hunters", "critic"]);

export const SYSTEMONE_PATHS = ["/v1/systemone", "/api/v1/systemone"] as const;

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/**
 * The host is `localhost`, `127.0.0.1` or `[::1]`: with `LLM_LOCALHOST_IS_DOCKER_HOST` on, the
 * worker dials such an address at the machine that runs Docker (ADR 0056).
 */
export function isLoopbackUrl(url: string): boolean {
  try {
    const h = new URL(url.trim()).hostname.toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "[::1]";
  } catch {
    return false;
  }
}

/** OpenRouter connectors can import prices (§ 21.1); the check is on the canonical host. */
export function isOpenRouter(c: Pick<LlmConnector, "base_url">): boolean {
  try {
    const h = new URL(c.base_url).hostname.toLowerCase();
    return h === "openrouter.ai" || h.endsWith(".openrouter.ai");
  } catch {
    return false;
  }
}

/** Connectors that serve decision models (licence notice, `weights_digest`). */
export function servesDecisionModels(kind: LlmConnectorKind): boolean {
  return kind === "systemone" || kind === "ollama";
}

// --- connector form --------------------------------------------------------------------------

export interface ConnectorForm {
  name: string;
  kind: LlmConnectorKind;
  base_url: string;
  key: string;
  remove_key: boolean;
  allow_private_network: boolean;
  systemone_path: string;
  anthropic_version: string;
  timeout_secs: string;
  max_concurrency: string;
  /** Empty = no limit. */
  max_models: string;
  enabled: boolean;
}

/** The limit a new provider starts with: one computer serves a local Ollama (§ 37). */
export const defaultMaxModels = (kind: LlmConnectorKind): string => (kind === "ollama" ? "1" : "");

export function connectorForm(c?: LlmConnector): ConnectorForm {
  return {
    name: c?.name ?? "",
    kind: c?.kind ?? "openai_compat",
    base_url: c?.base_url ?? "",
    key: "",
    remove_key: false,
    allow_private_network: c?.allow_private_network ?? false,
    systemone_path: c?.systemone_path ?? SYSTEMONE_PATHS[0],
    anthropic_version: c?.anthropic_version ?? "",
    timeout_secs: String(c?.timeout_secs ?? 600),
    max_concurrency: String(c?.max_concurrency ?? 4),
    max_models: c?.max_models ? String(c.max_models) : "",
    enabled: c?.enabled ?? true,
  };
}

/** True when saving would drop the stored key (§ 4.8): address or kind changed, no new key sent. */
export function keyWillBeCleared(c: LlmConnector, f: ConnectorForm): boolean {
  if (c.key_hint === null || f.key.trim() !== "") return false;
  return f.base_url.trim() !== c.base_url || f.kind !== c.kind;
}

export type ConnectorErrors = Partial<
  Record<"timeout_secs" | "max_concurrency" | "max_models", string>
>;

export function validateConnector(f: ConnectorForm): ConnectorErrors {
  const e: ConnectorErrors = {};
  const to = parseInteger(f.timeout_secs);
  if (to === "invalid" || to === null || to < 10 || to > 3600) e.timeout_secs = "range";
  const mc = parseInteger(f.max_concurrency);
  if (mc === "invalid" || mc === null || mc < 1 || mc > 64) e.max_concurrency = "range";
  const mm = parseInteger(f.max_models);
  if (mm === "invalid" || (mm !== null && (mm < 1 || mm > 64))) e.max_models = "range";
  return e;
}

function kindFields(f: ConnectorForm) {
  return {
    systemone_path: f.kind === "systemone" ? f.systemone_path : null,
    anthropic_version: f.kind === "anthropic" ? f.anthropic_version.trim() || null : null,
  };
}

export function buildConnectorCreate(f: ConnectorForm): CreateLlmConnectorRequest {
  const key = f.key.trim();
  return {
    name: f.name.trim(),
    kind: f.kind,
    base_url: f.base_url.trim(),
    key: key || null,
    allow_private_network: f.allow_private_network,
    ...kindFields(f),
    timeout_secs: parseInteger(f.timeout_secs) as number,
    max_concurrency: parseInteger(f.max_concurrency) as number,
    max_models: parseInteger(f.max_models) as number | null,
    enabled: f.enabled,
  };
}

/** Only changed fields; `key` only when a new key is typed or removal is chosen. */
export function buildConnectorPatch(c: LlmConnector, f: ConnectorForm): UpdateLlmConnectorRequest {
  const p: UpdateLlmConnectorRequest = {};
  if (f.name.trim() !== c.name) p.name = f.name.trim();
  if (f.kind !== c.kind) p.kind = f.kind;
  if (f.base_url.trim() !== c.base_url) p.base_url = f.base_url.trim();
  const key = f.key.trim();
  if (key) p.key = key;
  else if (f.remove_key && c.key_hint !== null) p.key = null;
  if (f.allow_private_network !== c.allow_private_network)
    p.allow_private_network = f.allow_private_network;
  const kf = kindFields(f);
  if (kf.systemone_path !== c.systemone_path) p.systemone_path = kf.systemone_path;
  if (kf.anthropic_version !== c.anthropic_version) p.anthropic_version = kf.anthropic_version;
  const to = parseInteger(f.timeout_secs);
  if (typeof to === "number" && to !== c.timeout_secs) p.timeout_secs = to;
  const mc = parseInteger(f.max_concurrency);
  if (typeof mc === "number" && mc !== c.max_concurrency) p.max_concurrency = mc;
  const mm = parseInteger(f.max_models);
  if (mm !== "invalid" && mm !== c.max_models) p.max_models = mm;
  if (f.enabled !== c.enabled) p.enabled = f.enabled;
  return p;
}

/** The parts of `last_test_details` the screen shows; anything else is ignored (never a body). */
export interface TestDetails {
  latency_ms?: number;
  http_status?: number;
  error_class?: string;
  models: string[];
}

export function parseTestDetails(raw: unknown): TestDetails {
  const out: TestDetails = { models: [] };
  if (!raw || typeof raw !== "object") return out;
  const d = raw as Record<string, unknown>;
  if (typeof d.latency_ms === "number") out.latency_ms = d.latency_ms;
  if (typeof d.http_status === "number") out.http_status = d.http_status;
  if (typeof d.error_class === "string") out.error_class = d.error_class.slice(0, 64);
  if (Array.isArray(d.models))
    out.models = d.models
      .filter((m): m is string => typeof m === "string")
      .slice(0, 50)
      .map((m) => m.slice(0, 200));
  return out;
}

// --- model form ------------------------------------------------------------------------------

export interface ModelForm {
  model_name: string;
  display_name: string;
  context_tokens: string;
  max_output_tokens: string;
  supports_tools: boolean;
  supports_json_schema: boolean;
  supports_sampling_params: boolean;
  supports_seed: boolean;
  price_input: string;
  price_output: string;
  price_cache_read: string;
  price_cache_write: string;
  enabled: boolean;
  weights_digest: string;
}

export function modelForm(m?: LlmModel): ModelForm {
  return {
    model_name: m?.model_name ?? "",
    display_name: m?.display_name ?? "",
    context_tokens: String(m?.context_tokens ?? 128000),
    max_output_tokens: String(m?.max_output_tokens ?? 8192),
    supports_tools: m?.supports_tools ?? true,
    supports_json_schema: m?.supports_json_schema ?? true,
    supports_sampling_params: m?.supports_sampling_params ?? true,
    supports_seed: m?.supports_seed ?? false,
    price_input: microsToText(m?.price_input),
    price_output: microsToText(m?.price_output),
    price_cache_read: microsToText(m?.price_cache_read),
    price_cache_write: microsToText(m?.price_cache_write),
    enabled: m?.enabled ?? true,
    weights_digest: m?.weights_digest ?? "",
  };
}

export type ModelErrors = Partial<
  Record<
    | "model_name"
    | "context_tokens"
    | "max_output_tokens"
    | "price_input"
    | "price_output"
    | "price_cache_read"
    | "price_cache_write",
    string
  >
>;

const PRICE_FIELDS = [
  "price_input",
  "price_output",
  "price_cache_read",
  "price_cache_write",
] as const;

export function validateModel(f: ModelForm, creating: boolean): ModelErrors {
  const e: ModelErrors = {};
  if (creating && !f.model_name.trim()) e.model_name = "required";
  for (const k of ["context_tokens", "max_output_tokens"] as const) {
    const n = parseInteger(f[k], 100_000_000);
    if (n === "invalid" || n === null || n < 1) e[k] = "invalid_format";
  }
  for (const k of PRICE_FIELDS) if (parseUsd(f[k]) === "invalid") e[k] = "invalid_format";
  return e;
}

function prices(f: ModelForm) {
  const num = (s: string) => {
    const v = parseUsd(s);
    return v === "invalid" ? null : v;
  };
  return {
    price_input: num(f.price_input),
    price_output: num(f.price_output),
    price_cache_read: num(f.price_cache_read),
    price_cache_write: num(f.price_cache_write),
  };
}

export function buildModelCreate(connectorId: string, f: ModelForm): CreateLlmModelRequest {
  return {
    connector_id: connectorId,
    model_name: f.model_name.trim(),
    display_name: f.display_name.trim() || null,
    context_tokens: parseInteger(f.context_tokens) as number,
    max_output_tokens: parseInteger(f.max_output_tokens) as number,
    supports_tools: f.supports_tools,
    supports_json_schema: f.supports_json_schema,
    supports_sampling_params: f.supports_sampling_params,
    supports_seed: f.supports_seed,
    ...prices(f),
    enabled: f.enabled,
    weights_digest: f.weights_digest.trim() || null,
  };
}

export function buildModelPatch(m: LlmModel, f: ModelForm): UpdateLlmModelRequest {
  const p: UpdateLlmModelRequest = {};
  if (f.display_name.trim() && f.display_name.trim() !== m.display_name)
    p.display_name = f.display_name.trim();
  const ctx = parseInteger(f.context_tokens);
  if (typeof ctx === "number" && ctx !== m.context_tokens) p.context_tokens = ctx;
  const out = parseInteger(f.max_output_tokens);
  if (typeof out === "number" && out !== m.max_output_tokens) p.max_output_tokens = out;
  for (const k of [
    "supports_tools",
    "supports_json_schema",
    "supports_sampling_params",
    "supports_seed",
    "enabled",
  ] as const)
    if (f[k] !== m[k]) p[k] = f[k];
  const pr = prices(f);
  for (const k of PRICE_FIELDS) if (pr[k] !== m[k]) p[k] = pr[k];
  const digest = f.weights_digest.trim() || null;
  if (digest !== m.weights_digest) p.weights_digest = digest;
  return p;
}

// --- agent groups ----------------------------------------------------------------------------

/** What the editors need to know about a model that may be offered to a group. */
export interface ModelOption {
  id: string;
  connector_id: string;
  connector_name: string;
  display_name: string;
  model_name: string;
  enabled: boolean;
  connector_enabled: boolean;
  supports_tools: boolean;
  supports_json_schema: boolean;
  priced: boolean;
}

export function modelOptions(
  connectors: readonly LlmConnector[],
  modelsByConnector: ReadonlyMap<string, readonly LlmModel[]>,
): ModelOption[] {
  const out: ModelOption[] = [];
  for (const c of connectors)
    for (const m of modelsByConnector.get(c.id) ?? [])
      out.push({
        id: m.id,
        connector_id: c.id,
        connector_name: c.name,
        display_name: m.display_name,
        model_name: m.model_name,
        enabled: m.enabled,
        connector_enabled: c.enabled,
        supports_tools: m.supports_tools,
        supports_json_schema: m.supports_json_schema,
        priced: m.price_input !== null && m.price_output !== null,
      });
  return out;
}

/** Fallback when the capabilities of a referenced model are not loaded: a `ModelRef` only. */
export function optionFromRef(r: ModelRef): ModelOption {
  return {
    id: r.id,
    connector_id: r.connector_id,
    connector_name: r.connector_name,
    display_name: r.display_name,
    model_name: r.model_name,
    enabled: r.usable,
    connector_enabled: r.usable,
    supports_tools: true,
    supports_json_schema: true,
    priced: true,
  };
}

export type GroupWarning =
  | { code: "empty" }
  | { code: "no_tools"; model: string }
  | { code: "disabled"; model: string }
  | { code: "unpriced"; model: string }
  | { code: "critic_same_family" };

export interface GroupDraft {
  fallback: string[];
  ensemble: string[];
  max_iterations: string;
  max_output_tokens: string;
  decision_engine: "" | "systemone" | "structured_llm";
}

/** `[primary, ...backups]` of a group (§ 34.10). */
export function chainOf(cfg: Pick<AgentGroupConfig, "primary" | "backups">): ModelRef[] {
  return [cfg.primary, ...cfg.backups];
}

export function draftOf(cfg: AgentGroupConfig | undefined): GroupDraft {
  return {
    fallback: cfg ? chainOf(cfg).map((m) => m.id) : [],
    ensemble: cfg?.ensemble_models.map((m) => m.id) ?? [],
    max_iterations: String(cfg?.max_iterations ?? 20),
    max_output_tokens: cfg?.max_output_tokens ? String(cfg.max_output_tokens) : "",
    decision_engine: cfg?.decision_engine ?? "",
  };
}

export function draftEqual(a: GroupDraft, b: GroupDraft): boolean {
  return (
    a.fallback.join() === b.fallback.join() &&
    a.ensemble.join() === b.ensemble.join() &&
    a.max_iterations === b.max_iterations &&
    a.max_output_tokens === b.max_output_tokens &&
    a.decision_engine === b.decision_engine
  );
}

/** Capability warnings for a draft; the API validates again (§ 3.2, § 21.1). */
export function groupWarnings(
  group: AgentGroup,
  draft: GroupDraft,
  options: ReadonlyMap<string, ModelOption>,
): GroupWarning[] {
  const out: GroupWarning[] = [];
  if (draft.fallback.length === 0 && group !== "decision") out.push({ code: "empty" });
  const seen = new Set<string>();
  for (const id of [...draft.fallback, ...draft.ensemble]) {
    if (seen.has(id)) continue;
    seen.add(id);
    const m = options.get(id);
    if (!m) continue;
    const label = m.display_name;
    if (!m.enabled || !m.connector_enabled) out.push({ code: "disabled", model: label });
    if (GROUPS_NEEDING_TOOLS.has(group) && !m.supports_tools)
      out.push({ code: "no_tools", model: label });
    if (!m.priced) out.push({ code: "unpriced", model: label });
  }
  return out;
}

/** Leading letters of a model name without a provider prefix: `anthropic/claude-4` -> `claude`. */
export function modelFamily(modelName: string): string {
  const base = modelName.toLowerCase().split("/").pop() ?? "";
  return /^[a-z]+/.exec(base)?.[0] ?? base;
}

/** The Critic should come from another model family than the Hunters (§ 22 recommendation). */
export function criticSharesFamily(
  hunters: GroupDraft | undefined,
  critic: GroupDraft | undefined,
  options: ReadonlyMap<string, ModelOption>,
): boolean {
  const families = (d: GroupDraft | undefined) =>
    new Set(
      [...(d?.fallback.slice(0, 1) ?? []), ...(d?.ensemble ?? [])]
        .map((id) => options.get(id))
        .filter((m): m is ModelOption => !!m)
        .map((m) => modelFamily(m.model_name)),
    );
  const h = families(hunters);
  return [...families(critic)].some((f) => h.has(f));
}

export function moveItem<T>(list: readonly T[], index: number, delta: -1 | 1): T[] {
  const to = index + delta;
  if (index < 0 || index >= list.length || to < 0 || to >= list.length) return [...list];
  const next = [...list];
  const [item] = next.splice(index, 1);
  next.splice(to, 0, item as T);
  return next;
}

export function buildPutConfig(
  group: AgentGroup,
  draft: GroupDraft,
  projectId?: string,
): PutAgentConfigParams {
  const iter = parseInteger(draft.max_iterations);
  const out = parseInteger(draft.max_output_tokens);
  return {
    ...(projectId ? { project_id: projectId } : {}),
    agent_group: group,
    // § 34.10: the old editor's ordered list becomes primary + at most two backups.
    primary_model_id: draft.fallback[0] ?? "",
    backup_model_ids: draft.fallback.slice(1),
    ...(GROUPS_WITH_ENSEMBLE.has(group) ? { ensemble_models: draft.ensemble } : {}),
    max_iterations: typeof iter === "number" ? iter : null,
    max_output_tokens: typeof out === "number" ? out : null,
    ...(group === "decision" ? { decision_engine: draft.decision_engine || null } : {}),
  };
}

export function validateDraft(d: GroupDraft): {
  max_iterations?: string;
  max_output_tokens?: string;
} {
  const e: { max_iterations?: string; max_output_tokens?: string } = {};
  const it = parseInteger(d.max_iterations);
  if (it === "invalid" || it === null || it < 1 || it > 60) e.max_iterations = "range";
  const out = parseInteger(d.max_output_tokens);
  if (out === "invalid" || (typeof out === "number" && out < 1))
    e.max_output_tokens = "invalid_format";
  return e;
}
