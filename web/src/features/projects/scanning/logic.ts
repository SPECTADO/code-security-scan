// Pure logic of Project › Scanning (docs/design/stage2.md § 6, § 7, § 18, § 21.1, § 22).

import type {
  CommandMode,
  ProjectDecisionMode,
  ProjectRegistry,
  ProjectScanConfig,
  PutRegistryParams,
  RegistryKind,
  SubmoduleMode,
  UpdateProjectScanConfigRequest,
} from "@/api/types";
import {
  microsToText,
  parseInteger,
  parseLines,
  parseUsd,
  sameList,
} from "@/features/admin/scan-settings/money";

export type TriState = "inherit" | "on" | "off";

export interface ScanConfigForm {
  branch: string;
  cost_ceiling: string;
  targeted_cost_ceiling: string;
  token_ceiling: string;
  wall_clock_minutes: string;
  manual_scans_per_day: string;
  tools_only_scans_per_day: string;
  reverify_per_day: string;
  isolated_tests: TriState;
  decision_mode: ProjectDecisionMode;
  install_mode: CommandMode;
  install_command: string;
  build_mode: CommandMode;
  build_command: string;
  ignore_install_scripts: boolean;
  extra_egress_hosts: string;
  deprioritised_paths: string;
  submodules: SubmoduleMode;
}

const tri = (v: boolean | null): TriState => (v === null ? "inherit" : v ? "on" : "off");

export function configForm(c: ProjectScanConfig): ScanConfigForm {
  return {
    branch: c.branch ?? "",
    cost_ceiling: microsToText(c.cost_ceiling_micros),
    targeted_cost_ceiling: microsToText(c.targeted_cost_ceiling_micros),
    token_ceiling: c.token_ceiling === null ? "" : String(c.token_ceiling),
    wall_clock_minutes:
      c.wall_clock_limit_secs === null ? "" : String(Math.round(c.wall_clock_limit_secs / 60)),
    manual_scans_per_day: c.manual_scans_per_day === null ? "" : String(c.manual_scans_per_day),
    tools_only_scans_per_day:
      c.tools_only_scans_per_day === null ? "" : String(c.tools_only_scans_per_day),
    reverify_per_day: c.reverify_per_day === null ? "" : String(c.reverify_per_day),
    isolated_tests: tri(c.isolated_tests),
    decision_mode: c.decision_mode,
    install_mode: c.install_mode,
    install_command: c.admin?.install_command ?? "",
    build_mode: c.build_mode,
    build_command: c.admin?.build_command ?? "",
    ignore_install_scripts: c.ignore_install_scripts,
    extra_egress_hosts: (c.admin?.extra_egress_hosts ?? []).join("\n"),
    deprioritised_paths: c.deprioritised_paths.join("\n"),
    submodules: c.submodules,
  };
}

export type ConfigField =
  | "branch"
  | "cost_ceiling"
  | "targeted_cost_ceiling"
  | "token_ceiling"
  | "wall_clock_minutes"
  | "manual_scans_per_day"
  | "tools_only_scans_per_day"
  | "reverify_per_day"
  | "install_command"
  | "build_command";

/** Optional (empty = inherit) numeric fields and the required commands of the `custom` modes. */
export function validateConfig(f: ScanConfigForm): Partial<Record<ConfigField, string>> {
  const e: Partial<Record<ConfigField, string>> = {};
  const cost = parseUsd(f.cost_ceiling);
  if (cost === "invalid") e.cost_ceiling = "invalid_format";
  if (parseUsd(f.targeted_cost_ceiling) === "invalid") e.targeted_cost_ceiling = "invalid_format";
  const int = (k: ConfigField, min: number, max: number) => {
    const v = parseInteger(f[k as keyof ScanConfigForm] as string);
    if (v === "invalid") e[k] = "invalid_format";
    else if (typeof v === "number" && (v < min || v > max)) e[k] = "out_of_range";
  };
  int("token_ceiling", 1, 1_000_000_000_000);
  int("wall_clock_minutes", 1, 10080);
  int("manual_scans_per_day", 0, 1000);
  int("tools_only_scans_per_day", 0, 1000);
  int("reverify_per_day", 0, 1000);
  if (f.branch.length > 255 || /\s/.test(f.branch.trim())) e.branch = "invalid_format";
  if (f.install_mode === "custom" && !f.install_command.trim()) e.install_command = "required";
  if (f.build_mode === "custom" && !f.build_command.trim()) e.build_command = "required";
  return e;
}

const optInt = (s: string): number | null => {
  const v = parseInteger(s);
  return typeof v === "number" ? v : null;
};

/** True when saving sends a custom command (those run code: the API asks for a step-up). */
export function sendsCustomCommand(c: ProjectScanConfig, f: ScanConfigForm): boolean {
  const p = buildConfigPatch(c, f);
  return Boolean(p.install_command || p.build_command);
}

/** PATCH of changed fields only; `null` clears an override. Admin-only fields only for admins. */
export function buildConfigPatch(
  c: ProjectScanConfig,
  f: ScanConfigForm,
): UpdateProjectScanConfigRequest {
  const b = configForm(c);
  const p: UpdateProjectScanConfigRequest = {};
  if (f.branch.trim() !== b.branch) p.branch = f.branch.trim() || null;
  if (f.cost_ceiling.trim() !== b.cost_ceiling) {
    const v = parseUsd(f.cost_ceiling);
    if (v !== "invalid") p.cost_ceiling_micros = v;
  }
  if (f.targeted_cost_ceiling.trim() !== b.targeted_cost_ceiling) {
    const v = parseUsd(f.targeted_cost_ceiling);
    if (v !== "invalid") p.targeted_cost_ceiling_micros = v;
  }
  if (f.token_ceiling.trim() !== b.token_ceiling) p.token_ceiling = optInt(f.token_ceiling);
  if (f.wall_clock_minutes.trim() !== b.wall_clock_minutes) {
    const m = optInt(f.wall_clock_minutes);
    p.wall_clock_limit_secs = m === null ? null : m * 60;
  }
  if (f.manual_scans_per_day.trim() !== b.manual_scans_per_day)
    p.manual_scans_per_day = optInt(f.manual_scans_per_day);
  if (f.tools_only_scans_per_day.trim() !== b.tools_only_scans_per_day)
    p.tools_only_scans_per_day = optInt(f.tools_only_scans_per_day);
  if (f.reverify_per_day.trim() !== b.reverify_per_day)
    p.reverify_per_day = optInt(f.reverify_per_day);
  if (f.isolated_tests !== b.isolated_tests)
    p.isolated_tests = f.isolated_tests === "inherit" ? null : f.isolated_tests === "on";
  if (f.decision_mode !== b.decision_mode) p.decision_mode = f.decision_mode;
  if (f.ignore_install_scripts !== b.ignore_install_scripts)
    p.ignore_install_scripts = f.ignore_install_scripts;
  if (f.submodules !== b.submodules) p.submodules = f.submodules;
  if (!sameList(parseLines(f.deprioritised_paths), parseLines(b.deprioritised_paths)))
    p.deprioritised_paths = parseLines(f.deprioritised_paths);
  if (c.admin) {
    if (f.install_mode !== b.install_mode) p.install_mode = f.install_mode;
    if (f.build_mode !== b.build_mode) p.build_mode = f.build_mode;
    const inst = f.install_mode === "custom" ? f.install_command.trim() : "";
    if (inst !== (b.install_mode === "custom" ? b.install_command.trim() : ""))
      p.install_command = inst || null;
    const bld = f.build_mode === "custom" ? f.build_command.trim() : "";
    if (bld !== (b.build_mode === "custom" ? b.build_command.trim() : ""))
      p.build_command = bld || null;
    if (!sameList(parseLines(f.extra_egress_hosts, true), parseLines(b.extra_egress_hosts, true)))
      p.extra_egress_hosts = parseLines(f.extra_egress_hosts, true);
  }
  return p;
}

/** Heuristic for the warning "do not paste credentials into commands" (§ 21.1). */
export function looksLikeCredential(command: string): boolean {
  return (
    /\b(ghp_|gho_|ghs_|github_pat_|glpat-|npm_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{12,})/.test(command) ||
    /(?:token|password|passwd|secret|apikey|api_key)\s*[=:]\s*\S{6,}/i.test(command) ||
    /\/\/[^/\s:@]+:[^@\s]+@/.test(command)
  );
}

// --- registries ------------------------------------------------------------------------------

export const MAX_REGISTRIES = 10;

export interface RegistryForm {
  kind: RegistryKind;
  url: string;
  scope: string;
  token: string;
  remove_token: boolean;
}

export function registryForm(r?: ProjectRegistry): RegistryForm {
  return {
    kind: r?.kind ?? "npm",
    url: r?.url ?? "",
    scope: r?.scope ?? "",
    token: "",
    remove_token: false,
  };
}

/** Changing url, kind or scope clears the stored token unless a new one is sent (§ 7.8). */
export function tokenWillBeCleared(r: ProjectRegistry, f: RegistryForm): boolean {
  if (r.token_hint === null || f.token.trim() !== "" || f.remove_token) return false;
  return f.url.trim() !== r.url || f.kind !== r.kind || (f.scope.trim() || null) !== r.scope;
}

export function validateRegistry(f: RegistryForm): { url?: string; scope?: string } {
  const e: { url?: string; scope?: string } = {};
  if (!f.url.trim()) e.url = "required";
  else if (!/^https:\/\/\S+$/i.test(f.url.trim())) e.url = "https_required";
  if (f.kind === "go_proxy" && !f.scope.trim()) e.scope = "required";
  return e;
}

export function buildRegistryPut(
  projectId: string,
  existing: ProjectRegistry | null,
  f: RegistryForm,
): PutRegistryParams {
  const p: PutRegistryParams = {
    project_id: projectId,
    id: existing?.id ?? null,
    kind: f.kind,
    url: f.url.trim(),
    scope: f.scope.trim() || null,
  };
  const token = f.token.trim();
  if (token) p.token = token;
  else if (f.remove_token && existing?.token_hint) p.token = null;
  return p;
}
