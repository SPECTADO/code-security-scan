// Pure logic of the global scan settings screen (docs/design/stage2.md § 3.3, § 17, § 21.1).

import type { DecisionMode, ScanSettings, UpdateScanSettingsRequest } from "@/api/types";
import { microsToText, parseInteger, parseLines, parseUsd, sameList } from "./money";

export interface ScanSettingsForm {
  cost_ceiling: string;
  /** Empty = half of the full-scan ceiling. */
  targeted_cost_ceiling: string;
  token_ceiling: string;
  wall_clock_minutes: string;
  critic_reserve_pct: string;
  reverify_ceiling: string;
  isolated_tests_default: boolean;
  egress_hosts: string;
  llm_debug_log_days: string;
  carry_over_first: boolean;
  decision_mode_default: DecisionMode;
  manual_scans_per_day: string;
  tools_only_scans_per_day: string;
  reverify_per_day: string;
}

export function settingsForm(s: ScanSettings): ScanSettingsForm {
  return {
    cost_ceiling: microsToText(s.cost_ceiling_micros),
    targeted_cost_ceiling: microsToText(s.targeted_cost_ceiling_micros),
    token_ceiling: s.token_ceiling === null ? "" : String(s.token_ceiling),
    wall_clock_minutes: String(Math.round(s.wall_clock_limit_secs / 60)),
    critic_reserve_pct: String(s.critic_reserve_pct),
    reverify_ceiling: microsToText(s.reverify_ceiling_micros),
    isolated_tests_default: s.isolated_tests_default,
    egress_hosts: s.egress_hosts.join("\n"),
    llm_debug_log_days: String(s.llm_debug_log_days),
    carry_over_first: s.carry_over_first,
    decision_mode_default: s.decision_mode_default,
    manual_scans_per_day: String(s.manual_scans_per_day),
    tools_only_scans_per_day: String(s.tools_only_scans_per_day),
    reverify_per_day: String(s.reverify_per_day),
  };
}

export type SettingsField =
  | "cost_ceiling"
  | "targeted_cost_ceiling"
  | "token_ceiling"
  | "wall_clock_minutes"
  | "critic_reserve_pct"
  | "reverify_ceiling"
  | "llm_debug_log_days"
  | "manual_scans_per_day"
  | "tools_only_scans_per_day"
  | "reverify_per_day";

/** Client-side range checks (the API checks again): field -> `required` / `invalid_format` / `out_of_range`. */
export function validateSettings(f: ScanSettingsForm): Partial<Record<SettingsField, string>> {
  const e: Partial<Record<SettingsField, string>> = {};
  const usd = (k: "cost_ceiling" | "reverify_ceiling") => {
    const v = parseUsd(f[k]);
    if (v === null) e[k] = "required";
    else if (v === "invalid") e[k] = "invalid_format";
    else if (v < 0) e[k] = "out_of_range";
  };
  usd("cost_ceiling");
  usd("reverify_ceiling");
  const targeted = parseUsd(f.targeted_cost_ceiling);
  if (targeted === "invalid") e.targeted_cost_ceiling = "invalid_format";
  const tok = parseInteger(f.token_ceiling);
  if (tok === "invalid") e.token_ceiling = "invalid_format";
  else if (typeof tok === "number" && tok < 1) e.token_ceiling = "out_of_range";
  const int = (k: SettingsField, min: number, max: number) => {
    const v = parseInteger(f[k as keyof ScanSettingsForm] as string);
    if (v === null) e[k] = "required";
    else if (v === "invalid") e[k] = "invalid_format";
    else if (v < min || v > max) e[k] = "out_of_range";
  };
  int("wall_clock_minutes", 1, 10080);
  int("critic_reserve_pct", 0, 100);
  int("llm_debug_log_days", 0, 90);
  int("manual_scans_per_day", 0, 1000);
  int("tools_only_scans_per_day", 0, 1000);
  int("reverify_per_day", 0, 1000);
  return e;
}

/** Only changed fields (PATCH semantics); call after `validateSettings` found no error. */
export function buildSettingsPatch(
  s: ScanSettings,
  f: ScanSettingsForm,
): UpdateScanSettingsRequest {
  const p: UpdateScanSettingsRequest = {};
  const cost = parseUsd(f.cost_ceiling);
  if (typeof cost === "number" && cost !== s.cost_ceiling_micros) p.cost_ceiling_micros = cost;
  // An empty field sends `null`: back to half of the full-scan ceiling.
  const targeted = parseUsd(f.targeted_cost_ceiling);
  if (targeted !== "invalid" && targeted !== s.targeted_cost_ceiling_micros)
    p.targeted_cost_ceiling_micros = targeted;
  const rev = parseUsd(f.reverify_ceiling);
  if (typeof rev === "number" && rev !== s.reverify_ceiling_micros) p.reverify_ceiling_micros = rev;
  const tok = parseInteger(f.token_ceiling);
  if (tok !== "invalid" && tok !== s.token_ceiling) p.token_ceiling = tok;
  const wall = parseInteger(f.wall_clock_minutes);
  if (typeof wall === "number" && wall * 60 !== s.wall_clock_limit_secs)
    p.wall_clock_limit_secs = wall * 60;
  const reserve = parseInteger(f.critic_reserve_pct);
  if (typeof reserve === "number" && reserve !== s.critic_reserve_pct)
    p.critic_reserve_pct = reserve;
  if (f.isolated_tests_default !== s.isolated_tests_default)
    p.isolated_tests_default = f.isolated_tests_default;
  const hosts = parseLines(f.egress_hosts, true);
  if (!sameList(hosts, s.egress_hosts)) p.egress_hosts = hosts;
  const days = parseInteger(f.llm_debug_log_days);
  if (typeof days === "number" && days !== s.llm_debug_log_days) p.llm_debug_log_days = days;
  if (f.carry_over_first !== s.carry_over_first) p.carry_over_first = f.carry_over_first;
  if (f.decision_mode_default !== s.decision_mode_default)
    p.decision_mode_default = f.decision_mode_default;
  const manual = parseInteger(f.manual_scans_per_day);
  if (typeof manual === "number" && manual !== s.manual_scans_per_day)
    p.manual_scans_per_day = manual;
  const toolsOnly = parseInteger(f.tools_only_scans_per_day);
  if (typeof toolsOnly === "number" && toolsOnly !== s.tools_only_scans_per_day)
    p.tools_only_scans_per_day = toolsOnly;
  const rv = parseInteger(f.reverify_per_day);
  if (typeof rv === "number" && rv !== s.reverify_per_day) p.reverify_per_day = rv;
  return p;
}

/** Hosts that look like a URL or carry a path/port are a common mistake; flag them in the UI. */
export function suspiciousHosts(hosts: readonly string[]): string[] {
  return hosts.filter((h) => /[/:@?#]/.test(h) || /^\s|\s$/.test(h));
}
