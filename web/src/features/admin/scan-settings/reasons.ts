import { isApiError } from "@/api/errors";
import type { MessageKey } from "@/i18n";
import { reasonText } from "@/lib/errors";

type T = (key: MessageKey, vars?: Record<string, string | number>) => string;

// Reasons the stage-2 methods add to `validation_failed` fields (docs/api/stage2.md); anything
// else falls back to the stage-1 texts and then to the generic "not valid (<reason>)".
const OWN: Record<string, MessageKey> = {
  https_required: "reasons2.https_required",
  private_address: "reasons2.private_address",
  invalid_cron: "reasons2.invalid_cron",
  too_frequent: "reasons2.too_frequent",
  invalid_time_zone: "reasons2.invalid_time_zone",
  out_of_range: "reasons2.out_of_range",
  conflict: "reasons2.conflict",
  too_many: "reasons2.too_many",
  not_supported: "reasons2.not_supported",
  gate_not_passed: "reasons2.gate_not_passed",
  invalid_scope: "reasons2.invalid_scope",
  unusable_model: "reasons2.unusable_model",
  missing_capability: "reasons2.missing_capability",
  benchmark_gate: "reasons2.benchmark_gate",
  needs_tools: "reasons2.needs_tools",
  needs_json_schema: "reasons2.needs_json_schema",
  model_disabled: "reasons2.model_disabled",
  unknown_model: "reasons2.unknown_model",
  wrong_model_kind: "reasons2.wrong_model_kind",
  no_decision_endpoint: "reasons2.no_decision_endpoint",
  not_openrouter: "reasons2.not_openrouter",
  section_not_allowed: "reasons2.section_not_allowed",
  duplicate_id: "reasons2.duplicate_id",
  invalid_id: "reasons2.invalid_id",
  not_allowed_for_group: "reasons2.not_allowed_for_group",
  missing_model: "reasons2.missing_model",
  no_usable_models: "reasons2.no_usable_models",
  connector_out: "reasons2.connector_out",
  in_use_as_decision_model: "reasons2.in_use_as_decision_model",
  no_decision_model: "reasons2.no_decision_model",
  not_a_decision_model: "reasons2.not_a_decision_model",
  decision_model_section: "reasons2.decision_model_section",
  unpriced: "reasons2.unpriced",
  out_of_rotation: "reasons2.out_of_rotation",
  used_by_project_override: "reasons2.used_by_project_override",
};

export function fieldReason(t: T, reason: string): string {
  const key = OWN[reason];
  return key ? t(key) : reasonText(t, reason);
}

/** Map of field name -> translated reason of a `validation_failed` error (stage-2 aware). */
export function serverFieldErrors(t: T, e: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isApiError(e)) return out;
  for (const f of e.fields) out[f.field] = fieldReason(t, f.reason);
  return out;
}
