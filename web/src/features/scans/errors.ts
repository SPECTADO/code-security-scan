// Error texts of the actions that start a scan (`scans.start`, `findings.reverify`). The server
// decides; this only turns its documented refusals (stage2.md § 21.1) into plain sentences.

import { isApiError } from "@/api/errors";
import type { ScanKind } from "@/api/types";
import type { MessageKey, Vars } from "@/i18n";
import { errorText } from "@/lib/errors";

type T = (key: MessageKey, vars?: Vars) => string;

export function startErrorText(
  t: T,
  e: unknown,
  kind: "scan" | "reverify",
  scanKind: ScanKind = "full",
): string {
  if (isApiError(e)) {
    if (e.code === "conflict") {
      return t(kind === "scan" ? "scans.err.conflict" : "scans.err.conflict_reverify");
    }
    if (e.code === "too_many_requests") {
      return t(kind === "scan" ? "scans.err.cap" : "scans.err.cap_reverify");
    }
    if (e.code === "validation_failed") {
      const repo = e.fieldReason("repository") ?? e.fieldReason("credential_required");
      if (repo || e.fields.some((f) => f.field === "credential_required")) {
        return t("scans.err.no_access");
      }
      if (e.fields.some((f) => f.reason === "no_connector")) return t("scans.err.no_connector");
      if (e.fields.some((f) => f.field === "models" || f.reason === "no_usable_models")) {
        return t(scanKind === "quick" ? "scans.err.no_models_quick" : "scans.err.no_models");
      }
      if (e.fieldReason("kind")) return t("scans.err.kind");
    }
  }
  return errorText(t, e);
}
