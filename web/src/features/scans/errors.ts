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
      if (e.fieldReason("repository") === "repository_not_accessible") {
        return t("scans.err.repository_not_accessible");
      }
      const repo = e.fieldReason("repository") ?? e.fieldReason("credential_required");
      if (repo || e.fields.some((f) => f.field === "credential_required")) {
        return t("scans.err.no_access");
      }
      if (e.fields.some((f) => f.reason === "no_connector")) return t("scans.err.no_connector");
      if (e.fields.some((f) => f.field === "models" || f.reason === "no_usable_models")) {
        return t(
          scanKind === "quick" || scanKind === "targeted"
            ? "scans.err.no_models_quick"
            : "scans.err.no_models",
        );
      }
      if (e.fieldReason("kind") === "no_pack_applies") return t("targeted.unavail.no_pack_applies");
      if (e.fieldReason("kind")) return t("scans.err.kind");
    }
  }
  return errorText(t, e);
}

const CONTINUE_REFUSALS: readonly string[] = [
  "kind_not_continuable",
  "not_unfinished",
  "no_usable_work",
  "already_continued",
  "superseded",
  "too_old",
  "data_pruned",
];

/**
 * Refusals of `scans.continue` (§ 32.4): the eligibility reasons 2-8 come as `validation_failed`
 * on the field `scan_id` with the reason as text; the rest is refused as for `scans.start`.
 */
export function continueErrorText(t: T, e: unknown, scanKind: ScanKind = "full"): string {
  if (isApiError(e) && e.code === "validation_failed") {
    const reason = e.fieldReason("scan_id");
    if (reason) {
      return CONTINUE_REFUSALS.includes(reason)
        ? t(`scans.continue.reason.${reason}` as MessageKey)
        : t("scans.continue.reason.unknown");
    }
  }
  return startErrorText(t, e, "scan", scanKind);
}
