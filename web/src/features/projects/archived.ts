// Pure helpers of the archived-projects view (ADR 0051, docs/design/stage2.md § 35.2).

import { isApiError } from "@/api/errors";
import type { ArchivedProject } from "@/api/types";

/** A scan or a profile run of the project is still active: the server refuses a delete. */
export function hasActiveWork(p: Pick<ArchivedProject, "active_scans" | "active_profile_runs">) {
  return p.active_scans > 0 || p.active_profile_runs > 0;
}

/** The server compares the exact name after trimming; the button follows the same rule. */
export function nameMatches(typed: string, name: string): boolean {
  return typed.trim() === name.trim() && name.trim() !== "";
}

/** The documented refusals of `projects.delete` (§ 35.2): a running job, or a wrong name. */
export function deleteRefusal(e: unknown): "active" | "mismatch" | null {
  if (!isApiError(e) || e.code !== "validation_failed") return null;
  const project = e.fieldReason("project");
  if (project === "scan_active" || project === "profile_run_active") return "active";
  if (e.fieldReason("confirm_name") === "mismatch") return "mismatch";
  return null;
}
