// What a scan type needs and why it cannot be started now (`scans.availability`, ADR 0043).
// The server decides and checks again on every start; this only shows its answer: the reason in
// plain words and, for an administrator, a link to the place that fixes it.

import { useRpc } from "@/api/queries";
import type { AgentGroup, Project, RepoAccess, ScanKindAvailability } from "@/api/types";
import type { MessageKey, Vars } from "@/i18n";
import { formatDuration } from "./logic";

/** `scans.availability` of a project; `enabled` false while a dialog is closed. */
export function useScanAvailability(projectId: string, enabled = true) {
  return useRpc("scans.availability", { project_id: projectId }, { enabled });
}

/** The reason as a sentence, and where an administrator fixes it. */
export function reasonView(
  a: ScanKindAvailability,
  project: Pick<Project, "id"> & { repo_access?: RepoAccess | null },
  isAdmin: boolean,
  t: (k: MessageKey, v?: Vars) => string,
): { text: string; fix: { to: string; label: string } | null } | null {
  if (a.available || !a.reason) return null;
  switch (a.reason) {
    case "not_allowed":
      return { text: t("scans.unavail.not_allowed"), fix: null };
    case "scan_active":
      return { text: t("scans.unavail.scan_active"), fix: null };
    case "project_not_ready":
      return {
        text: t("scans.unavail.project_not_ready"),
        fix: isAdmin
          ? { to: `/projects/${project.id}/settings`, label: t("scans.unavail.fix_project") }
          : null,
      };
    // § 35.1: the assigned token cannot read the repository. The plain reason sits in the
    // start dialog and on the overview, next to the manual check.
    case "repository_not_accessible":
      return {
        text: project.repo_access
          ? t("scans.unavail.repository_not_accessible_short")
          : t("scans.unavail.repository_not_accessible"),
        fix: isAdmin
          ? { to: `/projects/${project.id}/settings`, label: t("scans.unavail.fix_project") }
          : null,
      };
    case "cap_reached":
      return {
        text:
          a.retry_after_seconds !== null && a.daily_cap !== null
            ? t("scans.unavail.cap_reached", {
                used: a.used_today,
                cap: a.daily_cap,
                time: formatDuration(Math.max(60, a.retry_after_seconds) * 1000),
              })
            : t("scans.unavail.cap_reached_unknown", { used: a.used_today }),
        fix: null,
      };
    case "no_connector":
      return {
        text: t(isAdmin ? "scans.unavail.no_connector" : "scans.unavail.no_connector_member"),
        fix: isAdmin ? { to: "/admin/llm", label: t("scans.unavail.fix_connectors") } : null,
      };
    case "no_usable_models":
      return {
        text: t(
          isAdmin ? "scans.unavail.no_usable_models" : "scans.unavail.no_usable_models_member",
          { group: groupLabel(t, a.group) },
        ),
        fix: isAdmin ? { to: "/admin/llm", label: t("scans.unavail.fix_groups") } : null,
      };
    // § 34.8: every model of a group is out; an administrator puts one back on the LLM settings.
    case "models_out_of_rotation":
      return {
        text: t(
          isAdmin
            ? "scans.unavail.models_out_of_rotation"
            : "scans.unavail.models_out_of_rotation_member",
          { group: groupLabel(t, a.group) },
        ),
        fix: isAdmin ? { to: "/admin/llm", label: t("scans.unavail.fix_rotation") } : null,
      };
    // § 36.4: targeted scans only (the preview carries it); settings cannot fix it.
    case "no_pack_applies":
      return { text: t("targeted.unavail.no_pack_applies"), fix: null };
  }
}

function groupLabel(t: (k: MessageKey) => string, group: AgentGroup | null): string {
  return group ? t(`llm.group_${group}` as MessageKey) : "—";
}
