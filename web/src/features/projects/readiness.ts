import type { Project } from "@/api/types";
import type { MessageKey } from "@/i18n";

export interface ReadinessStep {
  key: MessageKey;
  done: boolean;
}

/**
 * The steps of a project's readiness card. A verified public repository needs no token
 * (ADR 0039): everyone sees that step, done. Otherwise the credential step is shown to admins
 * only (others never see credentials).
 */
export function readinessSteps(
  project: Pick<Project, "repo_url" | "repo_visibility" | "github_credential" | "stage_url">,
  isAdmin: boolean,
  memberCount: number | undefined,
): ReadinessStep[] {
  const access: ReadinessStep[] =
    project.repo_visibility === "public"
      ? [{ key: "project.ready.public", done: true }]
      : isAdmin
        ? [{ key: "project.ready.credential", done: !!project.github_credential }]
        : [];
  return [
    { key: "project.ready.repo", done: !!project.repo_url },
    ...access,
    { key: "project.ready.stage", done: !!project.stage_url },
    { key: "project.ready.members", done: (memberCount ?? 0) > 0 },
  ];
}
