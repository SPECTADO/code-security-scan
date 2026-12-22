// TanStack Query helpers over the WebSocket client. Query keys are `[method, params]`.

import {
  type QueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
  useMutation,
  useQuery,
} from "@tanstack/react-query";
import { getWsClient } from "./connection";
import { isApiError } from "./errors";
import type { MethodName, ParamsOf, ResultOf } from "./methods";
import type { EventMessage } from "./ws/protocol";

export function rpcKey<M extends MethodName>(method: M, params?: ParamsOf<M>) {
  return params === undefined ? ([method] as const) : ([method, params] as const);
}

const NO_RETRY = new Set([
  "not_found",
  "forbidden",
  "unauthenticated",
  "bad_request",
  "unknown_method",
]);

export function useRpc<M extends MethodName>(
  method: M,
  params?: ParamsOf<M>,
  options: Omit<UseQueryOptions<ResultOf<M>, Error>, "queryKey" | "queryFn"> = {},
) {
  return useQuery<ResultOf<M>, Error>({
    queryKey: rpcKey(method, params),
    queryFn: () => getWsClient().rpc(method, params),
    retry: (count, err) => count < 2 && !(isApiError(err) && NO_RETRY.has(err.code)),
    ...options,
  });
}

/** Mutations are never retried automatically: after a dropped connection the outcome is unknown. */
export function useRpcMutation<M extends MethodName>(
  method: M,
  options: Omit<UseMutationOptions<ResultOf<M>, Error, ParamsOf<M>>, "mutationFn"> = {},
) {
  return useMutation<ResultOf<M>, Error, ParamsOf<M>>({
    mutationFn: (params) => getWsClient().rpc(method, params),
    retry: false,
    ...options,
  });
}

function dataField(e: EventMessage, field: string): string | undefined {
  const d = e.data as Record<string, unknown> | null;
  const v = d && typeof d === "object" ? d[field] : undefined;
  return typeof v === "string" ? v : undefined;
}

/** Invalidates every cached query whose method is one of `methods` (any params). */
function invalidateMethods(qc: QueryClient, methods: readonly MethodName[]): void {
  const set = new Set<string>(methods);
  void qc.invalidateQueries({ predicate: (q) => set.has(String(q.queryKey[0])) });
}

/**
 * Stage-2 events (docs/design/stage2.md § 21.2): the method results each one can change. Coarse on
 * purpose (every params of the method); WP9/WP10 may narrow them to the event's ids. Whatever
 * changes `scans.availability` also changes the `continuation` of `scans.get` / `scans.list`
 * items (§ 32.4), so those are refetched too.
 */
export const STAGE2_INVALIDATION: Readonly<Record<string, readonly MethodName[]>> = {
  // § 32: a continuation changes the earlier scan's `continued_by_scan_id` and chain.
  "scan.created": ["scans.list", "scans.get", "scans.availability", "scans.targeted_preview"],
  "scan.updated": [
    "scans.list",
    "scans.get",
    "scans.availability",
    "scans.targeted_preview",
    "scans.checks",
  ],
  "scan.progress": ["scans.list", "scans.get", "scans.usage", "scans.checks"],
  "scan.finished": [
    "scans.list",
    "scans.get",
    "scans.usage",
    "scans.coverage",
    "scans.candidates",
    "scans.analyser_hits",
    "scans.checks",
    "scans.availability",
    "scans.targeted_preview",
    "findings.list",
    "findings.counts",
  ],
  "finding.created": ["findings.list", "findings.counts"],
  "finding.updated": [
    "findings.list",
    "findings.counts",
    "findings.get",
    "findings.history",
    "findings.test.get",
  ],
  "finding.commented": ["findings.comments.list", "findings.history"],
  // § 36.5: the preview reports which threat model orders the questions.
  "threat_model.proposed": [
    "threat_models.get",
    "threat_models.versions",
    "threat_models.diff",
    "scans.targeted_preview",
  ],
  "threat_model.updated": [
    "threat_models.get",
    "threat_models.versions",
    "threat_models.diff",
    "scans.targeted_preview",
  ],
  "threat_model.change_request.updated": ["threat_models.change_requests.list"],
  "severity_override.updated": [
    "findings.get",
    "findings.list",
    "findings.counts",
    "findings.history",
  ],
  "project.scan_config.updated": [
    "projects.scan_config.get",
    "projects.registries.list",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  // ADR 0039: the worker's anonymous check changed `repo_visibility` / `scan_ready`.
  "project.repo_visibility.updated": [
    "projects.list",
    "projects.get",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "project.schedule.updated": ["projects.schedules.list"],
  "llm_connector.created": [
    "llm_connectors.list",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "llm_connector.updated": [
    "llm_connectors.list",
    "llm_connectors.get",
    // § 34.29: a disabled connector's models are no longer listed.
    "llm_models.list",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "llm_connector.deleted": [
    "llm_connectors.list",
    "llm_connectors.get",
    "llm_models.list",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "llm_connector.tested": ["llm_connectors.list", "llm_connectors.get"],
  "llm_model.updated": [
    "llm_models.list",
    "agent_configs.get",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
    "llm_connectors.provider_models",
  ],
  "agent_config.updated": [
    "agent_configs.get",
    "llm_assignment.removals",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "scan_settings.updated": [
    "scan_settings.get",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  // LLM settings (§ 30.13, § 34.16) and project profile (§ 31.11)
  "llm_connector.models_listed": [
    "llm_connectors.provider_models",
    "llm_connectors.list",
    "llm_settings.get",
  ],
  "llm_probe.updated": ["llm_probe.get", "llm_models.list", "llm_settings.get"],
  "llm_assignment.updated": [
    "llm_assignment.get",
    "llm_assignment.removals",
    "llm_settings.get",
    "agent_configs.get",
  ],
  "llm_health.changed": [
    "llm_connectors.list",
    "llm_connectors.get",
    "llm_models.list",
    "llm_settings.get",
    "agent_configs.get",
    "scans.availability",
    "scans.targeted_preview",
    "scans.list",
    "scans.get",
  ],
  "llm_settings.updated": ["llm_settings.get", "llm_models.list"],
  // § 36.4: the preview chooses packs from the profile.
  "project.profile.updated": [
    "projects.profile.get",
    "projects.profile.versions",
    "scans.targeted_preview",
  ],
  // § 35.1: the access check stored a result; readiness and the credentials page follow it.
  "project.repo_access.updated": [
    "projects.get",
    "projects.list",
    "scans.availability",
    "scans.targeted_preview",
    "github_credentials.list",
    "github_credentials.get",
  ],
  "github_credential.access_updated": ["github_credentials.list", "github_credentials.get"],
};

/** Events are invalidation hints (ws-protocol.md § 7): refetch through authorised methods. */
export function invalidateForEvent(qc: QueryClient, e: EventMessage): void {
  const stage2 = STAGE2_INVALIDATION[e.event];
  if (stage2) {
    invalidateMethods(qc, stage2);
    return;
  }
  const projectId = dataField(e, "project_id");
  switch (e.event) {
    case "project.created":
    case "project.updated":
    case "project.archived":
    case "project.restored":
    case "project.deleted":
      void qc.invalidateQueries({ queryKey: ["projects.list"] });
      void qc.invalidateQueries({ queryKey: ["projects.archived.list"] });
      if (projectId) void qc.invalidateQueries({ queryKey: ["projects.get", { id: projectId }] });
      return;
    case "project.member.set":
    case "project.member.removed":
      if (projectId)
        void qc.invalidateQueries({
          queryKey: ["projects.members.list", { project_id: projectId }],
        });
      return;
    case "project.access.changed":
      void qc.invalidateQueries({
        predicate: (q) => String(q.queryKey[0]).startsWith("projects."),
      });
      return;
    case "user.created":
    case "user.updated":
    case "user.deleted":
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      {
        const userId = dataField(e, "user_id");
        if (userId) void qc.invalidateQueries({ queryKey: ["users.get", { id: userId }] });
      }
      return;
    case "github_credential.created":
    case "github_credential.updated":
    case "github_credential.deleted":
      void qc.invalidateQueries({ queryKey: ["github_credentials.list"] });
      {
        const credId = dataField(e, "github_credential_id");
        if (credId)
          void qc.invalidateQueries({ queryKey: ["github_credentials.get", { id: credId }] });
      }
      return;
    // Own account (implicit `user` topic). `me.updated` also refreshes the session's `me`.
    case "session.revoked":
      void qc.invalidateQueries({ queryKey: ["me.sessions.list"] });
      return;
    case "me.updated":
      void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith("me.") });
      return;
    case "events.lagged":
      void qc.invalidateQueries();
      return;
  }
}
