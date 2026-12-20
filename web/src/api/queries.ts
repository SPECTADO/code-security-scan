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
 * purpose (every params of the method); WP9/WP10 may narrow them to the event's ids.
 */
export const STAGE2_INVALIDATION: Readonly<Record<string, readonly MethodName[]>> = {
  "scan.created": ["scans.list", "scans.availability"],
  "scan.updated": ["scans.list", "scans.get", "scans.availability"],
  "scan.progress": ["scans.list", "scans.get", "scans.usage"],
  "scan.finished": [
    "scans.list",
    "scans.get",
    "scans.usage",
    "scans.coverage",
    "scans.candidates",
    "scans.analyser_hits",
    "scans.availability",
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
  "threat_model.proposed": ["threat_models.get", "threat_models.versions", "threat_models.diff"],
  "threat_model.updated": ["threat_models.get", "threat_models.versions", "threat_models.diff"],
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
  ],
  // ADR 0039: the worker's anonymous check changed `repo_visibility` / `scan_ready`.
  "project.repo_visibility.updated": ["projects.list", "projects.get", "scans.availability"],
  "project.schedule.updated": ["projects.schedules.list"],
  "llm_connector.created": ["llm_connectors.list", "scans.availability"],
  "llm_connector.updated": ["llm_connectors.list", "llm_connectors.get", "scans.availability"],
  "llm_connector.deleted": [
    "llm_connectors.list",
    "llm_connectors.get",
    "llm_models.list",
    "scans.availability",
  ],
  "llm_connector.tested": ["llm_connectors.list", "llm_connectors.get"],
  "llm_model.updated": ["llm_models.list", "agent_configs.get", "scans.availability"],
  "agent_config.updated": ["agent_configs.get", "scans.availability"],
  "scan_settings.updated": ["scan_settings.get", "scans.availability"],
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
      void qc.invalidateQueries({ queryKey: ["projects.list"] });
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
