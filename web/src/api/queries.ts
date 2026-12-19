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

/** Events are invalidation hints (ws-protocol.md § 7): refetch through authorised methods. */
export function invalidateForEvent(qc: QueryClient, e: EventMessage): void {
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
