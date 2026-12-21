import { useQueries } from "@tanstack/react-query";
import { getWsClient } from "@/api/connection";
import { useRpc } from "@/api/queries";
import type { LlmModel } from "@/api/types";

/** Every connector and all their models (`llm_models.list` is per connector). */
export function useLlmInventory() {
  const connectors = useRpc("llm_connectors.list");
  const lists = useQueries({
    queries: (connectors.data ?? []).map((c) => ({
      queryKey: ["llm_models.list", { connector_id: c.id }],
      queryFn: () => getWsClient().rpc("llm_models.list", { connector_id: c.id }),
    })),
  });
  const models: LlmModel[] = lists.flatMap((l) => l.data ?? []);
  const failed = lists.find((l) => l.isError);
  return {
    connectors,
    models,
    modelsPending: connectors.isPending || lists.some((l) => l.isPending),
    modelsError: connectors.error ?? failed?.error ?? null,
    refetchModels: () => {
      void connectors.refetch();
      for (const l of lists) void l.refetch();
    },
  };
}
