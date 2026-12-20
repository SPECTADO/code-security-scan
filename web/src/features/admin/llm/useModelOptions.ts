import { useQueries } from "@tanstack/react-query";
import { getWsClient } from "@/api/connection";
import { useRpc } from "@/api/queries";
import type { LlmModel } from "@/api/types";
import { type ModelOption, modelOptions } from "./logic";

/** Connectors and all their models, as options for the group editors. */
export function useModelOptions() {
  const connectors = useRpc("llm_connectors.list");
  const results = useQueries({
    queries: (connectors.data ?? []).map((c) => ({
      queryKey: ["llm_models.list", { connector_id: c.id }],
      queryFn: () => getWsClient().rpc("llm_models.list", { connector_id: c.id }),
    })),
  });
  const loaded = results.every((r) => !r.isPending);
  const error = connectors.error ?? results.find((r) => r.isError)?.error ?? null;
  const byConnector = new Map<string, readonly LlmModel[]>();
  (connectors.data ?? []).forEach((c, i) => {
    byConnector.set(c.id, results[i]?.data ?? []);
  });
  const options = new Map<string, ModelOption>(
    modelOptions(connectors.data ?? [], byConnector).map((m) => [m.id, m]),
  );
  return {
    options,
    pending: connectors.isPending || !loaded,
    error,
    hasConnectors: (connectors.data?.length ?? 0) > 0,
  };
}
