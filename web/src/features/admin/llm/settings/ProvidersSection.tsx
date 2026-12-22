import { useQueryClient } from "@tanstack/react-query";
import { CircleDashedIcon, PlusIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmSettings } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { ConnectorDialog } from "../ConnectorDialog";
import { affectedSlots, resetMethod } from "./logic";
import { ProviderBox, ProviderDetails, ProviderImpactDialog } from "./ProviderBox";
import { ErrorNote } from "./parts";

function Skeletons() {
  return (
    <div
      aria-hidden="true"
      className="grid grid-cols-[minmax(0,1fr)] gap-3 px-5 pb-5 sm:grid-cols-2 lg:grid-cols-3"
    >
      {[0, 1, 2].map((i) => (
        <Skeleton key={i} className="h-24" />
      ))}
    </div>
  );
}

/** Providers as small boxes: a label for an error, details with "Reset error", impact warning. */
export function ProvidersSection({
  connectors,
  settings,
  detailsId,
  onDetailsId,
  onCreated,
}: {
  connectors: {
    data: LlmConnector[] | undefined;
    isPending: boolean;
    isError: boolean;
    error: Error | null;
    refetch: () => unknown;
  };
  settings: LlmSettings | undefined;
  /** The provider whose details are open (the Models tab opens them too). */
  detailsId: string | null;
  onDetailsId: (id: string | null) => void;
  /** After a provider was added: the page offers its model list. */
  onCreated: (c: LlmConnector) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [dialog, setDialog] = useState<{ open: boolean; connector: LlmConnector | null }>({
    open: false,
    connector: null,
  });
  const [impact, setImpact] = useState<{ c: LlmConnector; action: "disable" | "delete" } | null>(
    null,
  );
  const configs = useRpc("agent_configs.get", undefined);
  // connector id -> `last_tested_at` before the click: the test is over when it changes.
  const [testing, setTesting] = useState<Record<string, string>>({});
  const list = connectors.data ?? [];

  const test = useRpcMutation("llm_connectors.test");
  const startTest = (c: LlmConnector) => {
    setTesting((s) => ({ ...s, [c.id]: c.last_tested_at ?? "" }));
    test.mutate(
      { id: c.id },
      {
        onError: () =>
          setTesting((s) => {
            const { [c.id]: _gone, ...rest } = s;
            return rest;
          }),
      },
    );
  };
  useEffect(() => {
    if (Object.keys(testing).length === 0) return;
    const h = setTimeout(() => setTesting({}), 120_000);
    return () => clearTimeout(h);
  }, [testing]);
  useEffect(() => {
    setTesting((s) => {
      let changed = false;
      const next = { ...s };
      for (const c of connectors.data ?? []) {
        const before = s[c.id];
        if (before !== undefined && (c.last_tested_at ?? "") !== before) {
          delete next[c.id];
          changed = true;
        }
      }
      return changed ? next : s;
    });
  }, [connectors.data]);

  const refreshAll = () => {
    for (const k of [
      "llm_connectors.list",
      "llm_models.list",
      "agent_configs.get",
      "llm_settings.get",
      "llm_assignment.get",
      "llm_assignment.removals",
    ])
      void qc.invalidateQueries({ queryKey: [k] });
  };
  const putBack = useRpcMutation("llm_connectors.put_back", {
    onSuccess: () => {
      refreshAll();
      onDetailsId(null);
      toast(t("llmx.pd_reset_done"));
    },
  });
  const clearFailure = useRpcMutation("llm_connectors.clear_failure", {
    onSuccess: () => {
      refreshAll();
      onDetailsId(null);
      toast(t("llmx.pd_reset_done"));
    },
  });
  const listModels = useRpcMutation("llm_connectors.list_models", {
    onSuccess: () => toast(t("llmx.prov_list_started")),
  });
  const importPrices = useRpcMutation("llm_models.import_prices", {
    onSuccess: () => toast(t("llm.import_started")),
  });
  const remove = useRpcMutation("llm_connectors.delete", {
    onSuccess: () => {
      refreshAll();
      setImpact(null);
    },
  });
  const disable = useRpcMutation("llm_connectors.update", {
    onSuccess: (_r, v) => {
      refreshAll();
      setImpact(null);
      toast(t(v.patch.enabled === false ? "llmx.im_disabled_done" : "llmx.ps_enabled_done"));
    },
  });
  const failed = listModels.error ?? importPrices.error ?? test.error;
  const openCreate = () => setDialog({ open: true, connector: null });
  const globalConfigs = configs.data?.global ?? [];
  const slotsOf = (id: string) => affectedSlots(id, globalConfigs);
  const decisionOf = (id: string) =>
    settings?.decision_model.model?.connector_id === id
      ? settings.decision_model.model.model_name
      : null;
  const detail = list.find((c) => c.id === detailsId) ?? null;
  const resetDetail = () => {
    if (!detail) return;
    // Out of rotation: put it back (that clears the label too); back already: only the label goes.
    const how = resetMethod(detail);
    if (how === "clear_failure") clearFailure.mutate({ id: detail.id });
    else if (how === "put_back") putBack.mutate({ id: detail.id });
  };
  const toggle = (c: LlmConnector) =>
    c.enabled
      ? setImpact({ c, action: "disable" })
      : disable.mutate({ id: c.id, patch: { enabled: true } });

  return (
    <Card data-testid="llmx-providers">
      <CardHeader className="flex-col sm:flex-row sm:items-start">
        <div className="min-w-0">
          <CardTitle>{t("llmx.prov_title")}</CardTitle>
          <CardDescription>{t("llmx.prov_text")}</CardDescription>
        </div>
        <Button variant="secondary" onClick={openCreate}>
          <PlusIcon aria-hidden="true" />
          {t("llmx.prov_add")}
        </Button>
      </CardHeader>
      {failed ? (
        <div className="px-5 pb-3">
          <ErrorNote error={failed} />
        </div>
      ) : null}
      {connectors.isPending ? (
        <Skeletons />
      ) : connectors.isError ? (
        <ErrorState
          title={t("llm.load_error")}
          error={connectors.error}
          onRetry={() => void connectors.refetch()}
        />
      ) : list.length === 0 ? (
        <EmptyState
          icon={CircleDashedIcon}
          title={t("llmx.prov_empty_title")}
          text={t("llmx.prov_empty_text")}
          action={
            <Button onClick={openCreate}>
              <PlusIcon aria-hidden="true" /> {t("llmx.prov_add")}
            </Button>
          }
        />
      ) : (
        <ul
          aria-label={t("llmx.prov_title")}
          className="grid grid-cols-[minmax(0,1fr)] gap-3 px-5 pb-5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4"
        >
          {[...list]
            .sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name))
            .map((c) => (
              <li key={c.id} className="flex min-w-0 flex-col">
                <ProviderBox
                  c={c}
                  modelCount={c.model_count}
                  testing={testing[c.id] !== undefined}
                  onDetails={() => onDetailsId(c.id)}
                  onTest={() => startTest(c)}
                  onEdit={() => setDialog({ open: true, connector: c })}
                  onDelete={() => setImpact({ c, action: "delete" })}
                  onToggle={() => toggle(c)}
                  onList={() => listModels.mutate({ id: c.id })}
                  onImportPrices={() => importPrices.mutate({ connector_id: c.id })}
                />
              </li>
            ))}
        </ul>
      )}
      <p className="px-5 pb-4 text-xs text-subtle-foreground">{t("llm.write_only_note")}</p>
      <ConnectorDialog
        open={dialog.open}
        connector={dialog.connector}
        onClose={() => setDialog({ open: false, connector: dialog.connector })}
        onCreated={onCreated}
        disableImpact={dialog.connector ? slotsOf(dialog.connector.id).length : null}
      />
      <ProviderDetails
        c={detail}
        modelCount={detail?.model_count ?? 0}
        testing={detail ? testing[detail.id] !== undefined : false}
        resetting={putBack.isPending || clearFailure.isPending}
        error={putBack.error ?? clearFailure.error}
        onReset={resetDetail}
        onTest={() => detail && startTest(detail)}
        onClose={() => {
          putBack.reset();
          clearFailure.reset();
          onDetailsId(null);
        }}
      />
      <ProviderImpactDialog
        c={impact?.c ?? null}
        action={impact?.action ?? "disable"}
        modelCount={impact?.c.model_count ?? 0}
        slots={impact ? slotsOf(impact.c.id) : []}
        decisionModel={impact ? decisionOf(impact.c.id) : null}
        busy={remove.isPending || disable.isPending}
        error={impact?.action === "delete" ? remove.error : disable.error}
        onConfirm={() => {
          if (!impact) return;
          if (impact.action === "delete") remove.mutate({ id: impact.c.id });
          else disable.mutate({ id: impact.c.id, patch: { enabled: false } });
        }}
        onClose={() => {
          remove.reset();
          disable.reset();
          setImpact(null);
        }}
      />
    </Card>
  );
}
