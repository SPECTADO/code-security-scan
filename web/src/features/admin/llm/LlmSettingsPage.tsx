import { useState } from "react";
import { useSearchParams } from "react-router";
import { useRpc } from "@/api/queries";
import { PageHeader } from "@/features/projects/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { useTopic } from "../hooks";
import { AssignmentSection } from "./settings/AssignmentSection";
import { DecisionSection } from "./settings/DecisionSection";
import { useLlmInventory } from "./settings/data";
import {
  bucketCounts,
  decisionRemoval,
  groupsNeedingAttention,
  providerOutNow,
  providerStatus,
} from "./settings/logic";
import { ModelsSection } from "./settings/ModelsSection";
import { ProvidersSection } from "./settings/ProvidersSection";

const TABS = ["providers", "models", "assignment"] as const;
type TabId = (typeof TABS)[number];
const isTab = (v: string | null): v is TabId => TABS.includes(v as TabId);

/**
 * `/admin/llm`: the LLM settings (docs/design/stage2.md § 34.17, ADR 0049) in three tabs, addressed
 * by `?tab=`: providers with the decision model, models (evaluation), assignment to agent groups.
 * A tab carries a count badge when something in it needs a look. All three stay mounted (the
 * inactive ones are hidden), so a proposal under review survives a switch of tab.
 */
export function LlmSettingsPage() {
  const { t } = useI18n();
  useTopic("admin");
  const inv = useLlmInventory();
  const settings = useRpc("llm_settings.get");
  const configs = useRpc("agent_configs.get", undefined);
  const removals = useRpc("llm_assignment.removals");
  const [params, setParams] = useSearchParams();
  const raw = params.get("tab");
  const tab: TabId = isTab(raw) ? raw : "providers";
  const setTab = (id: TabId) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (id === "providers") next.delete("tab");
        else next.set("tab", id);
        return next;
      },
      { replace: true },
    );
  // `""` = the add-model dialog is open without a chosen provider; `null` = closed.
  const [addFor, setAddFor] = useState<string | null>(null);
  // The provider whose details are open; the Models tab links to it too.
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const connectors = inv.connectors.data ?? [];
  const names = new Map(connectors.map((c) => [c.id, c.name]));
  // The server lists no model of a disabled provider (§ 34.29.7): they are not in play.
  const models = inv.models;

  const counts = bucketCounts(models);
  const badges: Record<TabId, { n: number; tone: "error" | "warn" }> = {
    providers: {
      // Only providers that are out right now; "Had an error" and a failed test do not count.
      n: connectors.filter(providerOutNow).length,
      tone: connectors.some((c) => providerStatus(c).startsWith("out_")) ? "error" : "warn",
    },
    models: { n: counts.out + counts.unevaluated, tone: counts.out > 0 ? "error" : "warn" },
    assignment: {
      n: configs.data
        ? groupsNeedingAttention(configs.data.global, removals.data?.removals ?? [], models)
        : 0,
      tone: "warn",
    },
  };

  return (
    <>
      <PageHeader title={t("llmx.title")} subtitle={t("llmx.subtitle")} />
      <nav
        aria-label={t("llmx.tab_label")}
        className="-mx-4 mb-5 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0"
      >
        <div className="flex gap-1" role="tablist">
          {TABS.map((id) => (
            <button
              key={id}
              type="button"
              role="tab"
              id={`llm-tab-${id}`}
              aria-selected={tab === id}
              aria-controls={`llm-panel-${id}`}
              data-testid={`llm-tab-${id}`}
              onClick={() => setTab(id)}
              className={cn(
                "relative inline-flex h-11 items-center gap-1.5 px-2.5 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground sm:px-3",
                "after:absolute after:inset-x-1.5 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
                tab === id && "text-foreground after:bg-primary dark:after:bg-link",
              )}
            >
              <span className="sm:hidden">{t(`llmx.tab_${id}_short` as MessageKey)}</span>
              <span className="hidden sm:inline">{t(`llmx.tab_${id}` as MessageKey)}</span>
              {badges[id].n > 0 ? (
                <span
                  data-testid={`llm-tab-badge-${id}`}
                  title={t("llmx.tab_badge", { n: badges[id].n })}
                  role="img"
                  aria-label={t("llmx.tab_badge", { n: badges[id].n })}
                  className={cn(
                    "inline-flex min-w-5 items-center justify-center rounded-full px-1.5 text-xs leading-5 font-semibold tabular-nums",
                    badges[id].tone === "error"
                      ? "bg-state-error/12 text-state-error"
                      : "bg-state-warn/12 text-state-warn",
                  )}
                >
                  {badges[id].n}
                </span>
              ) : null}
            </button>
          ))}
        </div>
      </nav>
      <div className="flex flex-col gap-6">
        <div
          role="tabpanel"
          id="llm-panel-providers"
          aria-labelledby="llm-tab-providers"
          hidden={tab !== "providers"}
        >
          <div className="flex flex-col gap-6">
            <ProvidersSection
              connectors={inv.connectors}
              settings={settings.data}
              detailsId={detailsId}
              onDetailsId={setDetailsId}
              onCreated={(c) => {
                setAddFor(c.id);
                setTab("models");
              }}
            />
            <DecisionSection
              settings={settings.data}
              settingsError={settings.error}
              onRetry={() => void settings.refetch()}
              models={models}
              connectorNames={names}
              removal={decisionRemoval(removals.data?.removals ?? [])}
            />
          </div>
        </div>
        <div
          role="tabpanel"
          id="llm-panel-models"
          aria-labelledby="llm-tab-models"
          hidden={tab !== "models"}
        >
          <ModelsSection
            connectors={connectors}
            models={models}
            modelsPending={inv.modelsPending}
            modelsError={inv.modelsError}
            onRetry={inv.refetchModels}
            settings={settings.data}
            settingsError={settings.error}
            settingsPending={settings.isPending}
            onRetrySettings={() => void settings.refetch()}
            addFor={addFor}
            onAddFor={setAddFor}
            onProviderDetails={setDetailsId}
          />
        </div>
        <div
          role="tabpanel"
          id="llm-panel-assignment"
          aria-labelledby="llm-tab-assignment"
          hidden={tab !== "assignment"}
        >
          <AssignmentSection
            models={models}
            connectorNames={names}
            settings={settings.data}
            removals={removals.data?.removals ?? []}
          />
        </div>
      </div>
    </>
  );
}
