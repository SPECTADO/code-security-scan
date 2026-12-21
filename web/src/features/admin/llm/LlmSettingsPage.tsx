import { useState } from "react";
import { useRpc } from "@/api/queries";
import { PageHeader } from "@/features/projects/parts";
import { useI18n } from "@/i18n";
import { useTopic } from "../hooks";
import { AssignmentSection } from "./settings/AssignmentSection";
import { DecisionSection } from "./settings/DecisionSection";
import { useLlmInventory } from "./settings/data";
import { ModelsSection } from "./settings/ModelsSection";
import { ProvidersSection } from "./settings/ProvidersSection";

/**
 * `/admin/llm`: the LLM settings (docs/design/stage2.md § 34.17, ADR 0049). One page, four
 * sections: providers, models, assignment to groups, decision model.
 */
export function LlmSettingsPage() {
  const { t } = useI18n();
  useTopic("admin");
  const inv = useLlmInventory();
  const settings = useRpc("llm_settings.get");
  // `""` = the add-model dialog is open without a chosen provider; `null` = closed.
  const [addFor, setAddFor] = useState<string | null>(null);
  const connectors = inv.connectors.data ?? [];
  const names = new Map(connectors.map((c) => [c.id, c.name]));

  return (
    <>
      <PageHeader title={t("llmx.title")} subtitle={t("llmx.subtitle")} />
      <div className="flex flex-col gap-6">
        <ProvidersSection
          connectors={inv.connectors}
          models={inv.models}
          onCreated={(c) => setAddFor(c.id)}
        />
        <ModelsSection
          connectors={connectors}
          models={inv.models}
          modelsPending={inv.modelsPending}
          modelsError={inv.modelsError}
          onRetry={inv.refetchModels}
          settings={settings.data}
          settingsError={settings.error}
          settingsPending={settings.isPending}
          onRetrySettings={() => void settings.refetch()}
          addFor={addFor}
          onAddFor={setAddFor}
        />
        <AssignmentSection models={inv.models} connectorNames={names} settings={settings.data} />
        <DecisionSection
          settings={settings.data}
          settingsError={settings.error}
          onRetry={() => void settings.refetch()}
          models={inv.models}
          connectorNames={names}
        />
      </div>
    </>
  );
}
