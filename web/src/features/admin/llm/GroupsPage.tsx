import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { AgentGroup, AgentGroupConfig } from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { PageHeader } from "@/features/projects/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { useTopic } from "../hooks";
import { GroupEditor } from "./GroupEditor";
import { LlmNav } from "./LlmNav";
import { draftOf, GROUP_ORDER, type ModelOption } from "./logic";
import { useModelOptions } from "./useModelOptions";

function GroupCard({
  group,
  config,
  options,
  peer,
}: {
  group: AgentGroup;
  config: AgentGroupConfig | undefined;
  options: ReadonlyMap<string, ModelOption>;
  peer: AgentGroupConfig | undefined;
}) {
  const { t } = useI18n();
  return (
    <Card data-testid={`group-${group}`}>
      <CardHeader>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>{t(`llm.group_${group}` as MessageKey)}</CardTitle>
            {config ? null : <Badge tone="warn">{t("llm.group_not_configured")}</Badge>}
            {group === "decision" ? <Badge tone="outline">{t("llm.optional")}</Badge> : null}
          </div>
          <CardDescription>{t(`llm.group_${group}_text` as MessageKey)}</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <GroupEditor
          group={group}
          config={config}
          options={options}
          peer={peer ? draftOf(peer) : undefined}
          idPrefix={`g-${group}`}
        />
      </CardContent>
    </Card>
  );
}

export function AgentGroupsPage() {
  const { t } = useI18n();
  const configs = useRpc("agent_configs.get", {});
  const { options, pending, error, hasConnectors } = useModelOptions();
  useTopic("admin");

  const byGroup = new Map<AgentGroup, AgentGroupConfig>(
    (configs.data?.global ?? []).map((c) => [c.agent_group, c]),
  );

  return (
    <>
      <PageHeader title={t("llm.groups_title")} subtitle={t("llm.groups_subtitle")} />
      <LlmNav />
      {configs.isPending || pending ? (
        <div className="flex flex-col gap-4" aria-hidden="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-40 rounded-xl" />
          ))}
        </div>
      ) : configs.isError || error ? (
        <Card>
          <ErrorState
            title={t("llm.groups_load_error")}
            error={configs.error ?? error}
            onRetry={() => void configs.refetch()}
          />
        </Card>
      ) : (
        <div className="flex flex-col gap-4">
          {!hasConnectors || options.size === 0 ? (
            <Alert tone="warn">
              {t("llm.groups_no_models")}{" "}
              <Button asChild variant="link" className="inline">
                <Link to="/admin/llm">{t("llm.nav_connectors")}</Link>
              </Button>
            </Alert>
          ) : null}
          {GROUP_ORDER.map((g) => (
            <GroupCard
              key={g}
              group={g}
              config={byGroup.get(g)}
              options={options}
              peer={
                g === "critic"
                  ? byGroup.get("hunters")
                  : g === "hunters"
                    ? byGroup.get("critic")
                    : undefined
              }
            />
          ))}
        </div>
      )}
    </>
  );
}
