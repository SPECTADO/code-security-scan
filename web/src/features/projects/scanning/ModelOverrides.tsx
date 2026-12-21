import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { AgentGroup, Project } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { GroupEditor } from "@/features/admin/llm/GroupEditor";
import { chainOf, GROUP_ORDER } from "@/features/admin/llm/logic";
import { useModelOptions } from "@/features/admin/llm/useModelOptions";
import { type MessageKey, useI18n } from "@/i18n";

/** Model overrides per agent group (§ 4.9): the project's own list, or the global one. */
export function ModelOverrides({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const configs = useRpc("agent_configs.get", { project_id: project.id });
  const { options, pending, error } = useModelOptions();
  const [editing, setEditing] = useState<AgentGroup | null>(null);
  const [resetting, setResetting] = useState<AgentGroup | null>(null);
  const reset = useRpcMutation("agent_configs.delete_override", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["agent_configs.get"] });
      toast(t("scan_settings.override_removed"));
      setResetting(null);
    },
  });

  const overrides = new Map((configs.data?.project_overrides ?? []).map((c) => [c.agent_group, c]));
  const globals = new Map((configs.data?.global ?? []).map((c) => [c.agent_group, c]));
  const resolved = new Map((configs.data?.resolved ?? []).map((r) => [r.agent_group, r]));
  const name = (g: AgentGroup) => t(`llm.group_${g}` as MessageKey);

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>{t("scan_settings.models_title")}</CardTitle>
          <CardDescription>{t("scan_settings.models_text")}</CardDescription>
        </div>
      </CardHeader>
      {configs.isPending || pending ? (
        <div className="px-5 pb-5" aria-hidden="true">
          <Skeleton className="h-32" />
        </div>
      ) : configs.isError || error ? (
        <ErrorState
          title={t("scan_settings.models_load_error")}
          error={configs.error ?? error}
          onRetry={() => void configs.refetch()}
        />
      ) : (
        <ul className="divide-y divide-border border-t border-border">
          {GROUP_ORDER.map((g) => {
            const own = overrides.get(g);
            const eff = own ?? globals.get(g);
            const problems = resolved.get(g)?.problems ?? [];
            return (
              <li key={g} className="flex flex-col gap-2 px-4 py-3 sm:px-5">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="text-sm font-medium">{name(g)}</span>
                  <Badge tone={own ? "accent" : "neutral"}>
                    {own
                      ? t("scan_settings.source_project")
                      : eff
                        ? t("scan_settings.source_global")
                        : t("scan_settings.source_none")}
                  </Badge>
                  <span className="ml-auto flex gap-2">
                    <Button variant="secondary" size="sm" onClick={() => setEditing(g)}>
                      {own ? t("scan_settings.override_edit") : t("scan_settings.override_create")}
                    </Button>
                    {own ? (
                      <Button variant="ghost" size="sm" onClick={() => setResetting(g)}>
                        {t("scan_settings.override_reset")}
                      </Button>
                    ) : null}
                  </span>
                </div>
                <p className="text-[0.8125rem] text-muted-foreground">
                  {eff
                    ? chainOf(eff)
                        .map((m) => m.display_name)
                        .join(" → ")
                    : t("scan_settings.no_models_configured")}
                </p>
                {problems.length > 0 ? (
                  <ul className="flex flex-col gap-1">
                    {problems.map((p) => (
                      <li key={p}>
                        <Alert tone="warn">
                          {p === "not_configured" ||
                          p === "no_usable_model" ||
                          p === "missing_model"
                            ? t(`scan_settings.problem_${p}`)
                            : t("scan_settings.group_problem", { problem: p })}
                        </Alert>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      <Dialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent closeLabel={t("common.close")} className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>
              {t("scan_settings.override_title", { group: editing ? name(editing) : "" })}
            </DialogTitle>
            <DialogDescription>{t("scan_settings.override_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {editing ? (
              <GroupEditor
                group={editing}
                config={overrides.get(editing)}
                startFrom={globals.get(editing)}
                options={options}
                projectId={project.id}
                idPrefix={`po-${editing}`}
                onSaved={() => setEditing(null)}
              />
            ) : null}
          </DialogBody>
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={resetting !== null}
        onOpenChange={(o) => {
          if (o) return;
          reset.reset();
          setResetting(null);
        }}
        title={t("scan_settings.override_reset_title", { group: resetting ? name(resetting) : "" })}
        text={t("scan_settings.override_reset_text")}
        confirmLabel={t("scan_settings.override_reset")}
        busy={reset.isPending}
        error={reset.error}
        onConfirm={() =>
          resetting && reset.mutate({ project_id: project.id, agent_group: resetting })
        }
      />
    </Card>
  );
}
