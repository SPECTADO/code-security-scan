import { useQueryClient } from "@tanstack/react-query";
import { GavelIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { AssignmentRemoval, LlmModel, LlmSettings } from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { type MessageKey, useI18n } from "@/i18n";
import { decisionModels, isOut } from "./logic";
import { ErrorNote, HealthBadge, ScoreBar, useHealthText } from "./parts";

/** Section 4: the decision model, chosen among real decision models only (§ 34.14). */
export function DecisionSection({
  settings,
  settingsError,
  onRetry,
  models,
  connectorNames,
  removal = null,
}: {
  settings: LlmSettings | undefined;
  settingsError: unknown;
  onRetry: () => void;
  models: readonly LlmModel[];
  connectorNames: ReadonlyMap<string, string>;
  /** The decision model was removed (provider switched off, model deleted, ...) and nobody chose
   * another one yet (`llm_assignment.removals`, § 34.29.6). */
  removal?: AssignmentRemoval | null;
}) {
  const { t, formatRelative } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const health = useHealthText();
  const [picking, setPicking] = useState(false);
  const set = useRpcMutation("llm_decision_model.set", {
    onSuccess: (_r, v) => {
      for (const k of ["llm_settings.get", "agent_configs.get", "llm_models.list"])
        void qc.invalidateQueries({ queryKey: [k] });
      setPicking(false);
      toast(t(v.model_id ? "llmx.dec_set_done" : "llmx.dec_cleared_done"));
    },
  });
  const dm = settings?.decision_model ?? null;
  const current = dm?.model ?? null;
  const currentModel = current ? models.find((m) => m.id === current.id) : undefined;
  const candidates = decisionModels(models);
  const evalScore = dm?.evaluation?.score ?? null;
  const h = dm?.health ?? null;
  const out = h !== null && h.state !== "healthy";

  return (
    <Card data-testid="llmx-decision">
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>{t("llmx.dec_title")}</CardTitle>
          <CardDescription>{t("llmx.dec_text")}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <ErrorNote error={set.error} />
        {!settings ? (
          settingsError ? (
            <ErrorState title={t("llmx.dec_load_error")} error={settingsError} onRetry={onRetry} />
          ) : (
            <Skeleton className="h-24" />
          )
        ) : current ? (
          <div
            data-testid="llmx-decision-set"
            className="flex flex-col gap-3 rounded-lg border border-border bg-muted/30 p-4 sm:flex-row sm:items-start sm:justify-between"
          >
            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <GavelIcon aria-hidden="true" className="size-4 text-muted-foreground" />
                <span className="font-mono text-sm font-semibold break-all">
                  {current.model_name}
                </span>
                {h ? <HealthBadge health={h} /> : null}
              </div>
              <p className="text-[0.8125rem] text-muted-foreground">
                {t("llmx.dec_provider")}: {current.connector_name}
              </p>
              {evalScore !== null ? (
                <div className="flex max-w-xs items-center gap-3">
                  <ScoreBar
                    score={evalScore}
                    label={t("llmx.score_label", { n: evalScore })}
                    className="flex-1"
                  />
                </div>
              ) : (
                <p className="text-[0.8125rem] text-muted-foreground">
                  {t("llmx.dec_not_evaluated")}
                </p>
              )}
              {out && h ? (
                <p className="text-[0.8125rem] text-state-error">
                  {health.label(h)} {t("llmx.dec_out_note")}
                </p>
              ) : null}
              {dm?.warning === "not_a_decision_model" ? (
                <Alert tone="warn">{t("llmx.dec_warn_not_decision")}</Alert>
              ) : null}
              <p className="text-[0.8125rem] text-muted-foreground">{t("llmx.dec_referee")}</p>
            </div>
            <div className="flex shrink-0 gap-2">
              <Button variant="secondary" size="sm" onClick={() => setPicking((v) => !v)}>
                {t("llmx.dec_change")}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={set.isPending}
                aria-busy={set.isPending}
                onClick={() => set.mutate({ model_id: null })}
              >
                {set.isPending && set.variables?.model_id === null ? <Spinner /> : null}
                {t("llmx.dec_remove")}
              </Button>
            </div>
          </div>
        ) : (
          <div
            data-testid="llmx-decision-unset"
            className="flex flex-col gap-3 rounded-lg border border-dashed border-border-strong/70 p-4 sm:flex-row sm:items-center sm:justify-between"
          >
            <div className="min-w-0">
              <p className="text-sm font-semibold">{t("llmx.dec_unset_title")}</p>
              <p className="text-[0.8125rem] text-muted-foreground">{t("llmx.dec_unset_text")}</p>
              {removal ? (
                <div
                  data-testid="decision-removed"
                  className="mt-2 flex flex-col gap-0.5 rounded-md border border-state-warn/40 bg-state-warn/5 px-2.5 py-2"
                >
                  <p className="flex items-start gap-1.5 text-[0.8125rem] font-medium">
                    <Trash2Icon
                      className="mt-0.5 size-3.5 shrink-0 text-state-warn"
                      aria-hidden="true"
                    />
                    <span className="min-w-0 break-all">
                      {t("llmx.rm_removed", { model: removal.model_name })}
                    </span>
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {t("llmx.rm_detail", {
                      provider: removal.connector_name,
                      reason: t(`llmx.rm_reason_${removal.reason}` as MessageKey),
                      when: formatRelative(removal.removed_at),
                    })}
                  </p>
                  <p className="text-xs text-muted-foreground">{t("llmx.dec_removed_note")}</p>
                </div>
              ) : null}
            </div>
            <Button className="shrink-0" onClick={() => setPicking((v) => !v)}>
              {t("llmx.dec_set")}
            </Button>
          </div>
        )}
        {picking ? (
          <div data-testid="llmx-decision-picker" className="rounded-lg border border-border">
            <div className="border-b border-border bg-muted/40 px-4 py-2.5">
              <p className="text-sm font-medium">{t("llmx.dec_pick_title")}</p>
              <p className="text-[0.8125rem] text-muted-foreground">{t("llmx.dec_pick_text")}</p>
            </div>
            {candidates.length === 0 ? (
              <p className="px-4 py-3 text-[0.8125rem] text-muted-foreground">
                {t("llmx.dec_pick_none")}
              </p>
            ) : (
              <ul className="divide-y divide-border">
                {candidates.map((m) => (
                  <li
                    key={m.id}
                    className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-[0.8125rem] font-medium break-all">
                        {m.model_name}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        {connectorNames.get(m.connector_id) ?? ""} ·{" "}
                        {m.decision_source === "manual"
                          ? t("llmx.dec_pick_manual")
                          : m.decision_source === "connector"
                            ? t("llmx.dec_pick_connector")
                            : m.decision_source === "provider"
                              ? t("llmx.dec_pick_provider")
                              : t("llmx.dec_pick_catalogue")}
                        {m.evaluation.score !== null
                          ? ` · ${t("llmx.seat_score", { n: m.evaluation.score })}`
                          : ""}
                        {isOut(m) ? ` · ${t("llmx.seat_out")}` : ""}
                      </p>
                    </div>
                    <Button
                      variant={m.id === currentModel?.id ? "secondary" : "default"}
                      size="sm"
                      disabled={m.id === currentModel?.id || set.isPending}
                      aria-busy={set.isPending && set.variables?.model_id === m.id}
                      onClick={() => set.mutate({ model_id: m.id })}
                    >
                      {set.isPending && set.variables?.model_id === m.id ? <Spinner /> : null}
                      {t("llmx.dec_pick_use")}
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            <p className="border-t border-border bg-muted/30 px-4 py-2.5 text-[0.8125rem] text-muted-foreground">
              {t("llmx.dec_pick_note")}
            </p>
          </div>
        ) : null}
        {settings && current && currentModel?.decision_source === "manual" ? (
          <Badge tone="outline" className="self-start">
            {t("llmx.dec_pick_manual")}
          </Badge>
        ) : null}
      </CardContent>
    </Card>
  );
}
