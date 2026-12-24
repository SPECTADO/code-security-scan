import { RotateCcwIcon, XIcon } from "lucide-react";
import { useRpc } from "@/api/queries";
import type { EvaluationReason, LlmModel } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { type MessageKey, useI18n } from "@/i18n";
import { errorClassKey } from "@/lib/llmErrors";
import {
  canEvaluateDeep,
  type EvalKind,
  evalView,
  healthView,
  lowerFirst,
  type ModelAction,
  outByProvider,
} from "./logic";
import { useHealthText } from "./parts";

type Tone = "neutral" | "outline" | "accent" | "ok" | "warn" | "error" | "info";

const EVAL_TONE: Record<EvalKind, Tone> = {
  needs_price: "warn",
  none: "neutral",
  queued: "info",
  queued_provider: "info",
  queued_scan: "warn",
  running: "info",
  paused_scan: "warn",
  evaluated: "ok",
  not_evaluated: "neutral",
  outdated: "warn",
};

const ACTION_KEY: Record<ModelAction, MessageKey> = {
  price: "llmx.act_enter_price",
  evaluate: "llmx.act_evaluate",
  reevaluate: "llmx.act_reevaluate",
  evaluate_deep: "llmx.act_evaluate_deep",
  cancel: "llmx.act_cancel_eval",
  put_back: "llmx.act_put_back",
  put_back_connector: "llmx.act_put_back_connector",
};

export const REASON_KEY: Record<EvaluationReason, MessageKey> = {
  provider_refused: "llmx.er_provider_refused",
  provider_failed: "llmx.er_provider_failed",
  budget_exhausted: "llmx.er_budget_exhausted",
  cancelled: "llmx.er_cancelled",
  no_applicable_group: "llmx.er_no_applicable_group",
  internal_error: "llmx.er_internal_error",
  decision_model: "llmx.er_decision_model",
};

/** Progress of the running evaluation, from the run (`llm_probe.get`); indeterminate until known. */
function RunProgress({ runId, label }: { runId: string | null; label: string }) {
  const q = useRpc("llm_probe.get", runId ? { id: runId } : undefined, {
    enabled: runId !== null,
    refetchInterval: 3000,
  });
  const s = q.data?.models[0];
  const done = s ? s.ran_tasks + s.not_run_tasks + s.skipped_tasks : 0;
  const pct =
    s && s.planned_tasks > 0 ? Math.min(100, Math.round((done / s.planned_tasks) * 100)) : null;
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct ?? undefined}
      className="h-1 w-28 overflow-hidden rounded-full bg-muted"
    >
      <div
        className={
          pct === null ? "h-full w-1/3 animate-pulse bg-state-info" : "h-full bg-state-info"
        }
        style={pct === null ? undefined : { width: `${pct}%` }}
      />
    </div>
  );
}

/** Evaluation and health of one model, with the buttons that fit (§ 34.17). */
export function StateCell({
  model,
  connectorName,
  busy,
  onAction,
  onProviderDetails,
  onDelete,
  onEdit,
}: {
  model: LlmModel;
  connectorName: string;
  onDelete: () => void;
  onEdit: () => void;
  /** The action that is being sent for this model. */
  busy: ModelAction | null;
  onAction: (a: ModelAction) => void;
  /** Opens the details of the model's provider (Providers tab dialog). */
  onProviderDetails: () => void;
}) {
  const { t, formatNumber } = useI18n();
  const hv = healthView(model);
  const ev = evalView(model);
  const health = useHealthText();
  const deep = model.evaluation.depth === "deep";
  const evText: Record<EvalKind, string> = {
    needs_price: t("llmx.st_needs_price"),
    none: t("llmx.st_none"),
    queued: t(deep ? "llmx.st_queued_deep" : "llmx.st_queued"),
    queued_provider: t("llmx.st_queued_provider"),
    queued_scan: t("llmx.st_queued_scan"),
    running: t(deep ? "llmx.st_running_deep" : "llmx.st_running"),
    paused_scan: t("llmx.st_paused_scan"),
    evaluated: t("llmx.st_evaluated"),
    not_evaluated: t("llmx.st_not_evaluated"),
    outdated: t("llmx.st_outdated"),
  };
  const detail =
    ev.kind === "needs_price"
      ? t("llmx.st_needs_price_detail")
      : ev.kind === "queued_scan"
        ? t("llmx.st_queued_scan_detail", { name: model.evaluation.waiting_for_scan ?? "" })
        : ev.kind === "paused_scan"
          ? t("llmx.st_paused_scan_detail", { name: model.evaluation.waiting_for_scan ?? "" })
          : ev.kind === "outdated"
            ? t("llmx.st_outdated_detail")
            : ev.kind === "not_evaluated" && ev.reason
              ? t(REASON_KEY[ev.reason], {
                  class: ev.errorClass ? lowerFirst(t(errorClassKey(ev.errorClass))) : "",
                })
              : null;
  // An evaluation needs an enabled model; say so instead of a button that does nothing.
  const blocked = !model.enabled;
  // Mostly a context window set too small: the way out is the model's own form.
  const noGroup = ev.reason === "no_applicable_group";
  const isEvaluation = (a: ModelAction | null) => a === "evaluate" || a === "reevaluate";
  const removeButton = (
    <Button
      variant="destructive-outline"
      size="sm"
      onClick={onDelete}
      data-testid={`model-remove-${model.id}`}
      aria-label={t("llmx.act_remove_for", { name: model.display_name })}
    >
      {t("llmx.act_remove")}
    </Button>
  );
  const button = (a: ModelAction | null) =>
    a ? (
      <Button
        key={a}
        variant="secondary"
        size="sm"
        disabled={busy !== null || (blocked && isEvaluation(a))}
        aria-busy={busy === a}
        onClick={() => onAction(a)}
      >
        {busy === a ? (
          <Spinner />
        ) : a === "put_back" || a === "put_back_connector" ? (
          <RotateCcwIcon aria-hidden="true" />
        ) : a === "cancel" ? (
          <XIcon aria-hidden="true" />
        ) : null}
        {t(ACTION_KEY[a])}
      </Button>
    ) : null;
  if (hv.kind !== "healthy") {
    // An out model is a short row: the label, and where to read more. What the provider said is in
    // its details once, not repeated for each of its models (§ 34.29.8).
    const byProvider = outByProvider(model);
    return (
      <div
        className="flex min-w-0 flex-col items-start gap-1"
        data-testid={`state-${model.id}`}
        data-out="true"
      >
        <div
          className="flex max-w-full min-w-0 flex-col items-start gap-0.5"
          data-testid="model-health"
        >
          <Badge
            tone={hv.kind === "trial" ? "info" : "error"}
            className="h-auto max-w-full rounded-lg whitespace-normal"
          >
            {byProvider ? t("llmx.mo_provider_out") : health.label(model.health)}
          </Badge>
          {!byProvider && health.next(model.health) ? (
            <span className="text-xs leading-4 text-muted-foreground">
              {health.next(model.health)}
            </span>
          ) : null}
          {byProvider ? (
            <button
              type="button"
              onClick={onProviderDetails}
              data-testid={`model-provider-details-${model.id}`}
              aria-label={t("llmx.mo_details_for", { name: connectorName })}
              className="rounded text-[0.8125rem] font-medium text-link hover:underline"
            >
              {t("llmx.mo_details", { name: connectorName })}
            </button>
          ) : (
            button(hv.action)
          )}
        </div>
        {removeButton}
      </div>
    );
  }
  return (
    <div className="flex min-w-0 flex-col items-start gap-1" data-testid={`state-${model.id}`}>
      <Badge tone={EVAL_TONE[ev.kind]}>{evText[ev.kind]}</Badge>
      {ev.kind === "running" || ev.kind === "paused_scan" ? (
        <RunProgress runId={model.evaluation.run_id} label={evText[ev.kind]} />
      ) : null}
      {detail ? <span className="text-xs leading-4 text-muted-foreground">{detail}</span> : null}
      {noGroup ? (
        <span className="text-xs leading-4 text-muted-foreground">
          {t("llmx.eval_no_group_hint", { n: formatNumber(model.context_tokens) })}
        </span>
      ) : null}
      {blocked && isEvaluation(ev.action) ? (
        <span className="text-xs leading-4 text-muted-foreground">
          {t("llmx.eval_needs_enabled")}
        </span>
      ) : null}
      <div className="mt-1 flex flex-wrap gap-1.5">
        {noGroup ? (
          <Button variant="secondary" size="sm" onClick={onEdit}>
            {t("llm.edit")}
          </Button>
        ) : null}
        {button(ev.action)}
        {canEvaluateDeep(model) ? button("evaluate_deep") : null}
        {removeButton}
      </div>
    </div>
  );
}
