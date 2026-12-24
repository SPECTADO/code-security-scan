import { useQueryClient } from "@tanstack/react-query";
import {
  ChevronDownIcon,
  CircleDashedIcon,
  GavelIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  SparklesIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { LlmConnector, LlmModel, LlmSettings } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { type MessageKey, useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { cn } from "@/lib/utils";
import { formatUsd, parseUsd } from "../../scan-settings/money";
import { serverFieldErrors } from "../../scan-settings/reasons";
import { ModelDialog } from "../ModelDialog";
import {
  bucketCounts,
  formatContext,
  isCompact,
  isOut,
  isProjectOverrideConflict,
  MODEL_FILTERS,
  type ModelAction,
  type ModelFilter,
  modelBucket,
  priceText,
  slotsHeldBy,
  sortModels,
} from "./logic";
import { AddModelDialog, PriceDialog } from "./ModelDialogs";
import { StateCell } from "./ModelState";
import { useSeatName } from "./ProviderBox";
import { ErrorNote, ScoreBar } from "./parts";
import { DeepEvaluationDialog, SuitabilityPanel } from "./Suitability";

const COLS =
  "xl:grid-cols-[minmax(0,1.3fr)_minmax(0,0.9fr)_10.5rem_3.5rem_7rem_minmax(0,1.5fr)] xl:gap-x-4";

function SourceText({ m }: { m: LlmModel }) {
  const { t, formatDate } = useI18n();
  switch (m.price_source) {
    case "openrouter":
      return <>{t("llmx.src_provider")}</>;
    case "catalogue":
      return (
        <>
          {m.price_as_of
            ? t("llmx.src_catalogue_dated", { date: formatDate(m.price_as_of) })
            : t("llmx.src_catalogue")}
        </>
      );
    case "self_hosted":
      return <>{t("llmx.src_self_hosted")}</>;
    case "manual":
      return <>{t("llmx.src_manual")}</>;
  }
}

function ModelMenu({ m, onEdit, onMark }: { m: LlmModel; onEdit: () => void; onMark: () => void }) {
  const { t } = useI18n();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="-mt-1 -mr-1 size-8 shrink-0"
          aria-label={t("llm.model_actions", { name: m.display_name })}
        >
          <MoreHorizontalIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {m.decision_source === "manual" || m.decision_source === null ? (
          <DropdownMenuItem onSelect={onMark}>
            <GavelIcon />
            {m.marked_decision ? t("llmx.act_unmark_decision") : t("llmx.act_mark_decision")}
          </DropdownMenuItem>
        ) : null}
        <DropdownMenuItem onSelect={onEdit}>
          <PencilIcon /> {t("llm.edit")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function ModelRow({
  model,
  connectorName,
  busy,
  onAction,
  onEdit,
  onDelete,
  onMark,
  onProviderDetails,
}: {
  model: LlmModel;
  connectorName: string;
  onProviderDetails: () => void;
  busy: ModelAction | null;
  onAction: (a: ModelAction) => void;
  onEdit: () => void;
  onDelete: () => void;
  onMark: () => void;
}) {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(false);
  const price = priceText(model, (n) => formatUsd(n, locale), t("llmx.seat_free"));
  const out = isOut(model);
  const compact = isCompact(model);
  const score = model.evaluation.score;
  return (
    <li data-testid={`model-${model.id}`} data-compact={compact ? "true" : undefined}>
      {compact ? (
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          data-testid={`model-line-${model.id}`}
          className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-[0.8125rem] sm:hidden"
        >
          <span className="min-w-0 flex-1 truncate font-mono font-medium">{model.model_name}</span>
          {model.decision_source ? (
            <GavelIcon className="size-3.5 text-link" aria-hidden="true" />
          ) : null}
          <span className="w-8 shrink-0 text-right font-medium tabular-nums">{score ?? "-"}</span>
          <span className="w-12 shrink-0 text-right text-xs text-muted-foreground tabular-nums">
            {formatContext(model.context_tokens)}
          </span>
          <ChevronDownIcon
            className={cn(
              "size-4 shrink-0 text-muted-foreground transition-transform",
              open && "rotate-180",
            )}
            aria-hidden="true"
          />
          <span className="sr-only">{t("llmx.line_details")}</span>
        </button>
      ) : null}
      <div
        className={cn(
          "grid gap-x-4 gap-y-3 px-4 py-3.5 text-[0.8125rem] sm:px-5 xl:items-start",
          COLS,
          compact && !open && "max-sm:hidden",
        )}
      >
        <div className="min-w-0">
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <span
                className={cn(
                  "font-mono text-[0.8125rem] font-medium break-all",
                  (out || !model.enabled) && "text-muted-foreground",
                )}
              >
                {model.model_name}
              </span>
              {model.decision_source ? (
                <Badge tone="accent">{t("llmx.decision_badge")}</Badge>
              ) : null}
              {!model.enabled ? <Badge tone="neutral">{t("llm.disabled")}</Badge> : null}
            </div>
            <ModelMenu m={model} onEdit={onEdit} onMark={onMark} />
          </div>
          <p className="mt-0.5 text-xs text-muted-foreground xl:hidden">{connectorName}</p>
        </div>
        <div className="hidden min-w-0 xl:block">{connectorName}</div>
        <div className="grid grid-cols-[1.4fr_0.7fr_1.2fr] gap-3 xl:contents">
          <div>
            <p className="text-xs text-muted-foreground xl:hidden">{t("llmx.col_price")}</p>
            {price ? (
              <>
                <p className="tabular-nums">{price}</p>
                <p className="text-xs leading-4 text-muted-foreground">
                  <SourceText m={model} />
                </p>
              </>
            ) : (
              <p className="font-medium text-state-warn">{t("llmx.price_missing")}</p>
            )}
          </div>
          <div>
            <p className="text-xs text-muted-foreground xl:hidden">{t("llmx.col_context")}</p>
            <p className="tabular-nums">{formatContext(model.context_tokens)}</p>
          </div>
          <div>
            <p className="text-xs text-muted-foreground xl:hidden">{t("llmx.col_score")}</p>
            {score === null ? (
              <span className="text-muted-foreground" title={t("llmx.score_none")}>
                -
              </span>
            ) : (
              <ScoreBar score={score} label={t("llmx.score_label", { n: score })} />
            )}
          </div>
        </div>
        <StateCell
          model={model}
          connectorName={connectorName}
          busy={busy}
          onAction={onAction}
          onProviderDetails={onProviderDetails}
          onDelete={onDelete}
          onEdit={onEdit}
        />
      </div>
      <div className={cn(compact && !open && "max-sm:hidden")}>
        <SuitabilityPanel model={model} />
      </div>
    </li>
  );
}

/** The automation switch and the ceiling per model (`llm_settings.update`). */
function SettingsBar({ settings }: { settings: LlmSettings }) {
  const { t, locale } = useI18n();
  const qc = useQueryClient();
  const [text, setText] = useState(() => String(settings.evaluation_ceiling_micros / 1_000_000));
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    setText(String(settings.evaluation_ceiling_micros / 1_000_000));
    setTouched(false);
  }, [settings.evaluation_ceiling_micros]);
  const update = useRpcMutation("llm_settings.update", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["llm_settings.get"] });
    },
  });
  const parsed = parseUsd(text);
  const inRange =
    typeof parsed === "number" &&
    parsed >= settings.ceiling_min_micros &&
    parsed <= settings.ceiling_max_micros;
  const server = serverFieldErrors(t, update.error).evaluation_ceiling_micros;
  const error =
    touched && !inRange
      ? t("llmx.ceiling_range", {
          min: formatUsd(settings.ceiling_min_micros, locale),
          max: formatUsd(settings.ceiling_max_micros, locale),
        })
      : server;
  const commit = () => {
    setTouched(true);
    if (!inRange || typeof parsed !== "number") return;
    if (parsed === settings.evaluation_ceiling_micros) return;
    update.mutate({ evaluation_ceiling_micros: parsed });
  };
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 px-3.5 py-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="flex items-start gap-3">
        <Switch
          id="llmx-auto"
          checked={settings.auto_evaluate}
          disabled={update.isPending}
          onCheckedChange={(v) => update.mutate({ auto_evaluate: v })}
        />
        <div className="min-w-0">
          <label htmlFor="llmx-auto" className="text-sm leading-5 font-medium">
            {t("llmx.auto_label")}
          </label>
          <p className="text-[0.8125rem] text-muted-foreground">{t("llmx.auto_help")}</p>
        </div>
      </div>
      <div className="flex flex-col gap-1 sm:items-end">
        <Field id="llmx-ceiling" label={t("llmx.ceiling_label")} error={error} className="sm:w-44">
          <div className="relative">
            <span className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-sm text-muted-foreground">
              $
            </span>
            <Input
              id="llmx-ceiling"
              inputMode="decimal"
              value={text}
              onChange={(e) => setText(e.target.value)}
              onBlur={commit}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  commit();
                }
              }}
              aria-invalid={error ? true : undefined}
              className="pl-6 tabular-nums"
            />
          </div>
        </Field>
        <p className="text-xs text-muted-foreground">
          {t("llmx.spent_30d", { amount: formatUsd(settings.evaluation_spent_30d_micros, locale) })}
        </p>
      </div>
      {update.error && !server ? (
        <Alert tone="error" className="sm:col-span-2">
          {errorText(t, update.error)}
        </Alert>
      ) : null}
    </div>
  );
}

function Rows() {
  return (
    <ul aria-hidden="true" className="divide-y divide-border">
      {[0, 1, 2].map((i) => (
        <li key={i} className="flex items-center gap-3 px-5 py-4">
          <Skeleton className="h-4 w-48 max-w-full" />
          <Skeleton className="ml-auto h-4 w-24" />
        </li>
      ))}
    </ul>
  );
}

export function ModelsSection({
  connectors,
  models,
  modelsPending,
  modelsError,
  onRetry,
  settings,
  settingsError,
  settingsPending,
  onRetrySettings,
  addFor,
  onAddFor,
  onProviderDetails,
}: {
  connectors: readonly LlmConnector[];
  models: readonly LlmModel[];
  modelsPending: boolean;
  modelsError: unknown;
  onRetry: () => void;
  settings: LlmSettings | undefined;
  settingsError: unknown;
  settingsPending: boolean;
  onRetrySettings: () => void;
  /** Connector id the add dialog is open for (`""` = open, none chosen); `null` = closed. */
  addFor: string | null;
  onAddFor: (id: string | null) => void;
  /** Opens the details of a provider (the dialog of the Providers tab). */
  onProviderDetails: (id: string) => void;
}) {
  const { t, locale } = useI18n();
  const seatName = useSeatName();
  const configs = useRpc("agent_configs.get", undefined);
  const toast = useToast();
  const qc = useQueryClient();
  const [pricing, setPricing] = useState<LlmModel | null>(null);
  const [editing, setEditing] = useState<LlmModel | null>(null);
  const [creatingFor, setCreatingFor] = useState<LlmConnector | null>(null);
  const [deleting, setDeleting] = useState<LlmModel | null>(null);
  const [busy, setBusy] = useState<{ id: string; action: ModelAction } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState<ModelFilter>("all");

  const refresh = () => {
    for (const k of [
      "llm_models.list",
      "llm_settings.get",
      "llm_connectors.list",
      "agent_configs.get",
      "llm_assignment.removals",
    ])
      void qc.invalidateQueries({ queryKey: [k] });
  };
  const evaluate = useRpcMutation("llm_models.evaluate");
  const [deepFor, setDeepFor] = useState<LlmModel | null>(null);
  const evaluateDeep = useRpcMutation("llm_models.evaluate", {
    onSuccess: (r) => {
      refresh();
      const refused = r.refused[0];
      const name = deepFor?.model_name ?? "";
      if (refused) setNotice(t(`llmx.refused_${refused.reason}`, { name }));
      else toast(t("llmx.eval_queued", { name }));
      setDeepFor(null);
    },
  });
  const evaluateMissing = useRpcMutation("llm_models.evaluate_missing", {
    onSuccess: (r) => {
      refresh();
      toast(t("llmx.eval_missing_done", { n: r.queued }));
    },
  });
  const cancel = useRpcMutation("llm_models.evaluation_cancel");
  const putBack = useRpcMutation("llm_models.put_back");
  const putBackConnector = useRpcMutation("llm_connectors.put_back");
  const update = useRpcMutation("llm_models.update");
  const remove = useRpcMutation("llm_models.delete", {
    onSuccess: () => {
      refresh();
      toast(t("llm.model_deleted", { name: deleting?.display_name ?? "" }));
      setDeleting(null);
    },
  });
  const conflict = isProjectOverrideConflict(remove.error);
  const heldPlaces = deleting
    ? slotsHeldBy(configs.data?.global ?? [], (r) => r.id === deleting.id)
    : [];
  const actionError =
    evaluate.error ??
    cancel.error ??
    putBack.error ??
    putBackConnector.error ??
    update.error ??
    evaluateMissing.error;

  const byConnector = new Map(connectors.map((c) => [c.id, c]));
  const counts = bucketCounts(models);
  const sorted = sortModels(models).filter((m) => filter === "all" || modelBucket(m) === filter);

  function run(m: LlmModel, action: ModelAction) {
    if (action === "price") return setPricing(m);
    if (action === "evaluate_deep") {
      evaluateDeep.reset();
      return setDeepFor(m);
    }
    setNotice(null);
    setBusy({ id: m.id, action });
    const done = (msg?: string) => () => {
      setBusy(null);
      refresh();
      if (msg) toast(msg);
    };
    const failed = () => setBusy(null);
    switch (action) {
      case "evaluate":
      case "reevaluate":
        return evaluate.mutate(
          { model_ids: [m.id] },
          {
            onSuccess: (r) => {
              done()();
              const refused = r.refused[0];
              if (refused) setNotice(t(`llmx.refused_${refused.reason}`, { name: m.model_name }));
              else toast(t("llmx.eval_queued", { name: m.model_name }));
            },
            onError: failed,
          },
        );
      case "cancel":
        return cancel.mutate({ model_id: m.id }, { onSuccess: done(), onError: failed });
      case "put_back":
        return putBack.mutate(
          { id: m.id },
          { onSuccess: done(t("llmx.put_back_done")), onError: failed },
        );
      case "put_back_connector":
        return putBackConnector.mutate(
          { id: m.connector_id },
          { onSuccess: done(t("llmx.put_back_done")), onError: failed },
        );
    }
  }
  const mark = (m: LlmModel) =>
    update.mutate(
      { id: m.id, patch: { marked_decision: !m.marked_decision } },
      {
        onSuccess: () => {
          refresh();
          toast(
            t(m.marked_decision ? "llmx.unmarked_done" : "llmx.marked_done", {
              name: m.model_name,
            }),
          );
        },
      },
    );

  const missing = settings?.counts.missing ?? 0;
  const ceiling = settings?.evaluation_ceiling_micros ?? 0;

  return (
    <Card data-testid="llmx-models" className="overflow-hidden">
      <CardHeader className="flex-col sm:flex-row sm:items-start">
        <div className="min-w-0">
          <CardTitle>{t("llmx.models_title")}</CardTitle>
          <CardDescription>{t("llmx.models_text")}</CardDescription>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:justify-end">
          {missing > 0 ? (
            <Button
              variant="secondary"
              disabled={evaluateMissing.isPending}
              aria-busy={evaluateMissing.isPending}
              className="h-auto min-h-10 whitespace-normal py-1.5 text-left sm:min-h-9"
              onClick={() => evaluateMissing.mutate(undefined)}
            >
              <SparklesIcon aria-hidden="true" />
              {t("llmx.models_eval_all", {
                n: missing,
                amount: formatUsd(missing * ceiling, locale),
              })}
            </Button>
          ) : null}
          <Button onClick={() => onAddFor("")} disabled={connectors.length === 0}>
            <PlusIcon aria-hidden="true" />
            {t("llmx.models_add")}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 pb-4">
        {settings ? (
          <SettingsBar settings={settings} />
        ) : settingsError ? (
          <Alert tone="error">
            <span className="flex flex-wrap items-center gap-3">
              {errorText(t, settingsError)}
              <Button variant="secondary" size="sm" onClick={onRetrySettings}>
                {t("common.retry")}
              </Button>
            </span>
          </Alert>
        ) : settingsPending ? (
          <Skeleton className="h-16" />
        ) : null}
        {notice ? <Alert tone="warn">{notice}</Alert> : null}
        <ErrorNote error={actionError} />
      </CardContent>
      {models.length > 0 ? (
        <fieldset
          data-testid="model-filters"
          className="m-0 flex min-w-0 flex-wrap gap-1.5 border-0 px-5 pt-0 pb-3"
        >
          <legend className="sr-only">{t("llmx.mf_label")}</legend>
          {MODEL_FILTERS.map((f) => (
            <button
              key={f}
              type="button"
              aria-pressed={filter === f}
              data-testid={`mf-${f}`}
              onClick={() => setFilter(f)}
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[0.8125rem] font-medium transition-colors",
                filter === f
                  ? "border-primary/50 bg-primary/10 text-foreground"
                  : "border-border bg-card text-muted-foreground hover:bg-accent hover:text-foreground",
              )}
            >
              {t(`llmx.mf_${f}` as MessageKey)}
              <span
                className={cn(
                  "rounded-full px-1.5 text-xs tabular-nums",
                  filter === f ? "bg-primary/15" : "bg-muted",
                  f === "out" && counts.out > 0 && "text-state-error",
                )}
              >
                {counts[f]}
              </span>
            </button>
          ))}
        </fieldset>
      ) : null}
      <div
        aria-hidden="true"
        className={cn(
          "hidden border-y border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground xl:grid",
          COLS,
        )}
      >
        <span>{t("llmx.col_model")}</span>
        <span>{t("llmx.col_provider")}</span>
        <span>
          {t("llmx.col_price")} <span className="font-normal">({t("llmx.col_price_hint")})</span>
        </span>
        <span>{t("llmx.col_context")}</span>
        <span>{t("llmx.col_score")}</span>
        <span>{t("llmx.col_state")}</span>
      </div>
      {modelsPending ? (
        <Rows />
      ) : modelsError ? (
        <ErrorState title={t("llm.models_load_error")} error={modelsError} onRetry={onRetry} />
      ) : models.length === 0 ? (
        <EmptyState
          icon={CircleDashedIcon}
          title={t("llmx.models_empty_title")}
          text={
            connectors.length === 0
              ? t("llmx.models_empty_no_provider")
              : t("llmx.models_empty_text")
          }
          action={
            connectors.length > 0 ? (
              <Button onClick={() => onAddFor("")}>
                <PlusIcon aria-hidden="true" /> {t("llmx.models_add")}
              </Button>
            ) : undefined
          }
        />
      ) : sorted.length === 0 ? (
        <p className="border-t border-border px-5 py-6 text-center text-[0.8125rem] text-muted-foreground">
          {t("llmx.mf_empty")}
        </p>
      ) : (
        <ul
          aria-label={t("llmx.models_list")}
          className="divide-y divide-border border-t border-border xl:border-t-0"
        >
          {sorted.map((m) => (
            <ModelRow
              key={m.id}
              model={m}
              connectorName={byConnector.get(m.connector_id)?.name ?? ""}
              busy={busy?.id === m.id ? busy.action : null}
              onAction={(a) => run(m, a)}
              onEdit={() => setEditing(m)}
              onDelete={() => setDeleting(m)}
              onMark={() => mark(m)}
              onProviderDetails={() => onProviderDetails(m.connector_id)}
            />
          ))}
        </ul>
      )}
      <AddModelDialog
        open={addFor !== null}
        initialConnectorId={addFor ?? ""}
        onOpenChange={(o) => {
          if (!o) onAddFor(null);
        }}
        connectors={connectors}
        models={models}
        settings={settings}
        onManual={(c) => {
          onAddFor(null);
          setCreatingFor(c);
        }}
      />
      <DeepEvaluationDialog
        model={deepFor}
        settings={settings}
        busy={evaluateDeep.isPending}
        error={evaluateDeep.error}
        onClose={() => setDeepFor(null)}
        onConfirm={() => deepFor && evaluateDeep.mutate({ model_ids: [deepFor.id], depth: "deep" })}
      />
      <PriceDialog
        model={pricing}
        onClose={() => setPricing(null)}
        onSaved={() => {
          setPricing(null);
          refresh();
        }}
      />
      {editing && byConnector.get(editing.connector_id) ? (
        <ModelDialog
          open
          connector={byConnector.get(editing.connector_id) as LlmConnector}
          model={editing}
          onClose={() => setEditing(null)}
        />
      ) : null}
      {creatingFor ? (
        <ModelDialog
          open
          connector={creatingFor}
          model={null}
          onClose={() => setCreatingFor(null)}
        />
      ) : null}
      <ConfirmDialog
        destructive
        open={deleting !== null}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("llm.delete_model_title", { name: deleting?.display_name ?? "" })}
        text={t("llm.delete_model_text")}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={conflict ? null : remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      >
        {conflict ? (
          <div data-testid="delete-model-override">
            <Alert tone="error">{t("llm.delete_model_conflict")}</Alert>
          </div>
        ) : null}
        <div data-testid="delete-model-impact" className="flex flex-col gap-2 text-[0.8125rem]">
          {heldPlaces.length > 0 ? (
            <>
              <p className="font-medium">{t("llmx.dm_slots")}</p>
              <ul className="flex flex-wrap gap-1.5" aria-label={t("llmx.dm_slots")}>
                {heldPlaces.map((s) => (
                  <li
                    key={`${s.group}-${s.seat}`}
                    className="rounded-md border border-border bg-muted px-2 py-1 text-xs"
                  >
                    {seatName(s)}
                  </li>
                ))}
              </ul>
            </>
          ) : null}
          {deleting && settings?.decision_model.model?.id === deleting.id ? (
            <p>{t("llmx.dm_decision")}</p>
          ) : null}
          {heldPlaces.length > 0 || settings?.decision_model.model?.id === deleting?.id ? (
            <p className="text-muted-foreground">{t("llmx.dm_proposal")}</p>
          ) : null}
        </div>
      </ConfirmDialog>
    </Card>
  );
}
