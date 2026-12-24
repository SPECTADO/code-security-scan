import { ChevronDownIcon, TriangleAlertIcon } from "lucide-react";
import { useId, useState } from "react";
import type { GroupSuitability, LlmModel, LlmSettings } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { formatUsd } from "../../scan-settings/money";
import { SEAT_GROUPS, scoreBand } from "./logic";

const BAND: Record<ReturnType<typeof scoreBand>, string> = {
  good: "bg-state-ok",
  fair: "bg-state-warn",
  poor: "bg-state-error",
};

/** A thorough score as people read it: 0-10 with one decimal. */
export function useScoreText() {
  const { locale } = useI18n();
  const f = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  return (score: number) => f.format(score / 10);
}

/** How well a model suits each agent (§ 38): one score per agent, the rest on demand. */
export function SuitabilityPanel({ model }: { model: LlmModel }) {
  const { t, formatDate, formatNumber } = useI18n();
  const [open, setOpen] = useState(false);
  const id = useId();
  const text = useScoreText();
  const s = model.evaluation.suitability;
  if (s === null) return null;
  const groups = SEAT_GROUPS.map((g) => s.groups.find((x) => x.agent_group === g)).filter(
    (g): g is GroupSuitability => g !== undefined,
  );
  const name = (g: GroupSuitability) => t(`llm.group_${g.agent_group}` as MessageKey);
  const notes = (g: GroupSuitability) => [
    ...(g.gap ? [t(`llmx.su_gap_${g.gap}` as MessageKey)] : []),
    ...g.warnings.map((w) => t(`llmx.su_warn_${w}` as MessageKey)),
  ];
  const seconds = (ms: number) =>
    t("llmx.su_seconds", {
      n: formatNumber(ms < 10_000 ? Math.round(ms / 100) / 10 : Math.round(ms / 1000)),
    });
  return (
    <div className="px-4 pb-3.5 sm:px-5" data-testid={`suitability-${model.id}`}>
      <div className="rounded-lg border border-border bg-muted/30 px-3 py-2.5">
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
          <p className="text-xs font-medium text-muted-foreground">
            {t("llmx.su_title")}{" "}
            <span className="font-normal">
              {t("llmx.su_measured", { date: formatDate(s.measured_at) })}
            </span>
          </p>
          <button
            type="button"
            aria-expanded={open}
            aria-controls={id}
            onClick={() => setOpen((v) => !v)}
            className="inline-flex items-center gap-1 rounded text-xs font-medium text-link hover:underline"
          >
            {t(open ? "llmx.su_less" : "llmx.su_more")}
            <ChevronDownIcon
              className={cn("size-3.5 transition-transform", open && "rotate-180")}
              aria-hidden="true"
            />
          </button>
        </div>
        {s.outdated ? (
          <p className="mt-1 text-xs text-state-warn">{t("llmx.su_outdated")}</p>
        ) : null}
        <ul
          aria-label={t("llmx.su_title")}
          className="mt-2 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4 xl:grid-cols-7"
        >
          {groups.map((g) => (
            <li key={g.agent_group} data-testid={`su-${g.agent_group}`} className="min-w-0">
              <div className="flex items-baseline justify-between gap-2">
                <span className="truncate text-xs">{name(g)}</span>
                <span className="flex items-center gap-1 text-[0.8125rem] font-medium tabular-nums">
                  {g.warnings.length > 0 ? (
                    <TriangleAlertIcon
                      className="size-3.5 text-state-warn"
                      role="img"
                      aria-label={notes(g).join(" ")}
                    />
                  ) : null}
                  {g.score === null ? (
                    <span className="text-muted-foreground" title={notes(g).join(" ")}>
                      <span aria-hidden="true">-</span>
                      <span className="sr-only">{notes(g).join(" ")}</span>
                    </span>
                  ) : (
                    <>
                      <span aria-hidden="true">{text(g.score)}</span>
                      <span className="sr-only">
                        {t("llmx.su_score_label", { n: text(g.score) })}
                      </span>
                    </>
                  )}
                </span>
              </div>
              <div
                aria-hidden="true"
                className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted-foreground/15"
              >
                {g.score === null ? null : (
                  <div
                    className={cn("h-full rounded-full", BAND[scoreBand(g.score)])}
                    style={{ width: `${g.score}%` }}
                  />
                )}
              </div>
            </li>
          ))}
        </ul>
        {open ? (
          <ul
            id={id}
            aria-label={t("llmx.su_details")}
            className="mt-3 divide-y divide-border border-t border-border text-xs"
          >
            {groups.map((g) => (
              <li
                key={g.agent_group}
                className="grid gap-x-4 gap-y-0.5 py-1.5 sm:grid-cols-[8rem_7rem_minmax(0,1fr)]"
              >
                <span className="font-medium">{name(g)}</span>
                <span className="text-muted-foreground tabular-nums">
                  {g.median_latency_ms === null ? "-" : seconds(g.median_latency_ms)}
                </span>
                <span className="text-muted-foreground">
                  {[
                    t("llmx.su_answered", { n: g.answered, m: g.cases }),
                    ...(g.missed > 0 ? [t("llmx.su_missed", { n: g.missed })] : []),
                    ...(g.false_alarms > 0
                      ? [t("llmx.su_false_alarms", { n: g.false_alarms })]
                      : []),
                    ...notes(g),
                  ].join(" ")}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </div>
  );
}

/** Asks before a thorough evaluation: how much work it is and what it can cost at most. */
export function DeepEvaluationDialog({
  model,
  settings,
  busy,
  error,
  onClose,
  onConfirm,
}: {
  model: LlmModel | null;
  settings: LlmSettings | undefined;
  busy: boolean;
  error: unknown;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const { t, locale } = useI18n();
  const free = model?.price_input === 0 && model.price_output === 0;
  return (
    <ConfirmDialog
      open={model !== null}
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
      title={t("llmx.deep_title", { name: model?.model_name ?? "" })}
      text={t("llmx.deep_text", { n: settings?.deep_evaluation_cases ?? 25 })}
      confirmLabel={t("llmx.deep_confirm")}
      busy={busy}
      error={error}
      onConfirm={onConfirm}
    >
      <ul
        data-testid="deep-facts"
        className="flex list-disc flex-col gap-1 pl-5 text-[0.8125rem] text-muted-foreground"
      >
        <li>
          {free
            ? t("llmx.deep_free")
            : t("llmx.deep_cost", {
                amount: formatUsd(settings?.deep_evaluation_ceiling_micros ?? 2_000_000, locale),
              })}
        </li>
        <li>{t("llmx.deep_time")}</li>
        <li>{t("llmx.deep_scan_first")}</li>
      </ul>
    </ConfirmDialog>
  );
}
