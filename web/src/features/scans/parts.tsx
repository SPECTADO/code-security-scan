// Building blocks of the scan screens: status badge, budget gauge, phase stepper, partial banner.

import {
  BanIcon,
  CheckIcon,
  CircleDashedIcon,
  CircleIcon,
  ClockIcon,
  MinusIcon,
  XIcon,
} from "lucide-react";
import { Link } from "react-router";
import type {
  PhaseStatus,
  Project,
  RepoAccess,
  Scan,
  ScanBudget,
  ScanKind,
  ScanKindAvailability,
  ScanStatus,
} from "@/api/types";
import { useMe } from "@/app/session";
import { Spinner } from "@/components/feedback/Spinner";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { type MessageKey, useI18n } from "@/i18n";
import { errorClassKey } from "@/lib/llmErrors";
import { cn } from "@/lib/utils";
import {
  availabilityOf,
  budgetShare,
  CHOOSABLE_KINDS,
  type ChoosableKind,
  formatUsd,
  PARTIAL_REASON_KEYS,
  readSummary,
  type ScanDelta,
  STATUS_TONE,
  stepperPhases,
} from "./logic";
import { UnavailableReason } from "./UnavailableReason";

const STATUS_ICON: Record<ScanStatus, typeof CheckIcon | null> = {
  queued: ClockIcon,
  running: null,
  completed: CheckIcon,
  partial: CircleDashedIcon,
  failed: XIcon,
  cancelled: BanIcon,
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useI18n();
  const Icon = STATUS_ICON[status];
  return (
    <Badge tone={STATUS_TONE[status]}>
      {Icon ? <Icon aria-hidden="true" /> : <Spinner className="size-3" />}
      {t(`scans.status.${status}`)}
    </Badge>
  );
}

/** Type marker of a scan; a full scan is the default and stays unmarked in lists. */
export function ScanKindBadge({ kind }: { kind: ScanKind }) {
  const { t } = useI18n();
  if (kind === "full" || kind === "reverify") return null;
  return <Badge tone="accent">{t(`scans.kind.${kind}` as MessageKey)}</Badge>;
}

/**
 * Radio choice of the scan type with a one-line plain explanation of each (ADR 0040). Used by the
 * start dialog and the schedule form; the server checks the type and the models it needs.
 */
export function ScanKindChoice({
  value,
  onChange,
  name,
  project,
  availability,
  loading = false,
  failed = false,
  blocks = (a) => a !== null && !a.available,
}: {
  value: ChoosableKind;
  onChange: (k: ChoosableKind) => void;
  name: string;
  /** With `availability`: a type the server says cannot be started is inactive, with the reason. */
  project?: Pick<Project, "id"> & { repo_access?: RepoAccess | null };
  availability?: readonly ScanKindAvailability[];
  loading?: boolean;
  failed?: boolean;
  /** Which entries make an option inactive (a schedule ignores the moment-bound reasons). */
  blocks?: (a: ScanKindAvailability | null) => boolean;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="flex min-w-0 flex-col gap-2">
      <legend className="mb-1.5 text-[0.8125rem] font-medium">{t("scans.kind.legend")}</legend>
      {CHOOSABLE_KINDS.map((k) => {
        const a = availabilityOf(availability, k);
        const inactive = blocks(a);
        // The reason is shown for the blocking entries only; a schedule hides moment-bound ones.
        return (
          <label
            key={k}
            className={cn(
              "flex items-start gap-2.5 rounded-lg border px-3 py-2.5 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-ring",
              inactive
                ? "cursor-not-allowed border-dashed border-border bg-muted/40"
                : "cursor-pointer",
              !inactive &&
                (value === k
                  ? "border-primary/50 bg-primary/5"
                  : "border-border hover:bg-accent/60"),
            )}
          >
            <input
              type="radio"
              name={name}
              value={k}
              checked={value === k}
              disabled={inactive}
              onChange={() => onChange(k)}
              className="mt-0.5 size-4 shrink-0 accent-primary"
            />
            <span className="min-w-0">
              <span
                className={cn(
                  "flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium",
                  inactive && "text-muted-foreground",
                )}
              >
                {t(`scans.kind.${k}`)}
                {a ? (
                  <span className="text-xs font-normal text-subtle-foreground">
                    {a.needs_model ? t("scans.kind.needs_model") : t("scans.kind.no_model_needed")}
                  </span>
                ) : null}
              </span>
              <span className="mt-0.5 block text-[0.8125rem] leading-5 text-muted-foreground">
                {t(`scans.kind.${k}_text`)}
              </span>
              {inactive && a && project ? (
                <UnavailableReason availability={a} project={project} />
              ) : null}
            </span>
          </label>
        );
      })}
      {loading ? (
        <p className="text-xs text-muted-foreground">{t("scans.kind.checking")}</p>
      ) : failed ? (
        <p className="text-xs text-muted-foreground">{t("scans.kind.check_failed")}</p>
      ) : null}
    </fieldset>
  );
}

/** What a tools-only scan did not look for and that nothing was verified (ADR 0042); every such scan. */
export function ToolsOnlyScanNote({ scan, project }: { scan: Scan; project: Pick<Project, "id"> }) {
  const { t } = useI18n();
  if (scan.kind !== "tools_only") return null;
  const tools = readSummary(scan.summary)?.toolsOnly;
  return (
    <Alert tone="info">
      <p className="font-medium text-foreground">{t("scans.tools_only.title")}</p>
      <p className="mt-0.5">{t("scans.tools_only.text")}</p>
      {tools?.overCap ? (
        <p className="mt-1">{t("scans.quick.over_cap", { n: tools.overCap })}</p>
      ) : null}
      <Link
        to={`/projects/${project.id}/findings?tab=unverified`}
        className="mt-2 inline-block rounded text-[0.8125rem] font-medium text-link hover:underline"
      >
        {t("scans.tools_only.show")}
      </Link>
    </Alert>
  );
}

/** What a quick scan did not look for, stated plainly (ADR 0040); shown on every quick scan. */
export function QuickScanNote({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  if (scan.kind !== "quick") return null;
  const quick = readSummary(scan.summary)?.quick;
  return (
    <Alert tone="info">
      <p className="font-medium text-foreground">{t("scans.quick.title")}</p>
      <p className="mt-0.5">{t("scans.quick.text")}</p>
      {quick?.overCap ? (
        <p className="mt-1">{t("scans.quick.over_cap", { n: quick.overCap })}</p>
      ) : null}
    </Alert>
  );
}

/** "New, unapproved threat model" marker (§ 16): findings of this scan used a draft. */
export function DraftBadge() {
  const { t } = useI18n();
  return <Badge tone="warn">{t("scans.threat_model_draft")}</Badge>;
}

/** +new / -fixed / regressions chips of a scan's findings delta. */
export function DeltaChips({ delta }: { delta: ScanDelta | null }) {
  const { t } = useI18n();
  if (!delta) return <span className="text-subtle-foreground">{t("common.none")}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[0.8125rem] tabular-nums">
      <span className="font-medium text-foreground" title={t("scans.delta.new")}>
        +{delta.new}
        <span className="sr-only"> {t("scans.delta.new")}</span>
      </span>
      <span className="text-muted-foreground" title={t("scans.delta.fixed")}>
        −{delta.fixed}
        <span className="sr-only"> {t("scans.delta.fixed")}</span>
      </span>
      {delta.regressions > 0 ? (
        <span className="font-medium text-state-warn" title={t("scans.delta.regressions")}>
          ↺{delta.regressions}
          <span className="sr-only"> {t("scans.delta.regressions")}</span>
        </span>
      ) : null}
    </span>
  );
}

/**
 * Cost against the ceiling as a generated SVG bar: spent (solid), reserved (lighter) and the rest
 * of the ceiling. The text row carries the numbers, so the bar is never the only signal.
 */
export function BudgetBar({
  budget,
  height = 6,
  className,
}: {
  budget: ScanBudget;
  height?: number;
  className?: string;
}) {
  const { t, locale } = useI18n();
  const s = budgetShare(budget);
  const label = t("scans.budget.aria", {
    spent: formatUsd(s.spentMicros, locale),
    reserved: formatUsd(s.reservedMicros, locale),
    ceiling: formatUsd(s.ceilingMicros, locale),
  });
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 100 ${height}`}
      preserveAspectRatio="none"
      height={height}
      className={cn("w-full", className)}
    >
      <rect x="0" y="0" width="100" height={height} rx={height / 2} className="fill-muted" />
      {s.spentPct > 0 ? (
        <rect
          x="0"
          y="0"
          width={s.spentPct}
          height={height}
          rx={height / 2}
          className={s.exhausted ? "fill-state-warn" : "fill-primary dark:fill-link"}
        />
      ) : null}
      {s.reservedPct > 0 ? (
        <rect
          x={s.spentPct}
          y="0"
          width={s.reservedPct}
          height={height}
          className="fill-primary/35 dark:fill-link/40"
        />
      ) : null}
    </svg>
  );
}

/** Budget gauge of the scan detail: bar, three figures and the incomplete-cost note. */
export function BudgetGauge({ budget }: { budget: ScanBudget }) {
  const { t, locale, formatNumber } = useI18n();
  const s = budgetShare(budget);
  return (
    <div className="flex flex-col gap-3">
      <BudgetBar budget={budget} height={8} />
      <dl className="grid grid-cols-3 gap-3 text-sm">
        <div>
          <dt className="text-xs text-muted-foreground">{t("scans.budget.spent")}</dt>
          <dd className="font-semibold tabular-nums">{formatUsd(s.spentMicros, locale)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">{t("scans.budget.reserved")}</dt>
          <dd className="font-semibold tabular-nums">{formatUsd(s.reservedMicros, locale)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">{t("scans.budget.ceiling")}</dt>
          <dd className="font-semibold tabular-nums">{formatUsd(s.ceilingMicros, locale)}</dd>
        </div>
      </dl>
      <p className="text-xs text-muted-foreground tabular-nums">
        {t("scans.budget.tokens", {
          input: formatNumber(budget.tokens_in),
          output: formatNumber(budget.tokens_out),
        })}
        {budget.token_ceiling !== null
          ? ` · ${t("scans.budget.token_ceiling", { n: formatNumber(budget.token_ceiling) })}`
          : ""}
      </p>
      {budget.cost_incomplete ? <Alert tone="info">{t("scans.budget.incomplete")}</Alert> : null}
    </div>
  );
}

function PhaseIcon({ status }: { status: PhaseStatus }) {
  if (status === "running") {
    return (
      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-state-info/12 text-state-info">
        <Spinner className="size-3.5" />
      </span>
    );
  }
  if (status === "done") {
    return (
      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-state-ok/15 text-state-ok">
        <CheckIcon className="size-3.5" strokeWidth={3} aria-hidden="true" />
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-state-error/15 text-state-error">
        <XIcon className="size-3.5" strokeWidth={3} aria-hidden="true" />
      </span>
    );
  }
  if (status === "skipped") {
    return (
      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-muted text-subtle-foreground">
        <MinusIcon className="size-3.5" aria-hidden="true" />
      </span>
    );
  }
  return (
    <span className="flex size-6 shrink-0 items-center justify-center text-border-strong">
      <CircleIcon className="size-4" strokeWidth={1.75} aria-hidden="true" />
    </span>
  );
}

/**
 * Phase stepper: a vertical list on phones, columns from `sm`. A running phase with progress
 * counters shows `done / total` and a small bar; counters arrive through the `scan.progress`
 * events (they invalidate `scans.get`).
 */
export function PhaseStepper({ scan }: { scan: Scan }) {
  const { t, formatNumber } = useI18n();
  const all = stepperPhases(scan);
  // Phases this scan does not run are listed in one line below, not as steps of their own.
  const phases = all.filter((p) => p.status !== "skipped");
  const skipped = all.filter((p) => p.status === "skipped");
  return (
    <div className="flex flex-col gap-3">
      <ol
        aria-label={t("scans.stepper")}
        className="grid grid-cols-1 gap-x-2 gap-y-1 min-[26rem]:grid-cols-2 sm:grid-cols-[repeat(auto-fill,minmax(10.5rem,1fr))]"
      >
        {phases.map((p) => (
          <li
            key={p.phase}
            aria-current={p.status === "running" ? "step" : undefined}
            className={cn(
              "flex min-w-0 items-center gap-2.5 rounded-lg px-2 py-2",
              p.status === "running" && "bg-state-info/8",
            )}
          >
            <PhaseIcon status={p.status} />
            <div className="min-w-0 flex-1">
              <p
                className={cn(
                  "truncate text-[0.8125rem] leading-tight font-medium",
                  p.status === "pending" ? "text-muted-foreground" : "text-foreground",
                )}
                title={t(`scans.phase.${p.phase}` as MessageKey)}
              >
                {t(`scans.phase.${p.phase}` as MessageKey)}
              </p>
              <p className="truncate text-xs text-muted-foreground tabular-nums">
                {p.progress
                  ? t("scans.progress", {
                      done: formatNumber(p.progress.done),
                      total: formatNumber(p.progress.total),
                    })
                  : t(`scans.phase_status.${p.status}` as MessageKey)}
              </p>
              {p.progress ? (
                <div
                  role="progressbar"
                  aria-label={t(`scans.phase.${p.phase}` as MessageKey)}
                  aria-valuemin={0}
                  aria-valuemax={p.progress.total}
                  aria-valuenow={p.progress.done}
                  className="mt-1 h-1 overflow-hidden rounded-full bg-muted"
                >
                  <div
                    className="h-full rounded-full bg-state-info"
                    style={{ width: `${(p.progress.done / p.progress.total) * 100}%` }}
                  />
                </div>
              ) : null}
            </div>
          </li>
        ))}
      </ol>
      {skipped.length > 0 ? (
        <p className="px-2 text-xs text-muted-foreground">
          {t("scans.stepper_skipped", {
            phases: skipped.map((p) => t(`scans.phase.${p.phase}` as MessageKey)).join(", "),
          })}
        </p>
      ) : null}
    </div>
  );
}

/** Banner of a partial scan: the reasons, and the pointer to what was not scanned (D1). */
export function PartialBanner({
  scan,
  onShow,
  onShowFailures,
}: {
  scan: Scan;
  onShow: () => void;
  onShowFailures?: () => void;
}) {
  const { t } = useI18n();
  const me = useMe();
  if (scan.status !== "partial") return null;
  const unreachable = readSummary(scan.summary)?.llmUnreachable ?? 0;
  const refused = scan.partial_reasons.includes("llm_refused");
  return (
    <Alert tone="warn">
      <p className="font-medium text-foreground">{t("scans.partial.title")}</p>
      <p className="mt-0.5">{t("scans.partial.text")}</p>
      {scan.partial_reasons.length > 0 ? (
        <ul className="mt-1.5 list-disc pl-4">
          {scan.partial_reasons.map((r) => (
            <li key={r}>{t(PARTIAL_REASON_KEYS[r] as MessageKey)}</li>
          ))}
        </ul>
      ) : null}
      {scan.partial_reasons.includes("llm_unreachable") ? (
        <p className="mt-1.5">
          {t("scans.partial.llm_unreachable_detail", { n: unreachable || 1 })}
        </p>
      ) : null}
      {refused ? <RefusalDetail scan={scan} /> : null}
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
        <button
          type="button"
          onClick={onShow}
          className="rounded text-[0.8125rem] font-medium text-link hover:underline"
        >
          {t("scans.partial.show")}
        </button>
        {refused && onShowFailures ? (
          <button
            type="button"
            onClick={onShowFailures}
            className="rounded text-[0.8125rem] font-medium text-link hover:underline"
          >
            {t("scans.partial.show_failures")}
          </button>
        ) : null}
        {me.user.role === "admin" &&
        (refused || scan.partial_reasons.includes("llm_unreachable")) ? (
          <Link to="/admin/llm" className="text-[0.8125rem] font-medium text-link hover:underline">
            {t("llmx.sw_admin")}
          </Link>
        ) : null}
      </div>
    </Alert>
  );
}

/** What the provider refused (class in words, never its text), and that the scan can go on. */
export function RefusalDetail({ scan }: { scan: Pick<Scan, "llm_refusals"> }) {
  const { t } = useI18n();
  return (
    <div className="mt-1.5" data-testid="llm-refusals">
      {scan.llm_refusals.length > 0 ? (
        <ul className="list-disc pl-4">
          {scan.llm_refusals.map((r) => {
            const reason = t(errorClassKey(r.error_class));
            return (
              <li key={`${r.connector_id}:${r.model_id ?? ""}`}>
                {r.model_id !== null
                  ? t("scans.partial.llm_refused_model", {
                      model: r.model_name ?? "?",
                      reason,
                    })
                  : t("scans.partial.llm_refused_item", { reason })}
              </li>
            );
          })}
        </ul>
      ) : null}
      <p className="mt-1">{t("scans.partial.llm_refused_detail")}</p>
      <p className="mt-1 font-medium text-foreground">{t("scans.partial.llm_refused_continue")}</p>
    </div>
  );
}
