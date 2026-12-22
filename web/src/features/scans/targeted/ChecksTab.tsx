// Scan detail, tab "Checks" (docs/design/stage2.md section 36.4): every pack that applied,
// every check with its state, and the findings it produced. A check that did not run is shown
// with the reason and is never counted as passed.

import {
  ChevronDownIcon,
  CircleCheckIcon,
  CircleDashedIcon,
  CircleDotIcon,
  MinusCircleIcon,
  OctagonAlertIcon,
  PauseCircleIcon,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type { CheckState, CheckTotals, Project, Scan, ScanCheck, ScanPack } from "@/api/types";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { SeverityBadge } from "@/features/findings/parts";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type { Tone } from "../logic";
import { useScanChecks } from "./api";
import { formatCost, pluralText } from "./ladderLogic";

const STATE_TONE: Record<CheckState, Tone> = {
  pending: "neutral",
  running: "info",
  passed: "ok",
  finding: "error",
  not_applicable: "neutral",
  not_run: "warn",
};
const STATE_ICON: Record<CheckState, typeof CircleCheckIcon> = {
  pending: CircleDashedIcon,
  running: CircleDotIcon,
  passed: CircleCheckIcon,
  finding: OctagonAlertIcon,
  not_applicable: MinusCircleIcon,
  not_run: PauseCircleIcon,
};
const TOTAL_KEYS = ["finding", "not_run", "passed", "not_applicable", "pending"] as const;

export function CheckStateBadge({ state }: { state: CheckState }) {
  const { t } = useI18n();
  const Icon = STATE_ICON[state];
  return (
    <Badge tone={STATE_TONE[state]}>
      <Icon aria-hidden="true" />
      {t(`targeted.state.${state}` as MessageKey)}
    </Badge>
  );
}

function Totals({ totals, className }: { totals: CheckTotals; className?: string }) {
  const { t } = useI18n();
  return (
    <dl className={cn("flex flex-wrap gap-x-5 gap-y-2", className)}>
      {TOTAL_KEYS.filter((k) => totals[k] > 0 || k !== "pending").map((k) => (
        <div key={k} className="min-w-0">
          <dt className="text-xs text-muted-foreground">
            {t(`targeted.totals.${k}` as MessageKey)}
          </dt>
          <dd
            className={cn(
              "text-lg leading-6 font-semibold tabular-nums",
              k === "finding" && totals[k] > 0 && "text-state-error",
              k === "not_run" && totals[k] > 0 && "text-state-warn",
            )}
          >
            {totals[k]}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function CheckRow({ project, check }: { project: Project; check: ScanCheck }) {
  const { t, locale, formatNumber } = useI18n();
  const reason = check.reason ? t(`targeted.reason.${check.reason}` as MessageKey) : null;
  const facts: string[] = [];
  if (check.units_selected !== null && check.units_checked !== null)
    facts.push(
      pluralText(t, locale, "targeted.checks.units", check.units_selected, {
        done: formatNumber(check.units_checked),
        total: formatNumber(check.units_selected),
      }),
    );
  else if (check.units_selected !== null)
    facts.push(
      pluralText(t, locale, "targeted.checks.units_total", check.units_selected, {
        n: formatNumber(check.units_selected),
      }),
    );
  if (check.rule_hits !== null)
    facts.push(t("targeted.checks.rule_hits", { n: formatNumber(check.rule_hits) }));
  if (check.refuted > 0) facts.push(t("targeted.checks.refuted", { n: check.refuted }));
  if (check.cost_micros > 0)
    facts.push(t("targeted.checks.cost", { cost: formatCost(check.cost_micros, locale) }));
  return (
    <li className="px-4 py-3 sm:px-5" data-testid={`check-${check.id}`} data-state={check.state}>
      <div className="flex flex-col gap-1.5 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
        <div className="min-w-0">
          <p className="text-sm font-medium">{check.title[locale]}</p>
          <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground">
            <span className="font-mono break-all">{check.id}</span>
            <span aria-hidden="true">·</span>
            <span>{t(`targeted.checks.kind_${check.kind}` as MessageKey)}</span>
            <span aria-hidden="true">·</span>
            <span>{check.cwe.join(", ")}</span>
            {check.threat_ids.length > 0 ? (
              <>
                <span aria-hidden="true">·</span>
                <span>{t("targeted.checks.threat")}</span>
              </>
            ) : null}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {check.incomplete ? <Badge tone="warn">{t("targeted.checks.incomplete")}</Badge> : null}
          <CheckStateBadge state={check.state} />
        </div>
      </div>
      {check.state === "passed" ? (
        <p className="mt-1.5 text-[0.8125rem] leading-5 text-muted-foreground">
          {t("targeted.checks.not_found")}
        </p>
      ) : null}
      {reason ? (
        <p
          className={cn(
            "mt-1.5 text-[0.8125rem] leading-5",
            check.state === "not_run" ? "text-state-warn" : "text-muted-foreground",
          )}
        >
          {reason}
          {check.superseded_by ? (
            <>
              {" "}
              {t("targeted.checks.superseded_by")}{" "}
              <span className="font-mono text-xs break-all">{check.superseded_by}</span>
            </>
          ) : null}
        </p>
      ) : null}
      {facts.length > 0 ? (
        <p className="mt-1 text-xs text-muted-foreground tabular-nums">{facts.join(" · ")}</p>
      ) : null}
      {check.units_over_cap > 0 ? (
        <p className="mt-1 text-xs text-state-warn">
          {pluralText(t, locale, "targeted.checks.over_cap", check.units_over_cap, {
            n: formatNumber(check.units_over_cap),
          })}
        </p>
      ) : null}
      {check.findings.length > 0 ? (
        <ul className="mt-2 flex flex-col gap-1.5" aria-label={t("targeted.checks.findings")}>
          {check.findings.map((f) => (
            <li key={f.finding_id}>
              <Link
                to={`/projects/${project.id}/findings/${f.number}`}
                className="flex flex-col gap-1 rounded-lg border border-border bg-muted/30 px-3 py-2 transition-colors outline-offset-2 hover:bg-accent/60 sm:flex-row sm:items-center sm:gap-3"
              >
                <SeverityBadge severity={f.severity} className="self-start" />
                <span className="min-w-0 flex-1">
                  <span className="block text-[0.8125rem] font-medium text-link">
                    #{f.number} {f.title}
                  </span>
                  <span className="block truncate font-mono text-xs text-muted-foreground">
                    {f.file}
                    {f.line !== null ? `:${f.line}` : ""}
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function PackCard({
  project,
  pack,
  onlyGaps,
}: {
  project: Project;
  pack: ScanPack;
  onlyGaps: boolean;
}) {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(true);
  const shown = onlyGaps
    ? pack.checks.filter((c) => c.state === "finding" || c.state === "not_run")
    : pack.checks;
  const title = pack.title[locale];
  return (
    <Card data-testid={`pack-${pack.id}`}>
      <CardHeader className="flex-col gap-2.5 sm:flex-row">
        <div className="min-w-0">
          <CardTitle className="flex flex-wrap items-baseline gap-x-2">
            {title}
            <span className="text-xs font-normal text-muted-foreground">
              {t("targeted.checks.pack_version", { n: pack.version })}
            </span>
          </CardTitle>
          <p className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
            <span>{t("targeted.preview.because")}:</span>
            {pack.because.map((b) => (
              <Badge key={b.signal} tone="outline" title={b.evidence ?? undefined}>
                {b.label}
              </Badge>
            ))}
          </p>
        </div>
        <div className="flex w-full items-end justify-between gap-3 sm:w-auto sm:justify-end">
          <Totals totals={pack.totals} />
          <button
            type="button"
            aria-expanded={open}
            aria-label={t(open ? "targeted.checks.collapse" : "targeted.checks.expand", {
              pack: title,
            })}
            onClick={() => setOpen(!open)}
            className="inline-flex size-9 shrink-0 items-center justify-center rounded-lg border border-border text-muted-foreground hover:bg-accent/60 hover:text-foreground"
          >
            <ChevronDownIcon
              className={cn("size-4 transition-transform", open && "rotate-180")}
              aria-hidden="true"
            />
          </button>
        </div>
      </CardHeader>
      {open ? (
        shown.length > 0 ? (
          <ul className="divide-y divide-border border-t border-border">
            {shown.map((c) => (
              <CheckRow key={c.id} project={project} check={c} />
            ))}
          </ul>
        ) : (
          <CardContent className="border-t border-border pt-4 text-[0.8125rem] text-muted-foreground">
            {t("targeted.checks.none_shown")}
          </CardContent>
        )
      ) : null}
    </Card>
  );
}

/** Tab "Checks" of a targeted scan. */
export function ChecksTab({ project, scan }: { project: Project; scan: Scan }) {
  const { t } = useI18n();
  const q = useScanChecks(scan.id, true);
  const [onlyGaps, setOnlyGaps] = useState(false);
  if (q.isPending)
    return (
      <div aria-hidden="true" className="flex flex-col gap-4">
        <Skeleton className="h-28 rounded-xl" />
        <Skeleton className="h-64 rounded-xl" />
      </div>
    );
  if (q.isError)
    return (
      <Card>
        <ErrorState
          title={t("targeted.checks.load_error")}
          error={q.error}
          onRetry={() => void q.refetch()}
        />
      </Card>
    );
  const data = q.data;
  return (
    <div className="flex flex-col gap-4" data-testid="checks-tab">
      <Card>
        <CardHeader className="flex-col gap-3 sm:flex-row sm:items-start">
          <div className="min-w-0">
            <CardTitle>{t("targeted.checks.title")}</CardTitle>
            <CardDescription className="mt-0.5 max-w-2xl">
              {t("targeted.checks.text")}
            </CardDescription>
          </div>
          <fieldset className="flex shrink-0 overflow-hidden rounded-lg border border-border text-[0.8125rem]">
            <legend className="sr-only">{t("targeted.checks.title")}</legend>
            {[false, true].map((v) => (
              <label
                key={String(v)}
                className={cn(
                  "cursor-pointer px-3 py-1.5 font-medium whitespace-nowrap has-[:focus-visible]:outline-2 has-[:focus-visible]:-outline-offset-2 has-[:focus-visible]:outline-ring",
                  onlyGaps === v
                    ? "bg-primary/10 text-link"
                    : "text-muted-foreground hover:bg-accent/60",
                )}
              >
                <input
                  type="radio"
                  name="checks-filter"
                  className="sr-only"
                  checked={onlyGaps === v}
                  onChange={() => setOnlyGaps(v)}
                />
                {t(v ? "targeted.checks.only_gaps" : "targeted.checks.all")}
              </label>
            ))}
          </fieldset>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Totals totals={data.totals} />
          <Alert tone="info">
            <p className="font-medium text-foreground">{t("targeted.statement.title")}</p>
            <p className="mt-0.5">{t("targeted.statement.body")}</p>
          </Alert>
          {data.not_covered.length > 0 ? (
            <p className="flex flex-wrap items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
              <span>{t("targeted.preview.not_covered")}:</span>
              {data.not_covered.map((x) => (
                <Badge key={x.id}>{x.name}</Badge>
              ))}
            </p>
          ) : null}
        </CardContent>
      </Card>
      {data.packs.map((p) => (
        <PackCard key={p.id} project={project} pack={p} onlyGaps={onlyGaps} />
      ))}
    </div>
  );
}
