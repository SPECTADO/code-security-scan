// Project › Scans (docs/design/stage2.md § 22): list with status, trigger, commit, duration, cost
// against the ceiling and findings delta; "Start scan" for resolvers and admins.

import { useInfiniteQuery } from "@tanstack/react-query";
import { BotIcon, PlayIcon, ScanSearchIcon, SearchXIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router";
import { getWsClient } from "@/api/connection";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, ScanListItem, ScanStatus } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { NativeSelect } from "@/components/ui/input";
import { RowsSkeleton } from "@/features/admin/shared";
import { RepoAccessSummary } from "@/features/projects/RepoAccessCard";
import { accessFails } from "@/features/projects/repoAccess";
import { type MessageKey, useI18n } from "@/i18n";
import { useScanAvailability } from "./availability";
import { ChainMarkers, ContinueAction, ContinueScanDialog } from "./Continue";
import { continueAction } from "./continuation";
import { startErrorText } from "./errors";
import {
  availabilityOf,
  type ChoosableKind,
  durationMs,
  firstAvailable,
  formatDuration,
  formatUsd,
  hasKindBadge,
  readDelta,
  readEstimate,
  shortSha,
  startedBySystem,
} from "./logic";
import {
  BudgetBar,
  DeltaChips,
  DraftBadge,
  ScanKindBadge,
  ScanKindChoice,
  ScanStatusBadge,
} from "./parts";
import { useStartTargeted, useTargetedPreview } from "./targeted/api";
import { ScanLadder, TargetedPreviewCard } from "./targeted/Ladder";
import { type LadderKind, targetedEstimateText } from "./targeted/ladderLogic";

const PAGE = 20;
const GRID =
  "md:grid-cols-[minmax(0,1.3fr)_minmax(0,1.1fr)_5.5rem_6rem_minmax(0,1.1fr)_7.5rem] md:gap-4";

const STATUS_FILTERS: ScanStatus[] = [
  "queued",
  "running",
  "completed",
  "partial",
  "failed",
  "cancelled",
];

/** Dialog of "Start scan": what the scan will use, what the last one cost, the daily cap. */
export function StartScanDialog({
  project,
  open,
  onOpenChange,
}: {
  project: Project;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t, locale } = useI18n();
  const toast = useToast();
  const navigate = useNavigate();
  const me = useMe();
  const isAdmin = me.user.role === "admin";
  const config = useRpc("projects.scan_config.get", { project_id: project.id }, { enabled: open });
  const recent = useRpc("scans.list", { project_id: project.id, limit: 50 }, { enabled: open });
  const availability = useScanAvailability(project.id, open);
  const continuable = availability.data?.continuable ?? null;
  const [picked, setPicked] = useState<LadderKind | null>(null);
  // Resolvers get the preview and so the four-step ladder (stage2.md section 36). A reader is
  // refused the preview and keeps the three plain types.
  const preview = useTargetedPreview(project.id, open);
  const ladder = preview.data ?? null;
  // Until the person chooses, the first type that can be started is selected.
  const base = firstAvailable(availability.data?.kinds, "full");
  const wanted = picked ?? base;
  const targeted = ladder !== null && wanted === "targeted";
  const kind: ChoosableKind = wanted === "targeted" ? base : wanted;
  // The daily cap of a targeted scan is the one of the quick scan (the two share the daily cap).
  const here = availabilityOf(availability.data?.kinds, targeted ? "quick" : kind);
  const blocked = targeted ? ladder?.available === false : here?.available === false;
  const toolsOnly = !targeted && kind === "tools_only";
  // The estimate is the cost of the last scan of the chosen type: a quick scan costs far less.
  const lastFull = recent.data?.items.find((s) => s.kind === kind && s.status !== "queued");
  const lastScan = useRpc("scans.get", { id: lastFull?.id ?? "" }, { enabled: open && !!lastFull });
  const estimate = readEstimate(lastScan.data?.estimate ?? null);
  const started = (scan: { id: string }) => {
    toast(t("scans.started"));
    onOpenChange(false);
    navigate(`/projects/${project.id}/scans/${scan.id}`);
  };
  const start = useRpcMutation("scans.start", { onSuccess: started });
  const startTargeted = useStartTargeted(started);
  const busy = start.isPending || startTargeted.isPending;
  const eff = config.data?.effective;
  const close = (o: boolean) => {
    if (!o) {
      start.reset();
      startTargeted.reset();
      setPicked(null);
    }
    onOpenChange(o);
  };
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (targeted) startTargeted.mutate({ project_id: project.id });
    else start.mutate({ project_id: project.id, kind });
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("scans.start_title")}</DialogTitle>
            <DialogDescription>{t("scans.start_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {continuable?.available ? (
              <Alert tone="info">
                <p>
                  {t("scans.continue.start_hint")}{" "}
                  <Link
                    to={`/projects/${project.id}/scans/${continuable.scan_id}`}
                    onClick={() => close(false)}
                    className="font-medium whitespace-nowrap text-link underline-offset-2 hover:underline"
                  >
                    {t("scans.continue.start_hint_link")}
                  </Link>
                </p>
              </Alert>
            ) : null}
            {accessFails(project.repo_access) ? (
              <Alert tone="warn">
                <p className="mb-2 font-medium text-foreground">{t("access.start_blocked")}</p>
                <RepoAccessSummary project={project} compact />
              </Alert>
            ) : null}
            {ladder ? (
              <ScanLadder
                name="scan-kind"
                value={wanted}
                onChange={setPicked}
                project={project}
                availability={availability.data?.kinds}
                preview={ladder}
              />
            ) : (
              <ScanKindChoice
                name="scan-kind"
                value={kind}
                onChange={setPicked}
                project={project}
                availability={availability.data?.kinds}
                loading={availability.isPending}
                failed={availability.isError}
              />
            )}
            {targeted && ladder ? <TargetedPreviewCard preview={ladder} /> : null}
            <dl className="divide-y divide-border rounded-lg border border-border text-sm">
              <div className="flex items-start justify-between gap-4 px-3 py-2.5">
                <dt className="text-muted-foreground">{t("scans.start_branch")}</dt>
                <dd className="font-mono text-[0.8125rem]">
                  {eff?.branch ?? project.default_branch}
                </dd>
              </div>
              {toolsOnly ? (
                <div className="flex items-start justify-between gap-4 px-3 py-2.5">
                  <dt className="text-muted-foreground">{t("scans.start_cost")}</dt>
                  <dd className="text-right">{t("scans.start_cost_none")}</dd>
                </div>
              ) : (
                <>
                  <div className="flex items-start justify-between gap-4 px-3 py-2.5">
                    <dt className="text-muted-foreground">{t("scans.start_ceiling")}</dt>
                    <dd className="tabular-nums">
                      {targeted && ladder
                        ? formatUsd(ladder.ceiling_micros, locale)
                        : eff
                          ? formatUsd(eff.cost_ceiling_micros, locale)
                          : "…"}
                    </dd>
                  </div>
                  <div className="flex items-start justify-between gap-4 px-3 py-2.5">
                    <dt className="text-muted-foreground">
                      {t(targeted ? "targeted.start_estimate_basis" : "scans.start_estimate")}
                    </dt>
                    <dd className="text-right tabular-nums">
                      {targeted && ladder
                        ? (targetedEstimateText(ladder, t, locale) ?? t("scans.start_no_estimate"))
                        : estimate?.costMicros != null
                          ? formatUsd(estimate.costMicros, locale)
                          : lastFull && lastScan.isPending
                            ? "…"
                            : t("scans.start_no_estimate")}
                    </dd>
                  </div>
                </>
              )}
              <div className="flex items-start justify-between gap-4 px-3 py-2.5">
                <dt className="text-muted-foreground">{t("scans.start_cap")}</dt>
                <dd className="text-right">
                  {isAdmin
                    ? t("scans.start_cap_admin")
                    : here && here.daily_cap !== null
                      ? t("scans.start_cap_today", { used: here.used_today, cap: here.daily_cap })
                      : "…"}
                </dd>
              </div>
            </dl>
            <p className="text-[0.8125rem] text-muted-foreground">{t("scans.start_config_note")}</p>
            {start.error ? (
              <Alert tone="error">{startErrorText(t, start.error, "scan", kind)}</Alert>
            ) : null}
            {startTargeted.error ? (
              <Alert tone="error">
                {startErrorText(t, startTargeted.error, "scan", "targeted")}
              </Alert>
            ) : null}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={busy || blocked} aria-busy={busy}>
              {busy ? <Spinner /> : <PlayIcon />} {t("scans.start")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ScanRow({ project, scan }: { project: Project; scan: ScanListItem }) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const me = useMe();
  const [continuing, setContinuing] = useState(false);
  const offered = continueAction(scan, project, me.user.role === "admin", t).mode !== "none";
  const dur = durationMs(scan.started_at, scan.finished_at);
  const delta = readDelta(scan.findings_delta);
  return (
    <li>
      <Link
        to={`/projects/${project.id}/scans/${scan.id}`}
        className={`group grid grid-cols-2 items-center gap-x-3 gap-y-2 px-4 py-3.5 transition-colors outline-offset-[-2px] hover:bg-accent/60 md:px-5 ${GRID}`}
      >
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <ScanStatusBadge status={scan.status} />
          {hasKindBadge(scan.kind) ? <ScanKindBadge kind={scan.kind} /> : null}
          {startedBySystem(scan) ? (
            <Badge tone="neutral" title={t("profile.system_hint")} data-testid="system-marker">
              <BotIcon /> {t("profile.system_badge")}
            </Badge>
          ) : null}
          {scan.status === "running" ? (
            <span className="text-xs text-muted-foreground">
              {t(`scans.phase.${scan.phase}` as MessageKey)}
            </span>
          ) : null}
          <ChainMarkers scan={scan} />
        </div>
        <div className="min-w-0 justify-self-end text-right text-[0.8125rem] text-muted-foreground md:justify-self-start md:text-left">
          <time dateTime={scan.created_at} title={formatDateTime(scan.created_at)}>
            {formatRelative(scan.created_at)}
          </time>
          <p className="truncate text-xs text-subtle-foreground">
            {scan.kind === "reverify" && scan.trigger !== "reverify"
              ? `${t("scans.kind.reverify")} · `
              : ""}
            {t(`scans.trigger.${scan.trigger}`)}
            {scan.requested_by ? ` · ${scan.requested_by.display_name}` : ""}
          </p>
        </div>
        <p className="font-mono text-xs text-muted-foreground md:text-[0.8125rem]">
          <span className="md:hidden">{t("scans.col_commit")}: </span>
          {scan.commit_sha ? shortSha(scan.commit_sha) : t("common.none")}
        </p>
        <p className="justify-self-end text-[0.8125rem] text-muted-foreground tabular-nums md:justify-self-start">
          <span className="text-xs md:hidden">{t("scans.col_duration")}: </span>
          {dur === null ? t("common.none") : formatDuration(dur)}
        </p>
        <div className="col-span-2 flex flex-col gap-1 md:col-span-1">
          {/* A scan without a model budget (tools-only) has no cost to compare. */}
          {scan.budget.cost_ceiling_micros > 0 ? (
            <>
              <BudgetBar budget={scan.budget} />
              <p className="text-xs text-muted-foreground tabular-nums">
                <CostText scan={scan} />
              </p>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">{t("scans.kind.no_model_needed")}</p>
          )}
        </div>
        <div className="col-span-2 flex flex-wrap items-center gap-2 md:col-span-1 md:justify-end">
          <DeltaChips delta={delta} />
          {scan.threat_model_unapproved ? <DraftBadge /> : null}
        </div>
      </Link>
      {scan.status === "partial" && scan.partial_reasons.includes("llm_refused") ? (
        <p
          className="px-4 pb-2.5 text-[0.8125rem] text-state-warn md:px-5"
          data-testid="row-refused"
        >
          {t("scans.list.refused")}
        </p>
      ) : null}
      {offered ? (
        <div className="px-4 pb-3.5 md:px-5" data-testid="row-continue">
          <ContinueAction
            project={project}
            scan={scan}
            compact
            onOpen={() => setContinuing(true)}
          />
          <ContinueScanDialog
            project={project}
            scan={scan}
            open={continuing}
            onOpenChange={setContinuing}
          />
        </div>
      ) : null}
    </li>
  );
}

function CostText({ scan }: { scan: ScanListItem }) {
  const { t, locale } = useI18n();
  return (
    <>
      {t("scans.cost_of", {
        spent: formatUsd(scan.budget.cost_spent_micros, locale),
        ceiling: formatUsd(scan.budget.cost_ceiling_micros, locale),
      })}
    </>
  );
}

export function ScansTab({ project }: { project: Project }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<ScanStatus | "">("");
  const [starting, setStarting] = useState(false);
  // The UI hides what the user may not do; `scans.start` is refused by the API anyway.
  const canStart = project.my_access !== "reader";
  const list = useInfiniteQuery({
    queryKey: ["scans.list", { project_id: project.id, status: status || null }, "pages"],
    queryFn: ({ pageParam }) =>
      getWsClient().rpc("scans.list", {
        project_id: project.id,
        status: status || null,
        before: pageParam,
        limit: PAGE,
      }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_before,
  });
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const startButton = canStart ? (
    <Button onClick={() => setStarting(true)}>
      <PlayIcon /> {t("scans.start")}
    </Button>
  ) : null;
  return (
    <>
      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border px-4 py-4 sm:flex-row sm:items-start sm:justify-between sm:px-5">
          <div className="max-w-2xl">
            <h2 className="text-sm font-semibold">{t("scans.title")}</h2>
            <p className="mt-0.5 text-[0.8125rem] text-muted-foreground">{t("scans.hint")}</p>
          </div>
          <div className="flex items-center gap-2">
            <div className="w-full sm:w-40">
              <NativeSelect
                aria-label={t("scans.filter_status")}
                name="status"
                value={status}
                onChange={(e) => setStatus(e.target.value as ScanStatus | "")}
              >
                <option value="">{t("scans.all_statuses")}</option>
                {STATUS_FILTERS.map((s) => (
                  <option key={s} value={s}>
                    {t(`scans.status.${s}`)}
                  </option>
                ))}
              </NativeSelect>
            </div>
            {startButton}
          </div>
        </div>
        <div
          aria-hidden="true"
          className={`hidden border-b border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground md:grid ${GRID}`}
        >
          <span>{t("scans.col_status")}</span>
          <span>{t("scans.col_started")}</span>
          <span>{t("scans.col_commit")}</span>
          <span>{t("scans.col_duration")}</span>
          <span>{t("scans.col_cost")}</span>
          <span className="text-right">{t("scans.col_findings")}</span>
        </div>
        {list.isPending ? (
          <RowsSkeleton />
        ) : list.isError ? (
          <ErrorState
            title={t("scans.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : items.length === 0 ? (
          status ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("scans.no_results_title")}
              text={t("scans.no_results")}
            />
          ) : (
            <EmptyState
              icon={ScanSearchIcon}
              title={t("scans.empty_title")}
              text={t("scans.empty_text")}
              action={startButton}
            />
          )
        ) : (
          <ul className="divide-y divide-border" aria-label={t("scans.title")}>
            {items.map((s) => (
              <ScanRow key={s.id} project={project} scan={s} />
            ))}
          </ul>
        )}
        {list.hasNextPage ? (
          <div className="flex justify-center border-t border-border px-4 py-3">
            <Button
              variant="secondary"
              disabled={list.isFetchingNextPage}
              onClick={() => void list.fetchNextPage()}
            >
              {list.isFetchingNextPage ? <Spinner /> : null} {t("scans.load_more")}
            </Button>
          </div>
        ) : null}
      </Card>
      {canStart ? (
        <StartScanDialog project={project} open={starting} onOpenChange={setStarting} />
      ) : null}
    </>
  );
}
