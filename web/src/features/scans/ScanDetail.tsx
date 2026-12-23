// Project › Scan detail (docs/design/stage2.md § 22): live phase stepper, budget gauge, partial
// banner and the tabs Summary, Not scanned, Candidates, Analysers, Usage, Configuration. Live
// updates come from the `scan.*` events through the invalidation map (`api/queries.ts`).

import { ArrowLeftIcon, BanIcon, ScanSearchIcon } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, Scan } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { ChainCard, ContinueAction, ContinueScanDialog } from "./Continue";
import { LlmWaitNotice, ModelSwitchesNotice } from "./failover";
import { durationMs, formatDuration, isActive, isTargetedKind, shortSha } from "./logic";
import { NotScannedTab } from "./NotScanned";
import {
  BudgetGauge,
  DraftBadge,
  PartialBanner,
  PhaseStepper,
  QuickScanNote,
  ScanStatusBadge,
  ToolsOnlyScanNote,
} from "./parts";
import { AnalysersTab, CandidatesTab, ConfigurationTab, SummaryTab, UsageTab } from "./ScanTabs";
import { ChecksTab } from "./targeted/ChecksTab";

const TABS = [
  "summary",
  "checks",
  "not_scanned",
  "candidates",
  "analysers",
  "usage",
  "config",
] as const;
type TabId = (typeof TABS)[number];

function isTab(v: string | null): v is TabId {
  return v !== null && (TABS as readonly string[]).includes(v);
}

function Header({ project, scan }: { project: Project; scan: Scan }) {
  const { t, formatDateTime } = useI18n();
  const toast = useToast();
  const [confirming, setConfirming] = useState(false);
  const [continuing, setContinuing] = useState(false);
  const cancel = useRpcMutation("scans.cancel", {
    onSuccess: () => {
      toast(t("scans.cancel_requested"));
      setConfirming(false);
    },
  });
  // The UI hides what the user may not do; `scans.cancel` is refused by the API anyway.
  const canCancel = project.my_access !== "reader" && isActive(scan.status);
  const dur = durationMs(scan.started_at, scan.finished_at);
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
          <h2 className="text-lg font-semibold tracking-tight">
            {isTargeted(scan)
              ? t("scans.targeted_title")
              : scan.kind === "reverify"
                ? t("scans.reverify_title")
                : scan.kind === "quick"
                  ? t("scans.quick_title")
                  : scan.kind === "tools_only"
                    ? t("scans.tools_only_title")
                    : t("scans.detail_title")}
          </h2>
          <ScanStatusBadge status={scan.status} />
          {scan.threat_model_unapproved ? <DraftBadge /> : null}
        </div>
        <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-muted-foreground">
          <span>
            {t(`scans.trigger.${scan.trigger}`)}
            {scan.requested_by ? ` · ${scan.requested_by.display_name}` : ""}
          </span>
          <span className="font-mono">
            {scan.branch}
            {scan.commit_sha ? `@${shortSha(scan.commit_sha)}` : ""}
          </span>
          <time dateTime={scan.created_at}>{formatDateTime(scan.created_at)}</time>
          {dur !== null ? <span className="tabular-nums">{formatDuration(dur)}</span> : null}
        </p>
      </div>
      <ContinueAction
        project={project}
        scan={scan}
        className="sm:max-w-xs sm:shrink-0"
        onOpen={() => setContinuing(true)}
      />
      {scan.continuation ? (
        <ContinueScanDialog
          project={project}
          scan={scan}
          open={continuing}
          onOpenChange={setContinuing}
        />
      ) : null}
      {canCancel ? (
        <>
          <Button
            variant="destructive-outline"
            className="shrink-0 self-start"
            disabled={scan.cancel_requested_at !== null}
            onClick={() => setConfirming(true)}
          >
            <BanIcon /> {t("scans.cancel")}
          </Button>
          <ConfirmDialog
            open={confirming}
            onOpenChange={(o) => {
              if (!o) cancel.reset();
              setConfirming(o);
            }}
            title={t("scans.cancel_title")}
            text={t("scans.cancel_text")}
            confirmLabel={t("scans.cancel")}
            destructive
            busy={cancel.isPending}
            error={cancel.error}
            onConfirm={() => cancel.mutate({ id: scan.id })}
          />
        </>
      ) : null}
    </div>
  );
}

function FailureAlert({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  if (scan.status !== "failed") return null;
  return (
    <Alert tone="error">
      <p className="font-medium text-foreground">{t("scans.failed.title")}</p>
      <p className="mt-0.5">
        {scan.error_code
          ? t(`scans.error_code.${scan.error_code}` as MessageKey)
          : t("scans.failed.unknown")}
      </p>
      {scan.error ? (
        <p className="mt-1 font-mono text-xs break-words text-muted-foreground">{scan.error}</p>
      ) : null}
    </Alert>
  );
}

function DetailSkeleton() {
  return (
    <div aria-hidden="true" className="flex flex-col gap-4">
      <Skeleton className="h-8 w-64" />
      <Skeleton className="h-32 rounded-xl" />
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}

export function ScanDetail({ project }: { project: Project }) {
  const { t } = useI18n();
  const { scanId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const rawTab = params.get("tab");
  const tab: TabId = isTab(rawTab) ? rawTab : "summary";
  const setTab = (id: TabId) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (id === "summary") next.delete("tab");
        else next.set("tab", id);
        return next;
      },
      { replace: true },
    );
  const q = useRpc("scans.get", { id: scanId });
  const back = (
    <Link
      to={`/projects/${project.id}/scans`}
      className="mb-4 inline-flex items-center gap-1.5 rounded text-[0.8125rem] font-medium text-muted-foreground hover:text-foreground"
    >
      <ArrowLeftIcon className="size-3.5" aria-hidden="true" /> {t("scans.back")}
    </Link>
  );
  if (q.isPending) {
    return (
      <>
        {back}
        <DetailSkeleton />
      </>
    );
  }
  if (q.isError || q.data.project_id !== project.id) {
    const notFound = !q.isError || (isApiError(q.error) && q.error.code === "not_found");
    return (
      <>
        {back}
        <Card>
          {notFound ? (
            <EmptyState
              icon={ScanSearchIcon}
              title={t("scans.not_found_title")}
              text={t("scans.not_found_text")}
            />
          ) : (
            <ErrorState
              title={t("scans.load_error")}
              error={q.error}
              onRetry={() => void q.refetch()}
            />
          )}
        </Card>
      </>
    );
  }
  const scan = q.data;
  const showProgress = isActive(scan.status) || scan.phases.length > 0;
  return (
    <>
      {back}
      <div className="flex flex-col gap-4">
        <Header project={project} scan={scan} />
        <FailureAlert scan={scan} />
        {scan.cancel_requested_at && isActive(scan.status) ? (
          <Alert tone="info">{t("scans.cancel_pending")}</Alert>
        ) : null}
        <QuickScanNote scan={scan} />
        <ToolsOnlyScanNote scan={scan} project={project} />
        <PartialBanner
          scan={scan}
          onShow={() => setTab("not_scanned")}
          onShowFailures={() => setTab("usage")}
        />
        <LlmWaitNotice scan={scan} />
        <ModelSwitchesNotice scan={scan} />
        <ChainCard project={project} scan={scan} />
        <div className="grid gap-4 lg:grid-cols-3">
          {showProgress ? (
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>{t("scans.progress_title")}</CardTitle>
              </CardHeader>
              <CardContent className="pb-4">
                <PhaseStepper scan={scan} />
              </CardContent>
            </Card>
          ) : null}
          <Card className={cn(!showProgress && "lg:col-span-3")}>
            <CardHeader>
              <CardTitle>{t("scans.budget.title")}</CardTitle>
            </CardHeader>
            <CardContent>
              {scan.kind === "tools_only" ? (
                <p className="text-sm text-muted-foreground">{t("scans.tools_only.no_cost")}</p>
              ) : (
                <BudgetGauge budget={scan.budget} />
              )}
            </CardContent>
          </Card>
        </div>
        <nav
          aria-label={t("scans.detail_title")}
          className="-mx-4 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0"
        >
          <div className="flex gap-1" role="tablist">
            {TABS.filter((id) => id !== "checks" || isTargeted(scan)).map((id) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={tab === id}
                onClick={() => setTab(id)}
                className={cn(
                  "relative inline-flex h-10 items-center px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground",
                  "after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
                  tab === id && "text-foreground after:bg-primary dark:after:bg-link",
                )}
              >
                {t(`scans.tab.${id}` as MessageKey)}
              </button>
            ))}
          </div>
        </nav>
        <div role="tabpanel">
          {tab === "summary" ? <SummaryTab project={project} scan={scan} /> : null}
          {tab === "checks" && isTargeted(scan) ? (
            <ChecksTab project={project} scan={scan} />
          ) : null}
          {tab === "not_scanned" ? <NotScannedTab project={project} scan={scan} /> : null}
          {tab === "candidates" ? <CandidatesTab scan={scan} /> : null}
          {tab === "analysers" ? <AnalysersTab scan={scan} /> : null}
          {tab === "usage" ? <UsageTab scan={scan} /> : null}
          {tab === "config" ? <ConfigurationTab project={project} scan={scan} /> : null}
        </div>
      </div>
    </>
  );
}

/** A targeted scan (stage2.md section 36). */
function isTargeted(scan: Scan): boolean {
  return isTargetedKind(scan.kind);
}
