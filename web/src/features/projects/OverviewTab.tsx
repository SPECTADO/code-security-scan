import type { UseQueryResult } from "@tanstack/react-query";
import { ArrowRightIcon, CheckIcon, CircleIcon, PlayIcon, ScanSearchIcon } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link } from "react-router";
import { useRpc } from "@/api/queries";
import type { Project, ProjectMember, ScanListItem, ScanListResponse } from "@/api/types";
import { useMe } from "@/app/session";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Donut } from "@/components/viz/Donut";
import { ProgressRing } from "@/components/viz/ProgressRing";
import { SEVERITIES, type Severity, SeverityBar, severityBg } from "@/components/viz/SeverityBar";
import { Sparkline } from "@/components/viz/Sparkline";
import { ContinueAction, ContinueScanDialog } from "@/features/scans/Continue";
import { openTrend, readDelta } from "@/features/scans/logic";
import { BudgetBar, DeltaChips, DraftBadge, ScanStatusBadge } from "@/features/scans/parts";
import { StartScanDialog } from "@/features/scans/ScansTab";
import { type MessageKey, useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { cn, repoShortName } from "@/lib/utils";
import { RepoAccessCard } from "./RepoAccessCard";
import { readinessSteps } from "./readiness";

/**
 * Open findings by severity from `findings.counts` (ADR 0043): the backend decides what counts, so
 * the overview agrees with the lists (unverified noise is out; leaked secrets and vulnerable
 * dependencies are in, and say they are not verified by a model).
 */
function useOpenCounts(projectId: string) {
  const q = useRpc("findings.counts", { project_id: projectId });
  const counts: Partial<Record<Severity, number>> = {};
  for (const s of SEVERITIES) counts[s] = q.data?.open[s] ?? 0;
  return {
    pending: q.isPending,
    error: q.isError ? q.error : null,
    counts,
    protectedCount: q.data?.protected ?? 0,
    unverifiedCount: q.data?.unverified.total ?? 0,
    notModelVerified: q.data?.not_model_verified ?? 0,
    total: q.data?.open.total ?? 0,
  };
}

/** Protected and unverified findings are counted apart; each links to its own list. */
function FindingsLinks({
  project,
  open,
}: {
  project: Project;
  open: ReturnType<typeof useOpenCounts>;
}) {
  const { t, formatNumber } = useI18n();
  if (open.protectedCount === 0 && open.unverifiedCount === 0) return <span />;
  return (
    <div className="flex flex-col items-start gap-1 sm:items-end">
      {open.protectedCount > 0 ? (
        <Link
          to={`/projects/${project.id}/findings?tab=protected`}
          className="text-[0.8125rem] text-link hover:underline"
        >
          {t("overview.protected_count", { n: formatNumber(open.protectedCount) })}
        </Link>
      ) : null}
      {open.unverifiedCount > 0 ? (
        <Link
          to={`/projects/${project.id}/findings?tab=unverified`}
          className="text-[0.8125rem] text-link hover:underline"
        >
          {t("overview.unverified_count", { n: formatNumber(open.unverifiedCount) })}
        </Link>
      ) : null}
    </div>
  );
}

function FindingsCard({ project, scans }: { project: Project; scans: ScanListItem[] | undefined }) {
  const { t, formatNumber } = useI18n();
  const open = useOpenCounts(project.id);
  const labels = Object.fromEntries(
    SEVERITIES.map((s) => [s, t(`project.severity.${s}` as MessageKey)]),
  ) as Record<Severity, string>;
  const trend = scans ? openTrend(scans.slice(0, 12)) : [];
  const neverScanned = scans !== undefined && scans.length === 0;
  return (
    <Card>
      <CardHeader className="items-center border-b border-border pb-3">
        <div>
          <CardTitle>{t("overview.open_title")}</CardTitle>
          <CardDescription>{t("overview.open_text")}</CardDescription>
        </div>
        <Link
          to={`/projects/${project.id}/findings`}
          className="inline-flex shrink-0 items-center gap-1 rounded text-[0.8125rem] font-medium text-link hover:underline"
        >
          {t("overview.view_findings")} <ArrowRightIcon className="size-3.5" aria-hidden="true" />
        </Link>
      </CardHeader>
      <CardContent className="pt-0 pb-0">
        <div className="grid grid-cols-5 divide-x divide-border border-b border-border">
          {SEVERITIES.map((s: Severity) => (
            <Link
              key={s}
              to={`/projects/${project.id}/findings?sev=${s}`}
              className="flex min-w-0 flex-col gap-1 px-1.5 py-3 outline-offset-[-2px] first:pl-0 hover:bg-accent/40 sm:px-4"
            >
              <span className="flex flex-col items-start gap-1.5 text-[0.6875rem] font-medium text-muted-foreground sm:flex-row sm:items-center sm:text-xs">
                <span
                  className={cn("size-2 shrink-0 rounded-[3px]", severityBg[s])}
                  aria-hidden="true"
                />
                <span className="max-w-full truncate">{labels[s]}</span>
              </span>
              <span className="text-lg font-semibold tabular-nums">
                {open.pending ? "—" : formatNumber(open.counts[s] ?? 0)}
              </span>
            </Link>
          ))}
        </div>
        {open.error ? (
          <p className="px-1 py-6 text-center text-sm text-muted-foreground">
            {errorText(t, open.error)}
          </p>
        ) : open.pending ? (
          <div className="flex flex-col gap-3 py-6" aria-hidden="true">
            <Skeleton className="h-2 w-full" />
            <Skeleton className="h-3 w-40" />
          </div>
        ) : open.total === 0 ? (
          <div className="flex flex-col items-center px-4 py-10 text-center sm:py-12">
            <FindingsArt />
            <h3 className="mt-5 text-[0.9375rem] font-semibold">
              {neverScanned ? t("project.findings_empty_title") : t("overview.empty_title")}
            </h3>
            <p className="mt-1.5 max-w-md text-sm text-muted-foreground">
              {neverScanned ? t("overview.never_scanned_text") : t("overview.empty_text")}
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-4 py-5">
            <SeverityBar counts={open.counts} labels={labels} height={10} />
            <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
              {trend.length >= 2 ? (
                <div className="flex items-center gap-3">
                  <Sparkline values={trend} label={t("overview.trend")} width={120} height={32} />
                  <span className="text-xs text-muted-foreground">{t("overview.trend_title")}</span>
                </div>
              ) : (
                <span />
              )}
              <FindingsLinks project={project} open={open} />
            </div>
            {open.notModelVerified > 0 ? (
              <p className="text-[0.8125rem] text-muted-foreground">
                {t("overview.not_model_verified", { n: formatNumber(open.notModelVerified) })}
              </p>
            ) : null}
          </div>
        )}
        {open.total === 0 && !open.pending && !open.error ? (
          <div className="flex justify-center pb-4">
            <FindingsLinks project={project} open={open} />
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

function LastScanCard({
  project,
  scans,
  onStart,
}: {
  project: Project;
  scans: UseQueryResult<ScanListResponse>;
  onStart: () => void;
}) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const last = scans.data?.items[0];
  const canStart = project.my_access !== "reader";
  const [continuing, setContinuing] = useState(false);
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("overview.last_scan_title")}</CardTitle>
        {canStart ? (
          <Button size="sm" variant="secondary" onClick={onStart}>
            <PlayIcon /> {t("overview.last_scan_start")}
          </Button>
        ) : null}
      </CardHeader>
      <CardContent>
        {scans.isPending ? (
          <Skeleton className="h-12" />
        ) : !last ? (
          <p className="text-sm text-muted-foreground">{t("overview.last_scan_none")}</p>
        ) : (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <ScanStatusBadge status={last.status} />
              {last.threat_model_unapproved ? <DraftBadge /> : null}
              <time
                dateTime={last.created_at}
                title={formatDateTime(last.created_at)}
                className="text-[0.8125rem] text-muted-foreground"
              >
                {formatRelative(last.created_at)}
              </time>
            </div>
            <BudgetBar budget={last.budget} />
            <ContinueAction
              project={project}
              scan={last}
              compact
              onOpen={() => setContinuing(true)}
            />
            {last.continuation ? (
              <ContinueScanDialog
                project={project}
                scan={last}
                open={continuing}
                onOpenChange={setContinuing}
              />
            ) : null}
            <div className="flex items-center justify-between gap-3">
              <DeltaChips delta={readDelta(last.findings_delta)} />
              <Link
                to={`/projects/${project.id}/scans/${last.id}`}
                className="inline-flex items-center gap-1 rounded text-[0.8125rem] font-medium text-link hover:underline"
              >
                {t("overview.last_scan_open")}{" "}
                <ArrowRightIcon className="size-3.5" aria-hidden="true" />
              </Link>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/** Admins see what waits for them: a proposed threat model. */
function ApprovalsCard({ project }: { project: Project }) {
  const { t } = useI18n();
  const versions = useRpc("threat_models.versions", { project_id: project.id });
  const proposed = versions.data?.filter((v) => v.status === "proposed") ?? [];
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("overview.approvals_title")}</CardTitle>
      </CardHeader>
      <CardContent>
        {versions.isPending ? (
          <Skeleton className="h-8" />
        ) : proposed.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("overview.approvals_none")}</p>
        ) : (
          <div className="flex items-center justify-between gap-3">
            <p className="text-sm">{t("overview.approvals_threat_model")}</p>
            <Link
              to={`/projects/${project.id}/threat-model`}
              className="inline-flex shrink-0 items-center gap-1 rounded text-[0.8125rem] font-medium text-link hover:underline"
            >
              {t("overview.approvals_open")}{" "}
              <ArrowRightIcon className="size-3.5" aria-hidden="true" />
            </Link>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/** Generated illustration: a faint trend line over a baseline, with a scan icon. */
function FindingsArt() {
  const bars = [18, 26, 14, 30, 22, 34, 20, 28, 16, 24];
  return (
    <div className="relative" aria-hidden="true">
      {/* biome-ignore lint/a11y/noSvgWithoutTitle: decorative; the wrapper is aria-hidden */}
      <svg viewBox="0 0 200 64" className="h-16 w-52 text-border-strong">
        {bars.map((h, i) => (
          <rect
            // biome-ignore lint/suspicious/noArrayIndexKey: static decorative bars
            key={i}
            x={6 + i * 19.5}
            y={56 - h}
            width="11"
            height={h}
            rx="2.5"
            className="fill-current opacity-60"
          />
        ))}
        <line x1="0" y1="56.5" x2="200" y2="56.5" className="stroke-current" strokeWidth="1" />
      </svg>
      <span className="absolute -top-2 left-1/2 flex size-10 -translate-x-1/2 items-center justify-center rounded-xl border border-border bg-card shadow-md">
        <ScanSearchIcon className="size-5 text-primary dark:text-link" />
      </span>
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 py-2.5 sm:grid sm:grid-cols-[10rem_1fr] sm:gap-4">
      <dt className="text-[0.8125rem] text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm break-words text-foreground">{children}</dd>
    </div>
  );
}

function DetailsCard({ project }: { project: Project }) {
  const { t, formatDateTime } = useI18n();
  const me = useMe();
  return (
    <Card>
      <CardHeader className="pb-1">
        <CardTitle>{t("project.details")}</CardTitle>
      </CardHeader>
      <CardContent className="pb-3">
        <dl className="divide-y divide-border">
          <Row label={t("project.description")}>
            {project.description ? (
              project.description
            ) : (
              <span className="text-muted-foreground">{t("project.no_description")}</span>
            )}
          </Row>
          <Row label={t("project.repo")}>
            <a
              href={project.repo_url}
              target="_blank"
              rel="noreferrer noopener"
              className="text-link hover:underline"
            >
              {repoShortName(project.repo_url)}
            </a>
          </Row>
          <Row label={t("project.branch")}>
            <span className="font-mono text-[0.8125rem]">{project.default_branch}</span>
          </Row>
          <Row label={t("project.stage_url")}>
            {project.stage_url ? (
              <span className="font-mono text-[0.8125rem] break-all">{project.stage_url}</span>
            ) : (
              <span className="text-muted-foreground">{t("common.not_set")}</span>
            )}
          </Row>
          <Row label={t("project.language")}>
            <span className="font-mono text-[0.8125rem]">{project.output_language}</span>
          </Row>
          {me.user.role === "admin" ? (
            <Row label={t("project.credential")}>
              {project.github_credential ? (
                project.github_credential.name
              ) : (
                <span className="text-muted-foreground">{t("common.not_set")}</span>
              )}
            </Row>
          ) : null}
          <Row label={t("project.created")}>
            <time dateTime={project.created_at}>{formatDateTime(project.created_at)}</time>
          </Row>
          <Row label={t("project.updated")}>
            <time dateTime={project.updated_at}>{formatDateTime(project.updated_at)}</time>
          </Row>
        </dl>
      </CardContent>
    </Card>
  );
}

function ReadinessCard({
  project,
  memberCount,
}: {
  project: Project;
  memberCount: number | undefined;
}) {
  const { t } = useI18n();
  const me = useMe();
  const steps = readinessSteps(project, me.user.role === "admin", memberCount);
  const done = steps.filter((s) => s.done).length;
  return (
    <Card>
      <CardHeader className="items-center">
        <div>
          <CardTitle>{t("project.readiness_title")}</CardTitle>
          <CardDescription>
            {t("project.readiness_hint", { done, total: steps.length })}
          </CardDescription>
        </div>
        <ProgressRing
          value={done}
          max={steps.length}
          label={t("project.readiness_hint", { done, total: steps.length })}
        />
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-2.5">
          {steps.map((s) => (
            <li key={s.key} className="flex items-center gap-2.5 text-sm">
              {s.done ? (
                <span className="flex size-[1.125rem] items-center justify-center rounded-full bg-state-ok/15 text-state-ok">
                  <CheckIcon className="size-3" strokeWidth={3} aria-hidden="true" />
                </span>
              ) : (
                <CircleIcon
                  className="size-[1.125rem] text-border-strong"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              )}
              <span className={s.done ? "text-foreground" : "text-muted-foreground"}>
                {t(s.key)}
              </span>
              <span className="sr-only">{s.done ? "✓" : "—"}</span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function TeamCard({
  project,
  members,
}: {
  project: Project;
  members: UseQueryResult<ProjectMember[]>;
}) {
  const { t } = useI18n();
  const list = members.data ?? [];
  const resolvers = list.filter((m) => m.level === "resolver").length;
  const readers = list.length - resolvers;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("project.team_title")}</CardTitle>
        <Link
          to={`/projects/${project.id}/members`}
          className="inline-flex items-center gap-1 rounded text-[0.8125rem] font-medium text-link hover:underline"
        >
          {t("project.team_manage")} <ArrowRightIcon className="size-3.5" aria-hidden="true" />
        </Link>
      </CardHeader>
      <CardContent>
        {members.isPending ? (
          <div className="flex items-center gap-3">
            <Skeleton className="size-14 rounded-full" />
            <div className="flex flex-col gap-2">
              <Skeleton className="h-3 w-24" />
              <Skeleton className="h-3 w-20" />
            </div>
          </div>
        ) : list.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("project.team_empty")}</p>
        ) : (
          <div className="flex items-center gap-4">
            <Donut
              size={56}
              thickness={7}
              label={t("project.team_summary", { count: list.length })}
              center={String(list.length)}
              segments={[
                { label: t("access.resolver"), value: resolvers, className: "text-chart-2" },
                { label: t("access.reader"), value: readers, className: "text-chart-4" },
              ]}
            />
            <div className="flex min-w-0 flex-col gap-2">
              <ul className="grid w-32 grid-cols-[1fr_auto] gap-x-3 gap-y-0.5 text-xs">
                <li className="contents text-muted-foreground">
                  <span className="flex items-center gap-1.5 text-muted-foreground">
                    <span className="size-2 rounded-full bg-chart-2" aria-hidden="true" />{" "}
                    {t("access.resolver")}
                  </span>
                  <span className="text-right font-medium text-foreground tabular-nums">
                    {resolvers}
                  </span>
                </li>
                <li className="contents">
                  <span className="flex items-center gap-1.5 text-muted-foreground">
                    <span className="size-2 rounded-full bg-chart-4" aria-hidden="true" />{" "}
                    {t("access.reader")}
                  </span>
                  <span className="text-right font-medium text-foreground tabular-nums">
                    {readers}
                  </span>
                </li>
              </ul>
              <div className="flex flex-wrap gap-1">
                {list.slice(0, 6).map((m) => (
                  <span
                    key={m.user.id}
                    title={m.user.display_name}
                    className="inline-flex shrink-0 rounded-full"
                  >
                    <Avatar
                      name={m.user.display_name}
                      seed={m.user.id}
                      className="size-7 text-[0.625rem]"
                    />
                  </span>
                ))}
                {list.length > 6 ? (
                  <span className="flex size-7 items-center justify-center rounded-full bg-muted text-[0.625rem] font-semibold text-muted-foreground">
                    +{list.length - 6}
                  </span>
                ) : null}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function OverviewTab({
  project,
  members,
}: {
  project: Project;
  members: UseQueryResult<ProjectMember[]>;
}) {
  const me = useMe();
  const [starting, setStarting] = useState(false);
  const scans = useRpc("scans.list", { project_id: project.id, limit: 12 });
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <div className="flex min-w-0 flex-col gap-4 lg:col-span-2">
        <FindingsCard project={project} scans={scans.data?.items} />
        <DetailsCard project={project} />
      </div>
      <div className="flex min-w-0 flex-col gap-4">
        <LastScanCard project={project} scans={scans} onStart={() => setStarting(true)} />
        {me.user.role === "admin" ? <ApprovalsCard project={project} /> : null}
        <ReadinessCard project={project} memberCount={members.data?.length} />
        <RepoAccessCard project={project} />
        <TeamCard project={project} members={members} />
      </div>
      {project.my_access !== "reader" ? (
        <StartScanDialog project={project} open={starting} onOpenChange={setStarting} />
      ) : null}
    </div>
  );
}
