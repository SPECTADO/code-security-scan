import type { UseQueryResult } from "@tanstack/react-query";
import { ArrowRightIcon, CheckIcon, CircleIcon, ScanSearchIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import type { Project, ProjectMember } from "@/api/types";
import { useMe } from "@/app/session";
import { Avatar } from "@/components/ui/avatar";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Donut } from "@/components/viz/Donut";
import { ProgressRing } from "@/components/viz/ProgressRing";
import { SEVERITIES, type Severity, severityBg } from "@/components/viz/SeverityBar";
import { type MessageKey, useI18n } from "@/i18n";
import { cn, repoShortName } from "@/lib/utils";

function FindingsCard() {
  const { t } = useI18n();
  return (
    <Card>
      <CardHeader className="border-b border-border pb-3">
        <CardTitle>{t("project.findings_title")}</CardTitle>
      </CardHeader>
      <CardContent className="pt-0 pb-0">
        <div className="grid grid-cols-5 divide-x divide-border border-b border-border">
          {SEVERITIES.map((s: Severity) => (
            <div key={s} className="flex min-w-0 flex-col gap-1 px-1.5 py-3 first:pl-0 sm:px-4">
              <span className="flex flex-col items-start gap-1.5 text-[0.6875rem] font-medium text-muted-foreground sm:flex-row sm:items-center sm:text-xs">
                <span
                  className={cn("size-2 shrink-0 rounded-[3px]", severityBg[s])}
                  aria-hidden="true"
                />
                <span className="max-w-full truncate">
                  {t(`project.severity.${s}` as MessageKey)}
                </span>
              </span>
              <span className="text-lg font-semibold text-subtle-foreground tabular-nums">—</span>
            </div>
          ))}
        </div>
        <div className="flex flex-col items-center px-4 py-10 text-center sm:py-12">
          <FindingsArt />
          <h3 className="mt-5 text-[0.9375rem] font-semibold">
            {t("project.findings_empty_title")}
          </h3>
          <p className="mt-1.5 max-w-md text-sm text-muted-foreground">
            {t("project.findings_empty_text")}
          </p>
        </div>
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
  // The credential is visible to admins only; others do not see that step at all.
  const steps: { key: MessageKey; done: boolean }[] = [
    { key: "project.ready.repo", done: !!project.repo_url },
    ...(me.user.role === "admin"
      ? [{ key: "project.ready.credential" as MessageKey, done: !!project.github_credential }]
      : []),
    { key: "project.ready.stage", done: !!project.stage_url },
    { key: "project.ready.members", done: (memberCount ?? 0) > 0 },
  ];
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
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <div className="flex min-w-0 flex-col gap-4 lg:col-span-2">
        <FindingsCard />
        <DetailsCard project={project} />
      </div>
      <div className="flex min-w-0 flex-col gap-4">
        <ReadinessCard project={project} memberCount={members.data?.length} />
        <TeamCard project={project} members={members} />
      </div>
    </div>
  );
}
