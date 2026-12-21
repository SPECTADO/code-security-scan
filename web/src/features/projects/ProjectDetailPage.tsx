import { ArrowLeftIcon, ExternalLinkIcon, FolderSearchIcon } from "lucide-react";
import { useEffect } from "react";
import { Link, Navigate, NavLink, Route, Routes, useParams } from "react-router";
import { getWsClient } from "@/api/connection";
import { isApiError } from "@/api/errors";
import { useRpc } from "@/api/queries";
import type { Project } from "@/api/types";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { FindingDetail, FindingsTab } from "@/features/findings";
import { ScanDetail, ScansTab } from "@/features/scans";
import { ThreatModelTab } from "@/features/threat-model";
import { useI18n } from "@/i18n";
import { cn, repoShortName } from "@/lib/utils";
import { MembersTab } from "./MembersTab";
import { OverviewTab } from "./OverviewTab";
import { AccessBadge, BranchPill, GitHubMark, ProjectIcon } from "./parts";
import { ProfileTab } from "./profile";
import { SettingsTab } from "./SettingsTab";
import { ScanningSettings, SchedulesSettings } from "./scanning";

function Tabs({ project, memberCount }: { project: Project; memberCount?: number }) {
  const { t } = useI18n();
  const base = `/projects/${project.id}`;
  const tabs = [
    { to: base, end: true, label: t("project.tab_overview") },
    // Stage 2 (docs/design/stage2.md § 22): stubs until WP9/WP10.
    { to: `${base}/profile`, end: false, label: t("profile.tab") },
    { to: `${base}/scans`, end: false, label: t("project.tab_scans") },
    { to: `${base}/findings`, end: false, label: t("project.tab_findings") },
    { to: `${base}/threat-model`, end: false, label: t("project.tab_threat_model") },
    { to: `${base}/members`, end: false, label: t("project.tab_members"), count: memberCount },
    // Non-admins reach the read-only scan configuration only; every write is refused by the
    // API anyway (the UI hides, the backend decides).
    project.my_access === "admin"
      ? { to: `${base}/settings`, end: false, label: t("project.tab_settings") }
      : { to: `${base}/settings/scanning`, end: false, label: t("project.tab_settings") },
  ];
  return (
    <nav
      aria-label={project.name}
      className="-mx-4 mb-6 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0"
    >
      <ul className="flex gap-1">
        {tabs.map((tab) => (
          <li key={tab.to}>
            <NavLink
              to={tab.to}
              end={tab.end}
              className={({ isActive }) =>
                cn(
                  "relative inline-flex h-10 items-center gap-2 px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground",
                  "after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
                  isActive && "text-foreground after:bg-primary dark:after:bg-link",
                )
              }
            >
              {tab.label}
              {tab.count !== undefined ? (
                <span className="rounded-full bg-muted px-1.5 text-[0.6875rem] leading-[1.125rem] font-semibold text-muted-foreground tabular-nums">
                  {tab.count}
                </span>
              ) : null}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

function Header({ project }: { project: Project }) {
  const { t } = useI18n();
  return (
    <div className="mb-5 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="flex min-w-0 items-start gap-4">
        <ProjectIcon name={project.name} id={project.id} size="lg" />
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <h1 className="truncate text-[1.375rem] leading-8 font-semibold tracking-tight">
              {project.name}
            </h1>
            <AccessBadge access={project.my_access} />
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[0.8125rem] text-muted-foreground">
            <a
              href={project.repo_url}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex min-w-0 items-center gap-1.5 rounded hover:text-foreground"
            >
              <GitHubMark className="size-3.5" />
              <span className="truncate">{repoShortName(project.repo_url)}</span>
            </a>
            <BranchPill branch={project.default_branch} />
            <span className="font-mono text-xs text-subtle-foreground">{project.slug}</span>
          </div>
        </div>
      </div>
      <Button asChild variant="secondary" className="hidden sm:inline-flex">
        <a href={project.repo_url} target="_blank" rel="noreferrer noopener">
          <ExternalLinkIcon /> GitHub
          <span className="sr-only">{t("project.open_repo")}</span>
        </a>
      </Button>
    </div>
  );
}

function DetailSkeleton() {
  return (
    <div aria-hidden="true">
      <div className="mb-5 flex items-start gap-4">
        <Skeleton className="size-12 rounded-xl" />
        <div className="flex flex-col gap-2 pt-1">
          <Skeleton className="h-6 w-56" />
          <Skeleton className="h-4 w-72 max-w-full" />
        </div>
      </div>
      <Skeleton className="mb-6 h-10 w-full rounded-none" />
      <div className="grid gap-4 lg:grid-cols-3">
        <Skeleton className="h-72 rounded-xl lg:col-span-2" />
        <Skeleton className="h-72 rounded-xl" />
      </div>
    </div>
  );
}

export function ProjectDetailPage() {
  const { t } = useI18n();
  const { id = "" } = useParams();
  const project = useRpc("projects.get", { id });
  const members = useRpc(
    "projects.members.list",
    { project_id: id },
    { enabled: project.isSuccess },
  );

  useEffect(() => getWsClient().subscribe(`project:${id}`, () => undefined), [id]);

  const back = (
    <Link
      to="/projects"
      className="mb-4 inline-flex items-center gap-1.5 rounded text-[0.8125rem] font-medium text-muted-foreground hover:text-foreground"
    >
      <ArrowLeftIcon className="size-3.5" aria-hidden="true" /> {t("project.back")}
    </Link>
  );

  if (project.isPending) {
    return (
      <>
        {back}
        <DetailSkeleton />
      </>
    );
  }
  if (project.isError) {
    if (
      isApiError(project.error) &&
      (project.error.code === "not_found" || project.error.code === "bad_request")
    ) {
      return (
        <>
          {back}
          <Card>
            <EmptyState
              icon={FolderSearchIcon}
              title={t("project.not_found_title")}
              text={t("project.not_found_text")}
              action={
                <Button asChild variant="secondary">
                  <Link to="/projects">{t("notfound.home")}</Link>
                </Button>
              }
            />
          </Card>
        </>
      );
    }
    return (
      <>
        {back}
        <Card>
          <ErrorState
            title={t("project.not_found_title")}
            error={project.error}
            onRetry={() => void project.refetch()}
          />
        </Card>
      </>
    );
  }

  const p = project.data;
  return (
    <>
      {back}
      <Header project={p} />
      <Tabs project={p} memberCount={members.data?.length} />
      <Routes>
        <Route index element={<OverviewTab project={p} members={members} />} />
        <Route path="members" element={<MembersTab project={p} members={members} />} />
        <Route path="profile" element={<ProfileTab project={p} />} />
        <Route path="scans" element={<ScansTab project={p} />} />
        <Route path="scans/:scanId" element={<ScanDetail project={p} />} />
        <Route path="findings" element={<FindingsTab project={p} />} />
        <Route path="findings/:number" element={<FindingDetail project={p} />} />
        <Route path="threat-model" element={<ThreatModelTab project={p} />} />
        <Route
          path="settings"
          element={
            p.my_access === "admin" ? (
              <SettingsTab project={p} />
            ) : (
              <Navigate to={`/projects/${p.id}/settings/scanning`} replace />
            )
          }
        />
        {/* Readers see a read-only summary of the scan settings (§ 22); schedules are admin-only. */}
        <Route path="settings/scanning" element={<ScanningSettings project={p} />} />
        <Route
          path="settings/schedules"
          element={
            p.my_access === "admin" ? (
              <SchedulesSettings project={p} />
            ) : (
              <Navigate to={`/projects/${p.id}`} replace />
            )
          }
        />
        <Route path="*" element={<Navigate to={`/projects/${p.id}`} replace />} />
      </Routes>
    </>
  );
}
