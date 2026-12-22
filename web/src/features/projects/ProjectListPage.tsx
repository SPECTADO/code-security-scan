import {
  CalendarClockIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  FolderGit2Icon,
  KeyRoundIcon,
  PlusIcon,
  SearchIcon,
  SearchXIcon,
  ShieldIcon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { getWsClient } from "@/api/connection";
import { useRpc } from "@/api/queries";
import type { Project } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Donut } from "@/components/viz/Donut";
import { ProgressRing } from "@/components/viz/ProgressRing";
import { useI18n } from "@/i18n";
import { repoShortName } from "@/lib/utils";
import { ArchivedProjects } from "./ArchivedProjects";
import { CreateProjectDialog } from "./CreateProjectDialog";
import { AccessBadge, BranchPill, GitHubMark, PageHeader, ProjectIcon } from "./parts";
import { accessFails } from "./repoAccess";

const PER_PAGE = 20;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const h = setTimeout(() => setV(value), ms);
    return () => clearTimeout(h);
  }, [value, ms]);
  return v;
}

function StatTile({
  label,
  value,
  hint,
  viz,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  viz?: ReactNode;
}) {
  return (
    <div className="flex w-[11.5rem] shrink-0 snap-start items-center justify-between gap-3 rounded-xl border border-border bg-card p-4 shadow-xs sm:w-auto">
      <div className="min-w-0">
        <p className="truncate text-[0.8125rem] font-medium text-muted-foreground">{label}</p>
        <p className="mt-1.5 text-2xl leading-8 font-semibold tracking-tight tabular-nums">
          {value}
        </p>
        {hint ? <p className="mt-0.5 truncate text-xs text-subtle-foreground">{hint}</p> : null}
      </div>
      {viz}
    </div>
  );
}

function Stats({
  projects,
  total,
  isAdmin,
}: {
  projects: Project[];
  total: number;
  isAdmin: boolean;
}) {
  const { t, formatNumber } = useI18n();
  const creds = useRpc("github_credentials.list", undefined, { enabled: isAdmin });
  const count = (a: Project["my_access"]) => projects.filter((p) => p.my_access === a).length;
  // A credential or a verified public repository (ADR 0039), computed by the server.
  const ready = projects.filter((p) => p.scan_ready).length;
  const expiring = (creds.data ?? []).filter((c) => c.expiry_warning).length;
  return (
    <div className="-mx-4 mb-6 flex snap-x scroll-px-4 gap-3 overflow-x-auto px-4 pb-1 [scrollbar-width:none] sm:mx-0 sm:grid sm:grid-cols-3 sm:overflow-visible sm:px-0 sm:pb-0">
      <StatTile
        label={t("projects.stat_total")}
        value={formatNumber(total)}
        hint={t("projects.stat_total_hint")}
        viz={
          <span className="flex size-10 items-center justify-center rounded-lg bg-muted text-muted-foreground">
            <FolderGit2Icon className="size-5" aria-hidden="true" />
          </span>
        }
      />
      {isAdmin ? (
        <>
          <StatTile
            label={t("projects.stat_ready")}
            value={
              <>
                {ready}
                <span className="text-base font-medium text-subtle-foreground">
                  /{projects.length}
                </span>
              </>
            }
            hint={t("projects.stat_ready_hint")}
            viz={
              <ProgressRing
                value={ready}
                max={projects.length}
                size={40}
                thickness={5}
                showValue={false}
                label={`${t("projects.stat_ready")}: ${ready}/${projects.length}`}
              />
            }
          />
          <StatTile
            label={t("projects.stat_credentials")}
            value={creds.data ? formatNumber(creds.data.length) : "—"}
            hint={
              creds.data ? (
                expiring > 0 ? (
                  <span className="inline-flex items-center gap-1.5 text-state-warn">
                    <span className="size-1.5 rounded-full bg-state-warn" aria-hidden="true" />
                    {t("projects.stat_credentials_expiring", { count: expiring })}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-state-ok">
                    <span className="size-1.5 rounded-full bg-state-ok" aria-hidden="true" />
                    {t("projects.stat_credentials_ok")}
                  </span>
                )
              ) : undefined
            }
            viz={
              <span className="flex size-10 items-center justify-center rounded-lg bg-muted text-muted-foreground">
                <KeyRoundIcon className="size-5" aria-hidden="true" />
              </span>
            }
          />
        </>
      ) : (
        <>
          <StatTile
            label={t("projects.stat_access")}
            value={
              <>
                {count("resolver")}
                <span className="text-base font-medium text-subtle-foreground">
                  {" "}
                  / {count("reader")}
                </span>
              </>
            }
            hint={`${t("access.resolver")} / ${t("access.reader")}`}
            viz={
              <Donut
                size={44}
                thickness={6}
                label={t("projects.stat_access")}
                segments={[
                  {
                    label: t("access.resolver"),
                    value: count("resolver"),
                    className: "text-chart-2",
                  },
                  { label: t("access.reader"), value: count("reader"), className: "text-chart-4" },
                ]}
              />
            }
          />
          <StatTile
            label={t("projects.stat_findings")}
            value={<span className="text-subtle-foreground">—</span>}
            hint={t("projects.stat_findings_hint")}
          />
        </>
      )}
    </div>
  );
}

/** Warning badges of a row: the token cannot read the repository, or it expires soon (admins). */
function AccessWarnings({ p }: { p: Project }) {
  const { t } = useI18n();
  const failing = accessFails(p.repo_access);
  const expiring = p.repo_access?.admin?.expiry_warning === true;
  if (!failing && !expiring) return null;
  return (
    <span className="mt-1 flex flex-wrap gap-1" data-testid="access-warnings">
      {failing ? (
        <Badge tone="warn" title={t("access.start_blocked")}>
          <TriangleAlertIcon aria-hidden="true" /> {t("access.badge_failing")}
        </Badge>
      ) : null}
      {expiring ? (
        <Badge tone="warn">
          <CalendarClockIcon aria-hidden="true" /> {t("access.badge_expiring")}
        </Badge>
      ) : null}
    </span>
  );
}

function ProjectRow({ p }: { p: Project }) {
  const { t, formatRelative, formatDateTime } = useI18n();
  return (
    <li>
      <Link
        to={`/projects/${p.id}`}
        className="group grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1.5 px-4 py-3.5 transition-colors outline-offset-[-2px] hover:bg-accent/60 md:grid-cols-[minmax(0,2.4fr)_minmax(0,1.6fr)_minmax(0,1fr)_6.5rem_7rem] md:gap-4 md:px-5"
      >
        <div className="col-span-2 flex min-w-0 items-center gap-3 md:col-span-1">
          <ProjectIcon name={p.name} id={p.id} />
          <div className="min-w-0">
            <p className="truncate font-medium text-foreground group-hover:text-foreground">
              {p.name}
            </p>
            <p className="truncate text-[0.8125rem] text-muted-foreground">
              {p.description || <span className="font-mono text-xs">{p.slug}</span>}
            </p>
            <AccessWarnings p={p} />
          </div>
        </div>
        <div className="col-start-3 row-start-1 justify-self-end md:hidden">
          <AccessBadge access={p.my_access} />
        </div>
        <div className="col-span-3 flex min-w-0 items-center gap-1.5 pl-12 text-[0.8125rem] text-muted-foreground md:col-span-1 md:pl-0">
          <GitHubMark className="size-3.5 text-foreground/70" />
          <span className="truncate">{repoShortName(p.repo_url)}</span>
          <BranchPill branch={p.default_branch} className="ml-1 md:hidden" />
        </div>
        <div className="hidden min-w-0 md:block">
          <BranchPill branch={p.default_branch} />
        </div>
        <div className="hidden md:block">
          <AccessBadge access={p.my_access} />
        </div>
        <time
          dateTime={p.updated_at}
          title={formatDateTime(p.updated_at)}
          className="hidden text-right text-[0.8125rem] text-muted-foreground tabular-nums md:block"
        >
          {formatRelative(p.updated_at)}
        </time>
        <span className="sr-only">
          {t("projects.col_access")}: {t(`access.${p.my_access}`)}
        </span>
      </Link>
    </li>
  );
}

function ListSkeleton() {
  return (
    <ul aria-hidden="true">
      {Array.from({ length: 5 }, (_, i) => (
        <li
          // biome-ignore lint/suspicious/noArrayIndexKey: static skeleton rows
          key={i}
          className="flex items-center gap-3 border-b border-border px-5 py-4 last:border-0"
        >
          <Skeleton className="size-9 rounded-lg" />
          <div className="flex flex-1 flex-col gap-2">
            <Skeleton className="h-3.5 w-40" />
            <Skeleton className="h-3 w-64 max-w-full" />
          </div>
          <Skeleton className="hidden h-5 w-16 rounded-full md:block" />
        </li>
      ))}
    </ul>
  );
}

export function ProjectListPage() {
  const { t } = useI18n();
  const me = useMe();
  const isAdmin = me.user.role === "admin";
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const debounced = useDebounced(q.trim(), 250);
  const [createOpen, setCreateOpen] = useState(false);
  // Administrators can switch to the archived projects (ADR 0051); everyone else never sees them.
  const archivedView = isAdmin && params.get("view") === "archived";
  const setView = (v: "active" | "archived") =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      next.delete("page");
      if (v === "archived") next.set("view", "archived");
      else next.delete("view");
      return next;
    });

  useEffect(() => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (debounced) next.set("q", debounced);
        else next.delete("q");
        if (debounced !== (prev.get("q") ?? "")) next.delete("page");
        return next;
      },
      { replace: true },
    );
  }, [debounced, setParams]);

  // Live updates for the list (invalidation hints only).
  useEffect(() => getWsClient().subscribe("projects", () => undefined), []);

  const list = useRpc(
    "projects.list",
    { q: debounced || null, page, per_page: PER_PAGE },
    { placeholderData: (prev) => prev },
  );
  const all = useRpc("projects.list", { per_page: 200 });
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / PER_PAGE)) : 1;
  const goPage = (n: number) =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      if (n <= 1) next.delete("page");
      else next.set("page", String(n));
      return next;
    });

  const countText = useMemo(() => {
    const n = list.data?.total ?? 0;
    return n === 1 ? t("projects.count_one") : t("projects.count", { count: n });
  }, [list.data?.total, t]);

  const noProjectsAtAll = all.data && all.data.total === 0;

  return (
    <>
      <PageHeader
        title={t("projects.title")}
        subtitle={t("projects.subtitle")}
        actions={
          isAdmin ? (
            <Button onClick={() => setCreateOpen(true)}>
              <PlusIcon /> {t("projects.new")}
            </Button>
          ) : null
        }
      />

      {isAdmin ? (
        <div
          role="tablist"
          aria-label={t("projects.title")}
          className="mb-4 inline-flex rounded-lg border border-border bg-muted/50 p-0.5"
        >
          {(["active", "archived"] as const).map((v) => {
            const on = (v === "archived") === archivedView;
            return (
              <button
                key={v}
                type="button"
                role="tab"
                aria-selected={on}
                data-testid={`view-${v}`}
                onClick={() => setView(v)}
                className={`rounded-md px-3 py-1.5 text-[0.8125rem] font-medium transition-colors outline-offset-2 ${
                  on
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                {t(v === "active" ? "archived.tab_active" : "archived.tab_archived")}
              </button>
            );
          })}
        </div>
      ) : null}

      {archivedView ? (
        <ArchivedProjects />
      ) : all.data && all.data.total > 0 ? (
        <Stats projects={all.data.items} total={all.data.total} isAdmin={isAdmin} />
      ) : all.isPending ? (
        <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-3" aria-hidden="true">
          {[0, 1, 2].map((i) => (
            <Skeleton
              key={i}
              className={`h-[6.5rem] rounded-xl ${i === 2 ? "hidden lg:block" : ""}`}
            />
          ))}
        </div>
      ) : null}

      {archivedView ? null : noProjectsAtAll ? (
        <Card>
          <EmptyState
            icon={isAdmin ? FolderGit2Icon : ShieldIcon}
            title={t("projects.empty_title")}
            text={isAdmin ? t("projects.empty_admin") : t("projects.empty_user")}
            action={
              isAdmin ? (
                <Button onClick={() => setCreateOpen(true)}>
                  <PlusIcon /> {t("projects.new")}
                </Button>
              ) : null
            }
          />
        </Card>
      ) : (
        <Card className="overflow-hidden">
          <div className="flex flex-col gap-3 border-b border-border p-3 sm:flex-row sm:items-center sm:justify-between sm:px-4">
            <div className="relative w-full sm:max-w-xs">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-subtle-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                name="q"
                aria-label={t("projects.search")}
                placeholder={t("projects.search")}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                className="pl-9"
                autoComplete="off"
              />
            </div>
            <p className="text-[0.8125rem] text-muted-foreground tabular-nums" aria-live="polite">
              {list.data ? countText : "\u00a0"}
            </p>
          </div>

          <div
            aria-hidden="true"
            className="hidden grid-cols-[minmax(0,2.4fr)_minmax(0,1.6fr)_minmax(0,1fr)_6.5rem_7rem] gap-4 border-b border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground md:grid"
          >
            <span>{t("projects.col_name")}</span>
            <span>{t("projects.col_repo")}</span>
            <span>{t("projects.col_branch")}</span>
            <span>{t("projects.col_access")}</span>
            <span className="text-right">{t("projects.col_updated")}</span>
          </div>

          {list.isPending ? (
            <ListSkeleton />
          ) : list.isError ? (
            <ErrorState
              title={t("projects.load_error")}
              error={list.error}
              onRetry={() => void list.refetch()}
            />
          ) : list.data.items.length === 0 ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("projects.no_results_title")}
              text={t("projects.no_results", { q: debounced })}
              action={
                <Button variant="secondary" onClick={() => setQ("")}>
                  <XIcon /> {t("projects.clear_search")}
                </Button>
              }
            />
          ) : (
            <ul className="divide-y divide-border" aria-label={t("projects.title")}>
              {list.data.items.map((p) => (
                <ProjectRow key={p.id} p={p} />
              ))}
            </ul>
          )}

          {list.data && pages > 1 ? (
            <div className="flex items-center justify-between gap-2 border-t border-border px-4 py-2.5">
              <p className="text-[0.8125rem] text-muted-foreground tabular-nums">
                {t("projects.page_of", { page, pages })}
              </p>
              <div className="flex gap-1">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={page <= 1}
                  onClick={() => goPage(page - 1)}
                  aria-label={t("projects.previous")}
                >
                  <ChevronLeftIcon />
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={page >= pages}
                  onClick={() => goPage(page + 1)}
                  aria-label={t("projects.next")}
                >
                  <ChevronRightIcon />
                </Button>
              </div>
            </div>
          ) : null}
        </Card>
      )}

      {isAdmin ? <CreateProjectDialog open={createOpen} onOpenChange={setCreateOpen} /> : null}
    </>
  );
}
