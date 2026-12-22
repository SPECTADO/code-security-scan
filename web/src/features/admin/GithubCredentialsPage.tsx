import { useQueryClient } from "@tanstack/react-query";
import {
  CalendarClockIcon,
  KeyRoundIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { GithubCredential, Project } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { GitHubMark, PageHeader, ProjectIcon } from "@/features/projects/parts";
import { accessTextKey } from "@/features/projects/repoAccess";
import { useI18n } from "@/i18n";
import {
  CreateCredentialDialog,
  EditCredentialDialog,
  ReplaceTokenDialog,
} from "./CredentialDialogs";
import { useTopic } from "./hooks";
import { CHECK_TONE, expiryState, projectsByCredential } from "./logic";

function ExpiryText({ c }: { c: GithubCredential }) {
  const { t, formatDate, formatRelative } = useI18n();
  const state = expiryState(c.expires_at, c.expiry_warning);
  if (state === "none" || !c.expires_at)
    return <span className="text-subtle-foreground">{t("admin.github.no_expiry")}</span>;
  const when = (
    <time dateTime={c.expires_at} title={formatDate(c.expires_at)}>
      {formatRelative(c.expires_at)}
    </time>
  );
  if (state === "expired")
    return (
      <Badge tone="error">
        <CalendarClockIcon aria-hidden="true" /> {t("admin.github.expired")} {when}
      </Badge>
    );
  if (state === "soon")
    return (
      <Badge tone="warn">
        <CalendarClockIcon aria-hidden="true" /> {t("admin.github.expires_in")} {when}
      </Badge>
    );
  return (
    <span>
      {formatDate(c.expires_at)}{" "}
      <span className="text-subtle-foreground">({formatRelative(c.expires_at)})</span>
    </span>
  );
}

function ProjectChips({ projects, count }: { projects: Project[]; count: number }) {
  const { t } = useI18n();
  if (count === 0)
    return <span className="text-subtle-foreground">{t("admin.github.unused")}</span>;
  const shown = projects.slice(0, 3);
  const more = count - shown.length;
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-1.5">
      {shown.map((p) => (
        <Link
          key={p.id}
          to={`/projects/${p.id}`}
          className="inline-flex max-w-[12rem] items-center gap-1.5 rounded-md border border-border bg-card py-0.5 pr-2 pl-0.5 text-xs text-foreground hover:bg-accent"
        >
          <ProjectIcon name={p.name} id={p.id} size="sm" />
          <span className="truncate">{p.name}</span>
        </Link>
      ))}
      {more > 0 ? (
        <span className="text-xs text-muted-foreground">
          {t("admin.github.more_projects", { count: more })}
        </span>
      ) : null}
    </span>
  );
}

/** Projects where this token fails the access check (ADR 0052), each with the plain reason. */
function FailingProjects({ c }: { c: GithubCredential }) {
  const { t, formatRelative } = useI18n();
  if (c.failing_projects.length === 0) return null;
  return (
    <div
      className="mt-0.5 ml-12 rounded-lg border border-state-warn/30 bg-state-warn/8 px-3 py-2.5"
      data-testid="failing-projects"
    >
      <p className="flex items-center gap-1.5 text-[0.8125rem] font-medium text-foreground">
        <TriangleAlertIcon className="size-3.5 text-state-warn" aria-hidden="true" />
        {c.failing_projects.length === 1
          ? t("access.cred_failing_one")
          : t("access.cred_failing", { count: c.failing_projects.length })}
      </p>
      <ul className="mt-1.5 flex flex-col gap-1.5">
        {c.failing_projects.map((p) => (
          <li
            key={p.project_id}
            className="flex flex-col gap-0.5 text-[0.8125rem] sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-x-2"
          >
            <Link
              to={`/projects/${p.project_id}`}
              className="font-medium text-link underline-offset-2 hover:underline"
            >
              {p.project_name}
            </Link>
            <span className="text-muted-foreground">
              {t(accessTextKey(p))}
              {p.checked_at
                ? ` · ${t("access.checked", { when: formatRelative(p.checked_at) })}`
                : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function CredentialCard({
  c,
  projects,
  onEdit,
  onReplace,
  onDelete,
}: {
  c: GithubCredential;
  projects: Project[];
  onEdit: () => void;
  onReplace: () => void;
  onDelete: () => void;
}) {
  const { t, formatRelative, formatDateTime, formatDate } = useI18n();
  return (
    <li className="flex flex-col gap-3 px-4 py-4 sm:px-5">
      <div className="flex items-start gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-foreground/80">
          <GitHubMark className="size-4" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h3 className="truncate text-sm font-semibold">{c.name}</h3>
            <Badge tone={CHECK_TONE[c.check_status]}>
              {t(`admin.github.check_${c.check_status}`)}
            </Badge>
          </div>
          <p className="mt-0.5 truncate text-[0.8125rem] text-muted-foreground">
            <span className="font-mono text-xs">••••{c.token_hint}</span>
            {c.description ? ` · ${c.description}` : ""}
          </p>
        </div>
        <div className="hidden shrink-0 items-center gap-1 sm:flex">
          <Button variant="secondary" size="sm" onClick={onReplace}>
            <RefreshCwIcon /> {t("admin.github.replace")}
          </Button>
        </div>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="icon"
              className="-mr-1 sm:size-8"
              aria-label={t("admin.github.actions", { name: c.name })}
            >
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={onEdit}>
              <PencilIcon /> {t("admin.github.edit")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={onReplace}>
              <RefreshCwIcon /> {t("admin.github.replace")}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem destructive onSelect={onDelete}>
              <Trash2Icon /> {t("common.delete")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2.5 pl-12 text-[0.8125rem] lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.6fr)]">
        <div className="min-w-0">
          <dt className="text-xs text-subtle-foreground">{t("admin.github.expires")}</dt>
          <dd className="mt-0.5 text-muted-foreground">
            <ExpiryText c={c} />
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-xs text-subtle-foreground">{t("admin.github.last_check")}</dt>
          <dd className="mt-0.5 text-muted-foreground">
            {c.last_checked_at ? (
              <time dateTime={c.last_checked_at} title={formatDateTime(c.last_checked_at)}>
                {formatRelative(c.last_checked_at)}
              </time>
            ) : (
              <span className="text-subtle-foreground">{t("admin.github.never_checked")}</span>
            )}
          </dd>
        </div>
        <div className="col-span-2 min-w-0 lg:col-span-1">
          <dt className="text-xs text-subtle-foreground">
            {t("admin.github.used_by", { count: c.project_count })}
          </dt>
          <dd className="mt-1 text-muted-foreground">
            <ProjectChips projects={projects} count={c.project_count} />
          </dd>
        </div>
      </dl>
      {c.reported_expires_at && !c.expires_at ? (
        <p className="pl-12 text-xs text-subtle-foreground">
          {t("access.cred_reported_expiry", { date: formatDate(c.reported_expires_at) })}
        </p>
      ) : null}
      <FailingProjects c={c} />
    </li>
  );
}

function ListSkeleton() {
  return (
    <ul aria-hidden="true" className="divide-y divide-border">
      {[0, 1, 2].map((i) => (
        <li key={i} className="flex flex-col gap-3 px-5 py-4">
          <div className="flex items-center gap-3">
            <Skeleton className="size-9 rounded-lg" />
            <div className="flex flex-1 flex-col gap-2">
              <Skeleton className="h-3.5 w-40" />
              <Skeleton className="h-3 w-56 max-w-full" />
            </div>
          </div>
          <Skeleton className="ml-12 h-8 max-w-lg" />
        </li>
      ))}
    </ul>
  );
}

export function GithubCredentialsPage() {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const list = useRpc("github_credentials.list");
  // Admins see every project with its credential ref: one call maps credentials to projects.
  const projects = useRpc("projects.list", { per_page: 200 });
  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<GithubCredential | null>(null);
  const [replacing, setReplacing] = useState<GithubCredential | null>(null);
  const [deleting, setDeleting] = useState<GithubCredential | null>(null);

  useTopic("admin");
  // A project switching credentials changes `project_count`; no credential event covers it.
  useTopic("projects", () => void qc.invalidateQueries({ queryKey: ["github_credentials.list"] }));

  const remove = useRpcMutation("github_credentials.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["github_credentials.list"] });
      toast(t("admin.github.deleted", { name: deleting?.name ?? "" }));
      setDeleting(null);
    },
  });

  const byCred = projectsByCredential(projects.data?.items ?? []);
  const sorted = [...(list.data ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const expiring = sorted.filter((c) => c.expiry_warning).length;
  const deletingProjects = deleting ? (byCred.get(deleting.id) ?? []) : [];
  const conflict = isApiError(remove.error) && remove.error.code === "conflict";

  return (
    <>
      <PageHeader
        title={t("admin.github.title")}
        subtitle={t("admin.github.subtitle")}
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <PlusIcon /> {t("admin.github.new")}
          </Button>
        }
      />

      {expiring > 0 ? (
        <Alert tone="warn" className="mb-4">
          {t("admin.github.expiring_banner", { count: expiring })}
        </Alert>
      ) : null}

      <Card className="overflow-hidden">
        {list.isPending ? (
          <ListSkeleton />
        ) : list.isError ? (
          <ErrorState
            title={t("admin.github.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : sorted.length === 0 ? (
          <EmptyState
            icon={KeyRoundIcon}
            title={t("admin.github.empty_title")}
            text={t("admin.github.empty_text")}
            action={
              <Button onClick={() => setCreateOpen(true)}>
                <PlusIcon /> {t("admin.github.new")}
              </Button>
            }
          />
        ) : (
          <ul className="divide-y divide-border" aria-label={t("admin.github.title")}>
            {sorted.map((c) => (
              <CredentialCard
                key={c.id}
                c={c}
                projects={byCred.get(c.id) ?? []}
                onEdit={() => setEditing(c)}
                onReplace={() => setReplacing(c)}
                onDelete={() => setDeleting(c)}
              />
            ))}
          </ul>
        )}
      </Card>
      <p className="mt-3 text-xs text-subtle-foreground">{t("admin.github.write_only_note")}</p>

      <CreateCredentialDialog open={createOpen} onOpenChange={setCreateOpen} />
      <EditCredentialDialog credential={editing} onClose={() => setEditing(null)} />
      <ReplaceTokenDialog credential={replacing} onClose={() => setReplacing(null)} />
      <ConfirmDialog
        destructive
        open={!!deleting}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("admin.github.delete_title", { name: deleting?.name ?? "" })}
        text={t("admin.github.delete_text")}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={conflict ? null : remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      >
        {deleting && (deleting.project_count > 0 || conflict) ? (
          <Alert tone={conflict ? "error" : "warn"}>
            <p>
              {conflict
                ? t("admin.github.delete_conflict")
                : t("admin.github.delete_in_use", { count: deleting.project_count })}
            </p>
            {deletingProjects.length > 0 ? (
              <ul className="mt-1.5 list-disc pl-4">
                {deletingProjects.map((p) => (
                  <li key={p.id}>
                    <Link
                      to={`/projects/${p.id}/settings`}
                      className="underline-offset-2 hover:underline"
                    >
                      {p.name}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : null}
          </Alert>
        ) : null}
      </ConfirmDialog>
    </>
  );
}
