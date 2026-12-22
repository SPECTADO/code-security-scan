import { useQueryClient } from "@tanstack/react-query";
import {
  ArchiveRestoreIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  PackageOpenIcon,
  SearchIcon,
  SearchXIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { ArchivedProject } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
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
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { repoShortName } from "@/lib/utils";
import { deleteRefusal, hasActiveWork, nameMatches } from "./archived";
import { GitHubMark, ProjectIcon } from "./parts";

const PER_PAGE = 20;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const h = setTimeout(() => setV(value), ms);
    return () => clearTimeout(h);
  }, [value, ms]);
  return v;
}

function DeleteDialog({
  project,
  onClose,
}: {
  project: ArchivedProject | null;
  onClose: () => void;
}) {
  const { t, formatNumber } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [typed, setTyped] = useState("");
  const del = useRpcMutation("projects.delete", {
    onSuccess: () => {
      for (const k of ["projects.archived.list", "projects.list"])
        void qc.invalidateQueries({ queryKey: [k] });
      toast(t("archived.deleted", { name: project?.name ?? "" }));
      onClose();
    },
  });
  // A new project starts with an empty field and no old error.
  const id = project?.id;
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset when another project shows
  useEffect(() => {
    setTyped("");
    del.reset();
  }, [id]);
  const refusal = deleteRefusal(del.error);
  const matches = project ? nameMatches(typed, project.name) : false;
  const close = (o: boolean) => {
    if (!o) onClose();
  };
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (project && matches) del.mutate({ id: project.id, confirm_name: typed.trim() });
  };
  return (
    <Dialog open={!!project} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("archived.delete_title", { name: project?.name ?? "" })}</DialogTitle>
            <DialogDescription>{t("archived.delete_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-state-error/30 bg-state-error/5 px-3 py-2.5">
                <p className="text-[0.8125rem] font-medium text-foreground">
                  {t("archived.delete_removed_title")}
                </p>
                <p className="mt-1 text-[0.8125rem] text-muted-foreground">
                  {t("archived.delete_removed", {
                    scans: formatNumber(project?.scans ?? 0),
                    findings: formatNumber(project?.findings ?? 0),
                  })}
                </p>
              </div>
              <div className="rounded-lg border border-border bg-muted/40 px-3 py-2.5">
                <p className="text-[0.8125rem] font-medium text-foreground">
                  {t("archived.delete_kept_title")}
                </p>
                <p className="mt-1 text-[0.8125rem] text-muted-foreground">
                  {t("archived.delete_kept")}
                </p>
              </div>
            </div>
            {project && hasActiveWork(project) ? (
              <Alert tone="warn">{t("archived.delete_active")}</Alert>
            ) : null}
            <Field
              id="delete-confirm-name"
              label={t("archived.delete_confirm_label")}
              help={t("archived.delete_confirm_hint", { name: project?.name ?? "" })}
              error={refusal === "mismatch" ? t("archived.delete_mismatch") : undefined}
            >
              <Input
                id="delete-confirm-name"
                name="confirm_name"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                aria-invalid={refusal === "mismatch" || undefined}
              />
            </Field>
            <p className="text-xs text-subtle-foreground">{t("archived.delete_reauth")}</p>
            {refusal === "active" ? (
              <Alert tone="error">{t("archived.delete_active")}</Alert>
            ) : refusal === "mismatch" ? null : (
              <FormError error={del.error} />
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" type="button" onClick={() => onClose()}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="destructive"
              disabled={!matches || del.isPending}
              aria-busy={del.isPending}
            >
              {del.isPending ? <Spinner /> : <Trash2Icon aria-hidden="true" />}
              {t("archived.delete")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Row({
  p,
  onRestore,
  onDelete,
}: {
  p: ArchivedProject;
  onRestore: () => void;
  onDelete: () => void;
}) {
  const { t, formatRelative, formatDateTime, formatNumber } = useI18n();
  return (
    <li
      data-testid={`archived-${p.slug}`}
      className="flex flex-col gap-3 px-4 py-3.5 md:grid md:grid-cols-[minmax(0,2fr)_minmax(0,1.6fr)_minmax(0,1.2fr)_auto] md:items-center md:gap-4 md:px-5"
    >
      <div className="flex min-w-0 items-center gap-3">
        <ProjectIcon name={p.name} id={p.id} />
        <div className="min-w-0">
          <p className="truncate font-medium">{p.name}</p>
          <p className="truncate font-mono text-xs text-muted-foreground">{p.slug}</p>
        </div>
      </div>
      <div className="flex min-w-0 items-center gap-1.5 pl-12 text-[0.8125rem] text-muted-foreground md:pl-0">
        <GitHubMark className="size-3.5 shrink-0 text-foreground/70" />
        <span className="truncate">{repoShortName(p.repo_url)}</span>
      </div>
      <div className="flex min-w-0 flex-col gap-1 pl-12 text-[0.8125rem] text-muted-foreground md:pl-0">
        <time dateTime={p.archived_at} title={formatDateTime(p.archived_at)}>
          {t("archived.archived_at", { when: formatRelative(p.archived_at) })}
        </time>
        <span className="tabular-nums">
          {t("archived.counts", {
            scans: formatNumber(p.scans),
            findings: formatNumber(p.findings),
          })}
        </span>
        {hasActiveWork(p) ? (
          <Badge tone="warn" className="self-start">
            <TriangleAlertIcon aria-hidden="true" /> {t("archived.active_work")}
          </Badge>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2 pl-12 md:justify-end md:pl-0">
        <Button size="sm" variant="secondary" onClick={onRestore}>
          <ArchiveRestoreIcon /> {t("archived.restore")}
        </Button>
        <Button size="sm" variant="ghost" className="text-destructive" onClick={onDelete}>
          <Trash2Icon /> {t("archived.delete")}
        </Button>
      </div>
    </li>
  );
}

/** Archived projects (administrators only, ADR 0051): restore, or delete for good. */
export function ArchivedProjects() {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const debounced = useDebounced(q.trim(), 250);
  const [restoring, setRestoring] = useState<ArchivedProject | null>(null);
  const [deleting, setDeleting] = useState<ArchivedProject | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new search starts at page 1
  useEffect(() => setPage(1), [debounced]);
  const list = useRpc(
    "projects.archived.list",
    { q: debounced || null, page, per_page: PER_PAGE },
    { placeholderData: (prev) => prev },
  );
  const restore = useRpcMutation("projects.restore", {
    onSuccess: () => {
      for (const k of ["projects.archived.list", "projects.list"])
        void qc.invalidateQueries({ queryKey: [k] });
      toast(t("archived.restored", { name: restoring?.name ?? "" }));
      setRestoring(null);
    },
  });
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / PER_PAGE)) : 1;
  return (
    <>
      <Card className="overflow-hidden" data-testid="archived-view">
        <div className="flex flex-col gap-3 border-b border-border p-3 sm:flex-row sm:items-center sm:justify-between sm:px-4">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-subtle-foreground"
              aria-hidden="true"
            />
            <Input
              type="search"
              name="q"
              aria-label={t("archived.search")}
              placeholder={t("archived.search")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="pl-9"
              autoComplete="off"
            />
          </div>
          <p className="text-[0.8125rem] text-muted-foreground">{t("archived.hint")}</p>
        </div>
        {list.isPending ? (
          <ul aria-hidden="true">
            {[0, 1, 2].map((i) => (
              <li key={i} className="flex items-center gap-3 border-b border-border px-5 py-4">
                <Skeleton className="size-9 rounded-lg" />
                <Skeleton className="h-3.5 w-48" />
              </li>
            ))}
          </ul>
        ) : list.isError ? (
          <ErrorState
            title={t("archived.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : list.data.items.length === 0 ? (
          debounced ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("projects.no_results_title")}
              text={t("archived.no_results", { q: debounced })}
            />
          ) : (
            <EmptyState
              icon={PackageOpenIcon}
              title={t("archived.empty_title")}
              text={t("archived.empty_text")}
            />
          )
        ) : (
          <ul className="divide-y divide-border" aria-label={t("archived.title")}>
            {list.data.items.map((p) => (
              <Row
                key={p.id}
                p={p}
                onRestore={() => {
                  restore.reset();
                  setRestoring(p);
                }}
                onDelete={() => setDeleting(p)}
              />
            ))}
          </ul>
        )}
        {list.data && pages > 1 ? (
          <div className="flex items-center justify-between gap-2 border-t border-border px-4 py-2.5">
            <p className="text-[0.8125rem] text-muted-foreground tabular-nums">
              {t("archived.page_of", { page, pages })}
            </p>
            <div className="flex gap-1">
              <Button
                variant="secondary"
                size="sm"
                disabled={page <= 1}
                onClick={() => setPage(page - 1)}
                aria-label={t("projects.previous")}
              >
                <ChevronLeftIcon />
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={page >= pages}
                onClick={() => setPage(page + 1)}
                aria-label={t("projects.next")}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          </div>
        ) : null}
      </Card>

      <ConfirmDialog
        open={!!restoring}
        onOpenChange={(o) => {
          if (!o) setRestoring(null);
        }}
        title={t("archived.restore_title", { name: restoring?.name ?? "" })}
        text={t("archived.restore_text")}
        confirmLabel={t("archived.restore")}
        busy={restore.isPending}
        error={restore.error}
        onConfirm={() => restoring && restore.mutate({ id: restoring.id })}
      />
      <DeleteDialog project={deleting} onClose={() => setDeleting(null)} />
    </>
  );
}
