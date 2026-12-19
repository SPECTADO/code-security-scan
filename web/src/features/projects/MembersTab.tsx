import { type UseQueryResult, useQueryClient } from "@tanstack/react-query";
import { SearchIcon, Trash2Icon, UserPlusIcon, UsersIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { MemberLevel, Project, ProjectMember, User } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Avatar } from "@/components/ui/avatar";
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
import { Input, NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { cn } from "@/lib/utils";

const LEVELS: MemberLevel[] = ["reader", "resolver"];

function useMemberInvalidation(projectId: string) {
  const qc = useQueryClient();
  return () =>
    void qc.invalidateQueries({ queryKey: ["projects.members.list", { project_id: projectId }] });
}

function MemberRow({
  project,
  m,
  canManage,
  onRemove,
}: {
  project: Project;
  m: ProjectMember;
  canManage: boolean;
  onRemove: () => void;
}) {
  const { t, formatDate } = useI18n();
  const toast = useToast();
  const invalidate = useMemberInvalidation(project.id);
  const put = useRpcMutation("projects.members.put", {
    onSuccess: () => {
      invalidate();
      toast(t("members.level_changed"));
    },
    onError: (e) => toast(errorText(t, e), "error"),
  });
  const added = m.added_by
    ? t("members.added_by", { name: m.added_by.display_name, date: formatDate(m.created_at) })
    : t("members.added_on", { date: formatDate(m.created_at) });
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 sm:flex-nowrap sm:px-5">
      <Avatar name={m.user.display_name} seed={m.user.id} className="size-9" />
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm font-medium">
          {m.user.display_name}{" "}
          <span className="font-normal text-muted-foreground">@{m.user.username}</span>
        </p>
        <p className="truncate text-xs text-muted-foreground">{added}</p>
      </div>
      {canManage ? (
        <div className="flex w-full items-center gap-1.5 pl-12 sm:w-auto sm:pl-0">
          <div className="w-full sm:w-36">
            <NativeSelect
              aria-label={`${t("members.level")}: ${m.user.display_name}`}
              value={m.level}
              disabled={put.isPending}
              onChange={(e) =>
                put.mutate({
                  project_id: project.id,
                  user_id: m.user.id,
                  level: e.target.value as MemberLevel,
                })
              }
              className="h-9 sm:h-8"
            >
              {LEVELS.map((l) => (
                <option key={l} value={l}>
                  {t(`access.${l}`)}
                </option>
              ))}
            </NativeSelect>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            className="size-9 hover:text-destructive sm:size-8"
            aria-label={`${t("members.remove")}: ${m.user.display_name}`}
            onClick={onRemove}
          >
            <Trash2Icon />
          </Button>
        </div>
      ) : (
        <Badge tone={m.level === "resolver" ? "neutral" : "outline"}>
          {t(`access.${m.level}`)}
        </Badge>
      )}
    </li>
  );
}

function RemoveDialog({
  project,
  member,
  onClose,
}: {
  project: Project;
  member: ProjectMember | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const invalidate = useMemberInvalidation(project.id);
  const remove = useRpcMutation("projects.members.remove", {
    onSuccess: () => {
      invalidate();
      toast(t("members.removed", { name: member?.user.display_name ?? "" }));
      onClose();
    },
  });
  return (
    <Dialog
      open={!!member}
      onOpenChange={(o) => {
        if (o) return;
        remove.reset();
        onClose();
      }}
    >
      <DialogContent closeLabel={t("common.close")}>
        <DialogHeader>
          <DialogTitle>
            {t("members.remove_title", { name: member?.user.display_name ?? "" })}
          </DialogTitle>
          <DialogDescription>{t("members.remove_text")}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <FormError error={remove.error} />
        </DialogBody>
        <DialogFooter>
          <Button variant="secondary" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={remove.isPending}
            onClick={() =>
              member && remove.mutate({ project_id: project.id, user_id: member.user.id })
            }
          >
            {t("members.remove")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function AddMemberDialog({
  project,
  existing,
  open,
  onOpenChange,
}: {
  project: Project;
  existing: ProjectMember[];
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const invalidate = useMemberInvalidation(project.id);
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<User | null>(null);
  const [level, setLevel] = useState<MemberLevel>("reader");
  const users = useRpc(
    "users.list",
    { q: q.trim() || null, role: "user", per_page: 50 },
    { enabled: open },
  );
  const taken = new Set(existing.map((m) => m.user.id));
  const candidates = (users.data?.items ?? []).filter((u) => !taken.has(u.id) && !u.disabled);
  const put = useRpcMutation("projects.members.put", {
    onSuccess: (m) => {
      invalidate();
      toast(t("members.added", { name: m.user.display_name }));
      close(false);
    },
  });
  const close = (o: boolean) => {
    if (!o) {
      setQ("");
      setSelected(null);
      setLevel("reader");
      put.reset();
    }
    onOpenChange(o);
  };
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (selected) put.mutate({ project_id: project.id, user_id: selected.id, level });
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("members.add_title")}</DialogTitle>
            <DialogDescription>{t("members.add_hint")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            <FormError error={put.error} />
            <div className="relative">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-subtle-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                aria-label={t("members.find_user")}
                placeholder={t("members.find_user")}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                className="pl-9"
                autoComplete="off"
              />
            </div>
            <fieldset
              aria-label={t("members.find_user")}
              className="min-w-0 max-h-56 overflow-y-auto rounded-lg border border-border"
            >
              {users.isPending ? (
                <div className="flex flex-col gap-2 p-3">
                  <Skeleton className="h-8" />
                  <Skeleton className="h-8" />
                </div>
              ) : users.isError ? (
                <p className="p-3 text-sm text-destructive">{errorText(t, users.error)}</p>
              ) : candidates.length === 0 ? (
                <p className="p-4 text-center text-sm text-muted-foreground">
                  {t("members.no_candidates")}
                </p>
              ) : (
                candidates.map((u) => (
                  <button
                    type="button"
                    aria-pressed={selected?.id === u.id}
                    key={u.id}
                    onClick={() => setSelected(u)}
                    className={cn(
                      "flex w-full items-center gap-3 border-b border-border px-3 py-2 text-left last:border-0 hover:bg-accent/60",
                      selected?.id === u.id && "bg-primary/8 hover:bg-primary/10",
                    )}
                  >
                    <Avatar name={u.display_name} seed={u.id} className="size-7" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium">{u.display_name}</span>
                      <span className="block truncate text-xs text-muted-foreground">
                        @{u.username}
                      </span>
                    </span>
                    <span
                      aria-hidden="true"
                      className={cn(
                        "size-4 rounded-full border border-border-strong",
                        selected?.id === u.id && "border-[5px] border-primary",
                      )}
                    />
                  </button>
                ))
              )}
            </fieldset>
            <div>
              <p className="mb-1.5 text-[0.8125rem] font-medium">{t("members.level")}</p>
              <fieldset
                aria-label={t("members.level")}
                className="min-w-0 grid grid-cols-2 gap-1 rounded-lg bg-muted p-1"
              >
                {LEVELS.map((l) => (
                  <button
                    key={l}
                    type="button"
                    aria-pressed={level === l}
                    onClick={() => setLevel(l)}
                    className={cn(
                      "h-9 rounded-md text-[0.8125rem] font-medium text-muted-foreground sm:h-8",
                      level === l ? "bg-card text-foreground shadow-sm" : "hover:text-foreground",
                    )}
                  >
                    {t(`access.${l}`)}
                  </button>
                ))}
              </fieldset>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={!selected || put.isPending}>
              <UserPlusIcon /> {t("members.add")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function MembersTab({
  project,
  members,
}: {
  project: Project;
  members: UseQueryResult<ProjectMember[]>;
}) {
  const { t } = useI18n();
  const me = useMe();
  // Only global admins can manage members (project-admin); the UI hides, the API decides.
  const canManage = project.my_access === "admin" && me.user.role === "admin";
  const [removing, setRemoving] = useState<ProjectMember | null>(null);
  const [adding, setAdding] = useState(false);
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border px-4 py-4 sm:flex-row sm:items-start sm:justify-between sm:px-5">
        <div className="max-w-2xl">
          <h2 className="text-sm font-semibold">{t("members.title")}</h2>
          <p className="mt-0.5 text-[0.8125rem] text-muted-foreground">{t("members.hint")}</p>
        </div>
        {canManage ? (
          <Button variant="secondary" onClick={() => setAdding(true)} className="shrink-0">
            <UserPlusIcon /> {t("members.add")}
          </Button>
        ) : null}
      </div>
      {members.isPending ? (
        <div className="flex flex-col gap-3 p-5" aria-hidden="true">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex items-center gap-3">
              <Skeleton className="size-9 rounded-full" />
              <div className="flex flex-1 flex-col gap-1.5">
                <Skeleton className="h-3.5 w-44" />
                <Skeleton className="h-3 w-32" />
              </div>
            </div>
          ))}
        </div>
      ) : members.isError ? (
        <ErrorState
          title={t("members.title")}
          error={members.error}
          onRetry={() => void members.refetch()}
        />
      ) : members.data.length === 0 ? (
        <EmptyState
          icon={UsersIcon}
          title={t("members.empty_title")}
          text={t("members.empty_text")}
          action={
            canManage ? (
              <Button onClick={() => setAdding(true)}>
                <UserPlusIcon /> {t("members.add")}
              </Button>
            ) : null
          }
        />
      ) : (
        <ul className="divide-y divide-border">
          {members.data.map((m) => (
            <MemberRow
              key={m.user.id}
              project={project}
              m={m}
              canManage={canManage}
              onRemove={() => setRemoving(m)}
            />
          ))}
        </ul>
      )}
      {canManage ? (
        <>
          <RemoveDialog project={project} member={removing} onClose={() => setRemoving(null)} />
          <AddMemberDialog
            project={project}
            existing={members.data ?? []}
            open={adding}
            onOpenChange={setAdding}
          />
        </>
      ) : null}
    </Card>
  );
}
