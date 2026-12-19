import {
  KeyRoundIcon,
  LockIcon,
  SearchIcon,
  SearchXIcon,
  ShieldCheckIcon,
  UserPlusIcon,
  UsersIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useRpc } from "@/api/queries";
import type { GlobalRole, User } from "@/api/types";
import { useMe } from "@/app/session";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { PageHeader } from "@/features/projects/parts";
import { useI18n } from "@/i18n";
import { CreateUserDialog } from "./CreateUserDialog";
import { useDebounced, useTopic } from "./hooks";
import { userStatus } from "./logic";
import { Pager, RoleBadge, RowsSkeleton, UserStatusBadge } from "./shared";

const PER_PAGE = 25;
const GRID =
  "md:grid-cols-[minmax(0,2.6fr)_7rem_minmax(0,1.3fr)_6rem_7.5rem] md:gap-4 lg:grid-cols-[minmax(0,2.6fr)_7.5rem_minmax(0,1.2fr)_7rem_8rem]";

function SecondFactors({ u }: { u: User }) {
  const { t } = useI18n();
  if (!u.totp_enabled && u.passkey_count === 0)
    return <span className="text-subtle-foreground">{t("admin.users.mfa_none")}</span>;
  return (
    <span className="inline-flex items-center gap-2.5">
      {u.totp_enabled ? (
        <span className="inline-flex items-center gap-1">
          <ShieldCheckIcon className="size-3.5 text-state-ok" aria-hidden="true" />
          {t("admin.users.mfa_totp")}
        </span>
      ) : null}
      {u.passkey_count > 0 ? (
        <span className="inline-flex items-center gap-1">
          <KeyRoundIcon className="size-3.5" aria-hidden="true" />
          {u.passkey_count}
          <span className="sr-only">{t("admin.users.mfa_passkeys")}</span>
        </span>
      ) : null}
    </span>
  );
}

function UserRow({ u, meId }: { u: User; meId: string }) {
  const { t, formatRelative, formatDateTime } = useI18n();
  const status = userStatus(u);
  return (
    <li>
      <Link
        to={`/admin/users/${u.id}`}
        className={`group grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1.5 px-4 py-3.5 transition-colors outline-offset-[-2px] hover:bg-accent/60 md:px-5 ${GRID}`}
      >
        <div className="col-span-2 flex min-w-0 items-center gap-3 md:col-span-1">
          <Avatar name={u.display_name} seed={u.id} className="size-9" />
          <div className="min-w-0">
            <p className="flex min-w-0 items-center gap-1.5 font-medium text-foreground">
              <span className="truncate">{u.display_name}</span>
              {u.id === meId ? (
                <span className="shrink-0 text-xs font-normal text-subtle-foreground">
                  {t("admin.users.you")}
                </span>
              ) : null}
            </p>
            <p className="truncate text-[0.8125rem] text-muted-foreground">
              @{u.username}
              {u.email ? <span className="hidden sm:inline"> · {u.email}</span> : null}
            </p>
          </div>
        </div>
        <div className="col-start-3 row-start-1 justify-self-end md:col-start-auto md:row-start-auto md:justify-self-start">
          <RoleBadge role={u.role} />
        </div>
        <div className="col-span-3 flex flex-wrap items-center gap-x-3 gap-y-1 pl-12 text-[0.8125rem] text-muted-foreground md:col-span-1 md:pl-0">
          <UserStatusBadge status={status} />
          {u.is_bootstrap_admin ? (
            <span className="inline-flex items-center gap-1 text-xs">
              <LockIcon className="size-3" aria-hidden="true" />
              {t("admin.users.bootstrap")}
            </span>
          ) : null}
          {/* Phones: only factors that exist (a bare "None" has no column header to explain it). */}
          {u.totp_enabled || u.passkey_count > 0 ? (
            <span className="text-xs md:hidden">
              <SecondFactors u={u} />
            </span>
          ) : null}
        </div>
        <div className="hidden text-[0.8125rem] text-muted-foreground md:block">
          <SecondFactors u={u} />
        </div>
        <p className="hidden text-right text-[0.8125rem] text-muted-foreground tabular-nums md:block">
          {u.last_login_at ? (
            <time dateTime={u.last_login_at} title={formatDateTime(u.last_login_at)}>
              {formatRelative(u.last_login_at)}
            </time>
          ) : (
            <span className="text-subtle-foreground">{t("admin.users.never")}</span>
          )}
        </p>
      </Link>
    </li>
  );
}

type RoleFilter = "" | GlobalRole;

export function UsersPage() {
  const { t } = useI18n();
  const me = useMe();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const debounced = useDebounced(q.trim(), 250);
  const rawRole = params.get("role");
  const role: RoleFilter = rawRole === "admin" || rawRole === "user" ? rawRole : "";
  const includeDisabled = params.get("disabled") === "1";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const [createOpen, setCreateOpen] = useState(false);

  useTopic("admin");

  const setParam = (key: string, value: string | null) =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value) next.set(key, value);
        else next.delete(key);
        if (key !== "page") next.delete("page");
        return next;
      },
      { replace: key !== "page" },
    );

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

  const list = useRpc(
    "users.list",
    {
      q: debounced || null,
      role: role || null,
      include_disabled: includeDisabled,
      page,
      per_page: PER_PAGE,
    },
    { placeholderData: (prev) => prev },
  );
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / PER_PAGE)) : 1;
  const filtered = Boolean(debounced || role || includeDisabled);
  const total = list.data?.total ?? 0;

  return (
    <>
      <PageHeader
        title={t("admin.users.title")}
        subtitle={t("admin.users.subtitle")}
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <UserPlusIcon /> {t("admin.users.new")}
          </Button>
        }
      />

      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-border p-3 sm:px-4 lg:flex-row lg:items-center">
          <div className="relative w-full lg:max-w-xs">
            <SearchIcon
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-subtle-foreground"
              aria-hidden="true"
            />
            <Input
              type="search"
              name="q"
              aria-label={t("admin.users.search")}
              placeholder={t("admin.users.search")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="pl-9"
              autoComplete="off"
            />
          </div>
          <div className="flex items-center gap-2">
            <div className="w-full min-w-0 sm:w-44">
              <NativeSelect
                aria-label={t("admin.users.filter_role")}
                value={role}
                onChange={(e) => setParam("role", e.target.value || null)}
              >
                <option value="">{t("admin.users.all_roles")}</option>
                <option value="admin">{t("role.admin")}</option>
                <option value="user">{t("role.user")}</option>
              </NativeSelect>
            </div>
            <label className="inline-flex h-10 shrink-0 cursor-pointer items-center gap-2 rounded-md px-2 text-[0.8125rem] text-muted-foreground select-none hover:text-foreground sm:h-9">
              <input
                type="checkbox"
                name="include_disabled"
                checked={includeDisabled}
                onChange={(e) => setParam("disabled", e.target.checked ? "1" : null)}
                className="size-4 accent-primary"
              />
              {t("admin.users.include_disabled")}
            </label>
          </div>
          <p
            className="text-[0.8125rem] text-muted-foreground tabular-nums lg:ml-auto"
            aria-live="polite"
          >
            {list.data
              ? total === 1
                ? t("admin.users.count_one")
                : t("admin.users.count", { count: total })
              : "\u00a0"}
          </p>
        </div>

        <div
          aria-hidden="true"
          className={`hidden border-b border-border bg-muted/40 px-5 py-2 text-xs font-medium text-muted-foreground md:grid ${GRID}`}
        >
          <span>{t("admin.users.col_user")}</span>
          <span>{t("admin.users.col_role")}</span>
          <span>{t("admin.users.col_status")}</span>
          <span>{t("admin.users.col_mfa")}</span>
          <span className="text-right">{t("admin.users.col_last_login")}</span>
        </div>

        {list.isPending ? (
          <RowsSkeleton />
        ) : list.isError ? (
          <ErrorState
            title={t("admin.users.load_error")}
            error={list.error}
            onRetry={() => void list.refetch()}
          />
        ) : list.data.items.length === 0 ? (
          filtered ? (
            <EmptyState
              icon={SearchXIcon}
              title={t("admin.users.no_results_title")}
              text={t("admin.users.no_results")}
              action={
                <Button
                  variant="secondary"
                  onClick={() => {
                    setQ("");
                    setParams(new URLSearchParams(), { replace: true });
                  }}
                >
                  <XIcon /> {t("admin.clear_filters")}
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={UsersIcon}
              title={t("admin.users.empty_title")}
              text={t("admin.users.empty_text")}
              action={
                <Button onClick={() => setCreateOpen(true)}>
                  <UserPlusIcon /> {t("admin.users.new")}
                </Button>
              }
            />
          )
        ) : (
          <ul
            className={`divide-y divide-border transition-opacity ${list.isPlaceholderData ? "opacity-60" : ""}`}
            aria-label={t("admin.users.title")}
          >
            {list.data.items.map((u) => (
              <UserRow key={u.id} u={u} meId={me.user.id} />
            ))}
          </ul>
        )}

        {list.data ? (
          <Pager
            page={page}
            pages={pages}
            onPage={(n) => setParam("page", n > 1 ? String(n) : null)}
          />
        ) : null}
      </Card>

      <CreateUserDialog open={createOpen} onOpenChange={setCreateOpen} />
    </>
  );
}
