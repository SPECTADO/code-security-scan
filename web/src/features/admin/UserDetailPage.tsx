import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeftIcon,
  BanIcon,
  CircleCheckIcon,
  FolderGit2Icon,
  KeyRoundIcon,
  LockIcon,
  LockOpenIcon,
  ShieldOffIcon,
  Trash2Icon,
  UserSearchIcon,
} from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import { LOCALES, type Locale, type User } from "@/api/types";
import { useMe } from "@/app/session";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { errorText, fieldErrors } from "@/lib/errors";
import { useTopic } from "./hooks";
import {
  buildUserPatch,
  isLocked,
  type UserForm,
  userCapabilities,
  userForm,
  userStatus,
} from "./logic";
import { ResetPasswordDialog } from "./ResetPasswordDialog";
import { InfoRow, RoleBadge, Segmented, UserStatusBadge } from "./shared";

function SectionCard({
  title,
  hint,
  children,
  className,
}: {
  title: string;
  hint?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <Card className={className}>
      <div className="border-b border-border px-5 py-4">
        <h2 className="text-sm font-semibold">{title}</h2>
        {hint ? <p className="mt-0.5 text-[0.8125rem] text-muted-foreground">{hint}</p> : null}
      </div>
      {children}
    </Card>
  );
}

/** One action row: text on the left, the button on the right (stacked on phones). */
function ActionRow({ title, text, action }: { title: string; text: ReactNode; action: ReactNode }) {
  return (
    <div className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <h3 className="text-sm font-medium">{title}</h3>
        <p className="mt-0.5 max-w-xl text-[0.8125rem] text-muted-foreground">{text}</p>
      </div>
      <div className="shrink-0">{action}</div>
    </div>
  );
}

function ProfileCard({ user, canChangeRole }: { user: User; canChangeRole: boolean }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [form, setForm] = useState<UserForm>(() => userForm(user));
  // Re-seed the form when the user changes underneath (live update or after saving).
  useEffect(() => setForm(userForm(user)), [user]);
  const patch = buildUserPatch(user, form);
  const dirty = Object.keys(patch).length > 0;
  const update = useRpcMutation("users.update", {
    onSuccess: (u) => {
      qc.setQueryData(["users.get", { id: u.id }], u);
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      toast(t("admin.user.saved"));
    },
  });
  const fe = fieldErrors(t, update.error);
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (dirty) update.mutate({ id: user.id, patch });
  };
  return (
    <SectionCard title={t("admin.user.profile")} hint={t("admin.user.profile_hint")}>
      <form id="user-profile-form" onSubmit={onSubmit}>
        <div className="flex flex-col gap-4 px-5 py-5">
          {update.error && Object.keys(fe).length === 0 ? <FormError error={update.error} /> : null}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field id="up-display-name" label={t("setup.display_name")} error={fe.display_name}>
              <Input
                id="up-display-name"
                name="display_name"
                required
                maxLength={200}
                autoComplete="off"
                value={form.display_name}
                onChange={(e) => setForm((f) => ({ ...f, display_name: e.target.value }))}
              />
            </Field>
            <Field
              id="up-email"
              label={t("setup.email")}
              optionalLabel={t("common.optional")}
              error={fe.email}
            >
              <Input
                id="up-email"
                name="email"
                type="email"
                maxLength={254}
                autoComplete="off"
                value={form.email}
                onChange={(e) => setForm((f) => ({ ...f, email: e.target.value }))}
              />
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <p className="text-[0.8125rem] font-medium">{t("admin.users.role")}</p>
              <Segmented
                label={t("admin.users.role")}
                value={form.role}
                disabled={!canChangeRole}
                onChange={(role) => setForm((f) => ({ ...f, role }))}
                options={[
                  { value: "user", label: t("role.user") },
                  { value: "admin", label: t("role.admin") },
                ]}
              />
              <p className="text-[0.8125rem] text-muted-foreground">
                {canChangeRole
                  ? form.role !== user.role
                    ? form.role === "admin"
                      ? t("admin.user.promote_hint")
                      : t("admin.user.demote_hint")
                    : t("admin.user.role_hint")
                  : user.is_bootstrap_admin
                    ? t("admin.user.role_locked_bootstrap")
                    : t("admin.user.role_locked_self")}
              </p>
            </div>
            <Field id="up-locale" label={t("lang.label")}>
              <NativeSelect
                id="up-locale"
                name="locale"
                value={form.locale}
                onChange={(e) => setForm((f) => ({ ...f, locale: e.target.value as Locale }))}
              >
                {LOCALES.map((l) => (
                  <option key={l} value={l}>
                    {t(`lang.${l}`)}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </div>
        </div>
        <div className="flex items-center justify-end gap-2 rounded-b-xl border-t border-border bg-muted/40 px-5 py-3">
          <Button
            variant="ghost"
            disabled={!dirty || update.isPending}
            onClick={() => {
              setForm(userForm(user));
              update.reset();
            }}
          >
            {t("common.cancel")}
          </Button>
          <Button type="submit" disabled={!dirty || update.isPending}>
            {update.isPending ? t("common.saving") : t("common.save")}
          </Button>
        </div>
      </form>
    </SectionCard>
  );
}

type Pending = null | "reset_mfa" | "disable" | "enable" | "delete";

function DetailSkeleton() {
  return (
    <div aria-hidden="true">
      <div className="mb-6 flex items-center gap-4">
        <Skeleton className="size-14 rounded-full" />
        <div className="flex flex-col gap-2">
          <Skeleton className="h-6 w-52" />
          <Skeleton className="h-4 w-72 max-w-full" />
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Skeleton className="h-80 rounded-xl lg:col-span-2" />
        <Skeleton className="h-80 rounded-xl" />
      </div>
    </div>
  );
}

export function UserDetailPage() {
  const { t, formatDateTime, formatRelative } = useI18n();
  const { id = "" } = useParams();
  const me = useMe();
  const toast = useToast();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const user = useRpc("users.get", { id });
  const [pending, setPending] = useState<Pending>(null);
  const [resetPwOpen, setResetPwOpen] = useState(false);

  useTopic("admin");

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["users.get", { id }] });
    void qc.invalidateQueries({ queryKey: ["users.list"] });
  };
  const closeConfirm = () => setPending(null);
  const update = useRpcMutation("users.update", {
    onSuccess: (u) => {
      qc.setQueryData(["users.get", { id: u.id }], u);
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      toast(
        u.disabled
          ? t("admin.user.disabled_toast", { name: u.display_name })
          : t("admin.user.enabled_toast", { name: u.display_name }),
      );
      closeConfirm();
    },
  });
  const resetMfa = useRpcMutation("users.reset_mfa", {
    onSuccess: () => {
      refresh();
      toast(t("admin.user.mfa_reset_toast", { name: user.data?.display_name ?? "" }));
      closeConfirm();
    },
  });
  const unlock = useRpcMutation("users.unlock", {
    onSuccess: () => {
      refresh();
      toast(t("admin.user.unlocked_toast", { name: user.data?.display_name ?? "" }));
    },
    onError: (e) => toast(errorText(t, e), "error"),
  });
  const remove = useRpcMutation("users.delete", {
    onSuccess: () => {
      const name = user.data?.display_name ?? "";
      qc.removeQueries({ queryKey: ["users.get", { id }] });
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      toast(t("admin.user.deleted_toast", { name }));
      navigate("/admin/users", { replace: true });
    },
  });

  const back = (
    <Link
      to="/admin/users"
      className="mb-4 inline-flex items-center gap-1.5 rounded text-[0.8125rem] font-medium text-muted-foreground hover:text-foreground"
    >
      <ArrowLeftIcon className="size-3.5" aria-hidden="true" /> {t("admin.user.back")}
    </Link>
  );

  if (user.isPending) {
    return (
      <>
        {back}
        <DetailSkeleton />
      </>
    );
  }
  if (user.isError) {
    const missing =
      isApiError(user.error) &&
      (user.error.code === "not_found" || user.error.code === "bad_request");
    return (
      <>
        {back}
        <Card>
          {missing ? (
            <EmptyState
              icon={UserSearchIcon}
              title={t("admin.user.not_found_title")}
              text={t("admin.user.not_found_text")}
              action={
                <Button asChild variant="secondary">
                  <Link to="/admin/users">{t("admin.user.back")}</Link>
                </Button>
              }
            />
          ) : (
            <ErrorState
              title={t("admin.user.load_error")}
              error={user.error}
              onRetry={() => void user.refetch()}
            />
          )}
        </Card>
      </>
    );
  }

  const u = user.data;
  const caps = userCapabilities(u, me.user.id);
  const locked = isLocked(u);
  const blockedReason = caps.protectedAdmin
    ? t("admin.user.protected_bootstrap")
    : caps.self
      ? t("admin.user.protected_self")
      : null;

  const confirmMutation =
    pending === "reset_mfa" ? resetMfa : pending === "delete" ? remove : update;
  const confirm = {
    reset_mfa: {
      title: t("admin.user.reset_mfa_title", { name: u.display_name }),
      text: t("admin.user.reset_mfa_text"),
      label: t("admin.user.reset_mfa"),
      run: () => resetMfa.mutate({ id: u.id }),
      destructive: true,
    },
    disable: {
      title: t("admin.user.disable_title", { name: u.display_name }),
      text: t("admin.user.disable_text"),
      label: t("admin.user.disable"),
      run: () => update.mutate({ id: u.id, patch: { disabled: true } }),
      destructive: true,
    },
    enable: {
      title: t("admin.user.enable_title", { name: u.display_name }),
      text: t("admin.user.enable_text"),
      label: t("admin.user.enable"),
      run: () => update.mutate({ id: u.id, patch: { disabled: false } }),
      destructive: false,
    },
    delete: {
      title: t("admin.user.delete_title", { name: u.display_name }),
      text: t("admin.user.delete_text", { username: u.username }),
      label: t("admin.user.delete"),
      run: () => remove.mutate({ id: u.id }),
      destructive: true,
    },
  } as const;
  const c = pending ? confirm[pending] : null;

  return (
    <>
      {back}
      <div className="mb-6 flex min-w-0 items-start gap-4">
        <Avatar name={u.display_name} seed={u.id} className="size-14 text-base" />
        <div className="min-w-0 pt-0.5">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <h1 className="truncate text-[1.375rem] leading-8 font-semibold tracking-tight">
              {u.display_name}
            </h1>
            <RoleBadge role={u.role} />
            <UserStatusBadge status={userStatus(u)} />
            {u.is_bootstrap_admin ? (
              <Badge tone="outline">
                <LockIcon aria-hidden="true" /> {t("admin.users.bootstrap")}
              </Badge>
            ) : null}
          </div>
          <p className="mt-1 truncate text-[0.8125rem] text-muted-foreground">
            @{u.username}
            {u.email ? ` · ${u.email}` : ""}
            {caps.self ? ` · ${t("admin.users.you")}` : ""}
          </p>
        </div>
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-3">
        <div className="flex min-w-0 flex-col gap-4 lg:col-span-2">
          <ProfileCard user={u} canChangeRole={caps.canChangeRole} />

          <SectionCard title={t("admin.user.security")} hint={t("admin.user.security_hint")}>
            {blockedReason ? (
              <div className="px-5 pt-4">
                <Alert tone="info">{blockedReason}</Alert>
              </div>
            ) : null}
            <div className="divide-y divide-border">
              <ActionRow
                title={t("admin.user.reset_password")}
                text={
                  u.auth_source === "local"
                    ? t("admin.user.reset_password_hint")
                    : t("admin.user.reset_password_external")
                }
                action={
                  <Button
                    variant="secondary"
                    disabled={!caps.canResetPassword}
                    onClick={() => setResetPwOpen(true)}
                  >
                    <KeyRoundIcon /> {t("admin.user.reset_password")}
                  </Button>
                }
              />
              <ActionRow
                title={t("admin.user.reset_mfa")}
                text={t("admin.user.reset_mfa_hint")}
                action={
                  <Button
                    variant="secondary"
                    disabled={!caps.canResetMfa || (!u.totp_enabled && u.passkey_count === 0)}
                    onClick={() => setPending("reset_mfa")}
                  >
                    <ShieldOffIcon /> {t("admin.user.reset_mfa")}
                  </Button>
                }
              />
              <ActionRow
                title={t("admin.user.unlock")}
                text={
                  locked && u.locked_until
                    ? t("admin.user.locked_until", { time: formatDateTime(u.locked_until) })
                    : t("admin.user.unlock_hint")
                }
                action={
                  <Button
                    variant={locked ? "default" : "secondary"}
                    disabled={unlock.isPending}
                    onClick={() => unlock.mutate({ id: u.id })}
                  >
                    <LockOpenIcon /> {t("admin.user.unlock")}
                  </Button>
                }
              />
            </div>
          </SectionCard>

          <Card className="border-destructive/30 dark:border-destructive/35">
            <div className="border-b border-border px-5 py-4">
              <h2 className="text-sm font-semibold">{t("settings.danger")}</h2>
            </div>
            <div className="divide-y divide-border">
              <ActionRow
                title={u.disabled ? t("admin.user.enable") : t("admin.user.disable")}
                text={u.disabled ? t("admin.user.enable_hint") : t("admin.user.disable_hint")}
                action={
                  u.disabled ? (
                    <Button variant="secondary" onClick={() => setPending("enable")}>
                      <CircleCheckIcon /> {t("admin.user.enable")}
                    </Button>
                  ) : (
                    <Button
                      variant="destructive-outline"
                      disabled={!caps.canDisable}
                      onClick={() => setPending("disable")}
                    >
                      <BanIcon /> {t("admin.user.disable")}
                    </Button>
                  )
                }
              />
              <ActionRow
                title={t("admin.user.delete")}
                text={t("admin.user.delete_hint")}
                action={
                  <Button
                    variant="destructive-outline"
                    disabled={!caps.canDelete}
                    onClick={() => setPending("delete")}
                  >
                    <Trash2Icon /> {t("admin.user.delete")}
                  </Button>
                }
              />
            </div>
          </Card>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <SectionCard title={t("admin.user.details")}>
            <dl className="divide-y divide-border px-5 py-1">
              <InfoRow label={t("admin.user.auth_source")}>
                {t(`admin.user.source_${u.auth_source}`)}
              </InfoRow>
              <InfoRow label={t("admin.users.mfa_totp")}>
                {u.totp_enabled ? (
                  <Badge tone="ok">{t("admin.user.on")}</Badge>
                ) : (
                  <Badge tone="outline">{t("admin.user.off")}</Badge>
                )}
              </InfoRow>
              <InfoRow label={t("admin.users.mfa_passkeys")}>
                <span className="tabular-nums">{u.passkey_count}</span>
              </InfoRow>
              <InfoRow label={t("admin.user.password_change")}>
                {u.password_change_required ? t("admin.user.yes") : t("admin.user.no")}
              </InfoRow>
              <InfoRow label={t("admin.users.col_last_login")}>
                {u.last_login_at ? (
                  <time dateTime={u.last_login_at} title={formatDateTime(u.last_login_at)}>
                    {formatRelative(u.last_login_at)}
                  </time>
                ) : (
                  t("admin.users.never")
                )}
              </InfoRow>
              <InfoRow label={t("project.created")}>
                <time dateTime={u.created_at}>{formatDateTime(u.created_at)}</time>
              </InfoRow>
              <InfoRow label={t("project.updated")}>
                <time dateTime={u.updated_at}>{formatDateTime(u.updated_at)}</time>
              </InfoRow>
            </dl>
          </SectionCard>

          <SectionCard title={t("admin.user.access")}>
            <div className="flex items-start gap-3 px-5 py-4">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
                <FolderGit2Icon className="size-4" aria-hidden="true" />
              </span>
              <p className="text-[0.8125rem] text-muted-foreground">
                {u.role === "admin" ? t("admin.user.access_admin") : t("admin.user.access_user")}
              </p>
            </div>
            <div className="flex flex-wrap gap-2 border-t border-border px-5 py-3">
              <Button asChild variant="ghost" size="sm" className="h-10 sm:h-8">
                <Link to={`/admin/audit?target_type=user&target_id=${u.id}`}>
                  {t("admin.user.audit_target")}
                </Link>
              </Button>
              <Button asChild variant="ghost" size="sm" className="h-10 sm:h-8">
                <Link to={`/admin/audit?actor_id=${u.id}`}>{t("admin.user.audit_actor")}</Link>
              </Button>
            </div>
          </SectionCard>
        </div>
      </div>

      {c ? (
        <ConfirmDialog
          open={pending !== null}
          onOpenChange={(o) => {
            if (o) return;
            confirmMutation.reset();
            closeConfirm();
          }}
          title={c.title}
          text={c.text}
          confirmLabel={c.label}
          destructive={c.destructive}
          busy={confirmMutation.isPending}
          error={confirmMutation.error}
          onConfirm={c.run}
        />
      ) : null}
      <ResetPasswordDialog user={u} open={resetPwOpen} onOpenChange={setResetPwOpen} />
    </>
  );
}
