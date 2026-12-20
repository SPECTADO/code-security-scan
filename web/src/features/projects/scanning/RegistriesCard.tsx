import { useQueryClient } from "@tanstack/react-query";
import { MoreHorizontalIcon, PackageIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { Project, ProjectRegistry, RegistryKind } from "@/api/types";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { ErrorState } from "@/components/feedback/ErrorState";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { fieldReason, serverFieldErrors } from "@/features/admin/scan-settings/reasons";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import {
  buildRegistryPut,
  MAX_REGISTRIES,
  type RegistryForm,
  registryForm,
  tokenWillBeCleared,
  validateRegistry,
} from "./logic";

export function RegistryDialog({
  project,
  open,
  registry,
  onClose,
}: {
  project: Project;
  open: boolean;
  registry: ProjectRegistry | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const [form, setForm] = useState<RegistryForm>(() => registryForm(registry ?? undefined));
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (open) {
      setForm(registryForm(registry ?? undefined));
      setTouched(false);
    }
  }, [open, registry]);
  // `gcTime: 0`: the token (mutation variables) leaves the query cache with the dialog.
  const put = useRpcMutation("projects.registries.put", {
    gcTime: 0,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.registries.list"] });
      toast(t("scan_settings.registry_saved"));
      onClose();
    },
  });
  const server = serverFieldErrors(t, put.error);
  const local = validateRegistry(form);
  const set = <K extends keyof RegistryForm>(k: K, v: RegistryForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const err = (k: "url" | "scope") =>
    touched && local[k] ? fieldReason(t, local[k] as string) : server[k];
  const close = (o: boolean) => {
    if (o) return;
    put.reset();
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(local).length > 0) return;
    put.mutate(buildRegistryPut(project.id, registry, form));
  };
  const cleared = registry ? tokenWillBeCleared(registry, form) : false;
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>
              {registry
                ? t("scan_settings.registry_edit_title")
                : t("scan_settings.registry_new_title")}
            </DialogTitle>
            <DialogDescription>{t("scan_settings.registry_form_text")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {put.error && Object.keys(server).length === 0 ? <FormError error={put.error} /> : null}
            <Field id="reg-kind" label={t("scan_settings.registry_kind")}>
              <NativeSelect
                id="reg-kind"
                name="kind"
                value={form.kind}
                onChange={(e) => set("kind", e.target.value as RegistryKind)}
              >
                <option value="npm">{t("scan_settings.registry_npm")}</option>
                <option value="go_proxy">{t("scan_settings.registry_go_proxy")}</option>
              </NativeSelect>
            </Field>
            <Field
              id="reg-url"
              label={t("scan_settings.registry_url")}
              help={t("scan_settings.registry_url_help")}
              error={err("url")}
            >
              <Input
                id="reg-url"
                name="url"
                inputMode="url"
                required
                maxLength={2048}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.url}
                onChange={(e) => set("url", e.target.value)}
                placeholder={
                  form.kind === "npm" ? "https://npm.acme.example/" : "https://goproxy.acme.example"
                }
                aria-invalid={Boolean(err("url")) || undefined}
                aria-describedby={describedBy("reg-url", err("url"), true)}
              />
            </Field>
            <Field
              id="reg-scope"
              label={
                form.kind === "npm"
                  ? t("scan_settings.registry_scope_npm")
                  : t("scan_settings.registry_scope_go")
              }
              optionalLabel={form.kind === "npm" ? t("common.optional") : undefined}
              help={
                form.kind === "npm"
                  ? t("scan_settings.registry_scope_npm_help")
                  : t("scan_settings.registry_scope_go_help")
              }
              error={err("scope")}
            >
              <Input
                id="reg-scope"
                name="scope"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.scope}
                onChange={(e) => set("scope", e.target.value)}
                placeholder={form.kind === "npm" ? "@acme" : "git.acme.example/*"}
              />
            </Field>
            <Field
              id="reg-token"
              label={t("scan_settings.registry_token")}
              optionalLabel={t("common.optional")}
              help={
                registry?.token_hint
                  ? t("scan_settings.registry_token_stored", { hint: registry.token_hint })
                  : t("scan_settings.registry_token_help")
              }
              error={server.token}
            >
              {/* Write-only, never echoed; autocomplete off so a manager does not store it. */}
              <PasswordInput
                id="reg-token"
                name="registry-token"
                maxLength={4096}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                className="font-mono"
                value={form.token}
                onChange={(e) => set("token", e.target.value)}
                disabled={form.remove_token}
                showLabel={t("scan_settings.show_token")}
                hideLabel={t("scan_settings.hide_token")}
              />
            </Field>
            {registry?.token_hint ? (
              <label className="-mt-2 flex items-center gap-2 text-[0.8125rem] text-muted-foreground">
                <input
                  type="checkbox"
                  className="size-4 accent-[var(--primary)]"
                  checked={form.remove_token}
                  onChange={(e) => {
                    set("remove_token", e.target.checked);
                    if (e.target.checked) set("token", "");
                  }}
                />
                {t("scan_settings.registry_remove_token")}
              </label>
            ) : null}
            {cleared ? (
              <Alert tone="warn">{t("scan_settings.registry_token_cleared")}</Alert>
            ) : null}
            <Alert tone="warn">{t("scan_settings.registry_token_warning")}</Alert>
            <p className="text-xs text-subtle-foreground">{t("scan_settings.reauth_note")}</p>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={put.isPending} aria-busy={put.isPending}>
              {put.isPending ? <Spinner /> : null}
              {t("common.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Private package registries of a project (D9). Project admins only. */
export function RegistriesCard({ project }: { project: Project }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const list = useRpc("projects.registries.list", { project_id: project.id });
  const [dialog, setDialog] = useState<{ open: boolean; registry: ProjectRegistry | null }>({
    open: false,
    registry: null,
  });
  const [deleting, setDeleting] = useState<ProjectRegistry | null>(null);
  const remove = useRpcMutation("projects.registries.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects.registries.list"] });
      toast(t("scan_settings.registry_deleted"));
      setDeleting(null);
    },
  });
  const items = list.data ?? [];
  const full = items.length >= MAX_REGISTRIES;
  return (
    <Card>
      <CardHeader className="flex-wrap">
        <div className="min-w-0">
          <CardTitle>{t("scan_settings.registries_title")}</CardTitle>
          <CardDescription>{t("scan_settings.registries_text")}</CardDescription>
        </div>
        <Button
          size="sm"
          onClick={() => setDialog({ open: true, registry: null })}
          disabled={full}
          title={full ? t("scan_settings.registries_full", { max: MAX_REGISTRIES }) : undefined}
        >
          <PlusIcon /> {t("scan_settings.registry_add")}
        </Button>
      </CardHeader>
      {list.isPending ? (
        <div className="px-5 pb-5" aria-hidden="true">
          <Skeleton className="h-12" />
        </div>
      ) : list.isError ? (
        <ErrorState
          title={t("scan_settings.registries_load_error")}
          error={list.error}
          onRetry={() => void list.refetch()}
        />
      ) : items.length === 0 ? (
        <p className="flex items-center gap-2 px-5 pb-5 text-sm text-muted-foreground">
          <PackageIcon className="size-4" aria-hidden="true" />{" "}
          {t("scan_settings.registries_empty")}
        </p>
      ) : (
        <ul className="divide-y divide-border border-t border-border">
          {items.map((r) => (
            <li key={r.id} className="flex items-start gap-3 px-4 py-3 sm:px-5">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="outline">{t(`scan_settings.registry_${r.kind}`)}</Badge>
                  {r.scope ? (
                    <span className="font-mono text-xs text-muted-foreground">{r.scope}</span>
                  ) : (
                    <span className="text-xs text-subtle-foreground">
                      {t("scan_settings.registry_all_packages")}
                    </span>
                  )}
                </div>
                <p className="mt-1 truncate font-mono text-[0.8125rem]">{r.url}</p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  {r.token_hint
                    ? t("scan_settings.registry_token_hint", { hint: r.token_hint })
                    : t("scan_settings.registry_no_token")}
                </p>
              </div>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="-mr-1 sm:size-8"
                    aria-label={t("scan_settings.registry_actions", { url: r.url })}
                  >
                    <MoreHorizontalIcon />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem onSelect={() => setDialog({ open: true, registry: r })}>
                    <PencilIcon /> {t("scan_settings.edit")}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem destructive onSelect={() => setDeleting(r)}>
                    <Trash2Icon /> {t("common.delete")}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </li>
          ))}
        </ul>
      )}
      <RegistryDialog
        project={project}
        open={dialog.open}
        registry={dialog.registry}
        onClose={() => setDialog((d) => ({ ...d, open: false }))}
      />
      <ConfirmDialog
        destructive
        open={deleting !== null}
        onOpenChange={(o) => {
          if (o) return;
          remove.reset();
          setDeleting(null);
        }}
        title={t("scan_settings.registry_delete_title")}
        text={t("scan_settings.registry_delete_text", { url: deleting?.url ?? "" })}
        confirmLabel={t("common.delete")}
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      />
    </Card>
  );
}
