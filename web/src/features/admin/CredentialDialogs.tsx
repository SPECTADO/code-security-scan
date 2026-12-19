import { useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { GithubCredential, UpdateGithubCredentialRequest } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input, Textarea } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { dateInputToRfc3339, rfc3339ToDateInput } from "./logic";

function useCredentialRefresh() {
  const qc = useQueryClient();
  return (id?: string) => {
    void qc.invalidateQueries({ queryKey: ["github_credentials.list"] });
    if (id) void qc.invalidateQueries({ queryKey: ["github_credentials.get", { id }] });
  };
}

/** The write-only token field. Never prefilled, never shown again after saving. */
function TokenField({ id, error, label }: { id: string; error?: string; label: string }) {
  const { t } = useI18n();
  return (
    <Field id={id} label={label} help={t("admin.github.token_help")} error={error}>
      {/*
        type=password + autocomplete="off": a GitHub token is not a login for this site, so a
        password manager must neither offer to save it nor fill the admin's password into it.
      */}
      <PasswordInput
        id={id}
        name="token"
        required
        maxLength={1024}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        placeholder="github_pat_…"
        className="font-mono"
        showLabel={t("admin.github.show_token")}
        hideLabel={t("admin.github.hide_token")}
        aria-invalid={Boolean(error) || undefined}
        aria-describedby={describedBy(id, error, true)}
      />
    </Field>
  );
}

export function CreateCredentialDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useCredentialRefresh();
  // `gcTime: 0`: the token (mutation variables) leaves the cache when the dialog closes.
  const create = useRpcMutation("github_credentials.create", {
    gcTime: 0,
    onSuccess: (c) => {
      refresh();
      toast(t("admin.github.created", { name: c.name }));
      close(false);
    },
  });
  const fe = fieldErrors(t, create.error);
  const close = (o: boolean) => {
    if (!o) create.reset();
    onOpenChange(o);
  };
  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const description = String(f.get("description") ?? "").trim();
    create.mutate({
      name: String(f.get("name") ?? "").trim(),
      description: description || null,
      token: String(f.get("token") ?? "").trim(),
      expires_at: dateInputToRfc3339(String(f.get("expires_at") ?? "")),
    });
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        <form id="create-credential-form" onSubmit={onSubmit} className="flex min-h-0 flex-col">
          <DialogHeader>
            <DialogTitle>{t("admin.github.create_title")}</DialogTitle>
            <DialogDescription>{t("admin.github.create_subtitle")}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {create.error && Object.keys(fe).length === 0 ? (
              <FormError error={create.error} />
            ) : null}
            <Field id="gc-name" label={t("admin.github.name")} error={fe.name}>
              <Input
                id="gc-name"
                name="name"
                required
                maxLength={100}
                autoComplete="off"
                placeholder="acme-readonly"
              />
            </Field>
            <TokenField id="gc-token" label={t("admin.github.token")} error={fe.token} />
            <Field
              id="gc-expires"
              label={t("admin.github.expires")}
              optionalLabel={t("common.optional")}
              help={t("admin.github.expires_help")}
              error={fe.expires_at}
            >
              <Input id="gc-expires" name="expires_at" type="date" autoComplete="off" />
            </Field>
            <Field
              id="gc-description"
              label={t("admin.github.description")}
              optionalLabel={t("common.optional")}
              error={fe.description}
            >
              <Textarea id="gc-description" name="description" rows={2} maxLength={1000} />
            </Field>
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => close(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={create.isPending} aria-busy={create.isPending}>
              {create.isPending ? <Spinner /> : null}
              {t("admin.github.create_submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Rename, describe, change the expiry (no step-up needed: no token is sent). */
export function EditCredentialDialog({
  credential,
  onClose,
}: {
  credential: GithubCredential | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useCredentialRefresh();
  const update = useRpcMutation("github_credentials.update", {
    onSuccess: (c) => {
      refresh(c.id);
      toast(t("admin.github.saved", { name: c.name }));
      close();
    },
  });
  const fe = fieldErrors(t, update.error);
  const close = () => {
    update.reset();
    onClose();
  };
  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!credential) return;
    const f = new FormData(e.currentTarget);
    const patch: UpdateGithubCredentialRequest = {};
    const name = String(f.get("name") ?? "").trim();
    const description = String(f.get("description") ?? "").trim();
    const expires = String(f.get("expires_at") ?? "");
    if (name !== credential.name) patch.name = name;
    if (description !== credential.description) patch.description = description;
    if (expires !== rfc3339ToDateInput(credential.expires_at))
      patch.expires_at = dateInputToRfc3339(expires);
    if (Object.keys(patch).length === 0) return close();
    update.mutate({ id: credential.id, patch });
  };
  return (
    <Dialog open={!!credential} onOpenChange={(o) => (o ? undefined : close())}>
      <DialogContent closeLabel={t("common.close")}>
        {credential ? (
          <form
            id="edit-credential-form"
            key={credential.id}
            onSubmit={onSubmit}
            className="flex min-h-0 flex-col"
          >
            <DialogHeader>
              <DialogTitle>{t("admin.github.edit_title", { name: credential.name })}</DialogTitle>
              <DialogDescription>{t("admin.github.edit_subtitle")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4">
              {update.error && Object.keys(fe).length === 0 ? (
                <FormError error={update.error} />
              ) : null}
              <Field id="ge-name" label={t("admin.github.name")} error={fe.name}>
                <Input
                  id="ge-name"
                  name="name"
                  required
                  maxLength={100}
                  autoComplete="off"
                  defaultValue={credential.name}
                />
              </Field>
              <Field
                id="ge-expires"
                label={t("admin.github.expires")}
                optionalLabel={t("common.optional")}
                help={t("admin.github.expires_help")}
                error={fe.expires_at}
              >
                <Input
                  id="ge-expires"
                  name="expires_at"
                  type="date"
                  autoComplete="off"
                  defaultValue={rfc3339ToDateInput(credential.expires_at)}
                />
              </Field>
              <Field
                id="ge-description"
                label={t("admin.github.description")}
                optionalLabel={t("common.optional")}
                error={fe.description}
              >
                <Textarea
                  id="ge-description"
                  name="description"
                  rows={2}
                  maxLength={1000}
                  defaultValue={credential.description}
                />
              </Field>
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={close}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={update.isPending} aria-busy={update.isPending}>
                {update.isPending ? t("common.saving") : t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

/** Replace the token (`github_credentials.update` with `token`: step-up required). */
export function ReplaceTokenDialog({
  credential,
  onClose,
}: {
  credential: GithubCredential | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const refresh = useCredentialRefresh();
  const [touchedExpiry, setTouchedExpiry] = useState(false);
  // `gcTime: 0`: the token (mutation variables) leaves the cache when the dialog closes.
  const update = useRpcMutation("github_credentials.update", {
    gcTime: 0,
    onSuccess: (c) => {
      refresh(c.id);
      toast(t("admin.github.token_replaced", { name: c.name }));
      close();
    },
  });
  const fe = fieldErrors(t, update.error);
  const close = () => {
    update.reset();
    setTouchedExpiry(false);
    onClose();
  };
  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!credential) return;
    const f = new FormData(e.currentTarget);
    const patch: UpdateGithubCredentialRequest = { token: String(f.get("token") ?? "").trim() };
    if (touchedExpiry) patch.expires_at = dateInputToRfc3339(String(f.get("expires_at") ?? ""));
    update.mutate({ id: credential.id, patch });
  };
  return (
    <Dialog open={!!credential} onOpenChange={(o) => (o ? undefined : close())}>
      <DialogContent closeLabel={t("common.close")}>
        {credential ? (
          <form
            id="replace-token-form"
            key={credential.id}
            onSubmit={onSubmit}
            className="flex min-h-0 flex-col"
          >
            <DialogHeader>
              <DialogTitle>
                {t("admin.github.replace_title", { name: credential.name })}
              </DialogTitle>
              <DialogDescription>{t("admin.github.replace_subtitle")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4">
              {update.error && Object.keys(fe).length === 0 ? (
                <FormError error={update.error} />
              ) : null}
              <p className="text-[0.8125rem] text-muted-foreground">
                {t("admin.github.current_token", { hint: credential.token_hint })}
              </p>
              <TokenField id="gr-token" label={t("admin.github.new_token")} error={fe.token} />
              <Field
                id="gr-expires"
                label={t("admin.github.expires")}
                optionalLabel={t("common.optional")}
                help={t("admin.github.expires_help")}
                error={fe.expires_at}
              >
                <Input
                  id="gr-expires"
                  name="expires_at"
                  type="date"
                  autoComplete="off"
                  defaultValue={rfc3339ToDateInput(credential.expires_at)}
                  onChange={() => setTouchedExpiry(true)}
                />
              </Field>
              {credential.project_count > 0 ? (
                <Alert tone="info">
                  {t("admin.github.replace_projects", { count: credential.project_count })}
                </Alert>
              ) : null}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={close}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={update.isPending} aria-busy={update.isPending}>
                {update.isPending ? <Spinner /> : null}
                {t("admin.github.replace")}
              </Button>
            </DialogFooter>
          </form>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
