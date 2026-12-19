import { useQueryClient } from "@tanstack/react-query";
import {
  CloudIcon,
  FingerprintIcon,
  KeyRoundIcon,
  PencilIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";
import { type FormEvent, useState } from "react";
import { getWsClient } from "@/api/connection";
import { useRpc, useRpcMutation } from "@/api/queries";
import type { CurrentUser, Passkey } from "@/api/types";
import { createCredential, PasskeyCancelled } from "@/api/webauthn";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { EmptyState } from "@/components/feedback/EmptyState";
import { ErrorState } from "@/components/feedback/ErrorState";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { FormError, useAsyncAction } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { useDeviceLabel, useRefreshMe } from "./hooks";
import { describeUserAgent, passkeySupport } from "./logic";
import { Row, RowIcon, RowsSkeleton, SecurityCard } from "./parts";

const LIST_KEY = ["me.passkeys.list"] as const;

/** Marker for a cancelled browser prompt (shown as a note, not as an error). */
class PasskeyPromptCancelled extends Error {}

/** Name form shared by "add" and "rename". */
function NameDialog({
  open,
  onOpenChange,
  title,
  text,
  initial,
  submitLabel,
  busy,
  error,
  note,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: string;
  text: string;
  initial: string;
  submitLabel: string;
  busy: boolean;
  error: unknown;
  note?: string;
  onSubmit: (name: string) => void;
}) {
  const { t } = useI18n();
  const fe = fieldErrors(t, error);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    onSubmit(String(new FormData(e.currentTarget).get("passkey-name") ?? "").trim());
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close")}>
        <form onSubmit={submit} className="flex min-h-0 flex-col" name="passkey-name-form">
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{text}</DialogDescription>
          </DialogHeader>
          <DialogBody className="flex flex-col gap-4">
            {error && !fe.name ? <FormError error={error} /> : null}
            <Field
              id="passkey-name"
              label={t("account.passkey_name")}
              help={t("account.passkey_name_help")}
              error={fe.name}
            >
              <Input
                id="passkey-name"
                name="passkey-name"
                defaultValue={initial}
                required
                maxLength={64}
                autoComplete="off"
                autoFocus
                aria-invalid={!!fe.name || undefined}
              />
            </Field>
            {note ? <p className="text-[0.8125rem] text-muted-foreground">{note}</p> : null}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={busy} aria-busy={busy}>
              {submitLabel}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function AddPasskeyDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const refreshMe = useRefreshMe();
  const deviceLabel = useDeviceLabel();
  const { busy, error, setError, run } = useAsyncAction();
  const suggestion =
    deviceLabel(describeUserAgent(typeof navigator === "undefined" ? null : navigator.userAgent)) ??
    "";
  const close = (o: boolean) => {
    if (!o) setError(null);
    onOpenChange(o);
  };
  const add = (name: string) =>
    void run(async () => {
      const ws = getWsClient();
      // Step-up is checked at start; the WS client opens the re-auth dialog when it is needed.
      const ch = await ws.rpc("me.passkeys.register_start", { name });
      let credential: unknown;
      try {
        credential = await createCredential(ch.options);
      } catch (e) {
        if (e instanceof PasskeyCancelled) {
          setError(new PasskeyPromptCancelled());
          return;
        }
        throw e;
      }
      const pk = await ws.rpc("me.passkeys.register_finish", {
        challenge_id: ch.challenge_id,
        credential,
      });
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      void refreshMe();
      toast(t("account.passkey_added", { name: pk.name }));
      close(false);
    });
  return (
    <NameDialog
      open={open}
      onOpenChange={close}
      title={t("account.passkey_add_title")}
      text={t("account.passkey_add_text")}
      initial={suggestion}
      submitLabel={busy ? t("account.passkey_waiting") : t("common.continue")}
      busy={busy}
      error={error instanceof PasskeyPromptCancelled ? null : error}
      note={error instanceof PasskeyPromptCancelled ? t("passkey.cancelled") : undefined}
      onSubmit={add}
    />
  );
}

function PasskeyRow({
  pk,
  onRename,
  onDelete,
}: {
  pk: Passkey;
  onRename: () => void;
  onDelete: () => void;
}) {
  const { t, formatDate, formatRelative, formatDateTime } = useI18n();
  return (
    <Row
      lead={<RowIcon icon={FingerprintIcon} />}
      title={
        <>
          <span className="min-w-0 truncate">{pk.name}</span>
          {pk.backed_up ? (
            <Badge tone="neutral">
              <CloudIcon aria-hidden="true" /> {t("account.passkey_synced")}
            </Badge>
          ) : null}
        </>
      }
      meta={
        <>
          {t("account.passkey_added_on", { date: formatDate(pk.created_at) })}
          {" · "}
          {pk.last_used_at ? (
            <time dateTime={pk.last_used_at} title={formatDateTime(pk.last_used_at)}>
              {t("account.passkey_used", { when: formatRelative(pk.last_used_at) })}
            </time>
          ) : (
            t("account.passkey_never_used")
          )}
        </>
      }
      actions={
        <>
          <Button
            variant="ghost"
            size="icon-sm"
            className="size-10 sm:size-8"
            aria-label={`${t("account.passkey_rename")}: ${pk.name}`}
            onClick={onRename}
          >
            <PencilIcon />
          </Button>
          <Button
            variant="ghost"
            size="icon-sm"
            className="size-10 hover:text-destructive sm:size-8"
            aria-label={`${t("common.delete")}: ${pk.name}`}
            onClick={onDelete}
          >
            <Trash2Icon />
          </Button>
        </>
      }
    />
  );
}

export function PasskeysCard({ user }: { user: CurrentUser }) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const refreshMe = useRefreshMe();
  const support = passkeySupport();
  const list = useRpc("me.passkeys.list");
  const [adding, setAdding] = useState(false);
  const [renaming, setRenaming] = useState<Passkey | null>(null);
  const [deleting, setDeleting] = useState<Passkey | null>(null);

  const rename = useRpcMutation("me.passkeys.rename", {
    onSuccess: (pk) => {
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      toast(t("account.passkey_renamed", { name: pk.name }));
      setRenaming(null);
    },
  });
  const remove = useRpcMutation("me.passkeys.delete", {
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: LIST_KEY });
      void refreshMe();
      toast(t("account.passkey_deleted", { name: deleting?.name ?? "" }));
      setDeleting(null);
    },
  });

  const addButton = (
    <Button
      variant="secondary"
      onClick={() => setAdding(true)}
      disabled={support !== "ok"}
      className="w-full sm:w-auto"
    >
      <PlusIcon /> {t("account.passkey_add")}
    </Button>
  );

  return (
    <SecurityCard
      id="sec-passkeys"
      icon={KeyRoundIcon}
      title={t("account.passkeys_title")}
      badge={
        list.data && list.data.length > 0 ? <Badge tone="neutral">{list.data.length}</Badge> : null
      }
      hint={user.role === "admin" ? t("account.passkeys_hint_admin") : t("account.passkeys_hint")}
      actions={addButton}
    >
      {support !== "ok" ? (
        <div className="border-b border-border px-4 py-3 sm:px-5">
          <Alert tone="info">
            {support === "insecure"
              ? t("account.passkeys_insecure")
              : t("account.passkeys_unsupported")}
          </Alert>
        </div>
      ) : null}
      {list.isPending ? (
        <RowsSkeleton rows={1} />
      ) : list.isError ? (
        <ErrorState
          title={t("account.passkeys_load_error")}
          error={list.error}
          onRetry={() => void list.refetch()}
          className="py-8"
        />
      ) : list.data.length === 0 ? (
        <EmptyState
          icon={FingerprintIcon}
          title={t("account.passkeys_empty_title")}
          text={t("account.passkeys_empty_text")}
          className="py-8"
        />
      ) : (
        <ul className="divide-y divide-border" aria-label={t("account.passkeys_title")}>
          {list.data.map((pk) => (
            <PasskeyRow
              key={pk.id}
              pk={pk}
              onRename={() => setRenaming(pk)}
              onDelete={() => setDeleting(pk)}
            />
          ))}
        </ul>
      )}

      {support === "ok" ? <AddPasskeyDialog open={adding} onOpenChange={setAdding} /> : null}
      <NameDialog
        key={renaming?.id ?? "none"}
        open={!!renaming}
        onOpenChange={(o) => {
          if (!o) {
            rename.reset();
            setRenaming(null);
          }
        }}
        title={t("account.passkey_rename_title")}
        text={t("account.passkey_rename_text")}
        initial={renaming?.name ?? ""}
        submitLabel={t("common.save")}
        busy={rename.isPending}
        error={rename.error}
        onSubmit={(name) => renaming && rename.mutate({ id: renaming.id, name })}
      />
      <ConfirmDialog
        open={!!deleting}
        onOpenChange={(o) => {
          if (!o) {
            remove.reset();
            setDeleting(null);
          }
        }}
        title={t("account.passkey_delete_title", { name: deleting?.name ?? "" })}
        text={t("account.passkey_delete_text")}
        confirmLabel={t("common.delete")}
        destructive
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => deleting && remove.mutate({ id: deleting.id })}
      />
    </SecurityCard>
  );
}
