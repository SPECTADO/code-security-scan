import { useQueryClient } from "@tanstack/react-query";
import { CheckCircle2Icon, WandSparklesIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useRpcMutation } from "@/api/queries";
import type { User } from "@/api/types";
import { Spinner } from "@/components/feedback/Spinner";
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
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { generatePassword } from "./logic";
import { OneTimeSecret } from "./shared";

/** `users.reset_password` (admin+reauth). Shows the new password once after the API confirms. */
export function ResetPasswordDialog({
  user,
  open,
  onOpenChange,
}: {
  user: User;
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const [password, setPassword] = useState("");
  const [done, setDone] = useState<string | null>(null);
  // `gcTime: 0` keeps the password (mutation variables) out of the cache once the dialog closes.
  const reset = useRpcMutation("users.reset_password", {
    gcTime: 0,
    onSuccess: (_r, vars) => {
      void qc.invalidateQueries({ queryKey: ["users.get", { id: user.id }] });
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      setDone(vars.new_password);
    },
  });
  const fe = fieldErrors(t, reset.error);
  const pwError = fe.new_password ?? fe.password;

  const close = (o: boolean) => {
    if (!o) {
      reset.reset();
      setPassword("");
      setDone(null);
    }
    onOpenChange(o);
  };

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    reset.mutate({ id: user.id, new_password: password });
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        {done ? (
          <>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <CheckCircle2Icon className="size-5 text-state-ok" aria-hidden="true" />
                {t("admin.user.reset_password_done")}
              </DialogTitle>
              <DialogDescription>
                {t("admin.user.reset_password_done_text", { name: user.display_name })}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-3">
              <OneTimeSecret label={t("auth.username")} value={user.username} />
              <OneTimeSecret label={t("admin.user.new_password")} value={done} />
              <Alert tone="warn">{t("admin.users.once_warning")}</Alert>
            </DialogBody>
            <DialogFooter>
              <Button onClick={() => close(false)}>{t("common.close")}</Button>
            </DialogFooter>
          </>
        ) : (
          <form id="reset-password-form" onSubmit={onSubmit} className="flex min-h-0 flex-col">
            <DialogHeader>
              <DialogTitle>
                {t("admin.user.reset_password_title", { name: user.display_name })}
              </DialogTitle>
              <DialogDescription>{t("admin.user.reset_password_text")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4">
              {reset.error && !pwError ? <FormError error={reset.error} /> : null}
              <Field
                id="rp-password"
                label={t("admin.user.new_password")}
                help={t("admin.users.initial_password_help")}
                error={pwError}
                trailing={
                  <button
                    type="button"
                    onClick={() => setPassword(generatePassword())}
                    className="inline-flex h-7 items-center gap-1 rounded-md px-1.5 text-[0.8125rem] font-medium text-link hover:bg-accent"
                  >
                    <WandSparklesIcon className="size-3.5" aria-hidden="true" />
                    {t("admin.generate")}
                  </button>
                }
              >
                {/*
                  autocomplete="off" (not "new-password"): the password belongs to another user.
                  "new-password" would make a password manager offer to store it as the signed-in
                  administrator's own login for this site, overwriting their saved credential.
                */}
                <PasswordInput
                  id="rp-password"
                  name="new_password"
                  required
                  minLength={12}
                  maxLength={1024}
                  autoComplete="off"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  showLabel={t("common.show_password")}
                  hideLabel={t("common.hide_password")}
                  className="font-mono"
                  aria-invalid={Boolean(pwError) || undefined}
                  aria-describedby={describedBy("rp-password", pwError, true)}
                />
              </Field>
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={reset.isPending} aria-busy={reset.isPending}>
                {reset.isPending ? <Spinner /> : null}
                {t("admin.user.reset_password")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
