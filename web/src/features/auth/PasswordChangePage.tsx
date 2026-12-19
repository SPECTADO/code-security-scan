import { type FormEvent, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import { routeForState, takeNext, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { Button } from "@/components/ui/button";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { FormError, SubmitButton, useAsyncAction } from "./shared";

/**
 * Forced password change (`pending_password_change`). The username is rendered (read-only) in the
 * same form so password managers save the new password for the right account.
 */
export function PasswordChangePage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { me, applyLogin, signOut } = useSession();
  const { busy, error, run } = useAsyncAction();
  const [mismatch, setMismatch] = useState(false);
  const fe = fieldErrors(t, error);
  const newPasswordError = mismatch
    ? t("setup.passwords_differ")
    : (fe.new_password ?? fe.password);

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const current_password = String(form.get("current-password") ?? "");
    const new_password = String(form.get("new-password") ?? "");
    const confirm = String(form.get("new-password-confirm") ?? "");
    if (new_password !== confirm) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    void run(async () => {
      const res = await rest.changePassword({ current_password, new_password });
      await applyLogin(res);
      navigate(routeForState(true, res.status) ?? takeNext());
    });
  };

  return (
    <AuthLayout
      title={t("password.title")}
      subtitle={t("password.subtitle")}
      footer={
        <Button
          variant="link"
          className="text-muted-foreground"
          onClick={() => void signOut().then(() => navigate("/sign-in", { replace: true }))}
        >
          {t("auth.cancel_sign_in")}
        </Button>
      }
    >
      <form
        id="password-change-form"
        name="password-change"
        method="post"
        onSubmit={onSubmit}
        className="flex flex-col gap-4"
      >
        <FormError error={error} />
        <Field id="username" label={t("auth.username")}>
          <Input
            id="username"
            name="username"
            type="text"
            autoComplete="username"
            value={me?.user.username ?? ""}
            readOnly
          />
        </Field>
        <Field id="current-password" label={t("password.current")} error={fe.current_password}>
          <PasswordInput
            id="current-password"
            name="current-password"
            autoComplete="current-password"
            required
            autoFocus
            showLabel={t("common.show_password")}
            hideLabel={t("common.hide_password")}
          />
        </Field>
        <Field
          id="new-password"
          label={t("password.new")}
          help={t("setup.password_help")}
          error={newPasswordError}
        >
          <PasswordInput
            id="new-password"
            name="new-password"
            autoComplete="new-password"
            required
            minLength={12}
            aria-invalid={!!newPasswordError || undefined}
            aria-describedby={describedBy("new-password", newPasswordError, true)}
            showLabel={t("common.show_password")}
            hideLabel={t("common.hide_password")}
          />
        </Field>
        <Field id="new-password-confirm" label={t("password.confirm")}>
          <PasswordInput
            id="new-password-confirm"
            name="new-password-confirm"
            autoComplete="new-password"
            required
            aria-invalid={mismatch || undefined}
            showLabel={t("common.show_password")}
            hideLabel={t("common.hide_password")}
          />
        </Field>
        <SubmitButton busy={busy} busyLabel={t("common.saving")} className="mt-1 w-full">
          {t("password.submit")}
        </SubmitButton>
      </form>
    </AuthLayout>
  );
}
