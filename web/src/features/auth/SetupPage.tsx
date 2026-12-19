import { TerminalSquareIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import { routeForState, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { FormError, SubmitButton, useAsyncAction } from "./shared";

function StepDots({ current, total, label }: { current: number; total: number; label: string }) {
  return (
    <div className="mb-4 flex items-center gap-3 px-1">
      <div className="flex gap-1.5" aria-hidden="true">
        {Array.from({ length: total }, (_, i) => (
          <span
            // biome-ignore lint/suspicious/noArrayIndexKey: static, never-reordered decoration
            key={i}
            className={
              i < current
                ? "h-1 w-8 rounded-full bg-primary"
                : "h-1 w-8 rounded-full bg-border-strong"
            }
          />
        ))}
      </div>
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
    </div>
  );
}

/**
 * First-run setup: creates the main administrator with the one-time setup token.
 * The setup token is a plain text field (not a password); username, new password and its
 * confirmation are in the same form so a password manager saves the new account.
 */
export function SetupPage() {
  const { t, locale } = useI18n();
  const navigate = useNavigate();
  const { applyLogin, markInitialized } = useSession();
  const { busy, error, run } = useAsyncAction();
  const [mismatch, setMismatch] = useState(false);
  const fe = fieldErrors(t, error);
  const tokenError = fe.setup_token;
  const passwordError = mismatch ? t("setup.passwords_differ") : fe.password;

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const password = String(form.get("new-password") ?? "");
    if (password !== String(form.get("new-password-confirm") ?? "")) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    const email = String(form.get("email") ?? "").trim();
    void run(async () => {
      const res = await rest.setup({
        setup_token: String(form.get("setup-token") ?? "").trim(),
        username: String(form.get("username") ?? "").trim(),
        display_name: String(form.get("display-name") ?? "").trim(),
        email: email || null,
        password,
        locale,
      });
      markInitialized();
      await applyLogin(res);
      navigate(routeForState(true, res.status) ?? "/projects");
    });
  };

  return (
    <AuthLayout
      wide
      title={t("setup.title")}
      subtitle={t("setup.subtitle")}
      aside={<StepDots current={1} total={2} label={t("setup.step", { current: 1, total: 2 })} />}
    >
      <form
        id="setup-form"
        name="setup"
        method="post"
        onSubmit={onSubmit}
        className="flex flex-col gap-4"
      >
        <FormError error={error} />
        <Field
          id="setup-token"
          label={t("setup.token")}
          error={tokenError}
          help={
            <span className="inline-flex items-center gap-1.5">
              <TerminalSquareIcon className="size-3.5 shrink-0" aria-hidden="true" />
              {t("setup.token_help")}
            </span>
          }
        >
          <Input
            id="setup-token"
            name="setup-token"
            type="text"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            data-1p-ignore=""
            data-lpignore="true"
            required
            autoFocus
            aria-invalid={!!tokenError || undefined}
            aria-describedby={describedBy("setup-token", tokenError, true)}
            className="font-mono"
          />
        </Field>

        <div className="my-1 h-px bg-border" />

        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="username" label={t("auth.username")} error={fe.username}>
            <Input
              id="username"
              name="username"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              required
              aria-invalid={!!fe.username || undefined}
              aria-describedby={describedBy("username", fe.username)}
            />
          </Field>
          <Field id="display-name" label={t("setup.display_name")} error={fe.display_name}>
            <Input
              id="display-name"
              name="display-name"
              type="text"
              autoComplete="name"
              required
              aria-invalid={!!fe.display_name || undefined}
            />
          </Field>
        </div>
        <Field
          id="email"
          label={t("setup.email")}
          optionalLabel={t("common.optional")}
          error={fe.email}
        >
          <Input
            id="email"
            name="email"
            type="email"
            autoComplete="email"
            inputMode="email"
            aria-invalid={!!fe.email || undefined}
          />
        </Field>
        <Field
          id="new-password"
          label={t("auth.password")}
          help={t("setup.password_help")}
          error={passwordError}
        >
          <PasswordInput
            id="new-password"
            name="new-password"
            autoComplete="new-password"
            required
            minLength={12}
            aria-invalid={!!passwordError || undefined}
            aria-describedby={describedBy("new-password", passwordError, true)}
            showLabel={t("common.show_password")}
            hideLabel={t("common.hide_password")}
          />
        </Field>
        <Field id="new-password-confirm" label={t("setup.password_confirm")}>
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
        <SubmitButton busy={busy} busyLabel={t("setup.submitting")} className="mt-1 w-full">
          {t("setup.submit")}
        </SubmitButton>
      </form>
    </AuthLayout>
  );
}
