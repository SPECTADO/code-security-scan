import { KeyRoundIcon } from "lucide-react";
import { type FormEvent, useRef, useState } from "react";
import { isApiError } from "@/api/errors";
import { useRpcMutation } from "@/api/queries";
import { rest } from "@/api/rest";
import { type CurrentUser, LOCALES, type Locale } from "@/api/types";
import { useMe, useSession } from "@/app/session";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input, NativeSelect } from "@/components/ui/input";
import { FormError, SubmitButton, useAsyncAction } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { type ProfileForm, profilePatch } from "./logic";
import { SettingsSection } from "./parts";

function ProfileCard({ user }: { user: CurrentUser }) {
  const { t } = useI18n();
  const toast = useToast();
  const { setMe } = useSession();
  const initial: ProfileForm = { display_name: user.display_name, locale: user.locale };
  const [form, setForm] = useState<ProfileForm>(initial);
  const patch = profilePatch(user, form);
  const dirty = Object.keys(patch).length > 0;
  const update = useRpcMutation("me.update", {
    onSuccess: (me) => {
      setMe(me);
      toast(t("account.profile_saved"));
    },
  });
  const fe = fieldErrors(t, update.error);
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (dirty) update.mutate(patch);
  };
  return (
    <Card>
      <form id="account-profile-form" name="account-profile" onSubmit={onSubmit}>
        <div className="px-5 pt-6 sm:px-6">
          {update.error && Object.keys(fe).length === 0 ? (
            <div className="mb-4">
              <FormError error={update.error} />
            </div>
          ) : null}
          <div className="divide-y divide-border">
            <SettingsSection title={t("account.profile")} hint={t("account.profile_hint")}>
              <Field id="p-display-name" label={t("account.display_name")} error={fe.display_name}>
                <Input
                  id="p-display-name"
                  name="display_name"
                  value={form.display_name}
                  onChange={(e) => setForm((f) => ({ ...f, display_name: e.target.value }))}
                  required
                  maxLength={128}
                  autoComplete="name"
                  aria-invalid={!!fe.display_name || undefined}
                />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field id="p-username" label={t("auth.username")} help={t("account.username_help")}>
                  <Input
                    id="p-username"
                    name="p-username"
                    value={user.username}
                    readOnly
                    autoComplete="off"
                    aria-describedby="p-username-help"
                  />
                </Field>
                <Field id="p-email" label={t("setup.email")} help={t("account.email_help")}>
                  <Input
                    id="p-email"
                    name="p-email"
                    value={user.email ?? t("common.not_set")}
                    readOnly
                    autoComplete="off"
                    aria-describedby="p-email-help"
                  />
                </Field>
              </div>
            </SettingsSection>
            <SettingsSection title={t("account.preferences")} hint={t("account.preferences_hint")}>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field id="p-locale" label={t("lang.label")} help={t("account.locale_help")}>
                  <NativeSelect
                    id="p-locale"
                    name="locale"
                    value={form.locale}
                    onChange={(e) => setForm((f) => ({ ...f, locale: e.target.value as Locale }))}
                    aria-describedby="p-locale-help"
                  >
                    {LOCALES.map((l) => (
                      <option key={l} value={l} lang={l}>
                        {t(`lang.${l}`)}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
              </div>
              <dl className="grid gap-x-6 gap-y-3 rounded-lg border border-border bg-muted/30 px-4 py-3 text-[0.8125rem] sm:grid-cols-2">
                <div className="flex items-center justify-between gap-3 sm:block">
                  <dt className="text-muted-foreground">{t("account.role")}</dt>
                  <dd className="sm:mt-1">
                    <Badge tone={user.role === "admin" ? "accent" : "neutral"}>
                      {t(`role.${user.role}`)}
                    </Badge>
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3 sm:block">
                  <dt className="text-muted-foreground">{t("account.auth_source")}</dt>
                  <dd className="font-medium sm:mt-1">
                    {t(`account.auth_source_${user.auth_source}`)}
                  </dd>
                </div>
              </dl>
            </SettingsSection>
          </div>
        </div>
        <div className="flex items-center justify-end gap-2 rounded-b-xl border-t border-border bg-muted/40 px-5 py-3 sm:px-6">
          <Button
            variant="ghost"
            disabled={!dirty || update.isPending}
            onClick={() => {
              setForm(initial);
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
    </Card>
  );
}

/**
 * Change of the own password over REST (`POST /me/password`, ws-protocol.md § 1). The current
 * password is the proof, so no step-up is needed; the cookie rotates and every other session of
 * the user is revoked. The username is part of the form so a password manager updates the right
 * entry; nothing typed here is kept outside the inputs.
 */
function PasswordCard({ user }: { user: CurrentUser }) {
  const { t } = useI18n();
  const toast = useToast();
  const { applyLogin } = useSession();
  const { busy, error, run } = useAsyncAction();
  const [mismatch, setMismatch] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const fe = fieldErrors(t, error);
  const currentError =
    isApiError(error) && error.code === "invalid_credentials"
      ? t("account.password_current_wrong")
      : fe.current_password;
  const newError = mismatch ? t("setup.passwords_differ") : (fe.new_password ?? fe.password);
  const generalError =
    error && !currentError && !newError && Object.keys(fe).length === 0 ? error : null;

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const current_password = String(form.get("current-password") ?? "");
    const new_password = String(form.get("new-password") ?? "");
    if (new_password !== String(form.get("new-password-confirm") ?? "")) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    void run(async () => {
      // Same handling as the forced change: the response carries the (rotated) session state.
      const res = await rest.changePassword({ current_password, new_password });
      await applyLogin(res);
      formRef.current?.reset();
      toast(t("password.changed"));
    });
  };

  return (
    <Card>
      <div className="px-5 py-6 sm:px-6">
        <SettingsSection title={t("account.password")} hint={t("account.password_hint")}>
          <form
            ref={formRef}
            id="account-password-form"
            name="account-password"
            method="post"
            onSubmit={onSubmit}
            className="flex max-w-md flex-col gap-4"
          >
            <FormError error={generalError} />
            <Field id="pw-username" label={t("auth.username")}>
              <Input
                id="pw-username"
                name="username"
                type="text"
                autoComplete="username"
                value={user.username}
                readOnly
              />
            </Field>
            <Field id="current-password" label={t("password.current")} error={currentError}>
              <PasswordInput
                id="current-password"
                name="current-password"
                autoComplete="current-password"
                required
                aria-invalid={!!currentError || undefined}
                aria-describedby={describedBy("current-password", currentError)}
                showLabel={t("common.show_password")}
                hideLabel={t("common.hide_password")}
              />
            </Field>
            <Field
              id="new-password"
              label={t("password.new")}
              help={t("setup.password_help")}
              error={newError}
            >
              <PasswordInput
                id="new-password"
                name="new-password"
                autoComplete="new-password"
                required
                minLength={12}
                aria-invalid={!!newError || undefined}
                aria-describedby={describedBy("new-password", newError, true)}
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
            <SubmitButton busy={busy} busyLabel={t("common.saving")} className="w-full sm:w-auto">
              {t("password.submit")}
            </SubmitButton>
          </form>
        </SettingsSection>
      </div>
    </Card>
  );
}

function NoLocalPassword() {
  const { t } = useI18n();
  return (
    <Card>
      <div className="px-5 py-6 sm:px-6">
        <SettingsSection title={t("account.password")} hint={t("account.password_hint")}>
          <Alert tone="info">
            <span className="inline-flex items-center gap-1.5">
              <KeyRoundIcon className="size-3.5" aria-hidden="true" />
              {t("account.password_external")}
            </span>
          </Alert>
        </SettingsSection>
      </div>
    </Card>
  );
}

export function ProfileTab() {
  const { user } = useMe();
  return (
    <div className="flex flex-col gap-6">
      {/* Re-mount on a server-side change (me.updated from another tab) to show fresh values. */}
      <ProfileCard key={`${user.display_name}|${user.locale}`} user={user} />
      {user.auth_source === "local" ? <PasswordCard user={user} /> : <NoLocalPassword />}
    </div>
  );
}
