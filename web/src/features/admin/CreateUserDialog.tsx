import { useQueryClient } from "@tanstack/react-query";
import { ArrowRightIcon, CheckCircle2Icon, WandSparklesIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useNavigate } from "react-router";
import { useRpcMutation } from "@/api/queries";
import { type GlobalRole, LOCALES, type Locale, type User } from "@/api/types";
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
import { Input, NativeSelect } from "@/components/ui/input";
import { FormError } from "@/features/auth/shared";
import { useI18n } from "@/i18n";
import { fieldErrors } from "@/lib/errors";
import { generatePassword } from "./logic";
import { OneTimeSecret, Segmented } from "./shared";

interface Created {
  user: User;
  /** Kept in component state only while the dialog shows it; dropped on close. */
  password: string;
}

export function CreateUserDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
}) {
  const { t, locale: uiLocale } = useI18n();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [role, setRole] = useState<GlobalRole>("user");
  const [password, setPassword] = useState("");
  const [created, setCreated] = useState<Created | null>(null);
  // `gcTime: 0`: the mutation (whose variables hold the initial password) leaves the mutation
  // cache as soon as this dialog stops observing it.
  const create = useRpcMutation("users.create", {
    gcTime: 0,
    onSuccess: (user, vars) => {
      void qc.invalidateQueries({ queryKey: ["users.list"] });
      // No toast: the dialog itself confirms, and a toast would cover its buttons on phones.
      setCreated({ user, password: vars.initial_password });
    },
  });
  const fe = fieldErrors(t, create.error);

  const close = (o: boolean) => {
    if (!o) {
      create.reset();
      setCreated(null);
      setPassword("");
      setRole("user");
    }
    onOpenChange(o);
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const email = String(f.get("email") ?? "").trim();
    create.mutate({
      username: String(f.get("username") ?? "").trim(),
      display_name: String(f.get("display_name") ?? "").trim(),
      email: email || null,
      role,
      locale: (String(f.get("locale") ?? "en") as Locale) || "en",
      initial_password: password,
    });
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close")}>
        {created ? (
          <>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <CheckCircle2Icon className="size-5 text-state-ok" aria-hidden="true" />
                {t("admin.users.created_title")}
              </DialogTitle>
              <DialogDescription>
                {t("admin.users.created_text", { name: created.user.display_name })}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-3">
              <OneTimeSecret label={t("auth.username")} value={created.user.username} />
              <OneTimeSecret label={t("admin.users.initial_password")} value={created.password} />
              <Alert tone="warn">{t("admin.users.once_warning")}</Alert>
              {created.user.role === "admin" ? (
                <Alert tone="info">{t("admin.users.admin_enrol_hint")}</Alert>
              ) : null}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t("common.close")}
              </Button>
              <Button
                onClick={() => {
                  const id = created.user.id;
                  close(false);
                  navigate(`/admin/users/${id}`);
                }}
              >
                {t("admin.users.open_user")} <ArrowRightIcon />
              </Button>
            </DialogFooter>
          </>
        ) : (
          <form id="create-user-form" onSubmit={onSubmit} className="flex min-h-0 flex-col">
            <DialogHeader>
              <DialogTitle>{t("admin.users.create_title")}</DialogTitle>
              <DialogDescription>{t("admin.users.create_subtitle")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4">
              {create.error && Object.keys(fe).length === 0 ? (
                <FormError error={create.error} />
              ) : null}
              <div className="grid gap-4 sm:grid-cols-2">
                {/* autocomplete="off": this is the NEW user's name, not the admin's own login. */}
                <Field id="cu-username" label={t("auth.username")} error={fe.username}>
                  <Input
                    id="cu-username"
                    name="username"
                    required
                    maxLength={64}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                </Field>
                <Field id="cu-display-name" label={t("setup.display_name")} error={fe.display_name}>
                  <Input
                    id="cu-display-name"
                    name="display_name"
                    required
                    maxLength={200}
                    autoComplete="off"
                  />
                </Field>
              </div>
              <Field
                id="cu-email"
                label={t("setup.email")}
                optionalLabel={t("common.optional")}
                error={fe.email}
              >
                <Input
                  id="cu-email"
                  name="email"
                  type="email"
                  maxLength={254}
                  autoComplete="off"
                  inputMode="email"
                />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <p className="text-[0.8125rem] font-medium">{t("admin.users.role")}</p>
                  <Segmented
                    label={t("admin.users.role")}
                    value={role}
                    onChange={setRole}
                    options={[
                      { value: "user", label: t("role.user") },
                      { value: "admin", label: t("role.admin") },
                    ]}
                  />
                </div>
                <Field id="cu-locale" label={t("lang.label")}>
                  <NativeSelect id="cu-locale" name="locale" defaultValue={uiLocale}>
                    {LOCALES.map((l) => (
                      <option key={l} value={l}>
                        {t(`lang.${l}`)}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
              </div>
              {role === "admin" ? (
                <Alert tone="info">{t("admin.users.admin_create_hint")}</Alert>
              ) : null}
              <Field
                id="cu-password"
                label={t("admin.users.initial_password")}
                help={t("admin.users.initial_password_help")}
                error={fe.initial_password ?? fe.password}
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
                  autocomplete="off" (not "new-password"): this password is for someone else.
                  With "new-password" a password manager would offer to save it as the signed-in
                  administrator's own login for this site and overwrite their real credential.
                */}
                <PasswordInput
                  id="cu-password"
                  name="initial_password"
                  required
                  minLength={12}
                  maxLength={1024}
                  autoComplete="off"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  showLabel={t("common.show_password")}
                  hideLabel={t("common.hide_password")}
                  className="font-mono"
                  aria-describedby={describedBy(
                    "cu-password",
                    fe.initial_password ?? fe.password,
                    true,
                  )}
                  aria-invalid={Boolean(fe.initial_password ?? fe.password) || undefined}
                />
              </Field>
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={create.isPending} aria-busy={create.isPending}>
                {create.isPending ? <Spinner /> : null}
                {create.isPending ? t("common.saving") : t("admin.users.create_submit")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
