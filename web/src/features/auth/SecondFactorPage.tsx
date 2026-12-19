import { FingerprintIcon, KeyRoundIcon, type LucideIcon, SmartphoneIcon } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import type { LoginResponse, MeResponse, SecondFactorMethod } from "@/api/types";
import { getAssertion, PasskeyCancelled, passkeysAvailable } from "@/api/webauthn";
import { routeForState, takeNext, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { FormError, SubmitButton, useAsyncAction } from "./shared";

/** Methods offered for a pending second factor; mirrors stage1.md § Login when not given by the server. */
export function secondFactorMethodsFor(me: MeResponse): SecondFactorMethod[] {
  const u = me.user;
  const out: SecondFactorMethod[] = [];
  if (u.totp_enabled) out.push("totp");
  if (u.totp_enabled && u.recovery_codes_remaining > 0) out.push("recovery_code");
  if (u.role !== "admin" && u.passkey_count > 0) out.push("passkey");
  return out;
}

const META: Record<SecondFactorMethod, { label: MessageKey; icon: LucideIcon }> = {
  totp: { label: "auth.use_totp", icon: SmartphoneIcon },
  recovery_code: { label: "auth.use_recovery_code", icon: KeyRoundIcon },
  passkey: { label: "auth.use_passkey", icon: FingerprintIcon },
};

export function SecondFactorPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { me, secondFactorMethods, applyLogin, signOut } = useSession();
  const methods = (secondFactorMethods ?? (me ? secondFactorMethodsFor(me) : [])).filter(
    (m) => m !== "passkey" || passkeysAvailable(),
  );
  const [method, setMethod] = useState<SecondFactorMethod>(methods[0] ?? "totp");
  const { busy, error, setError, run } = useAsyncAction();

  const finish = async (res: LoginResponse) => {
    await applyLogin(res);
    navigate(routeForState(true, res.status) ?? takeNext());
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    void run(async () => {
      if (method === "totp") {
        await finish(await rest.loginTotp({ code: String(form.get("totp") ?? "") }));
      } else if (method === "recovery_code") {
        await finish(
          await rest.loginRecoveryCode({ code: String(form.get("recovery_code") ?? "") }),
        );
      } else {
        try {
          const challenge = await rest.loginPasskeyStart();
          const credential = await getAssertion(challenge.options);
          await finish(
            await rest.loginPasskeyFinish({ challenge_id: challenge.challenge_id, credential }),
          );
        } catch (err) {
          if (!(err instanceof PasskeyCancelled)) throw err;
        }
      }
    });
  };

  const cancel = () => {
    void signOut().then(() => navigate("/sign-in", { replace: true }));
  };

  return (
    <AuthLayout
      title={t("auth.second_factor_title")}
      subtitle={me ? t("auth.second_factor_subtitle", { name: me.user.display_name }) : undefined}
      footer={
        <Button variant="link" onClick={cancel} className="text-muted-foreground">
          {t("auth.cancel_sign_in")}
        </Button>
      }
    >
      {methods.length > 1 ? (
        <fieldset
          aria-label={t("auth.method_label")}
          className="min-w-0 mb-5 grid grid-flow-col gap-1 rounded-lg bg-muted p-1"
        >
          {methods.map((m) => {
            const Icon = META[m].icon;
            const active = m === method;
            return (
              <button
                key={m}
                type="button"
                aria-pressed={active}
                onClick={() => {
                  setMethod(m);
                  setError(null);
                }}
                className={cn(
                  "inline-flex h-9 min-w-0 items-center justify-center gap-1.5 rounded-md px-2 text-[0.8125rem] font-medium text-muted-foreground transition-all sm:h-8",
                  active ? "bg-card text-foreground shadow-sm" : "hover:text-foreground",
                )}
              >
                <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{t(META[m].label)}</span>
              </button>
            );
          })}
        </fieldset>
      ) : null}

      <form
        id="second-factor-form"
        name="second-factor"
        method="post"
        onSubmit={onSubmit}
        className="flex flex-col gap-4"
      >
        <FormError error={error} />
        {/* Both code inputs stay mounted; only the visible one is required (no remounting). */}
        <Field
          id="totp"
          label={t("auth.totp_code")}
          help={t("auth.totp_help")}
          className={cn(method !== "totp" && "hidden")}
        >
          <Input
            id="totp"
            name="totp"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9 ]*"
            maxLength={7}
            required={method === "totp"}
            autoFocus
            aria-describedby="totp-help"
            className="text-center font-mono text-lg tracking-[0.35em] sm:text-base"
          />
        </Field>
        <Field
          id="recovery_code"
          label={t("auth.recovery_code")}
          help={t("auth.recovery_help")}
          className={cn(method !== "recovery_code" && "hidden")}
        >
          <Input
            id="recovery_code"
            name="recovery_code"
            type="text"
            autoComplete="one-time-code"
            autoCapitalize="characters"
            autoCorrect="off"
            spellCheck={false}
            required={method === "recovery_code"}
            aria-describedby="recovery_code-help"
            className="font-mono tracking-wider uppercase"
          />
        </Field>
        {method === "passkey" ? (
          <div className="flex items-start gap-3 rounded-lg border border-border bg-muted/50 p-3 text-sm text-muted-foreground">
            <FingerprintIcon
              className="mt-0.5 size-5 shrink-0 text-foreground"
              aria-hidden="true"
            />
            {t("auth.passkey_second_factor_hint")}
          </div>
        ) : null}
        <SubmitButton busy={busy} busyLabel={t("auth.verifying")}>
          {t("auth.verify")}
        </SubmitButton>
      </form>
    </AuthLayout>
  );
}
