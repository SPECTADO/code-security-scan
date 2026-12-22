import { FingerprintIcon } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import type { LoginResponse } from "@/api/types";
import {
  conditionalMediationAvailable,
  getAssertion,
  PasskeyCancelled,
  passkeysAvailable,
} from "@/api/webauthn";
import { routeForState, takeNext, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { Button } from "@/components/ui/button";
import { describedBy, Field, PasswordInput } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import { FormError, SubmitButton, useAsyncAction } from "./shared";

/**
 * Sign-in with username + password, or a passkey (conditional UI in the username field where the
 * browser supports it, plus an explicit button). Password-manager friendly: a real <form>, stable
 * ids/names, `username webauthn` and `current-password` autocomplete, navigation only after the
 * API confirmed the step.
 */
export function SignInPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { applyLogin } = useSession();
  const { busy, error, setError, run } = useAsyncAction();
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const conditionalAbort = useRef<AbortController | null>(null);
  const canPasskey = passkeysAvailable();

  const finish = async (res: LoginResponse) => {
    await applyLogin(res);
    navigate(routeForState(true, res.status) ?? takeNext());
  };

  // Passkey autofill (conditional mediation): offered in the username field's suggestions.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once per mount; `finish` and `setError` are only used from the async callback and must not restart the conditional-UI ceremony
  useEffect(() => {
    let cancelled = false;
    const ctrl = new AbortController();
    conditionalAbort.current = ctrl;
    // `void`: everything is inside try/catch; a failure shows through `setError` (a cancelled
    // ceremony is silent by design: the user just did not pick a passkey).
    void (async () => {
      try {
        if (!(await conditionalMediationAvailable()) || cancelled) return;
        const challenge = await rest.passkeyStart();
        if (cancelled) return;
        const credential = await getAssertion(challenge.options, {
          conditional: true,
          signal: ctrl.signal,
        });
        const res = await rest.passkeyFinish({ challenge_id: challenge.challenge_id, credential });
        if (!cancelled) await finish(res);
      } catch (e) {
        if (!cancelled && !(e instanceof PasskeyCancelled)) setError(e);
      }
    })();
    return () => {
      cancelled = true;
      ctrl.abort();
    };
  }, []);

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const username = String(form.get("username") ?? "").trim();
    const password = String(form.get("password") ?? "");
    void run(async () => {
      conditionalAbort.current?.abort();
      await finish(await rest.login({ username, password }));
    });
  };

  const onPasskey = () => {
    conditionalAbort.current?.abort();
    setPasskeyBusy(true);
    void run(async () => {
      try {
        const challenge = await rest.passkeyStart();
        const credential = await getAssertion(challenge.options);
        await finish(
          await rest.passkeyFinish({ challenge_id: challenge.challenge_id, credential }),
        );
      } catch (e) {
        if (!(e instanceof PasskeyCancelled)) throw e;
      } finally {
        setPasskeyBusy(false);
      }
    });
  };

  return (
    <AuthLayout title={t("auth.sign_in_title")} subtitle={t("auth.sign_in_subtitle")}>
      <form
        id="sign-in-form"
        name="sign-in"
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
            autoComplete="username webauthn"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            required
            autoFocus
            aria-describedby={describedBy("username")}
          />
        </Field>
        <Field id="password" label={t("auth.password")}>
          <PasswordInput
            id="password"
            name="password"
            autoComplete="current-password"
            required
            showLabel={t("common.show_password")}
            hideLabel={t("common.hide_password")}
          />
        </Field>
        <SubmitButton
          busy={busy && !passkeyBusy}
          busyLabel={t("auth.signing_in")}
          className="mt-1 w-full"
        >
          {t("auth.sign_in")}
        </SubmitButton>
      </form>

      <div
        className="my-5 flex items-center gap-3 text-xs text-subtle-foreground"
        aria-hidden="true"
      >
        <span className="h-px flex-1 bg-border" />
        {t("auth.or")}
        <span className="h-px flex-1 bg-border" />
      </div>

      <Button
        variant="secondary"
        size="lg"
        className="w-full"
        onClick={onPasskey}
        disabled={!canPasskey || busy}
      >
        <FingerprintIcon /> {t("auth.sign_in_passkey")}
      </Button>
      <p className="mt-3 text-center text-xs text-muted-foreground">
        {canPasskey ? t("auth.passkey_hint") : t("auth.passkeys_unavailable")}
      </p>
    </AuthLayout>
  );
}
