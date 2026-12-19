import { ShieldCheckIcon } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import type { LoginResponse, TotpEnrolStartResponse } from "@/api/types";
import { routeForState, takeNext, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import { FormError, SubmitButton, useAsyncAction } from "./shared";
import { RecoveryCodeList, StepLabel, TotpSecretPanel } from "./totpParts";

// One enrolment start per session: a restart replaces the secret, so a second call (React
// StrictMode runs effects twice in development) would invalidate the QR code already shown.
const enrolments = new Map<string, Promise<TotpEnrolStartResponse>>();
function startEnrolment(sessionId: string): Promise<TotpEnrolStartResponse> {
  let p = enrolments.get(sessionId);
  if (!p) {
    p = rest.totpEnrol();
    p.catch(() => enrolments.delete(sessionId));
    enrolments.set(sessionId, p);
  }
  return p;
}

function RecoveryCodes({
  codes,
  account,
  onDone,
}: {
  codes: string[];
  account: string;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const [confirmed, setConfirmed] = useState(false);
  return (
    <AuthLayout
      wide
      title={t("recovery.title")}
      subtitle={t("recovery.subtitle")}
      aside={
        <div className="mb-4 flex items-center justify-center">
          <span className="flex size-11 items-center justify-center rounded-full border border-state-ok/30 bg-state-ok/10">
            <ShieldCheckIcon className="size-5 text-state-ok" aria-hidden="true" />
          </span>
        </div>
      }
    >
      <RecoveryCodeList
        codes={codes}
        account={account}
        confirmed={confirmed}
        onConfirmedChange={setConfirmed}
      />
      <Button size="lg" className="mt-4 w-full" disabled={!confirmed} onClick={onDone}>
        {t("recovery.saved")}
      </Button>
    </AuthLayout>
  );
}

/** Mandatory TOTP enrolment (`pending_totp_enrolment`), then the one-time recovery codes. */
export function TotpEnrolPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { me, applyLogin } = useSession();
  const [enrol, setEnrol] = useState<TotpEnrolStartResponse | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [result, setResult] = useState<{ codes: string[]; login: LoginResponse } | null>(null);
  const { busy, error, run } = useAsyncAction();
  const sessionId = me?.session.id;

  useEffect(() => {
    if (!sessionId) return;
    let alive = true;
    startEnrolment(sessionId).then(
      (r) => alive && setEnrol(r),
      (e) => alive && setLoadError(e),
    );
    return () => {
      alive = false;
    };
  }, [sessionId]);

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("totp") ?? "");
    void run(async () => {
      const res = await rest.totpVerify({ code });
      setResult({ codes: res.recovery_codes, login: res.login });
    });
  };

  if (result) {
    return (
      <RecoveryCodes
        codes={result.codes}
        account={me?.user.username ?? ""}
        onDone={() => {
          void applyLogin(result.login).then(() =>
            navigate(routeForState(true, result.login.status) ?? takeNext()),
          );
        }}
      />
    );
  }

  return (
    <AuthLayout wide title={t("enrol.title")} subtitle={t("enrol.subtitle")}>
      <FormError error={loadError} />
      <ol className="flex flex-col gap-5">
        <li className="flex flex-col gap-3">
          <StepLabel n={1}>{t("enrol.step_scan")}</StepLabel>
          <TotpSecretPanel enrol={enrol} />
        </li>
        <li>
          <div className="mb-3">
            <StepLabel n={2}>{t("enrol.step_code")}</StepLabel>
          </div>
          <form
            id="totp-enrol-form"
            name="totp-enrol"
            method="post"
            onSubmit={onSubmit}
            className="flex flex-col gap-4"
          >
            <FormError error={error} />
            {/* Lets a password manager attach the one-time code to the right vault entry. */}
            <div className="sr-only">
              <label htmlFor="totp-username">{t("auth.username")}</label>
              <input
                id="totp-username"
                name="username"
                type="text"
                autoComplete="username"
                value={me?.user.username ?? ""}
                readOnly
                tabIndex={-1}
              />
            </div>
            <Field id="totp" label={t("auth.totp_code")}>
              <Input
                id="totp"
                name="totp"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9 ]*"
                maxLength={7}
                required
                className="text-center font-mono text-lg tracking-[0.35em] sm:text-base"
              />
            </Field>
            <SubmitButton busy={busy} busyLabel={t("auth.verifying")} disabled={!enrol}>
              {t("enrol.submit")}
            </SubmitButton>
          </form>
        </li>
      </ol>
    </AuthLayout>
  );
}
