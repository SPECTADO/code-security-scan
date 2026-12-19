import { CheckIcon, ChevronDownIcon, CopyIcon, DownloadIcon, ShieldCheckIcon } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { rest } from "@/api/rest";
import type { LoginResponse, TotpEnrolStartResponse } from "@/api/types";
import { routeForState, takeNext, useSession } from "@/app/session";
import { AuthLayout } from "@/components/layout/AuthLayout";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { QrCode } from "./QrCode";
import { FormError, SubmitButton, useAsyncAction } from "./shared";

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

function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? <CheckIcon className="text-state-ok" /> : <CopyIcon />}
      {copied ? t("common.copied") : label}
    </Button>
  );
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
  const download = () => {
    const body = `${t("recovery.file_header", { account })}\n\n${codes.join("\n")}\n`;
    const url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "code-security-scan-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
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
      <ul
        aria-label={t("recovery.title")}
        className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-lg border border-border bg-muted/50 p-4 font-mono text-[0.8125rem] tracking-wide sm:text-sm"
      >
        {codes.map((c, i) => (
          <li key={c} className="flex items-baseline gap-2">
            <span className="w-4 text-right text-[0.6875rem] text-subtle-foreground tabular-nums">
              {i + 1}
            </span>
            <span className="select-all">{c}</span>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap justify-end gap-1">
        <CopyButton text={codes.join("\n")} label={t("recovery.copy_all")} />
        <Button variant="ghost" size="sm" onClick={download}>
          <DownloadIcon /> {t("recovery.download")}
        </Button>
      </div>
      <label
        htmlFor="codes-saved"
        className="mt-4 flex cursor-pointer items-start gap-3 rounded-lg border border-border p-3 text-sm transition-colors hover:bg-accent/50"
      >
        <input
          id="codes-saved"
          name="codes-saved"
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
        />
        <span>{t("recovery.confirm_check")}</span>
      </label>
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
          <p className="flex gap-2.5 text-sm">
            <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[0.6875rem] font-semibold text-link">
              1
            </span>
            <span className="text-foreground/90">{t("enrol.step_scan")}</span>
          </p>
          <div className="flex flex-col items-center gap-3 rounded-xl border border-border bg-muted/40 p-4 sm:flex-row sm:items-start sm:gap-5">
            {enrol ? (
              <QrCode
                value={enrol.otpauth_uri}
                label={t("enrol.qr_label")}
                className="size-44 shrink-0 rounded-lg shadow-sm ring-1 ring-black/5"
              />
            ) : (
              <Skeleton className="size-44 shrink-0 rounded-lg" />
            )}
            <div className="flex min-w-0 flex-1 flex-col gap-2 self-stretch text-center sm:text-left">
              {enrol ? (
                <>
                  <p className="text-sm font-medium">{enrol.issuer}</p>
                  <p className="text-xs text-muted-foreground">
                    {t("enrol.details", {
                      issuer: enrol.issuer,
                      account: enrol.account_name,
                      digits: enrol.digits,
                      period: enrol.period_seconds,
                    })}
                  </p>
                  <details className="group mt-auto rounded-lg border border-border bg-card text-left">
                    <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-[0.8125rem] font-medium text-muted-foreground hover:text-foreground">
                      {t("enrol.manual")}
                      <ChevronDownIcon
                        className="size-4 transition-transform group-open:rotate-180"
                        aria-hidden="true"
                      />
                    </summary>
                    <div className="flex items-center gap-2 border-t border-border px-3 py-2">
                      <code className="min-w-0 flex-1 font-mono text-[0.8125rem] tracking-wider break-all select-all">
                        {enrol.secret_base32.replace(/(.{4})/g, "$1 ").trim()}
                      </code>
                      <CopyButton text={enrol.secret_base32} label={t("common.copy")} />
                    </div>
                  </details>
                </>
              ) : (
                <>
                  <Skeleton className="h-4 w-32" />
                  <Skeleton className="h-3 w-48" />
                  <p className="mt-2 text-xs text-muted-foreground">{t("enrol.loading")}</p>
                </>
              )}
            </div>
          </div>
        </li>
        <li>
          <p className="mb-3 flex gap-2.5 text-sm">
            <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[0.6875rem] font-semibold text-link">
              2
            </span>
            <span className="text-foreground/90">{t("enrol.step_code")}</span>
          </p>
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
