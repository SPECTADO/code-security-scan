// Building blocks of TOTP enrolment and recovery codes, shared by the mandatory enrolment step
// (`TotpEnrolPage`) and the voluntary one on the account security page. The secret and the codes
// only live in component state: never in the query cache, never in a URL, never logged.

import { DownloadIcon } from "lucide-react";
import type { TotpEnrolStartResponse } from "@/api/types";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/ui/copy-button";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { QrCode } from "./QrCode";

/** Groups a base32 secret in blocks of four for reading it out. */
function groupSecret(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/**
 * The QR code on top, the issuer/account line and the manual key below it (the approved layout).
 * `enrol === null` renders the loading skeleton of the same size.
 */
export function TotpSecretPanel({
  enrol,
  className,
}: {
  enrol: TotpEnrolStartResponse | null;
  className?: string;
}) {
  const { t } = useI18n();
  return (
    <div
      className={cn(
        "flex flex-col items-center gap-4 rounded-xl border border-border bg-muted/40 p-5",
        className,
      )}
    >
      {enrol ? (
        <QrCode
          value={enrol.otpauth_uri}
          label={t("enrol.qr_label")}
          className="size-48 shrink-0 rounded-lg shadow-sm ring-1 ring-black/5"
        />
      ) : (
        <Skeleton className="size-48 shrink-0 rounded-lg" />
      )}
      {enrol ? (
        <>
          <p className="text-center text-xs text-muted-foreground">
            {t("enrol.details", {
              issuer: enrol.issuer,
              account: enrol.account_name,
              digits: enrol.digits,
              period: enrol.period_seconds,
            })}
          </p>
          <div className="w-full border-t border-border pt-4">
            <p className="mb-2 text-center text-[0.8125rem] font-medium text-muted-foreground">
              {t("enrol.manual")}
            </p>
            <div className="flex items-center gap-2 rounded-lg border border-border bg-card py-1.5 pr-1.5 pl-3">
              <code
                data-testid="totp-secret"
                className="min-w-0 flex-1 text-center font-mono text-xs tracking-wide break-words select-all sm:text-[0.8125rem]"
              >
                {groupSecret(enrol.secret_base32)}
              </code>
              <CopyButton variant="ghost" text={enrol.secret_base32} label={t("common.copy")} />
            </div>
          </div>
        </>
      ) : (
        <p className="text-xs text-muted-foreground">{t("enrol.loading")}</p>
      )}
    </div>
  );
}

/** Numbered step heading used by both enrolment layouts. */
export function StepLabel({ n, children }: { n: number; children: string }) {
  return (
    <p className="flex gap-2.5 text-sm">
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/10 text-[0.6875rem] font-semibold text-link">
        {n}
      </span>
      <span className="text-foreground/90">{children}</span>
    </p>
  );
}

function downloadRecoveryCodes(header: string, codes: string[]): void {
  const body = `${header}\n\n${codes.join("\n")}\n`;
  const url = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "code-security-scan-recovery-codes.txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * The one-time recovery codes in a non-wrapping grid (one column on narrow phones, two above),
 * with copy and download, and the "I stored them" confirmation the caller can require.
 */
export function RecoveryCodeList({
  codes,
  account,
  confirmed,
  onConfirmedChange,
}: {
  codes: string[];
  account: string;
  confirmed: boolean;
  onConfirmedChange: (v: boolean) => void;
}) {
  const { t } = useI18n();
  return (
    <div>
      <ul
        aria-label={t("recovery.title")}
        className="grid grid-cols-1 gap-x-6 gap-y-2 rounded-lg border border-border bg-muted/50 p-4 font-mono text-xs min-[26rem]:grid-cols-2 sm:text-[0.8125rem]"
      >
        {codes.map((c, i) => (
          <li key={c} className="flex items-baseline gap-2 whitespace-nowrap">
            <span className="w-4 shrink-0 text-right text-[0.6875rem] text-subtle-foreground tabular-nums">
              {i + 1}
            </span>
            <span className="select-all">{c}</span>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap justify-end gap-1">
        <CopyButton variant="ghost" text={codes.join("\n")} label={t("recovery.copy_all")} />
        <Button
          variant="ghost"
          size="sm"
          onClick={() => downloadRecoveryCodes(t("recovery.file_header", { account }), codes)}
        >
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
          onChange={(e) => onConfirmedChange(e.target.checked)}
          className="mt-0.5 size-4 shrink-0 accent-[var(--primary)]"
        />
        <span>{t("recovery.confirm_check")}</span>
      </label>
    </div>
  );
}
