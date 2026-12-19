import { useQueryClient } from "@tanstack/react-query";
import {
  KeySquareIcon,
  LockIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  ShieldIcon,
  SmartphoneIcon,
} from "lucide-react";
import { type FormEvent, useState } from "react";
import { getWsClient } from "@/api/connection";
import { isApiError } from "@/api/errors";
import { useRpc, useRpcMutation } from "@/api/queries";
import { rest } from "@/api/rest";
import type { CurrentUser, TotpEnrolStartResponse } from "@/api/types";
import { useSession } from "@/app/session";
import { ConfirmDialog } from "@/components/feedback/ConfirmDialog";
import { useToast } from "@/components/feedback/Toaster";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { FormError, SubmitButton, useAsyncAction } from "@/features/auth/shared";
import { RecoveryCodeList, StepLabel, TotpSecretPanel } from "@/features/auth/totpParts";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { useRefreshMe } from "./hooks";
import { canOfferTotpDisable, withReauth } from "./logic";
import { Row, RowIcon, SecurityCard } from "./parts";

const RECOVERY_KEY = ["me.recovery_codes.status"] as const;

/** Recovery codes shown once, in the dialog that produced them; gone when it closes. */
function CodesView({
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
    <>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2">
          <ShieldCheckIcon className="size-4 text-state-ok" aria-hidden="true" />
          {t("recovery.title")}
        </DialogTitle>
        <DialogDescription>{t("recovery.subtitle")}</DialogDescription>
      </DialogHeader>
      <DialogBody>
        <RecoveryCodeList
          codes={codes}
          account={account}
          confirmed={confirmed}
          onConfirmedChange={setConfirmed}
        />
      </DialogBody>
      <DialogFooter>
        <Button disabled={!confirmed} onClick={onDone}>
          {t("recovery.saved")}
        </Button>
      </DialogFooter>
    </>
  );
}

/** Voluntary enrolment: QR on top, manual key below, then the code, then the recovery codes. */
function EnableDialog({
  enrol,
  onClose,
  user,
}: {
  enrol: TotpEnrolStartResponse | null;
  onClose: () => void;
  user: CurrentUser;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const { applyLogin } = useSession();
  const { busy, error, run } = useAsyncAction();
  const [codes, setCodes] = useState<string[] | null>(null);

  const close = () => {
    setCodes(null);
    onClose();
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("totp") ?? "");
    void run(async () => {
      const res = await withReauth(() => rest.totpVerify({ code }));
      setCodes(res.recovery_codes);
      await applyLogin(res.login);
      void qc.invalidateQueries({ queryKey: RECOVERY_KEY });
      toast(t("account.totp_enabled_toast"));
    });
  };

  return (
    <Dialog open={!!enrol} onOpenChange={(o) => !o && close()}>
      <DialogContent closeLabel={t("common.close")}>
        {codes ? (
          <CodesView codes={codes} account={user.username} onDone={close} />
        ) : (
          <form
            id="totp-setup-form"
            name="totp-setup"
            method="post"
            onSubmit={onSubmit}
            className="flex min-h-0 flex-col"
          >
            <DialogHeader>
              <DialogTitle>{t("account.totp_setup_title")}</DialogTitle>
              <DialogDescription>{t("account.totp_setup_text")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-5">
              <div className="flex flex-col gap-3">
                <StepLabel n={1}>{t("enrol.step_scan")}</StepLabel>
                <TotpSecretPanel enrol={enrol} />
              </div>
              <div className="flex flex-col gap-3">
                <StepLabel n={2}>{t("enrol.step_code")}</StepLabel>
                <FormError error={error} />
                {/* Lets a password manager attach the one-time code to the right vault entry. */}
                <div className="sr-only">
                  <label htmlFor="totp-setup-username">{t("auth.username")}</label>
                  <input
                    id="totp-setup-username"
                    name="username"
                    type="text"
                    autoComplete="username"
                    value={user.username}
                    readOnly
                    tabIndex={-1}
                  />
                </div>
                <Field id="totp-setup-code" label={t("auth.totp_code")}>
                  <Input
                    id="totp-setup-code"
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
              </div>
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={close}>
                {t("common.cancel")}
              </Button>
              <SubmitButton
                busy={busy}
                busyLabel={t("auth.verifying")}
                size="md"
                className="w-full sm:w-auto"
              >
                {t("enrol.submit")}
              </SubmitButton>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function RegenerateDialog({
  open,
  onOpenChange,
  user,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  user: CurrentUser;
}) {
  const { t } = useI18n();
  const qc = useQueryClient();
  const refreshMe = useRefreshMe();
  const { busy, error, setError, run } = useAsyncAction();
  // Kept only here (not in a query or mutation cache) and dropped when the dialog closes.
  const [codes, setCodes] = useState<string[] | null>(null);
  const close = () => {
    setCodes(null);
    setError(null);
    onOpenChange(false);
  };
  const regenerate = () =>
    void run(async () => {
      const res = await getWsClient().rpc("me.recovery_codes.regenerate", undefined);
      setCodes(res.codes);
      void qc.invalidateQueries({ queryKey: RECOVERY_KEY });
      void refreshMe();
    });
  if (codes) {
    return (
      <Dialog open={open} onOpenChange={(o) => !o && close()}>
        <DialogContent closeLabel={t("common.close")}>
          <CodesView codes={codes} account={user.username} onDone={close} />
        </DialogContent>
      </Dialog>
    );
  }
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(o) => (o ? onOpenChange(true) : close())}
      title={t("account.recovery_regen_title")}
      text={t("account.recovery_regen_text")}
      confirmLabel={t("account.recovery_regen")}
      busy={busy}
      error={error}
      onConfirm={regenerate}
    />
  );
}

function DisableDialog({
  open,
  onOpenChange,
  onPolicyLocked,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onPolicyLocked: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const qc = useQueryClient();
  const refreshMe = useRefreshMe();
  const disable = useRpcMutation("me.totp.disable", {
    onSuccess: () => {
      void refreshMe();
      void qc.invalidateQueries({ queryKey: RECOVERY_KEY });
      toast(t("account.totp_disabled_toast"));
      onOpenChange(false);
    },
    onError: (e) => {
      if (isApiError(e) && e.code === "forbidden") onPolicyLocked();
    },
  });
  const forbidden = isApiError(disable.error) && disable.error.code === "forbidden";
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(o) => {
        if (!o) disable.reset();
        onOpenChange(o);
      }}
      title={t("account.totp_disable_title")}
      text={t("account.totp_disable_text")}
      confirmLabel={t("account.totp_disable")}
      destructive
      busy={disable.isPending}
      error={forbidden ? null : disable.error}
      onConfirm={() => disable.mutate(undefined)}
    >
      {forbidden ? <Alert tone="warn">{t("account.totp_policy_locked")}</Alert> : null}
    </ConfirmDialog>
  );
}

export function TwoFactorCard({ user }: { user: CurrentUser }) {
  const { t, formatDate } = useI18n();
  const toast = useToast();
  const [enrol, setEnrol] = useState<TotpEnrolStartResponse | null>(null);
  const [disableOpen, setDisableOpen] = useState(false);
  const [regenOpen, setRegenOpen] = useState(false);
  const [policyLocked, setPolicyLocked] = useState(false);
  const starting = useAsyncAction();
  const status = useRpc("me.recovery_codes.status", undefined, { enabled: user.totp_enabled });

  // Started from the click (not an effect): a second start would replace the secret.
  const startEnrol = () =>
    void starting.run(async () => {
      try {
        setEnrol(await withReauth(() => rest.totpEnrol()));
      } catch (e) {
        if (!(isApiError(e) && e.code === "reauthentication_required"))
          toast(errorText(t, e), "error");
      }
    });

  const offerDisable = canOfferTotpDisable(user) && !policyLocked;
  const remaining = status.data?.remaining ?? user.recovery_codes_remaining;
  const low = user.totp_enabled && remaining <= 3;

  return (
    <SecurityCard
      id="sec-2fa"
      icon={user.totp_enabled ? ShieldCheckIcon : ShieldIcon}
      title={t("account.totp_title")}
      badge={
        user.totp_enabled ? (
          <Badge tone="ok">{t("account.status_on")}</Badge>
        ) : (
          <Badge tone="neutral">{t("account.status_off")}</Badge>
        )
      }
      hint={t("account.totp_hint")}
    >
      <ul className="divide-y divide-border">
        <Row
          lead={<RowIcon icon={SmartphoneIcon} />}
          title={t("account.totp_app")}
          meta={
            user.totp_enabled
              ? user.role === "admin"
                ? t("account.totp_on_admin")
                : policyLocked
                  ? t("account.totp_policy_locked")
                  : t("account.totp_on")
              : t("account.totp_off")
          }
          actions={
            !user.totp_enabled ? (
              <Button
                onClick={startEnrol}
                disabled={starting.busy}
                aria-busy={starting.busy}
                className="w-full sm:w-auto"
              >
                <ShieldCheckIcon /> {t("account.totp_enable")}
              </Button>
            ) : offerDisable ? (
              <Button
                variant="destructive-outline"
                onClick={() => setDisableOpen(true)}
                className="w-full sm:w-auto"
              >
                {t("account.totp_disable")}
              </Button>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-[0.8125rem] text-muted-foreground">
                <LockIcon className="size-3.5" aria-hidden="true" /> {t("account.totp_required")}
              </span>
            )
          }
        />
        <Row
          lead={<RowIcon icon={KeySquareIcon} />}
          title={
            <>
              {t("auth.recovery_code")}
              {user.totp_enabled && !status.isPending && !status.isError ? (
                <Badge tone={low ? "warn" : "neutral"}>
                  {t("account.recovery_left", { count: remaining })}
                </Badge>
              ) : null}
            </>
          }
          meta={
            !user.totp_enabled ? (
              t("account.recovery_need_totp")
            ) : status.isPending ? (
              <Skeleton className="mt-1 h-3 w-48" />
            ) : status.isError ? (
              <span className="text-destructive">{errorText(t, status.error)}</span>
            ) : (
              <>
                {low ? t("account.recovery_low") : t("account.recovery_hint")}
                {status.data.generated_at ? (
                  <span className="block text-subtle-foreground">
                    {t("account.recovery_generated", {
                      date: formatDate(status.data.generated_at),
                    })}
                  </span>
                ) : null}
              </>
            )
          }
          actions={
            user.totp_enabled ? (
              status.isError ? (
                <Button variant="secondary" onClick={() => void status.refetch()}>
                  {t("common.retry")}
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  onClick={() => setRegenOpen(true)}
                  className="w-full sm:w-auto"
                >
                  <RefreshCwIcon /> {t("account.recovery_regen")}
                </Button>
              )
            ) : null
          }
        />
      </ul>
      <EnableDialog enrol={enrol} onClose={() => setEnrol(null)} user={user} />
      {user.totp_enabled ? (
        <>
          <RegenerateDialog open={regenOpen} onOpenChange={setRegenOpen} user={user} />
          {offerDisable || disableOpen ? (
            <DisableDialog
              open={disableOpen}
              onOpenChange={setDisableOpen}
              onPolicyLocked={() => setPolicyLocked(true)}
            />
          ) : null}
        </>
      ) : null}
    </SecurityCard>
  );
}
