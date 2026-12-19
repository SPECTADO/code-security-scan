import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { wsHooks } from "@/api/connection";
import { rest } from "@/api/rest";
import { getAssertion, PasskeyCancelled, passkeysAvailable } from "@/api/webauthn";
import { useSession } from "@/app/session";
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
import { Field, PasswordInput } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { FormError, useAsyncAction } from "./shared";

type Method = "password" | "totp" | "passkey";

/**
 * Step-up re-authentication (ws-protocol.md § 5). When a WS method answers
 * `reauthentication_required`, the client asks this dialog; on success the request is re-sent.
 */
export function ReauthProvider({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const { me, setReauthenticatedUntil } = useSession();
  const [open, setOpen] = useState(false);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const { busy, error, setError, run } = useAsyncAction();

  const methods: Method[] = [];
  if (me?.user.auth_source === "local") methods.push("password");
  if (me?.user.totp_enabled) methods.push("totp");
  if ((me?.user.passkey_count ?? 0) > 0 && passkeysAvailable()) methods.push("passkey");
  const [method, setMethod] = useState<Method>("password");
  const active = methods.includes(method) ? method : (methods[0] ?? "password");

  useEffect(() => {
    wsHooks.onReauthRequired = () =>
      new Promise<boolean>((resolve) => {
        resolver.current?.(false);
        resolver.current = resolve;
        setError(null);
        setOpen(true);
      });
    return () => {
      wsHooks.onReauthRequired = async () => false;
    };
  }, [setError]);

  const close = (ok: boolean) => {
    resolver.current?.(ok);
    resolver.current = null;
    setOpen(false);
  };

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    void run(async () => {
      let until: string;
      if (active === "password") {
        until = (
          await rest.reauth({
            method: "password",
            password: String(form.get("reauth-password") ?? ""),
          })
        ).reauthenticated_until;
      } else if (active === "totp") {
        until = (await rest.reauth({ method: "totp", code: String(form.get("reauth-totp") ?? "") }))
          .reauthenticated_until;
      } else {
        try {
          const ch = await rest.reauthPasskeyStart();
          const credential = await getAssertion(ch.options);
          until = (await rest.reauthPasskeyFinish({ challenge_id: ch.challenge_id, credential }))
            .reauthenticated_until;
        } catch (err) {
          if (err instanceof PasskeyCancelled) return;
          throw err;
        }
      }
      setReauthenticatedUntil(until);
      close(true);
    });
  };

  const labels: Record<Method, string> = {
    password: t("reauth.use_password"),
    totp: t("reauth.use_totp"),
    passkey: t("reauth.use_passkey"),
  };

  return (
    <>
      {children}
      <Dialog open={open} onOpenChange={(o) => !o && close(false)}>
        <DialogContent closeLabel={t("common.close")}>
          <form
            id="reauth-form"
            name="reauth"
            method="post"
            onSubmit={onSubmit}
            className="flex min-h-0 flex-col"
          >
            <DialogHeader>
              <DialogTitle>{t("reauth.title")}</DialogTitle>
              <DialogDescription>{t("reauth.text")}</DialogDescription>
            </DialogHeader>
            <DialogBody className="flex flex-col gap-4">
              {methods.length > 1 ? (
                <fieldset className="min-w-0 grid grid-flow-col gap-1 rounded-lg bg-muted p-1">
                  {methods.map((m) => (
                    <button
                      key={m}
                      type="button"
                      aria-pressed={m === active}
                      onClick={() => setMethod(m)}
                      className={cn(
                        "h-8 rounded-md text-[0.8125rem] font-medium text-muted-foreground",
                        m === active
                          ? "bg-card text-foreground shadow-sm"
                          : "hover:text-foreground",
                      )}
                    >
                      {labels[m]}
                    </button>
                  ))}
                </fieldset>
              ) : null}
              <FormError error={error} />
              {/* Username rendered in the form so password managers fill the right account. */}
              <input
                type="text"
                name="username"
                autoComplete="username"
                value={me?.user.username ?? ""}
                readOnly
                hidden
              />
              <Field
                id="reauth-password"
                label={t("password.current")}
                className={cn(active !== "password" && "hidden")}
              >
                <PasswordInput
                  id="reauth-password"
                  name="reauth-password"
                  autoComplete="current-password"
                  required={active === "password"}
                  showLabel={t("common.show_password")}
                  hideLabel={t("common.hide_password")}
                />
              </Field>
              <Field
                id="reauth-totp"
                label={t("auth.totp_code")}
                className={cn(active !== "totp" && "hidden")}
              >
                <Input
                  id="reauth-totp"
                  name="reauth-totp"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9 ]*"
                  maxLength={7}
                  required={active === "totp"}
                  className="font-mono tracking-[0.3em]"
                />
              </Field>
              {active === "passkey" ? (
                <p className="text-sm text-muted-foreground">{t("reauth.passkey_hint")}</p>
              ) : null}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={busy}>
                {t("common.confirm")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
