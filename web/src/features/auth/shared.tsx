import { useCallback, useState } from "react";
import { isApiError } from "@/api/errors";
import { Spinner } from "@/components/feedback/Spinner";
import { Alert } from "@/components/ui/alert";
import { Button, type ButtonProps } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";

export function useAsyncAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = useCallback(async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, setError, run };
}

export function FormError({ error }: { error: unknown }) {
  const { t } = useI18n();
  if (!error) return null;
  const requestId = isApiError(error) ? error.requestId : null;
  return (
    <Alert tone="error">
      {errorText(t, error)}
      {requestId ? (
        <span className="mt-0.5 block font-mono text-xs text-muted-foreground">
          {t("common.request_id", { id: requestId })}
        </span>
      ) : null}
    </Alert>
  );
}

export function SubmitButton({
  busy,
  busyLabel,
  children,
  ...props
}: ButtonProps & { busy: boolean; busyLabel: string }) {
  return (
    <Button
      type="submit"
      size="lg"
      className="w-full"
      disabled={busy || props.disabled}
      aria-busy={busy}
      {...props}
    >
      {busy ? (
        <>
          <Spinner /> {busyLabel}
        </>
      ) : (
        children
      )}
    </Button>
  );
}
