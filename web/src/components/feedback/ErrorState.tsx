import { CloudOffIcon, RotateCwIcon } from "lucide-react";
import { isApiError } from "@/api/errors";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { EmptyState } from "./EmptyState";

export function ErrorState({
  title,
  error,
  onRetry,
  className,
}: {
  title: string;
  error: unknown;
  onRetry?: () => void;
  className?: string;
}) {
  const { t } = useI18n();
  const requestId = isApiError(error) ? error.requestId : null;
  return (
    <EmptyState
      className={className}
      icon={CloudOffIcon}
      title={title}
      text={
        <>
          {errorText(t, error)}
          {requestId ? (
            <span className="mt-1 block font-mono text-xs text-subtle-foreground">
              {t("common.request_id", { id: requestId })}
            </span>
          ) : null}
        </>
      }
      action={
        onRetry ? (
          <Button variant="secondary" onClick={onRetry}>
            <RotateCwIcon /> {t("common.retry")}
          </Button>
        ) : null
      }
    />
  );
}
