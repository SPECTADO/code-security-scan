import { CircleAlertIcon, CircleCheckIcon, RotateCwIcon } from "lucide-react";
import type { ConnectorHealth, ModelHealth } from "@/api/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import { errorText } from "@/lib/errors";
import { errorClassKey } from "@/lib/llmErrors";
import { cn } from "@/lib/utils";
import { serverFieldErrors } from "../../scan-settings/reasons";
import { lowerFirst } from "./logic";

export function ScoreBar({
  score,
  label,
  className,
}: {
  score: number | null;
  label: string;
  className?: string;
}) {
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div
        role="img"
        aria-label={label}
        className="h-1.5 min-w-10 flex-1 overflow-hidden rounded-full bg-muted"
      >
        <div
          className="h-full rounded-full bg-primary dark:bg-link"
          style={{ width: `${score ?? 0}%` }}
        />
      </div>
      <span className="w-7 text-right text-[0.8125rem] font-medium tabular-nums">
        {score ?? "-"}
      </span>
    </div>
  );
}

/** The health of a model or connector in words (§ 34.17 texts): class and times, never provider text. */
export function useHealthText() {
  const { t, formatDate } = useI18n();
  const time = (iso: string | null) =>
    iso ? formatDate(iso, { hour: "2-digit", minute: "2-digit" }) : "";
  return {
    time,
    label(h: ModelHealth | ConnectorHealth): string {
      const cls = h.reason_class ? lowerFirst(t(errorClassKey(h.reason_class))) : "";
      switch (h.state) {
        case "healthy":
          return t("llmx.h_ok");
        case "trial":
          return t("llmx.h_trial");
        case "out_hard":
          return t("llmx.h_out_hard", { class: cls });
        case "out_soft":
          return t("llmx.h_out_soft", {
            time: time(h.out_until),
            n: "soft_failures" in h ? h.soft_failures : h.out_count,
            class: cls,
          });
      }
    },
    next(h: ModelHealth | ConnectorHealth): string | null {
      return h.state === "out_soft" || h.state === "trial"
        ? h.out_until
          ? t("llmx.h_next_trial", { time: time(h.out_until) })
          : null
        : null;
    },
  };
}

/** A short badge: In rotation / Out of rotation / Trial call. */
export function HealthBadge({ health }: { health: ModelHealth | ConnectorHealth }) {
  const { t } = useI18n();
  if (health.state === "healthy")
    return (
      <Badge tone="ok">
        <CircleCheckIcon aria-hidden="true" />
        {t("llmx.h_ok")}
      </Badge>
    );
  if (health.state === "trial")
    return (
      <Badge tone="info">
        <RotateCwIcon aria-hidden="true" />
        {t("llmx.h_trial")}
      </Badge>
    );
  return (
    <Badge tone="error">
      <CircleAlertIcon aria-hidden="true" />
      {t("llmx.h_out_badge")}
    </Badge>
  );
}

/** An error as an alert: the class in words and, for a refused input, each field's reason. */
export function ErrorNote({ error, className }: { error: unknown; className?: string }) {
  const { t } = useI18n();
  if (!error) return null;
  const fields = Object.values(serverFieldErrors(t, error));
  return (
    <Alert tone="error" className={className}>
      {errorText(t, error)}
      {fields.length > 0 ? (
        <ul className="mt-1 list-disc pl-5">
          {fields.map((f) => (
            <li key={f}>{f}</li>
          ))}
        </ul>
      ) : null}
    </Alert>
  );
}
