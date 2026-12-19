import { useConnectionState } from "@/api/connection";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

const tone: Record<string, string> = {
  open: "bg-state-ok",
  connecting: "bg-state-warn animate-shimmer",
  reconnecting: "bg-state-warn animate-shimmer",
  idle: "bg-state-neutral",
  ended: "bg-state-neutral",
};

export function ConnectionStatus({
  compact = false,
  className,
}: {
  compact?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const state = useConnectionState();
  const label = t(`ws.${state}` as MessageKey);
  return (
    <span
      role="status"
      title={t("ws.label", { status: label })}
      aria-label={t("ws.label", { status: label })}
      className={cn("inline-flex items-center gap-2 text-xs text-muted-foreground", className)}
    >
      <span className="relative flex size-2">
        {state === "open" ? (
          <span className="absolute inset-0 rounded-full bg-state-ok/40 motion-safe:animate-ping [animation-duration:2.5s]" />
        ) : null}
        <span className={cn("relative inline-flex size-2 rounded-full", tone[state])} />
      </span>
      {compact ? null : <span>{label}</span>}
    </span>
  );
}
