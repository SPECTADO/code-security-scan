import { type LinkStatus, useLinkStatus } from "@/api/linkStatus";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

const tone: Record<LinkStatus, string> = {
  live: "bg-state-ok",
  connecting: "bg-state-warn animate-shimmer",
  reconnecting: "bg-state-warn animate-shimmer",
  no_internet: "bg-state-error",
  server_offline: "bg-state-error",
  idle: "bg-state-neutral",
  ended: "bg-state-neutral",
};

/** Sidebar footer: live-connection state and the version. */
export function ConnectionStatus({
  compact = false,
  className,
}: {
  compact?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const { status, apiVersion } = useLinkStatus();
  const label = t(`link.${status}` as MessageKey);
  const hint = t(`link.${status}_hint` as MessageKey);
  const versions = apiVersion
    ? t("version.both", { ui: __APP_VERSION__, api: apiVersion })
    : t("version.ui", { ui: __APP_VERSION__ });
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-2 text-xs", className)}>
      <span
        role="status"
        title={hint}
        aria-label={`${label}. ${hint}`}
        className={cn(
          "inline-flex min-w-0 items-center gap-2",
          status === "no_internet" || status === "server_offline"
            ? "font-medium text-state-error"
            : "text-muted-foreground",
        )}
      >
        <span className="relative flex size-2 shrink-0">
          {status === "live" ? (
            <span className="absolute inset-0 rounded-full bg-state-ok/40 motion-safe:animate-ping [animation-duration:2.5s]" />
          ) : null}
          <span className={cn("relative inline-flex size-2 rounded-full", tone[status])} />
        </span>
        {compact ? null : <span className="truncate">{label}</span>}
      </span>
      {compact ? null : (
        <span
          title={versions}
          className="shrink-0 font-mono text-[0.6875rem] text-subtle-foreground"
        >
          v{apiVersion ?? __APP_VERSION__}
        </span>
      )}
    </span>
  );
}
