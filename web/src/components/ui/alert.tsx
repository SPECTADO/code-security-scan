import { AlertCircleIcon, CheckCircle2Icon, InfoIcon, TriangleAlertIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const tones = {
  error: { cls: "border-state-error/30 bg-state-error/8 text-state-error", Icon: AlertCircleIcon },
  warn: { cls: "border-state-warn/30 bg-state-warn/8 text-state-warn", Icon: TriangleAlertIcon },
  ok: { cls: "border-state-ok/30 bg-state-ok/8 text-state-ok", Icon: CheckCircle2Icon },
  info: { cls: "border-state-info/30 bg-state-info/8 text-state-info", Icon: InfoIcon },
} as const;

export function Alert({
  tone = "error",
  children,
  className,
}: {
  tone?: keyof typeof tones;
  children: ReactNode;
  className?: string;
}) {
  const { cls, Icon } = tones[tone];
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={cn(
        "flex gap-2.5 rounded-lg border px-3 py-2.5 text-[0.8125rem] leading-5",
        cls,
        className,
      )}
    >
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 text-foreground/90">{children}</div>
    </div>
  );
}
