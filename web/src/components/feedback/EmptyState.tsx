import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function EmptyState({
  icon: Icon,
  title,
  text,
  action,
  className,
  art,
}: {
  icon?: LucideIcon;
  title: string;
  text?: ReactNode;
  action?: ReactNode;
  className?: string;
  art?: ReactNode;
}) {
  return (
    <div
      className={cn("flex flex-col items-center justify-center px-6 py-12 text-center", className)}
    >
      {art ??
        (Icon ? (
          <div className="relative mb-4">
            <div
              aria-hidden="true"
              className="absolute -inset-3 rounded-full bg-primary/6 blur-md dark:bg-primary/10"
            />
            <div className="relative flex size-11 items-center justify-center rounded-xl border border-border bg-card shadow-sm">
              <Icon className="size-5 text-muted-foreground" aria-hidden="true" />
            </div>
          </div>
        ) : null)}
      <h3 className="text-[0.9375rem] font-semibold text-foreground">{title}</h3>
      {text ? <p className="mt-1.5 max-w-sm text-sm text-muted-foreground">{text}</p> : null}
      {action ? (
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2">{action}</div>
      ) : null}
    </div>
  );
}
