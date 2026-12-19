import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

// Neutral by default; colour only for states and severities (never colour alone: always text).
export const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs leading-4 font-medium whitespace-nowrap [&_svg]:size-3",
  {
    variants: {
      tone: {
        neutral: "border-border bg-muted text-muted-foreground",
        outline: "border-border-strong/70 bg-transparent text-muted-foreground",
        accent:
          "border-primary/20 bg-primary/8 text-link dark:border-primary/35 dark:bg-primary/15",
        ok: "border-state-ok/25 bg-state-ok/10 text-state-ok",
        warn: "border-state-warn/25 bg-state-warn/10 text-state-warn",
        error: "border-state-error/25 bg-state-error/10 text-state-error",
        info: "border-state-info/25 bg-state-info/10 text-state-info",
      },
    },
    defaultVariants: { tone: "neutral" },
  },
);

export function Badge({
  className,
  tone,
  ...props
}: ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return <span data-slot="badge" className={cn(badgeVariants({ tone }), className)} {...props} />;
}
