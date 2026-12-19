import { Tooltip as TP } from "radix-ui";
import type { ReactNode } from "react";

export const TooltipProvider = TP.Provider;

export function Tooltip({
  content,
  children,
  side = "right",
}: {
  content: ReactNode;
  children: ReactNode;
  side?: "top" | "right" | "bottom" | "left";
}) {
  return (
    <TP.Root>
      <TP.Trigger asChild>{children}</TP.Trigger>
      <TP.Portal>
        <TP.Content
          side={side}
          sideOffset={6}
          className="z-50 rounded-md bg-foreground px-2 py-1 text-xs font-medium text-background shadow-md data-[state=delayed-open]:animate-fade"
        >
          {content}
        </TP.Content>
      </TP.Portal>
    </TP.Root>
  );
}
