import { GitBranchIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { ProjectAccess } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import { cn, hueFor } from "@/lib/utils";

export function GitHubMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className={cn("size-4 shrink-0", className)}
      fill="currentColor"
    >
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  );
}

/** Square monogram for a project, tinted by a hue derived from its id. */
export function ProjectIcon({
  name,
  id,
  size = "md",
}: {
  name: string;
  id: string;
  size?: "sm" | "md" | "lg";
}) {
  const hue = hueFor(id);
  return (
    <span
      aria-hidden="true"
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-lg font-semibold ring-1 ring-inset select-none",
        size === "sm" && "size-6 rounded-md text-[0.6875rem]",
        size === "md" && "size-9 text-sm",
        size === "lg" && "size-12 rounded-xl text-lg",
      )}
      style={{
        backgroundColor: `hsl(${hue} 70% 50% / 0.12)`,
        color: `light-dark(hsl(${hue} 55% 36%), hsl(${hue} 75% 72%))`,
        // ring colour through a custom property consumed by the ring utility
        ["--tw-ring-color" as string]: `hsl(${hue} 60% 50% / 0.22)`,
      }}
    >
      {name.trim().charAt(0).toUpperCase() || "?"}
    </span>
  );
}

const ACCESS_TONE: Record<ProjectAccess, "accent" | "neutral" | "outline"> = {
  admin: "accent",
  resolver: "neutral",
  reader: "outline",
};

export function AccessBadge({ access }: { access: ProjectAccess }) {
  const { t } = useI18n();
  return <Badge tone={ACCESS_TONE[access]}>{t(`access.${access}`)}</Badge>;
}

export function BranchPill({ branch, className }: { branch: string; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1 rounded-md bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground",
        className,
      )}
    >
      <GitBranchIcon className="size-3 shrink-0" aria-hidden="true" />
      <span className="truncate">{branch}</span>
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
  children,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-[1.375rem] leading-8 font-semibold tracking-tight text-foreground">
          {title}
        </h1>
        {subtitle ? <p className="mt-0.5 text-sm text-muted-foreground">{subtitle}</p> : null}
        {children}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}
