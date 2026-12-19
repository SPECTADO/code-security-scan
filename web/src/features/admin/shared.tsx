// Building blocks shared by the administration screens.

import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/ui/copy-button";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type { Tone, UserStatus } from "./logic";

const STATUS_TONE: Record<UserStatus, Tone> = {
  active: "ok",
  disabled: "neutral",
  locked: "warn",
  password_pending: "info",
};

export function UserStatusBadge({ status }: { status: UserStatus }) {
  const { t } = useI18n();
  return (
    <Badge tone={STATUS_TONE[status]}>
      <span
        aria-hidden="true"
        className={cn(
          "size-1.5 rounded-full",
          status === "active" && "bg-state-ok",
          status === "disabled" && "bg-subtle-foreground",
          status === "locked" && "bg-state-warn",
          status === "password_pending" && "bg-state-info",
        )}
      />
      {t(`admin.status.${status}`)}
    </Badge>
  );
}

export function RoleBadge({ role }: { role: "admin" | "user" }) {
  const { t } = useI18n();
  return <Badge tone={role === "admin" ? "accent" : "outline"}>{t(`role.${role}`)}</Badge>;
}

/** A secret shown once (initial or reset password), in monospace, with a copy button. */
export function OneTimeSecret({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  return (
    <div className="rounded-lg border border-border bg-muted/50 p-3">
      <p className="mb-1.5 text-xs font-medium text-muted-foreground">{label}</p>
      <div className="flex items-center gap-2">
        <code className="min-w-0 flex-1 rounded-md bg-card px-2.5 py-2 font-mono text-sm break-all ring-1 ring-border select-all">
          {value}
        </code>
        <CopyButton text={value} label={t("common.copy")} className="h-10 shrink-0 sm:h-8" />
      </div>
    </div>
  );
}

export function Pager({
  page,
  pages,
  onPage,
}: {
  page: number;
  pages: number;
  onPage: (n: number) => void;
}) {
  const { t } = useI18n();
  if (pages <= 1) return null;
  return (
    <div className="flex items-center justify-between gap-2 border-t border-border px-4 py-2.5">
      <p className="text-[0.8125rem] text-muted-foreground tabular-nums">
        {t("projects.page_of", { page, pages })}
      </p>
      <div className="flex gap-1">
        <Button
          variant="secondary"
          size="icon"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
          aria-label={t("projects.previous")}
        >
          <ChevronLeftIcon />
        </Button>
        <Button
          variant="secondary"
          size="icon"
          disabled={page >= pages}
          onClick={() => onPage(page + 1)}
          aria-label={t("projects.next")}
        >
          <ChevronRightIcon />
        </Button>
      </div>
    </div>
  );
}

export function RowsSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <ul aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <li
          // biome-ignore lint/suspicious/noArrayIndexKey: static skeleton rows
          key={i}
          className="flex items-center gap-3 border-b border-border px-5 py-4 last:border-0"
        >
          <Skeleton className="size-9 rounded-full" />
          <div className="flex flex-1 flex-col gap-2">
            <Skeleton className="h-3.5 w-40" />
            <Skeleton className="h-3 w-64 max-w-full" />
          </div>
          <Skeleton className="hidden h-5 w-16 rounded-full md:block" />
        </li>
      ))}
    </ul>
  );
}

/** Label + value row of a definition list (detail pages). */
export function InfoRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 py-2.5 text-sm">
      <dt className="shrink-0 text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right break-words">{children}</dd>
    </div>
  );
}

/** Segmented control (two to four options), the same look as the member level picker. */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
  disabled,
}: {
  label: string;
  value: T;
  options: { value: T; label: string }[];
  onChange: (v: T) => void;
  disabled?: boolean;
}) {
  return (
    <fieldset
      aria-label={label}
      disabled={disabled}
      className="grid min-w-0 gap-1 rounded-lg bg-muted p-1 disabled:opacity-60"
      style={{ gridTemplateColumns: `repeat(${options.length}, minmax(0, 1fr))` }}
    >
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            "h-9 truncate rounded-md px-2 text-[0.8125rem] font-medium text-muted-foreground sm:h-8",
            value === o.value ? "bg-card text-foreground shadow-sm" : "hover:text-foreground",
          )}
        >
          {o.label}
        </button>
      ))}
    </fieldset>
  );
}
