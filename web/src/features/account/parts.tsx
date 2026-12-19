import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/** Profile | Security, styled like the project detail tabs. */
export function AccountTabs() {
  const { t } = useI18n();
  const tabs = [
    { to: "/account", end: true, label: t("account.tab_profile") },
    { to: "/account/security", end: false, label: t("account.tab_security") },
  ];
  return (
    <nav
      aria-label={t("account.title")}
      className="-mx-4 mb-6 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0"
    >
      <ul className="flex gap-1">
        {tabs.map((tab) => (
          <li key={tab.to}>
            <NavLink
              to={tab.to}
              end={tab.end}
              className={({ isActive }) =>
                cn(
                  "relative inline-flex h-10 items-center gap-2 px-3 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors hover:text-foreground",
                  "after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
                  isActive && "text-foreground after:bg-primary dark:after:bg-link",
                )
              }
            >
              {tab.label}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** Two-column settings section (title and hint on the left from `lg`), as in project settings. */
export function SettingsSection({
  title,
  hint,
  children,
}: {
  title: string;
  hint: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="grid gap-4 py-6 first:pt-0 lg:grid-cols-[16rem_1fr] lg:gap-10">
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="mt-1 text-[0.8125rem] text-muted-foreground">{hint}</p>
      </div>
      <div className="flex min-w-0 flex-col gap-4">{children}</div>
    </div>
  );
}

/** A card with an icon, title, optional status badge, hint and header actions. */
export function SecurityCard({
  icon: Icon,
  title,
  badge,
  hint,
  actions,
  children,
  id,
}: {
  icon: LucideIcon;
  title: string;
  badge?: ReactNode;
  hint: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  id?: string;
}) {
  const headingId = id ? `${id}-title` : undefined;
  return (
    <Card className="overflow-hidden" aria-labelledby={headingId} role="region">
      <div className="flex flex-col gap-3 border-b border-border px-4 py-4 sm:flex-row sm:items-start sm:justify-between sm:px-5">
        <div className="flex min-w-0 gap-3">
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-muted/50">
            <Icon className="size-4 text-muted-foreground" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <h2 id={headingId} className="text-sm leading-6 font-semibold">
                {title}
              </h2>
              {badge}
            </div>
            <p className="mt-0.5 max-w-2xl text-[0.8125rem] text-muted-foreground">{hint}</p>
          </div>
        </div>
        {actions ? (
          <div className="flex shrink-0 flex-wrap items-center gap-2 pl-12 sm:pl-0">{actions}</div>
        ) : null}
      </div>
      {children}
    </Card>
  );
}

/** One row inside a SecurityCard list: leading visual, text, trailing actions (stack on phones). */
export function Row({
  lead,
  title,
  meta,
  actions,
  className,
}: {
  lead?: ReactNode;
  title: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <li
      className={cn(
        "flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3.5 sm:flex-nowrap sm:px-5",
        className,
      )}
    >
      {lead}
      <div className="min-w-0 flex-1">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium">
          {title}
        </div>
        {meta ? (
          <div className="mt-0.5 text-[0.8125rem] break-words text-muted-foreground">{meta}</div>
        ) : null}
      </div>
      {actions ? (
        <div
          className={cn(
            "flex w-full items-center justify-end gap-1.5 sm:w-auto",
            lead ? "pl-12 sm:pl-0" : "",
          )}
        >
          {actions}
        </div>
      ) : null}
    </li>
  );
}

export function RowIcon({ icon: Icon }: { icon: LucideIcon }) {
  return (
    <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-muted text-muted-foreground">
      <Icon className="size-4" aria-hidden="true" />
    </span>
  );
}

export function RowsSkeleton({ rows = 2 }: { rows?: number }) {
  return (
    <div className="flex flex-col gap-4 px-4 py-4 sm:px-5" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: static skeleton rows
        <div key={i} className="flex items-center gap-3">
          <Skeleton className="size-9 rounded-full" />
          <div className="flex flex-1 flex-col gap-1.5">
            <Skeleton className="h-3.5 w-44 max-w-full" />
            <Skeleton className="h-3 w-64 max-w-full" />
          </div>
        </div>
      ))}
    </div>
  );
}
