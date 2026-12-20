import {
  BotIcon,
  FolderGit2Icon,
  KeyRoundIcon,
  type LucideIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  ScrollTextIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  UserRoundIcon,
  UsersIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router";
import { useMe } from "@/app/session";
import { Tooltip } from "@/components/ui/tooltip";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { Brand } from "./Brand";
import { ConnectionStatus } from "./ConnectionStatus";

interface NavItem {
  to: string;
  label: MessageKey;
  icon: LucideIcon;
  /** Active only on this exact path (not on its sub-paths). */
  end?: boolean;
}

const MAIN: NavItem[] = [{ to: "/projects", label: "nav.projects", icon: FolderGit2Icon }];
// Admin entries are only hidden for users; the API refuses their methods anyway.
const ADMIN: NavItem[] = [
  { to: "/admin/users", label: "nav.users", icon: UsersIcon },
  { to: "/admin/github", label: "nav.github_credentials", icon: KeyRoundIcon },
  { to: "/admin/llm", label: "nav.llm", icon: BotIcon },
  { to: "/admin/scan-settings", label: "nav.scan_settings", icon: SlidersHorizontalIcon },
  { to: "/admin/audit", label: "nav.audit_log", icon: ScrollTextIcon },
];
// The signed-in user's own account (every user).
const ACCOUNT: NavItem[] = [
  { to: "/account", label: "account.tab_profile", icon: UserRoundIcon, end: true },
  { to: "/account/security", label: "account.tab_security", icon: ShieldCheckIcon },
];

function Item({
  item,
  collapsed,
  onNavigate,
}: {
  item: NavItem;
  collapsed: boolean;
  onNavigate?: () => void;
}) {
  const { t } = useI18n();
  const label = t(item.label);
  const link = (
    <NavLink
      to={item.to}
      end={item.end}
      onClick={onNavigate}
      aria-label={collapsed ? label : undefined}
      className={({ isActive }) =>
        cn(
          "group flex h-10 items-center gap-2.5 rounded-md px-2.5 text-sm font-medium text-sidebar-foreground transition-colors md:h-8",
          "hover:bg-sidebar-active hover:text-foreground",
          isActive && "bg-sidebar-active text-foreground [&_svg]:text-foreground",
          collapsed && "justify-center px-0",
        )
      }
    >
      <item.icon
        className="size-4 shrink-0 text-muted-foreground transition-colors group-hover:text-foreground"
        aria-hidden="true"
      />
      {collapsed ? null : <span className="truncate">{label}</span>}
    </NavLink>
  );
  return collapsed ? <Tooltip content={label}>{link}</Tooltip> : link;
}

export function SidebarContent({
  collapsed = false,
  onToggleCollapse,
  onNavigate,
  footer,
}: {
  collapsed?: boolean;
  onToggleCollapse?: () => void;
  onNavigate?: () => void;
  footer?: ReactNode;
}) {
  const { t } = useI18n();
  const me = useMe();
  const isAdmin = me.user.role === "admin";
  return (
    <div className="flex h-full flex-col">
      <div
        className={cn("flex h-14 shrink-0 items-center px-4", collapsed && "justify-center px-0")}
      >
        <Brand collapsed={collapsed} name={t("app.name")} />
      </div>
      <nav
        aria-label={t("nav.main")}
        className={cn("flex flex-1 flex-col gap-6 overflow-y-auto px-3 pt-2", collapsed && "px-2")}
      >
        <ul className="flex flex-col gap-0.5">
          {MAIN.map((i) => (
            <li key={i.to}>
              <Item item={i} collapsed={collapsed} onNavigate={onNavigate} />
            </li>
          ))}
        </ul>
        {isAdmin ? (
          <div>
            {collapsed ? (
              <div className="mx-2 mb-2 h-px bg-border" />
            ) : (
              <p className="mb-1.5 px-2.5 text-[0.6875rem] font-semibold tracking-wider text-subtle-foreground uppercase">
                {t("nav.admin")}
              </p>
            )}
            <ul className="flex flex-col gap-0.5">
              {ADMIN.map((i) => (
                <li key={i.to}>
                  <Item item={i} collapsed={collapsed} onNavigate={onNavigate} />
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <div>
          {collapsed ? (
            <div className="mx-2 mb-2 h-px bg-border" />
          ) : (
            <p className="mb-1.5 px-2.5 text-[0.6875rem] font-semibold tracking-wider text-subtle-foreground uppercase">
              {t("nav.account")}
            </p>
          )}
          <ul className="flex flex-col gap-0.5">
            {ACCOUNT.map((i) => (
              <li key={i.to}>
                <Item item={i} collapsed={collapsed} onNavigate={onNavigate} />
              </li>
            ))}
          </ul>
        </div>
      </nav>
      {footer}
      <div
        className={cn(
          "flex h-12 shrink-0 items-center justify-between gap-2 border-t border-border px-4",
          collapsed && "flex-col justify-center px-0 h-auto py-3",
        )}
      >
        <ConnectionStatus compact={collapsed} />
        {onToggleCollapse ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? t("nav.expand") : t("nav.collapse")}
            className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-sidebar-active hover:text-foreground"
          >
            {collapsed ? (
              <PanelLeftOpenIcon className="size-4" />
            ) : (
              <PanelLeftCloseIcon className="size-4" />
            )}
          </button>
        ) : null}
      </div>
    </div>
  );
}
