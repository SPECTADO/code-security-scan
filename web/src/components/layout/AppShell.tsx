import { MenuIcon } from "lucide-react";
import { useState } from "react";
import { Outlet, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { ErrorBoundary } from "@/features/system/ErrorBoundary";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { InsecureTransportBar } from "./InsecureTransportBar";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { LlmActivityIndicator } from "./LlmActivityIndicator";
import { ProjectSwitcher } from "./ProjectSwitcher";
import { SidebarContent } from "./Sidebar";
import { ThemeToggle } from "./ThemeToggle";
import { UserMenu } from "./UserMenu";

const COLLAPSE_KEY = "css.sidebar.collapsed";

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(COLLAPSE_KEY) === "1";
  } catch {
    return false;
  }
}

/**
 * Signed-in layout: left sidebar (collapsible on desktop, a drawer below `md`), top bar with the
 * project switcher, language, theme and user menu, and the scrolling content panel.
 */
export function AppShell() {
  const { t } = useI18n();
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const location = useLocation();
  // The drawer belongs to the page it was opened on, so any navigation closes it.
  const [drawerPath, setDrawerPath] = useState<string | null>(null);
  const drawer = drawerPath === location.pathname;
  const setDrawer = (open: boolean) => setDrawerPath(open ? location.pathname : null);

  const toggle = () => {
    setCollapsed((c) => {
      try {
        localStorage.setItem(COLLAPSE_KEY, c ? "0" : "1");
      } catch {
        // ignore
      }
      return !c;
    });
  };

  return (
    <div className="flex h-dvh flex-col bg-sidebar">
      <InsecureTransportBar />
      <div className="flex min-h-0 flex-1">
        <aside
          className={cn(
            "hidden shrink-0 flex-col transition-[width] duration-200 md:flex",
            collapsed ? "w-[3.75rem]" : "w-60",
          )}
        >
          <SidebarContent collapsed={collapsed} onToggleCollapse={toggle} />
        </aside>

        <Sheet open={drawer} onOpenChange={setDrawer}>
          <SheetContent aria-describedby={undefined}>
            <SheetTitle className="sr-only">{t("nav.main")}</SheetTitle>
            <SheetDescription className="sr-only">{t("app.name")}</SheetDescription>
            <SidebarContent onNavigate={() => setDrawer(false)} />
          </SheetContent>
        </Sheet>

        <div className="flex min-w-0 flex-1 flex-col bg-surface md:my-2 md:mr-2 md:overflow-hidden md:rounded-xl md:border md:border-border md:shadow-xs">
          <header className="flex h-14 shrink-0 items-center gap-1 border-b border-border px-2 sm:px-4">
            <Button
              variant="ghost"
              size="icon"
              className="md:hidden"
              aria-label={t("common.open_menu")}
              onClick={() => setDrawer(true)}
            >
              <MenuIcon />
            </Button>
            <ProjectSwitcher />
            <div className="ml-auto flex min-w-0 items-center gap-0.5">
              <LlmActivityIndicator />
              <div className="hidden items-center gap-0.5 md:flex">
                <LanguageSwitcher showLabel />
                <ThemeToggle />
                <div className="mx-2 h-5 w-px bg-border" />
              </div>
              <UserMenu />
            </div>
          </header>
          <main id="main" className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
            <div className="mx-auto w-full max-w-6xl px-4 pt-5 pb-16 sm:px-6 sm:pt-7 lg:px-8">
              {/* A crash of one page keeps the shell usable; navigating away clears it. */}
              <ErrorBoundary variant="panel" resetKey={location.pathname}>
                <Outlet />
              </ErrorBoundary>
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
