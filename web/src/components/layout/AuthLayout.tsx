import type { ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { BrandMark } from "./Brand";
import { InsecureTransportBar } from "./InsecureTransportBar";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { ThemeToggle } from "./ThemeToggle";

/** Centered card layout for sign-in, setup and the pending login steps. */
export function AuthLayout({
  title,
  subtitle,
  children,
  footer,
  wide = false,
  aside,
}: {
  title: string;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  aside?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="flex min-h-dvh flex-col bg-background">
      <InsecureTransportBar />
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-40 left-1/2 h-[28rem] w-[60rem] -translate-x-1/2 rounded-full bg-primary/[0.07] blur-3xl dark:bg-primary/[0.12]" />
        <svg
          className="absolute inset-0 h-full w-full text-foreground/[0.035] dark:text-foreground/[0.04]"
          aria-hidden="true"
        >
          <defs>
            <pattern id="auth-grid" width="32" height="32" patternUnits="userSpaceOnUse">
              <path d="M32 0H0V32" fill="none" stroke="currentColor" strokeWidth="1" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#auth-grid)" />
        </svg>
        <div className="absolute inset-x-0 bottom-0 h-1/2 bg-gradient-to-t from-background to-transparent" />
      </div>
      <header className="relative flex h-14 items-center justify-between px-4 sm:px-6">
        <span className="flex items-center gap-2.5">
          <BrandMark />
          <span className="text-[0.9375rem] font-semibold tracking-tight">{t("app.name")}</span>
        </span>
        <div className="flex items-center gap-0.5">
          <LanguageSwitcher showLabel />
          <ThemeToggle />
        </div>
      </header>
      <main className="relative flex flex-1 flex-col items-center px-4 pt-6 pb-12 sm:justify-center sm:pt-4 sm:pb-20">
        <div className={cn("w-full", wide ? "max-w-[30rem]" : "max-w-[24rem]")}>
          {aside}
          <div className="rounded-2xl border border-border bg-card p-6 shadow-md sm:p-8">
            <div className="mb-6">
              <h1 className="text-xl font-semibold tracking-tight text-foreground">{title}</h1>
              {subtitle ? <p className="mt-1.5 text-sm text-muted-foreground">{subtitle}</p> : null}
            </div>
            {children}
          </div>
          {footer ? (
            <div className="mt-5 text-center text-sm text-muted-foreground">{footer}</div>
          ) : null}
        </div>
      </main>
    </div>
  );
}
